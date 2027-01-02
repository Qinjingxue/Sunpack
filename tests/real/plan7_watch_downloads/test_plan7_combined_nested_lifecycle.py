import os
from itertools import product
from pathlib import Path
from time import time

import pytest

from tests.helpers.case_matrix import MatrixCase, select_cases
from tests.helpers.marker_utils import marker_present, marker_was_extracted
from tests.helpers.native_fixture import assemble_carrier, assert_exact_tree
from tests.helpers.real_archives import ArchiveCase, choose_entry_path, create_7z_archive
from tests.real.archive_boundary import require_generator
from tests.real.nested_cases import assert_nested_outputs, build_nested_case
from tests.real.plan6_confused_volumes.plan6_support import SCENARIOS, apply_volume_confusion
from tests.real.plan7_watch_downloads.plan7_support import download, wait_for, watch_setup


pytestmark = pytest.mark.requires_watch_broker


def _lifecycle_matrix():
    # A leaf restart requires a password blocker. The early-password action
    # changes the password source while waiting for the outer volume instead.
    candidates = [
        MatrixCase(
            f"{outer}-{missing}-{first}-{volume}-{leaf}-{cleanup}",
            {"outer_format": outer, "missing": missing, "first": first, "volume_recovery": volume,
             "leaf_recovery": leaf, "cleanup": cleanup},
            cost=1 + (volume == "volume-restart") + (leaf == "leaf-restart"),
        )
        for outer, missing, first, volume, leaf, cleanup in product(
            ("7z", "zip", "rar"), ("middle", "tail"), ("head-first", "continuation-first"),
            ("volume-live", "volume-restart"), ("leaf-early", "leaf-live", "leaf-restart"),
            ("delete", "keep"),
        )
    ]
    return select_cases(
        candidates,
        groups=(
            ("outer_format", "missing"), ("outer_format", "first"),
            ("missing", "first", "volume_recovery"),
            ("cleanup", "leaf_recovery"), ("volume_recovery", "leaf_recovery"),
        ),
        mandatory=(*(
            f"{outer}-tail-continuation-first-volume-restart-leaf-restart-delete"
            for outer in ("7z", "zip", "rar")
        ), "zip-tail-continuation-first-volume-live-leaf-live-keep"),
    )


def _healthy_branch_file_states(output, case):
    # A retry can remove its own directory during this walk. Keep walking
    # the other branches and require both healthy files exactly once.
    markers = {case.ready_marker, case.lz4_marker}
    states = {}
    for folder, _, files in os.walk(output):
        for name in markers.intersection(files):
            assert name not in states
            state = (Path(folder) / name).stat()
            # Completing a leaf can rebase its whole tree during Watch flatten.
            states[name] = (state.st_ino, state.st_mtime_ns)
    assert states.keys() == markers
    return states


@pytest.mark.parametrize("scenario", [pytest.param(row.factors, id=row.id) for row in _lifecycle_matrix()])
def test_plan7_disguised_encrypted_split_nested_carrier(package, tmp_path, scenario):
    outer_format = scenario["outer_format"]
    cleanup = "k" if scenario["cleanup"] == "keep" else "d"
    leaf_recovery = scenario["leaf_recovery"]
    require_generator(outer_format)
    case = build_nested_case(tmp_path / "fixtures", f"watch-{outer_format}", outer_format)
    package.configure(embedded_scan={"recursive_candidate_ratio": 0})
    watch = watch_setup(package, tmp_path, passwords=case.passwords[:2], cleanup=cleanup, flatten=True)

    withheld = case.parts[1 if scenario["missing"] == "middle" else -1]
    initial = [part for part in case.parts if part != withheld]
    if scenario["first"] == "continuation-first":
        initial.reverse()
    first = download(watch, initial[0])
    package.await_watch_event("candidate_active", path=first.name, root=watch.root)
    for part in initial[1:]:
        download(watch, part)
    package.await_watch_event("suspended_missing_volume", path=case.parts[0].name, root=watch.root)
    assert not (watch.root / withheld.name).exists()
    assert all((watch.root / part.name).read_bytes() == part.read_bytes() for part in initial)
    assert not marker_present(watch.output, case.ready_marker)
    assert not marker_present(watch.output, case.lz4_marker)
    assert not marker_present(watch.output, case.blocked.marker_name)
    if scenario["volume_recovery"] == "volume-restart":
        watch.restart()

    # Use the scoped CLI writer so the edit shares the mutex with Watch history writes.
    add_leaf_password = ("password", "add", case.passwords[2], "-p", watch.root)
    if leaf_recovery == "leaf-early":
        # The password reload happens while the outer volume is still absent.
        prior = time()
        assert package.json(*add_leaf_password)["summary"]["added"]
        package.await_watch_event("password_source_changed", after=prior)
    download(watch, withheld)

    retry = None
    healthy_files = None
    if leaf_recovery != "leaf-early":
        blocker = watch.await_event("failed_password", path=case.blocked_name)
        retry = Path(blocker["path"])
        if leaf_recovery == "leaf-restart":
            # A failed attempt can be followed immediately by another attempt as
            # a parent's successful password enters the history. Stop drains both.
            watch.stop()
            assert_nested_outputs(watch.output, case, leaf_success=False)
        else:
            # Direct writes can expose a name while the next candidate is
            # being tried. Check actual content and the root's delivery event.
            assert not watch.event("done", path=case.parts[0].name)
            assert not marker_was_extracted(watch.output, case.blocked.marker_name, case.blocked.marker_text)
        assert retry.is_relative_to(watch.output) and retry.is_file()
        healthy_files = _healthy_branch_file_states(watch.output, case)
        if leaf_recovery == "leaf-restart":
            watch.start()
            assert retry.is_file()
            assert not marker_present(watch.output, case.blocked.marker_name)
        assert package.json(*add_leaf_password)["summary"]["added"]
    # Opening a child during flatten can deny the directory rename on Windows.
    # The root completion covers the whole tree, which we verify after stop.
    watch.await_event("done", path=case.parts[0].name)
    watch.stop()
    if retry is None:
        assert watch.event("failed_password", path=case.blocked_name) is None
    else:
        assert not retry.exists()
        assert not list(watch.output.rglob(case.blocked_name))
        assert _healthy_branch_file_states(watch.output, case) == healthy_files
    for part in case.parts:
        arrived = watch.root / part.name
        if cleanup == "k":
            assert arrived.read_bytes() == part.read_bytes()
        else:
            assert not arrived.exists()
    assert_nested_outputs(watch.output, case, leaf_success=True)
    watch.assert_no_terminal_failures()


def test_plan7_cp437_names_inside_encrypted_disguised_split_carrier(package, tmp_path):
    from scripts.generate_real_structure_corpus import STRUCTURE_CASES, generate

    corpus = tmp_path / "corpus"
    sample, = generate(corpus, cases=tuple(case for case in STRUCTURE_CASES if case[0] == "bsdtar-zip-cp437"))
    wrapper = tmp_path / "wrapper"
    wrapper.mkdir()
    assemble_carrier(wrapper / "picture.jpg", [corpus / sample["file"]], seed=437, decoys=True)
    archive_dir = tmp_path / "volumes"
    archive_dir.mkdir()
    password = "cp437-watch-regression"
    create_7z_archive(wrapper, archive_dir / "legacy.7z", password=password,
                      split=True, split_volume_size=4096)
    outer = ArchiveCase(
        case_id="legacy", archive_dir=archive_dir,
        entry_path=choose_entry_path(archive_dir, "legacy", "7z"),
        marker_name="marker.txt", marker_text="corpus::bsdtar-zip-cp437\n",
        archive_format="7z", password=password, split=True,
    )
    parts = apply_volume_confusion(outer, SCENARIOS[2], add_distractors=False)
    assert len(parts) >= 2
    watch = watch_setup(package, tmp_path, passwords=["wrong", password], cleanup="d", flatten=True)
    for part in reversed(parts[:-1]):
        download(watch, part)
    watch.await_event("suspended_missing_volume")
    assert not marker_present(watch.output, outer.marker_name)
    watch.restart()

    download(watch, parts[-1])
    wait_for(lambda: marker_present(watch.output, outer.marker_name), "CP437 carrier marker")
    watch.stop()
    marker, = watch.output.rglob(outer.marker_name)
    assert_exact_tree(marker.parent, sample["expected_files"])
    watch.assert_no_terminal_failures()
