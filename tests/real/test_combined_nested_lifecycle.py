from __future__ import annotations

import json
from itertools import product
from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from tests.helpers.case_matrix import MatrixCase, select_cases
from tests.helpers.native_fixture import apate_bytes, assemble_carrier, assert_exact_tree
from tests.helpers.real_archives import ArchiveFixtureFactory, create_zip_multidisk_archive
from tests.helpers.tool_config import get_optional_rar
from tests.real.archive_boundary import extract_report
from tests.real.nested_cases import assert_nested_outputs, build_nested_case


def _nested_cli_cases():
    legal = []
    historical = []
    for outer, view, leaf, cleanup in product(
        ("7z", "zip", "rar"), ("plain", "mapped"), ("blocked", "known"), ("keep", "delete"),
    ):
        case_id = f"{outer}-{view}-{leaf}-{cleanup}"
        case = MatrixCase(case_id, {"outer": outer, "view": view, "leaf": leaf, "cleanup": cleanup})
        legal.append(case)
        if view == "plain" and cleanup == "keep":
            historical.append(case.id)
    return select_cases(
        legal,
        groups=(("outer", "view"), ("leaf", "cleanup"), ("view", "cleanup")),
        mandatory=historical,
        required=(
            {"view": "mapped", "leaf": "blocked", "cleanup": "delete"},
            {"view": "mapped", "leaf": "known", "cleanup": "delete"},
        ),
    )


@pytest.mark.parametrize("row", _nested_cli_cases(), ids=lambda row: row.id)
def test_cli_disguised_split_carrier_multilevel_passwords(package, tmp_path, row):
    outer_format = row.factors["outer"]
    mapped = row.factors["view"] == "mapped"
    leaf_password_known = row.factors["leaf"] == "known"
    cleanup = "d" if row.factors["cleanup"] == "delete" else "k"
    if outer_format == "rar" and get_optional_rar() is None:
        pytest.skip("RAR writer is required")
    case = build_nested_case(tmp_path, f"cli-{outer_format}", outer_format, mapped_carrier=mapped)
    output = tmp_path / "out"
    package.configure(
        filesystem={
            "scan_filters": [{"name": "size_range", "enabled": False}],
            "read_views": ["plain", "apate:1"] if mapped else ["plain"],
        },
        embedded_scan={"recursive_candidate_ratio": 0},
    )
    passwords = ["definitely-wrong", *(case.passwords if leaf_password_known else case.passwords[:2])]
    candidates = [arg for password in passwords for arg in ("-p", password)]
    report = package.json(
        "extract", "-c", cleanup, "-r", "*", "-d", "-nf", "-o", output,
        *candidates, case.outer.archive_dir, code=0 if leaf_password_known else 1,
    )
    assert report["summary"]["partial_success_count"] == 0, report
    assert report["summary"]["failed_count"] == (0 if leaf_password_known else 1), report
    assert report["summary"]["success_count"] == (5 if leaf_password_known else 4), report
    if not leaf_password_known:
        assert report["tasks"][0]["wrong_password_failure"]
        assert case.blocked_name in report["errors"][0]
        retained, = output.rglob(case.blocked_name)
        assert retained.read_bytes() == case.blocked.entry_path.read_bytes()
    assert_nested_outputs(output, case, leaf_success=leaf_password_known)
    assert all(path.is_file() == (cleanup == "k") for path in case.parts)
    if cleanup == "d":
        assert not list(output.rglob("nested-picture.jpg"))


def test_concurrent_nested_groups_isolate_password_failure_and_cleanup(package, tmp_path):
    healthy = build_nested_case(tmp_path, "healthy", "7z")
    blocked = build_nested_case(tmp_path, "blocked", "zip")
    output = tmp_path / "out"
    package.configure(
        filesystem={"scan_filters": [{"name": "size_range", "enabled": False}]},
        embedded_scan={"recursive_candidate_ratio": 0},
    )
    scopes = [
        {"enabled": True, "value": value, "scopes": [str(case.outer.archive_dir)]}
        for case, values in ((healthy, healthy.passwords), (blocked, blocked.passwords[:2]))
        for value in values
    ]
    (package.data / "builtin_passwords.json").write_text(json.dumps({"passwords": scopes, "recent_success_history": []}), encoding="utf-8")
    report = package.json(
        "extract", "-d", "-r", "*", "-c", "d", "-f", "-o", output,
        healthy.outer.archive_dir, blocked.outer.archive_dir, code=1,
    )
    assert report["summary"]["partial_success_count"] == 0, report
    assert report["summary"]["success_count"] == 9, report
    assert len(report["errors"]) == 1 and blocked.blocked_name in report["errors"][0], report
    assert report["tasks"][0]["wrong_password_failure"]
    retained, = (path for path in output.rglob(blocked.blocked_name) if path.is_file())
    assert retained.is_file()
    assert not (blocked.outer.archive_dir / blocked.blocked_name).exists()
    assert_nested_outputs(output, healthy, leaf_success=True)
    assert_nested_outputs(output, blocked, leaf_success=False)
    assert not any(path.exists() for path in healthy.parts)


@pytest.mark.parametrize("split", ["raw-7z", "pkzip"])
def test_missing_middle_volume_recovers_under_a_nested_carrier_view(package, tmp_path, split):
    # Promoting a generated, mapped head must preserve its physical bytes and
    # disk-relative geometry until the absent interior volume is supplied.
    password = "nested-missing-middle"
    fixture_root = tmp_path / "fixtures"
    options = dict(password=password, payload_size=104 * 1024, split_volume_size=40 * 1024)
    if split == "pkzip":
        archive = create_zip_multidisk_archive(fixture_root, "child", encryption="AES256", **options)
        head, middle, tail = archive.metadata["volume_paths"]
    else:
        archive = ArchiveFixtureFactory().create(fixture_root, "child", "7z", split=True, **options)
        head, middle, tail = sorted(archive.archive_dir.iterdir())
    carrier = fixture_root / f"{head.name}.opaque"
    assemble_carrier(carrier, [head], seed=271)
    contents = carrier.read_bytes()
    mapped = apate_bytes(contents, bytes(len(contents)))

    source = tmp_path / "bundle.opaque"
    with ZipFile(source, "w", compression=ZIP_DEFLATED) as outer:
        outer.writestr(carrier.name, mapped)
        outer.write(tail, f"{tail.name}.opaque")
        outer.writestr("outer-note.txt", b"successful outer archive")

    package.configure(
        filesystem={"read_views": ["plain", "apate:1"], "scan_filters_enabled": False},
        embedded_scan={"recursive_candidate_ratio": 0},
        recursive_authorization={"enabled": False},
        extraction={"content_requirement": "complete"},
    )
    output = tmp_path / "out"
    report = extract_report(package, source, output, passwords=["wrong", password], cleanup="d", code=1)
    failure, = [failure for task in report["tasks"] for failure in task["failures"]]
    causes = failure.get("causes") or [failure]
    assert {cause["kind"] for cause in causes} == {"missing_volume"}, report
    assert report["summary"]["partial_success_count"] == 0, report
    assert not list(output.rglob(archive.marker_name))
    note, = output.rglob("outer-note.txt")
    assert note.read_bytes() == b"successful outer archive"
    assert not source.exists()
    retained, = output.rglob(carrier.name)
    assert retained.read_bytes() == mapped
    retained_tail, = output.rglob(f"{tail.name}.opaque")
    assert retained_tail.read_bytes() == tail.read_bytes()

    supplied = retained.parent / f"{middle.name}.opaque"
    supplied.write_bytes(middle.read_bytes())
    report = extract_report(package, retained, output, passwords=["wrong", password], cleanup="d")
    assert report["summary"]["success_count"] == 1, report
    assert report["summary"]["failed_count"] == 0, report
    marker, = output.rglob(archive.marker_name)
    assert_exact_tree(marker.parent, archive.metadata["expected_files"])
    assert all(not path.exists() for path in (retained, supplied, retained_tail))
