"""Main's discovery boundary cases through the public CLI and Watch."""

from zipfile import ZIP_DEFLATED, ZipFile

import pytest

from tests.helpers.marker_utils import marker_present
from tests.helpers.native_fixture import assemble_carrier
from tests.helpers.real_archives import zip_bytes
from tests.real.archive_boundary import assert_extracted, extract_report, failure_kinds
from tests.real.plan7_watch_downloads.plan7_support import (
    FACTORY, Watch, download, source_directory_cleaned, stage_initial, wait_for, watch_setup,
)


@pytest.fixture(params=["cli", pytest.param("watch", marks=pytest.mark.requires_watch_broker)])
def entry_mode(request):
    return request.param


@pytest.mark.parametrize(
    ("ratio", "selected"), [(0, ("sparse", "dense")), (0.3, ("sparse",)), (1, ())],
    ids=["all", "per-tree", "none"],
)
def test_nested_carrier_ratio_is_local_to_each_extracted_tree(package, tmp_path, entry_mode, ratio, selected):
    # Main compares a carrier to its own extracted tree. Two equal-sized
    # carriers must make opposite decisions in one batch because only one
    # of their trees contains a large unrelated file. The endpoints apply
    # only to nested Embedded scanning, so both outer archives still extract.
    package.configure(
        embedded_scan={"enabled": True, "recursive_candidate_ratio": ratio},
        filesystem={"scan_filters_enabled": False},
        recursive_authorization={"enabled": False},
    )
    watch = None
    if entry_mode == "watch":
        watch = watch_setup(package, tmp_path, passwords=[], cleanup="d", recursive=True, deep=True, start=False)
    # Both archives exist in one subdirectory before Watch's initial inventory.
    inputs = (watch.root if watch else tmp_path) / "inputs"
    inputs.mkdir()
    expected = b"nested payload selected by its own tree's size"
    for name in ("sparse", "dense"):
        archive = tmp_path / f"{name}-inner.zip"
        with ZipFile(archive, "w") as inner:
            inner.writestr(f"{name}-leaf.txt", expected)
        carrier = tmp_path / f"{name}.opaque"
        assemble_carrier(carrier, [archive], seed=42)
        with ZipFile(inputs / f"{name}.zip", "w", compression=ZIP_DEFLATED) as outer:
            outer.write(carrier, carrier.name)
            if name == "dense":
                outer.writestr("asset.bin", b"x" * (10 * carrier.stat().st_size))

    output = tmp_path / "out"
    if watch is None:
        report = extract_report(package, inputs, output, cleanup="d", deep=True)
        assert report["summary"]["success_count"] == 2 + len(selected), report
        assert report["summary"]["failed_count"] == 0, report
        assert not any(inputs.iterdir())
    else:
        watch.start()
        assert watch.await_event("pipeline_request_started")["count"] == 2
        wait_for(lambda: source_directory_cleaned(inputs), "cleanup of both extracted outer archives")
        watch.stop()
        watch.assert_no_terminal_failures()

    for name in ("sparse", "dense"):
        leaves = list(output.rglob(f"{name}-leaf.txt"))
        carriers = list(output.rglob(f"{name}.opaque"))
        if name in selected:
            assert [path.read_bytes() for path in leaves] == [expected]
            assert not carriers
        else:
            assert not leaves
            assert [path.read_bytes() for path in carriers] == [(tmp_path / f"{name}.opaque").read_bytes()]


def test_recursive_authorization_recounts_physical_carriers_in_each_output(package, tmp_path, entry_mode):
    # In each branch with a sidecar, embedded ZIP carriers occupy 80% of
    # the bytes. One carrier scores .80 and two score 8/9. Together they
    # score 6/7, just above the default .85 gate. Filtering note.dat out
    # of discovery must not remove it from either denominator.
    left, right = [
        (bytes(256) + zip_bytes({f"{name}.txt": name.encode()})).ljust(8192, b"#")
        for name in ("left", "right")
    ]
    both = left + right
    note = b"x" * 4096
    bundle = zip_bytes({
        "root.zip": zip_bytes({"local/both.raw": both, "note.dat": note}),
        "branches.zip": zip_bytes({
            "preserve/both.raw": both, "preserve/note.dat": note,
            "deliver/left.raw": left, "deliver/right.raw": right, "deliver/note.dat": note,
        }),
        "control.zip": zip_bytes({"both.raw": both}),
    })
    package.configure(
        embedded_scan={"enabled": True, "recursive_candidate_ratio": 0},
        filesystem={"scan_filters_enabled": True, "scan_filters": [{
            "name": "blacklist", "enabled": True, "full_names": [{"value": "note.dat", "regex": False}],
        }]},
    )
    output = tmp_path / "out"
    if entry_mode == "cli":
        source = tmp_path / "bundle.zip"
        source.write_bytes(bundle)
        assert extract_report(package, source, output)["summary"]["success_count"] == 7
    else:
        watch = watch_setup(package, tmp_path, passwords=[], start=False)
        source = watch.root / "bundle.zip"
        source.write_bytes(bundle)
        with package.watch_session():
            watch.await_event("done", path=source.name)
        watch.assert_no_terminal_failures()

    # The control proves both ranges are discoverable. Their numbered wrapper
    # names may vary, so compare the actual payloads including multiplicity.
    expected = {
        "root/local/both.raw": both, "root/note.dat": note,
        "branches/preserve/both.raw": both, "branches/preserve/note.dat": note,
        "branches/deliver/note.dat": note, "branches/deliver/left/left.txt": b"left",
        "branches/deliver/right/right.txt": b"right",
        "control/left.txt": b"left", "control/right.txt": b"right",
    }
    tree = output / "bundle"
    actual = []
    for path in output.rglob("*"):
        if path.is_file():
            name = f"control/{path.name}" if path.is_relative_to(tree / "control") else path.relative_to(tree).as_posix()
            actual.append((name, path.read_bytes()))
    assert sorted(actual) == sorted(expected.items())
    assert source.read_bytes() == bundle


def test_blacklisted_middle_volume_is_admitted_after_rename(package, tmp_path, entry_mode):
    # Main applies filename rules before relation planning. An otherwise
    # valid and readable middle volume must not be borrowed through its head.
    case = FACTORY.create(
        tmp_path / "fixtures", "filtered", "7z", split=True, password="filter-key",
        payload_size=104 * 1024, split_volume_size=40 * 1024,
    )
    head, middle, tail = sorted(case.archive_dir.iterdir())
    parts = [path.rename(path.with_name(f"{path.name}.图片")) for path in (head, middle, tail)]
    package.configure(
        live=False,
        filesystem={"scan_filters_enabled": True, "scan_filters": [{
            "name": "blacklist", "enabled": True,
            "full_names": [{"value": r"\Afiltered\.7z\.002\.图片\z", "regex": True}],
        }]},
        post_extract={"archive_cleanup_mode": "d"},
    )
    passwords = ["wrong", case.password]
    output = tmp_path / "out"
    if entry_mode == "cli":
        blocked = extract_report(package, case.archive_dir, output, passwords=passwords, cleanup="d", deep=False, code=1)
        assert failure_kinds(blocked) == {"missing_volume"}, blocked
    else:
        root = tmp_path / "watch"
        root.mkdir()
        watch = Watch(package, root, output)
        watch.passwords(passwords)
        package.json("watch", "add", root, "-o", output)
        for part in parts:
            stage_initial(watch, part)
        parts = [root / part.name for part in parts]
        # All three volumes are complete before initial discovery. A missing
        # volume result therefore cannot come from a download still in flight.
        watch.start()
        evidence = watch.await_event("archive_failure_evidence", path=parts[0].name)
        assert evidence["failure"]["kind"] == "missing_volume", evidence

    assert not marker_present(output, case.marker_name)
    assert all(path.is_file() for path in parts)
    parts[1] = parts[1].rename(parts[1].with_suffix(".允许"))
    if entry_mode == "cli":
        report = extract_report(package, case.archive_dir, output, passwords=passwords, cleanup="d", deep=False)
        assert report["summary"]["success_count"] == 1, report
        assert report["summary"]["failed_count"] == 0, report
    else:
        watch.await_archive(case)
        watch.stop()
        watch.assert_no_terminal_failures()
    assert_extracted(case, output, exact=True)
    assert not any(path.exists() for path in parts)


def test_zipcrypto_header_collision_does_not_block_later_password(package, tmp_path, repo_root, entry_mode):
    # Both passwords decode the fixed vector's header check byte to 0xbb.
    # The first fails payload verification. Put the data in a carrier so the
    # same fallback is required with nonzero input offsets in both modes.
    vector = repo_root / "tests/data/zipcrypto_empty_header_match.bin"
    source = tmp_path / "legacy.图片"
    assemble_carrier(source, [vector], seed=712)
    collision = "collision-wrong-712"
    correct = "real-archive-password"
    expected = b"valid zipcrypto payload\n" * 192
    output = tmp_path / "out"
    if entry_mode == "cli":
        report = extract_report(package, source, output, passwords=[collision, correct], cleanup="d")
        assert report["summary"]["success_count"] == 1, report
    else:
        watch = watch_setup(package, tmp_path, passwords=[collision], cleanup="d")
        source = download(watch, source, mode="direct")
        watch.await_event("failed_password", path=source.name)
        assert source.is_file()
        assert not list(output.rglob("payload.txt"))
        watch.passwords([collision, correct])
        watch.await_event("done", path=source.name)
        watch.stop()
        watch.assert_no_terminal_failures()
    assert [path.read_bytes() for path in output.rglob("payload.txt")] == [expected]
    assert not source.exists()


def test_zipcrypto_ppmd_decoder_uncertainty_does_not_block_later_password(package, tmp_path, repo_root):
    source = tmp_path / "ppmd.zip"
    source.write_bytes((repo_root / "tests/data/zipcrypto_ppmd_restore_collision.bin").read_bytes())
    # The wrong key passes the header check and decrypts to a plausible
    # PPMd restore mode 2, which the bundled decoder cannot confirm.
    collision = "wrong-candidate-00000735"
    rejected_output = tmp_path / "unconfirmed"
    rejected = extract_report(package, source, rejected_output, passwords=[collision], code=1, deep=False)
    assert failure_kinds(rejected) == {"unsupported"}
    assert not any(path.is_file() for path in rejected_output.rglob("*"))

    output = tmp_path / "confirmed"
    report = extract_report(package, source, output, passwords=[collision, "sunpack-test"], deep=False)
    assert report["summary"]["failed_count"] == 0
    expected = (b"sunpack password benchmark payload\0" * 32768)[:1024 * 1024]
    assert [path.read_bytes() for path in output.rglob("payload.bin")] == [expected]
