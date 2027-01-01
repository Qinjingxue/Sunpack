"""Real inputs that exercise multiple archive stages in the same request."""

from shutil import copyfile

import pytest

from tests.helpers.marker_utils import marker_present
from tests.helpers.native_fixture import assemble_carrier, assert_exact_tree, create_lz4_frames
from tests.helpers.real_archives import (
    create_7z_archive, create_tar_archive, create_zip_multidisk_archive, write_zip_member, zip_bytes,
)
from tests.real.archive_boundary import extract_report
from tests.real.enc_support import ENC_PASSWORD, create_enc_case
from tests.real.plan7_watch_downloads.plan7_support import (
    FACTORY, download, source_directory_cleaned, wait_for, watch_setup,
)


def _payload_directory(output, case):
    marker, = output.rglob(case.marker_name)
    assert_exact_tree(marker.parent, case.metadata["expected_files"])
    return marker.parent


@pytest.fixture(params=["cli", pytest.param("watch", marks=pytest.mark.requires_watch_broker)])
def entry_mode(request):
    return request.param


def test_split_archive_owns_inner_zip_but_keeps_independent_archives(package, tmp_path, entry_mode):
    # The inner ZIP spans disks and its directory is visible on the last one.
    # Stop after one level so that extracting the wrong root cannot pass.
    src = tmp_path / "source"
    src.mkdir()
    inside = src / "inside.data"
    write_zip_member(inside, "inner.dat", b"I" * (182 * 1024))
    batch = tmp_path / "batch"
    batch.mkdir()
    create_7z_archive(src, batch / "pack.7z", split=True, split_volume_size=40 * 1024)
    parts = sorted(batch.iterdir())
    with parts[0].open("ab") as head:
        head.write(zip_bytes({"first.dat": b"after the first disk"}))
    with parts[-1].open("ab") as tail:
        tail.write(zip_bytes({"peer.dat": b"independent"}))

    def check_output(output, *entries):
        actual = sorted((f.name, f.read_bytes()) for f in output.rglob("*") if f.is_file())
        assert actual == sorted([("first.dat", b"after the first disk"), ("peer.dat", b"independent"), *entries])

    complete = ("inside.data", inside.read_bytes())
    if entry_mode == "watch":
        # Shared carriers may be cleaned only after all deliveries finish.
        watch = watch_setup(package, tmp_path, passwords=[], cleanup="d", recursive=True, start=False)
        package.configure(recursive_extract=1)
        watch.start()
        sources = batch.rename(watch.root / batch.name)
        wait_for(lambda: source_directory_cleaned(sources), "all split carriers released")
        watch.stop()
        watch.assert_no_terminal_failures()
        check_output(watch.output, complete)
        return

    def check(label, *entries, code):
        output = tmp_path / label
        report = extract_report(package, batch, output, recur="1", code=code)
        assert bool(report["summary"]["failed_count"]) == bool(code), report
        check_output(output, *entries)

    check("complete", complete, code=0)

    # An incomplete mapping cannot claim the entire first carrier.
    disk = parts[1]
    size = disk.stat().st_size
    disk.unlink()
    check("missing", code=1)

    # Matching volume names, lengths and a valid NextHeader do not prove the
    # contents of a middle disk. A complete substitute must survive.
    foreign = zip_bytes({"foreign.dat": b"replacement"})
    disk.write_bytes(foreign.ljust(size, b"."))
    check("replaced", ("foreign.dat", b"replacement"), code=1)


@pytest.fixture
def shared_head(request, tmp_path):
    fixtures = tmp_path / "fixtures"
    seven = FACTORY.create(
        fixtures, "seven", "7z", split=True, password="seven-key",
        payload_size=104 * 1024, split_volume_size=getattr(request, "param", 40 * 1024),
    )
    zip_case = create_zip_multidisk_archive(
        fixtures, "pkzip", password="zip-key", encryption="AES256",
        payload_size=104 * 1024, split_volume_size=40 * 1024,
    )
    seven_head, *seven_tails = sorted(seven.archive_dir.iterdir())
    zip_head, *zip_tails = zip_case.metadata["volume_paths"]
    assert len(seven_tails) == len(zip_tails) == 2
    batch = tmp_path / "batch"
    batch.mkdir()
    carrier = batch / "同名.001.图片"
    assemble_carrier(carrier, [zip_head, seven_head], seed=271)
    for path in seven_tails:
        copyfile(path, batch / f"同名.{path.name.split('.', 1)[1]}.图片")
    for path in zip_tails:
        copyfile(path, batch / f"同名{path.suffix}.图片")
    return carrier, seven, zip_case


def test_one_carrier_supplies_two_independent_split_heads(package, tmp_path, entry_mode, shared_head):
    # Both logical inputs have the same physical head and overlapping volume
    # names, but use different disk layouts, contents and passwords.
    carrier, seven, zip_case = shared_head
    batch = carrier.parent

    passwords = ["wrong", seven.password, zip_case.password]
    output = tmp_path / "out"
    if entry_mode == "cli":
        report = extract_report(package, batch, output, passwords=passwords, cleanup="d")
        assert report["summary"]["failed_count"] == 0, report
        sources = batch
    else:
        watch = watch_setup(package, tmp_path, passwords=passwords, cleanup="d", recursive=True)
        sources = batch.rename(watch.root / batch.name)
        wait_for(lambda: source_directory_cleaned(sources), "cleanup after both split inputs commit")
        watch.stop()
        watch.assert_no_terminal_failures()
    assert _payload_directory(output, seven) != _payload_directory(output, zip_case)
    assert source_directory_cleaned(sources)


@pytest.mark.requires_watch_broker
@pytest.mark.parametrize(("shared_head", "blocker", "restart"), [
    pytest.param(40 * 1024, "password", False, id="password-live"),
    pytest.param(40 * 1024, "password", True, id="password-after-restart"),
    pytest.param(40 * 1024, "volume", False, id="foreign-equal-size-live"),
    pytest.param(48 * 1024, "volume", True, id="foreign-other-size-restart"),
], indirect=["shared_head"])
def test_watch_shared_head_recovers_only_the_blocked_split_input(package, tmp_path, shared_head, blocker, restart):
    # The successful 7z shares the blocked PKZIP head. Its middle disk can
    # also appear to fill the ZIP slot until the right disk arrives.
    carrier, seven, zip_case = shared_head
    original = carrier.read_bytes()
    passwords = ["wrong", seven.password]
    if blocker == "volume":
        middle = carrier.parent / "同名.z02.图片"
        withheld = middle.rename(tmp_path / middle.name)
        passwords.append(zip_case.password)
    watch = watch_setup(package, tmp_path, passwords=passwords, cleanup="d", recursive=True)
    sources = carrier.parent.rename(watch.root / carrier.parent.name)
    carrier = sources / carrier.name
    if blocker == "volume":
        row = package.await_watch_event("archive_failure_evidence", path=carrier.name, root=sources, raw=True)
        failure = row["failure"]
        assert failure["kind"] == "missing_volume", row
        assert failure["evidence"]["missing_volume_evidence"] == "volume_attempts_exhausted", row
        assert failure["evidence"]["native_kind"] == "checksum_error", row
        package.await_watch_event("suspended_missing_volume", path=carrier.name, root=sources)
    else:
        package.await_watch_event("failed_password", path=carrier.name, root=sources)
    watch.await_archive(seven)
    if restart:
        watch.stop()

    first = _payload_directory(watch.output, seven) / seven.marker_name
    before = first.stat()
    if blocker == "password":
        assert not marker_present(watch.output, zip_case.marker_name)
    assert carrier.read_bytes() == original

    # Drop the successful branch's password as the other input becomes ready.
    # Its previous result must survive both live reload and persisted recovery.
    if blocker == "volume":
        withheld.rename(sources / withheld.name)
    else:
        watch.passwords(["wrong", zip_case.password])
    if restart:
        watch.start()
    wait_for(lambda: source_directory_cleaned(sources), "cleanup of the shared carrier and both sets of volumes")
    watch.stop()

    assert _payload_directory(watch.output, seven) == first.parent
    after = first.stat()
    assert (after.st_ino, after.st_mtime_ns) == (before.st_ino, before.st_mtime_ns)
    assert _payload_directory(watch.output, zip_case) != first.parent
    watch.assert_no_terminal_failures()


@pytest.mark.parametrize("fault", ["missing-middle", "unmatched-middle", "damaged-tail-member"])
def test_pkzip_distinguishes_a_gap_from_damage_in_a_confirmed_disk(package, tmp_path, fault):
    case = create_zip_multidisk_archive(tmp_path, "pkzip", payload_size=104 * 1024,
                                       split_volume_size=40 * 1024)
    head, middle, tail = case.metadata["volume_paths"]
    if fault == "missing-middle":
        middle.unlink()
    elif fault == "unmatched-middle":
        middle.write_bytes(bytes(middle.stat().st_size))
    else:
        # The first member reads the opaque middle disk successfully. The
        # second member's data and directory record both live on the tail.
        data = bytearray(tail.read_bytes())
        marker = case.marker_text.encode()
        assert data.count(marker) == 1
        data[data.index(marker)] ^= 1
        tail.write_bytes(data)
    report = package.json("extract", "-c", "k", "-o", tmp_path / "out", head, code=1)
    failures = [failure for task in report["tasks"] for failure in task["failures"]]
    assert len(failures) == 1, report
    expected = "damaged" if fault == "damaged-tail-member" else "missing_volume"
    leaves = failures[0]["causes"] or failures
    assert [failure["kind"] for failure in leaves] == [expected], report


def test_compressed_tar_recovers_pkzip_disks_and_an_enc_inside_lz4(package, tmp_path, entry_mode):
    # One outer extraction introduces both a set of disk-relative ZIP inputs
    # and a separately encrypted stream that needs another discovery pass.
    fixtures = tmp_path / "fixtures"
    zip_case = create_zip_multidisk_archive(
        fixtures, "inner", password="inner-key", encryption="AES256",
        payload_size=104 * 1024, split_volume_size=40 * 1024,
    )
    enc = create_enc_case(fixtures, "enc", input_suffix=".opaque")
    stage = fixtures / "stage"
    stage.mkdir()
    for part in zip_case.metadata["volume_paths"]:
        copyfile(part, stage / f"{part.name}.图片")
    create_lz4_frames(stage / "layer.opaque.lz4", [enc.entry_path])
    source = tmp_path / "nested-data.图片"
    tar = fixtures / "nested.tar.xz"
    create_tar_archive(stage, tar, "tar.xz")
    assemble_carrier(source, [tar], seed=819)
    package.configure(
        # Keep the tiny LZ4 stream eligible beside the much larger ZIP disks.
        embedded_scan={"recursive_candidate_ratio": 0},
        filesystem={"scan_filters_enabled": False}, recursive_authorization={"enabled": False},
    )
    passwords = ["wrong", zip_case.password, ENC_PASSWORD]
    output = tmp_path / "out"
    if entry_mode == "cli":
        report = extract_report(package, source, output, passwords=passwords, cleanup="d", deep=False)
        assert report["summary"]["failed_count"] == 0, report
    else:
        watch = watch_setup(package, tmp_path, passwords=passwords, cleanup="d", deep=False)
        source = download(watch, source, mode="direct")
        watch.await_archive(zip_case)
        watch.await_archive(enc)
        watch.stop()
        watch.assert_no_terminal_failures()

    _payload_directory(output, zip_case)
    enc_output, = output.rglob(enc.marker_name)
    assert enc_output.read_bytes() == enc.marker_text.encode()
    assert not source.exists()
    assert not list(output.rglob("*.图片"))
    assert not list(output.rglob("*.lz4"))
