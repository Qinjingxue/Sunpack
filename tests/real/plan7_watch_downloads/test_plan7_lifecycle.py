import io
import os
import zipfile

import pytest

from tests.real.archive_boundary import require_generator
from tests.real.plan7_watch_downloads.plan7_support import (
    FACTORY, PASSWORD, assert_once, download, stage_initial, watch_setup,
)


pytestmark = pytest.mark.requires_watch_broker


def test_plan7_stale_download_does_not_block_initial_scan(package, tmp_path):
    case = FACTORY.create(
        tmp_path / "fixtures", "stale", "7z", password=PASSWORD, payload_size=32 * 1024,
    )
    watch = watch_setup(package, tmp_path, start=False)
    (watch.root / f"{case.entry_path.name}.downloading").write_bytes(b"incomplete download")
    stage_initial(watch, case.entry_path)
    watch.start()
    watch.await_archive(case)
    watch.stop()
    assert_once(watch, case)


@pytest.mark.parametrize("archive_format,restart", [("7z", False), ("zip", True)])
def test_plan7_late_split_tail(package, tmp_path, archive_format, restart):
    case = FACTORY.create(
        tmp_path / "fixtures", "late-volume", archive_format,
        password=PASSWORD, split=True, payload_size=256 * 1024,
    )
    parts = sorted(case.archive_dir.iterdir())
    assert len(parts) >= 3
    watch = watch_setup(package, tmp_path)
    for part in parts[:-1]:
        download(watch, part)
    watch.await_event("suspended_missing_volume", path=parts[0].name)
    assert not list(watch.output.rglob(case.marker_name))
    if restart:
        watch.restart()
    download(watch, parts[-1])
    watch.await_archive(case)
    watch.stop()
    assert_once(watch, case)


def test_plan7_replacement_and_reappearance(package, tmp_path):
    cases = [
        FACTORY.create(
            tmp_path / "fixtures", f"generation-{index}", "zip",
            password=PASSWORD, payload_size=32 * 1024,
        ) for index in range(3)
    ]
    for case in cases:
        case.entry_path = case.entry_path.rename(case.archive_dir / "release.zip")
    watch = watch_setup(package, tmp_path)
    path = download(watch, cases[0].entry_path)
    watch.await_archive(cases[0])
    watch.await_event("done", path=path.name)
    download(watch, cases[1].entry_path, mode="direct")
    watch.await_archive(cases[1])
    # Same pathname must be recognized as a fresh source after deletion.
    path.unlink()
    download(watch, cases[2].entry_path)
    watch.await_archive(cases[2])
    watch.stop()
    for case in cases:
        assert_once(watch, case)


def test_watch_split_lifetime_follows_bytes_and_membership(package, tmp_path):
    def split(value):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as writer:
            writer.writestr(zipfile.ZipInfo("pad.bin"), bytes(65536))
            writer.writestr(zipfile.ZipInfo("marker.txt"), value)
        return raw.getvalue()[:32768], raw.getvalue()[32768:]

    first, original = split(b"A")
    unchanged, replacement = split(b"B")
    assert first == unchanged and len(original) == len(replacement)
    watch = watch_setup(package, tmp_path, start=False)
    head = watch.root / "bundle.qtw"
    tail = watch.root / "bundle.mkb"
    head.write_bytes(first)
    tail.write_bytes(original)

    def outputs():
        return sorted(path.read_bytes() for path in watch.output.rglob("marker.txt"))

    with package.watch_session():
        done = watch.await_event("done", path=head.name)
        assert outputs() == [b"A"]
        tail = tail.rename(tail.with_suffix(".rty"))
        os.utime(tail, None)
        # Observe a later independent arrival before checking the negative case.
        with zipfile.ZipFile(tmp_path / "barrier.zip", "w") as writer:
            writer.writestr("barrier.txt", "ready")
        (tmp_path / "barrier.zip").rename(watch.root / "barrier.zip")
        watch.await_event("done", path="barrier.zip")
        assert not package.watch_event("candidate_active", path=tail.name, after=done["ts"], raw=True)
        assert outputs() == [b"A"]

        before = tail.stat()
        with tail.open("r+b") as stream:
            stream.write(replacement)
        os.utime(tail, ns=(before.st_atime_ns, before.st_mtime_ns))
        updated = package.await_watch_event("done", path=head.name, after=done["ts"], raw=True)
        assert outputs() == [b"A", b"B"]

        away = tail.rename(tmp_path / tail.name)
        waiting = package.await_watch_event("suspended_missing_volume", path=head.name,
                                           after=updated["ts"], raw=True)
        away.rename(tail)
        package.await_watch_event("done", path=head.name, after=waiting["ts"], raw=True)
    assert outputs() == [b"A", b"B", b"B"]


def test_watch_retries_damaged_split_zip_when_another_middle_arrives(package, tmp_path):
    payload = bytes(range(256)) * 240
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_STORED) as writer:
        writer.writestr("payload.dat", payload)
    raw = archive.getvalue()
    watch = watch_setup(package, tmp_path, start=False)
    head = watch.root / "item.part1.bin"
    head.write_bytes(raw[:20000])
    (watch.root / "item.part3.bin").write_bytes(raw[40000:])
    watch.start()
    watch.await_event("suspended_missing_volume", path=head.name)
    decoy = watch.root / "item.part02.bin"
    decoy.write_bytes(bytes(20000))
    watch.await_event("failed_terminal", path=head.name)
    (watch.root / "item.part2.bin").write_bytes(raw[20000:40000])
    watch.await_event("done", path=head.name)
    watch.stop()
    assert decoy.read_bytes() == bytes(20000)
    assert [p.read_bytes() for p in watch.output.rglob("payload.dat")] == [payload]


@pytest.mark.parametrize("archive_format", [
    "tar.gz", "tar.bz2", "tar.xz", "tar.zst", "tar.lz4", "gzip", "bzip2", "xz", "zstd", "lz4",
])
def test_plan7_stream_formats_direct_final_path(package, tmp_path, archive_format):
    require_generator(archive_format)
    case = FACTORY.create(
        tmp_path / "fixtures", "direct-stream", archive_format, payload_size=16 * 1024,
    )
    watch = watch_setup(package, tmp_path)
    download(watch, case.entry_path, mode="direct")
    watch.await_archive(case)
    watch.stop()
    assert_once(watch, case)


def test_plan7_failed_archive_retains_source(package, tmp_path):
    case = FACTORY.create(
        tmp_path / "fixtures", "failed-archive", "zip", password=PASSWORD, payload_size=32 * 1024,
    )
    with case.entry_path.open("r+b") as file:
        file.truncate(256)
    watch = watch_setup(package, tmp_path, cleanup="d")
    path = download(watch, case.entry_path)
    watch.await_event("pipeline_request_started", path=path.name)
    watch.stop()
    assert path.read_bytes() == case.entry_path.read_bytes()
    assert not list(watch.output.rglob(case.marker_name))
