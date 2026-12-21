"""Real typed-input/worker boundaries missing from the ZIP/7z smoke cases.

These use the existing acceptance generators (including their external-tool
checks), not hand-built descriptor mocks. Missing generators are setup failures,
not a reason to silently skip format coverage in a configured Windows run.
"""
import io
import json
import os
import shutil
import subprocess
import zipfile
from pathlib import Path

import pytest

from tests.helpers.real_archives import (
    ArchiveFixtureFactory,
    create_encrypted_rar_archive,
)
from tests.helpers.split_carrier import (
    PASSWORD, SIBLING, assert_split_carrier_outputs, make_split_carrier,
)


@pytest.mark.parametrize("kind", ["rar4", "rar5", "zip-spanned", "zip-two-disks"])
@pytest.mark.parametrize("password", [None, PASSWORD], ids=["plain", "encrypted"])
def test_carrier_native_volume_and_password_matrix(package, tmp_path, kind, password):
    # Generic split ZIP and 7z tests do not exercise RAR encrypted headers or
    # ZIP disk-relative offsets crossing callback reads in the real worker.
    case, parts = make_split_carrier(tmp_path, kind, password)
    output = tmp_path / "out"
    args = [] if password is None else ["-p", "wrong-key", "-p", password]
    result = package.json("extract", "-d", "-r", "1", "-c", "k", "-o", output,
                          *args, parts[0])
    assert result["summary"]["failed_count"] == 0, result
    assert_split_carrier_outputs(output, case)
    assert all(path.is_file() for path in parts)


@pytest.mark.parametrize("flags", [0, 1, 2, 3], ids=["normal", "extra-zero", "data-zero", "both-zero"])
def test_rar5_optional_common_fields_use_directory_password_plan(package, tmp_path, flags):
    # Change only the public header layout of a real nonempty archive. This
    # reaches directory Relations, then verifies the real worker output.
    import zlib

    case = create_encrypted_rar_archive(
        tmp_path, "common-header", password=PASSWORD, header_encrypt=True,
        split=False, payload_size=4096,
    )
    data = case.entry_path.read_bytes()
    assert data[:8] == b"Rar!\x1a\x07\x01\x00"
    assert data[12] < 128 and data[13:15] == b"\x04\x00"
    end = 13 + data[12]
    body = bytes([4, flags]) + b"\0" * flags.bit_count() + data[15:end]
    block = bytes([len(body)]) + body
    changed = data[:8] + zlib.crc32(block).to_bytes(4, "little") + block + data[end:]
    disguised = case.entry_path.with_suffix(".opaque")
    case.entry_path.unlink()
    disguised.write_bytes(changed)
    wrong = package.json("scan", "-p", "wrong", case.archive_dir, code=1)
    assert wrong["items"][0]["error_kind"] == "wrong_password", wrong
    report = package.json("scan", "-p", PASSWORD, case.archive_dir)
    assert len(report["items"]) == 1 and not report["items"][0].get("error_kind"), report
    output = tmp_path / "out"
    result = package.json("extract", "-p", PASSWORD,
                          "-c", "k", "-o", output, case.archive_dir)
    assert result["summary"]["failed_count"] == 0, result
    marker, = output.rglob(case.marker_name)
    assert marker.read_text(encoding="utf-8") == case.marker_text


@pytest.mark.parametrize("carrier", [False, True], ids=["plain-file", "embedded"])
def test_renamed_rar5_volumes_resolve_encrypted_headers_before_numbering(package, tmp_path, carrier):
    case = create_encrypted_rar_archive(
        tmp_path, "numbered", password=PASSWORD, header_encrypt=True, split=True,
        payload_size=160 * 1024, split_volume_size=48 * 1024,
    )
    parts = sorted(case.archive_dir.iterdir())
    assert len(parts) > 2 and parts[0] == case.entry_path

    # The public encryption header groups candidates, but only decryption
    # reveals the first volume. The misleading .001 file is really volume 2.
    disguised = []
    for index, part in enumerate(parts):
        target = part.with_name("renamed.xyz" if index == 0 else f"renamed.{index:03d}.jpg")
        part.rename(target)
        disguised.append(target)
    if carrier:
        sibling = io.BytesIO()
        with zipfile.ZipFile(sibling, "w") as archive:
            archive.writestr("sibling.txt", SIBLING)
        disguised[0].write_bytes(b"prefix" * 211 + disguised[0].read_bytes()
                                 + b"gap" * 37 + sibling.getvalue() + b"suffix" * 11)
    report = package.json("scan", "-d", case.archive_dir, code=1)
    blocked, = [item for item in report["items"] if item.get("error_kind") == "wrong_password"]
    assert len(report["items"]) == 1 + carrier, report
    assert {Path(path) for path in blocked["all_parts"]} == set(disguised)

    # Password-blocked candidates must survive destructive cleanup requests.
    package.json("extract", "-d", "-r", "1", "-c", "d", "-o", tmp_path / "blocked",
                 case.archive_dir, code=1)
    assert all(path.is_file() for path in disguised)

    # Retry uses the same relation solver with real roles, including changing
    # the representative from the alphabetically first continuation to the head.
    report = package.json("scan", "-d", "-p", PASSWORD, case.archive_dir)
    item, = [item for item in report["items"] if item.get("all_parts")]
    assert {Path(path) for path in item["all_parts"]} == set(disguised)
    assert Path(item["main_path"]) == disguised[0]

    renamed = []
    for index, part in enumerate(disguised, 1):
        target = part.with_name(f"renamed.opaque.{index:03d}")
        part.rename(target)
        renamed.append(target)

    output = tmp_path / "out"
    if not carrier:
        package.configure(post_extract={"flatten_single_directory": True, "flatten_directory_name": "outer"})
    report = package.json("extract", "-d", "-r", "1", "-c", "k", "-o", output,
                          "-p", PASSWORD, renamed[0])

    assert report["summary"]["success_count"] == 1
    if carrier:
        assert_split_carrier_outputs(output, case)
    else:
        assert (output / "renamed" / case.marker_name).read_text(encoding="utf-8") == case.marker_text


@pytest.mark.parametrize("kind", ["rar", "zip", "7z"])
def test_opaque_same_stem_preserves_both_split_archives(package, tmp_path, kind):
    # Distinct heads can share every middle-slot candidate. A successful
    # command with just one of the two deliveries is still a discovery loss.
    inputs, output = tmp_path / "inputs", tmp_path / "out"
    inputs.mkdir()
    cases = []
    for label, suffixes in (("left", ("qtw", "mkb", "fzp", "iyr")),
                            ("right", ("jvd", "edk", "unx", "lqh"))):
        case = ArchiveFixtureFactory().create(
            tmp_path, label, kind, split=True, compression_level=0,
            payload_size=160 * 1024, split_volume_size=48 * 1024,
        )
        cases.append(case)
        for part, suffix in zip(sorted(case.archive_dir.iterdir()), suffixes, strict=True):
            part.rename(inputs / f"bundle.{suffix}")
    report = package.json("extract", "-c", "k", "-o", output, inputs)
    assert report["summary"]["success_count"] == 2, report
    for case in cases:
        marker, = output.rglob(case.marker_name)
        assert marker.read_text(encoding="utf-8") == case.marker_text


def test_encrypted_rar5_same_stem_keeps_independent_sets_and_singleton(package, tmp_path):
    # Same password and stem cannot distinguish independent sets. The single
    # set test cannot catch cross-set merging during cached password retry.
    # Admit the smaller split members to the nested scan as well as the singleton.
    package.configure(embedded_scan={"recursive_candidate_ratio": 0})
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    cases, groups = [], []
    for number in range(3):
        case = create_encrypted_rar_archive(
            tmp_path / f"fixture{number}", f"set{number}", password=PASSWORD,
            header_encrypt=True, split=number < 2, payload_size=100 * 1024,
            split_volume_size=48 * 1024,
        )
        cases.append(case)
        paths = []
        for index, part in enumerate(sorted(case.archive_dir.iterdir())):
            target = inputs / f"same.{index * 3 + number:03d}.jpg"
            shutil.copyfile(part, target)
            paths.append(target)
        groups.append(set(paths))
    report = package.json("scan", "-d", inputs, code=1)
    assert len(report["items"]) == 3, [(Path(i["main_path"]).name, [Path(p).name for p in i.get("all_parts", [])]) for i in report["items"]]
    actual = [{Path(path) for path in item.get("all_parts", [item["main_path"]])}
              for item in report["items"]]
    assert all(group in actual for group in groups), report
    assert all(item["error_kind"] == "wrong_password" for item in report["items"])
    report = package.json("scan", "-d", "-p", PASSWORD, inputs)
    assert len(report["items"]) == 3, [(Path(i["main_path"]).name, [Path(p).name for p in i.get("all_parts", [])]) for i in report["items"]]
    outer = tmp_path / "outer.zip"
    with zipfile.ZipFile(outer, "w") as archive:
        for part in inputs.iterdir():
            archive.write(part, part.name)
    output = tmp_path / "out"
    report = package.json("extract", "-d", "-r", "*", "-c", "k", "-o", output,
                          "-p", PASSWORD, outer)
    assert report["summary"]["failed_count"] == 0, report
    for case in cases:
        markers = list(output.rglob(case.marker_name))
        assert len(markers) == 1, markers
        assert markers[0].read_text(encoding="utf-8") == case.marker_text


def _check_recovery_cards(package, sibling, parts, expected, head=None):
    # Project the same durable boundaries once when the native GUI is available.
    gui = os.environ.get("SUNPACK_GUI_TEST_BINARY")
    if not gui:
        return
    result = subprocess.run(
        [gui, "--project", str(package.watch_event_file)], capture_output=True,
        text=True, encoding="utf-8", check=True, timeout=30,
    )
    rows = json.loads(result.stdout)["tasks"]["rows"]
    assert len(rows) == 2, rows
    saved, = [row for row in rows if list(map(Path, row["outputs"])) == [sibling.parent]]
    assert saved["statusTone"] == "success", saved
    row, = [row for row in rows if row is not saved]
    assert row["statusTone"] == ("success" if expected == "成功" else "waiting"), row
    assert row["statusText"] == expected, row
    assert set(row["parts"]) == {part.name for part in parts}, row
    if head:
        assert Path(row["path"]) == head and row["name"] == head.name, row
    assert not row["error"] and not row["errorType"], row
    if expected == "成功":
        assert row["outputs"] and all(Path(path).is_dir() for path in row["outputs"]), row


@pytest.mark.requires_watch_broker
@pytest.mark.parametrize(("kind", "encrypted"), [
    ("rar4", False), ("rar5", False), ("zip-spanned", False), ("rar5", True),
])
def test_watch_format_volume_arrival_survives_runtime_restart(package, tmp_path, kind, encrypted):
    # Preserve the independent sibling across retries and restarts. An encrypted
    # header first needs a password before discovery can name the missing slot.
    case, parts = make_split_carrier(tmp_path, kind, PASSWORD if encrypted else None)
    missing = parts[1].read_bytes()
    parts[1].unlink()
    present = [parts[0], *parts[2:]]
    output = tmp_path / "out"
    package.configure(post_extract={"archive_cleanup_mode": "d", "flatten_single_directory": False})
    package.json("watch", "add", "-d", "-o", output, case.archive_dir)
    with package.watch_session():
        if encrypted:
            package.await_watch_event("failed_password", root=case.archive_dir)
        else:
            package.await_watch_event("suspended_missing_volume", path=parts[0].name)
    sibling, = output.rglob("sibling.txt")
    before = (sibling, sibling.stat().st_ino, sibling.stat().st_mtime_ns)
    assert sibling.read_bytes() == SIBLING
    assert all(path.is_file() for path in present)
    if encrypted:
        events = package.watch_display()
        blocked = [row for row in (*events["history"], *events["live"]) if row.get("event") == "failed_password"]
        assert len(blocked) == 1, blocked
        _check_recovery_cards(package, sibling, present, "等待密码")
        package.json("password", "add", PASSWORD, "-p", case.archive_dir)
        with package.watch_session():
            package.await_watch_event("suspended_missing_volume", root=case.archive_dir)
        assert all(path.is_file() for path in present)
        assert not list(output.rglob(case.marker_name))
        events = package.watch_display()
        assert any(row.get("event") == "suspended_missing_volume" for row in events["live"]), events
        assert list(output.rglob("sibling.txt")) == [sibling]
        _check_recovery_cards(package, sibling, present, "等待分卷", parts[0])
    parts[1].write_bytes(missing)
    with package.watch_session():
        package.await_watch_event("done", path=parts[0].name)
    sibling = assert_split_carrier_outputs(output, case)
    assert (sibling, sibling.stat().st_ino, sibling.stat().st_mtime_ns) == before
    assert all(not path.exists() for path in parts)
    if encrypted:
        _check_recovery_cards(package, sibling, parts, "成功", parts[0])


@pytest.mark.parametrize("cleanup", ["k", "d", "r"])
def test_independent_heads_keep_shared_tail_until_both_consumers_finish(package, tmp_path, cleanup):
    # Relations keeps these two head identities separate. A single-head or
    # embedded-merged fixture cannot detect the second consumer losing its tail.
    case = ArchiveFixtureFactory().create(
        tmp_path, "shared", "7z", split=True, compression_level=0,
        payload_size=100 * 1024, split_volume_size=48 * 1024,
    )
    parts = sorted(case.archive_dir.iterdir())
    assert parts[0] == case.entry_path and len(parts) >= 3
    root = tmp_path / "inputs"
    for name in ("A", "B", "C"):
        (root / name).mkdir(parents=True)
    for directory in ("A", "B"):
        shutil.copyfile(parts[0], root / directory / parts[0].name)
    for part in parts[1:]:
        shutil.copyfile(part, root / "C" / part.name)
    sources = [path for path in root.rglob("*") if path.is_file()]
    package.configure(embedded_scan={"enabled": False})
    output = tmp_path / "out"
    result = package.json("extract", "-R", "-r", "1", "-c", cleanup, "-o", output, root)
    assert result["summary"]["failed_count"] == 0, result
    markers = list(output.rglob(case.marker_name))
    assert len(markers) == 2, markers
    assert all(path.read_text(encoding="utf-8") == case.marker_text for path in markers)
    assert all(path.exists() == (cleanup == "k") for path in sources)
