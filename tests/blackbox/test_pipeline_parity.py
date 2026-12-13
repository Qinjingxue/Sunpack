import subprocess
import zipfile

import pytest


def _damage_stored_member(path, member, encryption_header=0):
    with zipfile.ZipFile(path) as archive:
        entry = archive.getinfo(member)
    content = bytearray(path.read_bytes())
    start = entry.header_offset
    name_size = int.from_bytes(content[start + 26:start + 28], "little")
    extra_size = int.from_bytes(content[start + 28:start + 30], "little")
    content[start + 30 + name_size + extra_size + encryption_header] ^= 1
    path.write_bytes(content)


def test_password_retry_reuses_partially_recovered_carrier_segment(package, tmp_path):
    package.configure(extraction={"content_requirement": "allow_partial"})
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    damaged = fixtures / "damaged.zip"
    with zipfile.ZipFile(damaged, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("good.txt", b"verified payload")
        archive.writestr("bad.txt", b"checksum failure")
    _damage_stored_member(damaged, "bad.txt")
    locked = fixtures / "locked.7z"
    (fixtures / "locked.txt").write_bytes(b"encrypted payload")
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-pknown-key", str(locked), "locked.txt"],
        cwd=fixtures, check=True, capture_output=True,
    )
    source = tmp_path / "carrier.bin"
    source.write_bytes(b"prefix" + damaged.read_bytes() + b"between" + locked.read_bytes() + b"suffix")
    output = tmp_path / "output"

    result = package.run(
        "extract", "-d", "-r", "1", "-c", "d", "-o", output, "-npa", "-p", "wrong-key", source, input="y\nknown-key\n\n",
    )

    assert result.returncode == 0, (result.stdout, result.stderr)
    assert [path.name for path in output.iterdir()] == ["carrier"]
    assert [path.read_bytes() for path in output.rglob("good.txt")] == [b"verified payload"]
    assert [path.read_bytes() for path in output.rglob("locked.txt")] == [b"encrypted payload"]
    assert source.exists()


def test_output_file_parent_does_not_block_other_archives(package, tmp_path):
    inputs = tmp_path / "inputs"
    bad = inputs / "blocked/bad.zip"
    good = inputs / "ready/good.zip"
    for source in (bad, good):
        source.parent.mkdir(parents=True)
        with zipfile.ZipFile(source, "w") as archive:
            archive.writestr(f"{source.stem}.txt", b"payload")
    output = tmp_path / "output"
    output.mkdir()
    blocked = output / "blocked"
    blocked.write_bytes(b"user file")

    report = package.json("extract", "-c", "d", "-o", output, bad, good, code=1)

    assert report["summary"]["success_count"] == report["summary"]["failed_count"] == 1
    assert report["tasks"][0]["failures"][0]["kind"] == "filesystem_error"
    assert (output / "ready/good/good.txt").read_bytes() == b"payload"
    assert blocked.read_bytes() == b"user file"
    assert bad.exists() and not good.exists()


def test_explicit_outer_archive_keeps_nested_failure_in_its_output(package, tmp_path):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    (fixtures / "secret.txt").write_text("encrypted payload")
    inner = fixtures / "locked.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on",
         "-punknown-key", str(inner), "secret.txt"],
        cwd=fixtures, check=True, capture_output=True,
    )
    root = tmp_path / "inputs"
    outer = root / "sub" / "outer.zip"
    outer.parent.mkdir(parents=True)
    with zipfile.ZipFile(outer, "w") as archive:
        archive.write(inner, inner.name)
    package.configure(
        recursive_authorization={"enabled": False},
        filesystem={"scan_filters": [{"name": "size_range", "enabled": False}]},
    )

    report = package.json("extract", "-R", "-r", "*", root, outer, code=1)

    retained, = (path for path in (outer.parent / outer.stem).rglob(inner.name) if path.is_file())
    assert retained.read_bytes() == inner.read_bytes()
    assert not outer.with_name(inner.name).exists()
    assert not (root / inner.name).exists()
    assert str(retained) in report["errors"][0]


@pytest.mark.parametrize(("command", "select_directory"), [
    ("extract", False), ("extract", True), ("scan", False),
], ids=["extract-file", "extract-directory", "scan-file"])
def test_deduplicates_the_same_archive_through_a_junction(package, tmp_path, command, select_directory):
    real = tmp_path / "real"
    real.mkdir()
    source = real / "archive.zip"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("item.txt", b"payload")
    alias = tmp_path / "alias"
    subprocess.run(
        [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "New-Item -ItemType Junction -Path $env:SUNPACK_TEST_ALIAS -Target $env:SUNPACK_TEST_REAL",
        ],
        env={**package.env, "SUNPACK_TEST_ALIAS": str(alias), "SUNPACK_TEST_REAL": str(real)},
        check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    output = tmp_path / "output"

    try:
        options = ("-c", "k", "-o", output) if command == "extract" else ()
        report = package.json(command, *options, real if select_directory else source, alias / source.name)
    finally:
        alias.rmdir()

    if command == "scan":
        assert report["summary"]["archive_count"] == 1
        assert len(report["items"]) == 1
    else:
        assert report["summary"]["success_count"] == 1
        assert [path.read_bytes() for path in output.rglob("item.txt")] == [b"payload"]


def test_damaged_zipcrypto_does_not_save_a_password_from_failed_extraction(package, tmp_path):
    source = tmp_path / "damaged.zip"
    (tmp_path / "first.txt").write_bytes(b"verified content")
    (tmp_path / "second.txt").write_bytes(b"damaged content")
    subprocess.run(
        [
            str(package.tools / "7z.exe"), "a", "-tzip", "-mx=0", "-mem=ZipCrypto",
            "-pproof-key", str(source), "first.txt", "second.txt",
        ],
        cwd=tmp_path, check=True, capture_output=True,
    )
    _damage_stored_member(source, "second.txt", encryption_header=12)

    report = package.json(
        "extract", "-d", "-p", "proof-key",
        "-o", tmp_path / "output", source, code=1,
    )

    assert report["tasks"][0]["failures"][0]["kind"] == "damaged"
    assert report["items"][0]["recent_passwords"] == []


def test_deep_detect_finds_zip_after_unproven_signature(package, tmp_path):
    package.configure(embedded_scan={"enabled": False})
    source = tmp_path / "disguised.bin"
    # Deep detection overrides disabled automatic Embedded scanning and finds
    # the ZIP after an invalid 7z prefix without worker auto-detection.
    source.write_bytes(b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\xff" * 24)
    with zipfile.ZipFile(source, "a") as archive:
        archive.writestr("payload.txt", b"direct fallback")
    output = tmp_path / "out"
    report = package.json("extract", "-d", "-r", "1", "-o", output, source)
    assert report["summary"]["success_count"] == 1
    assert [p.read_bytes() for p in output.rglob("payload.txt")] == [b"direct fallback"]


def test_worker_rejection_with_no_password_candidates_keeps_wrong_password_kind(package, tmp_path):
    (tmp_path / "secret.txt").write_bytes(b"secret")
    archive = tmp_path / "locked.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-pfixture-secret",
         str(archive), "secret.txt"],
        cwd=tmp_path, check=True, capture_output=True,
    )

    report = package.json("extract", "-r", "1", archive, code=1)

    failure, = report["tasks"][0]["failures"]
    assert (failure["kind"], failure["stage"]) == ("wrong_password", "extraction")
    assert "backend_operation_result" not in failure["details"]


def test_failed_first_segment_keeps_its_output_name_for_password_retry(package, tmp_path):
    package.configure(post_extract={"flatten_single_directory": False})
    (tmp_path / "secret.txt").write_bytes(b"secret")
    locked = tmp_path / "locked.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-pknown-key",
         str(locked), "secret.txt"], cwd=tmp_path, check=True, capture_output=True,
    )
    plain = tmp_path / "plain.zip"
    with zipfile.ZipFile(plain, "w") as archive:
        archive.writestr("ordinary.txt", b"ordinary")
    source = tmp_path / "carrier.bin"
    source.write_bytes(b"prefix" + locked.read_bytes() + b"between" + plain.read_bytes())
    output = tmp_path / "out"
    result = package.run(
        "extract", "-d", "-r", "1", "-c", "k", "-o", output, "-npa", "-p", "wrong-key", source, input="y\nknown-key\n\n",
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    secret, = output.rglob("secret.txt")
    ordinary, = output.rglob("ordinary.txt")
    assert secret.read_bytes() == b"secret"
    assert ordinary.read_bytes() == b"ordinary"
    assert ordinary.parent.name == secret.parent.name + "(1)"
    assert ordinary.parent.parent == secret.parent.parent == output / "carrier"


def test_unreplaced_missing_volume_preflight_has_no_extraction_receipt(package, tmp_path):
    package.configure(filesystem={"scan_filters_enabled": False})
    source = tmp_path / "truncated.bin"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("payload.txt", b"payload")
    # Cut inside the stored member. A damaged end record after an intact
    # local member alone does not establish a continuation on another disk.
    data = source.read_bytes()
    source.write_bytes(data[:data.index(b"PK\x01\x02") - 1])

    report = package.json("extract", "-r", "1", source, code=1)

    failure, = report["tasks"][0]["failures"]
    assert (failure["kind"], failure["stage"]) == ("missing_volume", "relations")
    assert failure["message_key"] == "failure.possible_missing_volume"
    assert failure["message"] == "Archive is incomplete and may be missing volumes"
    assert "input_recovery" not in failure["details"]
    assert source.is_file()
