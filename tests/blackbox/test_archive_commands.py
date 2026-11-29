import io
import json
import random
import subprocess
import tarfile
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from tests.helpers.native_fixture import create_lz4_frames
from tests.real.archive_boundary import extract_report, failure_kinds
from tests.real.enc_support import create_enc_case


def _zip(entries):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return stream.getvalue()


def test_scan_and_extract_nested_carrier_through_launcher(package, tmp_path):
    input_dir = tmp_path / "input"
    input_dir.mkdir()
    outer = _zip({"nested.opaque": _zip({"中文.txt": b"nested payload"})})
    prefix = b"unrelated prefix data" * 13
    carrier = input_dir / "载体.dat"
    carrier.write_bytes(prefix + outer + b"trailer" * 3)
    archive = input_dir / "plain.unrecognized"
    archive.write_bytes(_zip({"ordinary.txt": b"ordinary payload"}))
    before = {path: path.read_bytes() for path in input_dir.iterdir()}

    report = package.json("scan", "-d", str(input_dir))
    assert report["command"] == "scan"
    assert report["summary"]["archive_count"] == 2, report
    items = {Path(item["main_path"]).name: item for item in report["items"]}
    assert items[carrier.name]["offset"] == len(prefix)
    assert items[archive.name]["format"] == "zip"
    assert "password_used" not in items[archive.name]
    assert {path: path.read_bytes() for path in input_dir.iterdir()} == before

    output = tmp_path / "output"
    report = package.json("extract", "-d", "-r", "*", "-c", "k", "-o", output, input_dir)
    assert report["command"] == "extract"
    assert report["summary"]["success_count"] >= 2
    assert next(output.rglob("中文.txt")).read_bytes() == b"nested payload"
    assert next(output.rglob("ordinary.txt")).read_bytes() == b"ordinary payload"
    assert {path: path.read_bytes() for path in input_dir.iterdir()} == before


def test_lz4_carrier_boundaries_are_discovered_in_deep_mode(package, tmp_path):
    payload = tmp_path / "frame-content.txt"
    payload.write_bytes(b"lz4 content" * 128)
    carrier = tmp_path / "leading.lz4"
    create_lz4_frames(carrier, [payload])
    lz4_end = carrier.stat().st_size
    gap = b"carrier gap"
    with carrier.open("ab") as stream:
        stream.write(gap + _zip({"peer.txt": b"zip content"}))

    ordinary = package.json("scan", carrier)
    assert [item["format"] for item in ordinary["items"]] == ["lz4"]

    deep = package.json("scan", "-d", carrier)
    assert [(item["format"], item["offset"], item["end_offset"]) for item in deep["items"]] == [
        ("lz4", 0, lz4_end),
        ("zip", lz4_end + len(gap), carrier.stat().st_size),
    ]


def test_password_candidates_apply_only_to_their_directory(package, tmp_path):
    denied = tmp_path / "denied"
    allowed = denied / "child"
    unscoped = tmp_path / "unscoped"
    allowed.mkdir(parents=True)
    unscoped.mkdir()
    payload = tmp_path / "payload.txt"
    payload.write_text("password probe", encoding="utf-8")
    encrypted = allowed / "hidden.wrapped"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-ppinned secret", str(encrypted), str(payload)],
        check=True, capture_output=True,
    )
    # A second name for the same file also exercises physical-generation
    # password cache reuse across directory scopes.
    (denied / encrypted.name).hardlink_to(encrypted)
    (unscoped / encrypted.name).hardlink_to(encrypted)
    (package.data / "builtin_passwords.json").write_text(json.dumps({
        "recent_success_history": [],
        "passwords": [
            {"enabled": True, "value": "pinned secret"},
            {"enabled": False, "value": "pinned secret", "scopes": [str(denied)]},
            {"enabled": True, "value": "pinned secret", "scopes": [str(allowed)]},
        ],
    }), encoding="utf-8")

    report = package.json("scan", encrypted)
    assert report["items"][0]["password_used"] == "pinned secret"
    result = package.run("scan", denied / encrypted.name, "-j", "-npa")
    assert result.returncode != 0, result.stdout
    rejected = json.loads(result.stdout)
    assert rejected["items"][0]["password_used"] is None
    assert not (denied / "hidden").exists()
    assert package.json("scan", unscoped / encrypted.name)["items"][0]["password_used"] == "pinned secret"


def test_extracts_disguised_enc_and_compressed_tar_in_one_request(package, tmp_path, repo_root):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    vectors = repo_root / "tests" / "data" / "enc_parallel"
    encrypted = inputs / "cipher.wrapped"
    encrypted.write_bytes((vectors / "algorithm_0.enc").read_bytes())
    compressed = inputs / "bundle.tar.gz"
    content = b"compressed TAR payload"
    with tarfile.open(compressed, "w:gz") as archive:
        entry = tarfile.TarInfo("bundle.txt")
        entry.size = len(content)
        archive.addfile(entry, io.BytesIO(content))

    output = tmp_path / "output"
    report = package.json("extract", "-r", "*", "-c", "k", "-p", "sunpack-test",
                          "-o", output, inputs)
    assert report["summary"]["failed_count"] == 0, report
    assert "sunpack-test" in report["items"][0]["recent_passwords"]
    assert next(output.rglob("bundle.txt")).read_bytes() == content
    expected = (vectors / "large.expected").read_bytes()
    assert any(path.read_bytes() == expected for path in output.rglob("*")
               if path.is_file() and path.stat().st_size == len(expected))


def test_extracts_embedded_enc_at_eof_with_password(package, tmp_path):
    case = create_enc_case(tmp_path / "inputs", "embedded-enc", input_suffix=".opaque")
    carrier = case.entry_path
    prefix = b"unrelated prefix\0" * 31
    carrier.write_bytes(prefix + carrier.read_bytes())

    scan = package.json("scan", "-d", "-p", case.password, carrier)
    item, = scan["items"]
    assert (item["format"], item["offset"]) == ("enc", len(prefix))
    assert item["end_offset"] is None

    output = tmp_path / "output"
    rejected = extract_report(package, carrier, output, passwords=["wrong"], code=1)
    assert failure_kinds(rejected) == {"wrong_password"}
    assert not any(path.is_file() for path in output.rglob("*"))

    accepted = extract_report(package, carrier, output, passwords=[case.password])
    assert accepted["summary"]["failed_count"] == 0, accepted
    payload, = output.rglob(case.marker_name)
    assert payload.read_bytes() == case.marker_text.encode("utf-8")


def test_mixed_archive_batch_recovers_complete_inputs_and_preserves_missing_volumes(package, tmp_path):
    inputs = tmp_path / "incoming"
    inputs.mkdir()
    payload = tmp_path / "payload.txt"
    content = random.Random(35).randbytes(4500)
    payload.write_bytes(content)

    def make_disguised_volumes(name):
        subprocess.run(
            [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v1k", "-mhe=on", "-psplit-key",
             str(inputs / f"{name}.7z"), str(payload)],
            check=True, capture_output=True,
        )
        return [part.rename(inputs / f"{name}{part.suffix}.wrapped")
                for part in sorted(inputs.glob(f"{name}.7z.*"))]

    available = make_disguised_volumes("available")
    missing = make_disguised_volumes("missing")
    assert len(available) == len(missing) >= 3
    removed = missing[1].read_bytes()
    missing[1].unlink()
    before = {path: path.read_bytes() for path in inputs.iterdir()}
    carrier = inputs / "carrier.wrapped"
    inner = _zip({"nested.txt": b"nested carrier payload"})
    carrier.write_bytes(b"carrier prefix\0" + _zip({"inner.opaque": inner}) + b"carrier trailer\0")

    output = tmp_path / "output"
    report = package.json("extract", "-d", "-r", "*", "-c", "d", "-p", "split-key", "-o", output, inputs, code=1)
    assert report["summary"]["success_count"] == 3
    assert report["summary"]["failed_count"] == 1
    assert report["summary"]["cleanup_results"] == []
    assert next(output.rglob("nested.txt")).read_bytes() == b"nested carrier payload"
    assert [path.read_bytes() for path in output.rglob("payload.txt")] == [content]
    assert {path: path.read_bytes() for path in inputs.iterdir()} == {
        path: data for path, data in before.items() if path in missing
    }
    missing[1].write_bytes(removed)

    report = package.json("extract", "-c", "k", "-p", "split-key", "-o", output, missing[0])
    assert report["summary"]["success_count"] == 1
    assert [path.read_bytes() for path in output.rglob("payload.txt")] == [content, content]


def test_split_discovery_keeps_small_tail_unless_a_path_rule_rejects_it(package, tmp_path):
    inputs = tmp_path / "parts"
    inputs.mkdir()
    content = random.Random(37).randbytes(2600)
    payload = tmp_path / "payload.txt"
    payload.write_bytes(content)
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v1k",
         str(inputs / "parts.7z"), str(payload)],
        check=True, capture_output=True,
    )
    tail = sorted(inputs.glob("parts.7z.*"))[-1]
    assert 0 < tail.stat().st_size < 1024

    size = {"name": "size_range", "enabled": True, "min_bytes": 1024}
    package.configure(filesystem={"scan_filters_enabled": True, "scan_filters": [size]})
    output = tmp_path / "complete"
    report = package.json("extract", "-c", "k", "-o", output, inputs)
    assert report["summary"]["success_count"] == 1
    assert next(output.rglob(payload.name)).read_bytes() == content

    blacklist = {"name": "blacklist", "enabled": True,
                 "full_names": [{"value": tail.name, "regex": False}]}
    package.configure(filesystem={"scan_filters": [size, blacklist]})
    output = tmp_path / "blocked"
    report = package.json("extract", "-c", "k", "-o", output, inputs, code=1)
    assert report["summary"]["success_count"] == 0
    assert not list(output.rglob(payload.name))


def test_recursive_file_target_admits_related_volumes_in_subdirectories(package, tmp_path):
    inputs = tmp_path / "parts"
    subdir = inputs / "download"
    subdir.mkdir(parents=True)
    payload = tmp_path / "payload.txt"
    content = random.Random(39).randbytes(2600)
    payload.write_bytes(content)
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v1k",
         str(inputs / "parts.7z"), str(payload)],
        check=True, capture_output=True,
    )
    head, *members = sorted(inputs.glob("parts.7z.*"))
    for member in members:
        member.rename(subdir / member.name)
    (subdir / "unselected.zip").write_bytes(_zip({"unselected.txt": b"unselected"}))

    # The parent walk skips junctions. An explicit junction remains a separate
    # selected root even when its lexical path lies inside the relation scope.
    linked = tmp_path / "linked"
    linked.mkdir()
    (linked / "separate.zip").write_bytes(_zip({"separate.txt": b"explicit junction"}))
    junction = inputs / "junction"
    subprocess.run(
        [
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "New-Item -ItemType Junction -Path $env:SUNPACK_TEST_ALIAS -Target $env:SUNPACK_TEST_REAL",
        ],
        env={**package.env, "SUNPACK_TEST_ALIAS": str(junction), "SUNPACK_TEST_REAL": str(linked)},
        check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW,
    )
    output = tmp_path / "output"
    try:
        report = package.json("extract", "-R", "-c", "k", "-o", output, head, junction)
    finally:
        junction.rmdir()
    assert report["summary"]["success_count"] == 2
    assert next(output.rglob(payload.name)).read_bytes() == content
    assert next(output.rglob("separate.txt")).read_bytes() == b"explicit junction"
    assert not list(output.rglob("unselected.txt"))


def test_concurrent_launcher_requests_reserve_distinct_outputs(package, tmp_path):
    # Start one server before the two clients race for the same output name.
    assert package.run("-h").returncode == 0
    paths = []
    for name in ("first", "second"):
        folder = tmp_path / name
        folder.mkdir()
        archive = folder / "same.zip"
        archive.write_bytes(_zip({"wrapper/payload.txt": name.encode()}))
        paths.append(archive)
    output = tmp_path / "output"

    def extract(path):
        return package.json("extract", "-c", "k", "-r", "1", "-f", "-o", output, path)

    with ThreadPoolExecutor(max_workers=2) as executor:
        reports = list(executor.map(extract, paths))

    assert all(report["summary"]["success_count"] == 1 for report in reports)
    assert sorted(path.read_bytes() for path in output.rglob("payload.txt")) == [b"first", b"second"]
    assert all(path.parent.parent == output for path in output.rglob("payload.txt"))
    assert not list(output.rglob("*.__sunpack_flatten_work__*"))


def test_text_extract_reports_progress_and_actual_output_directory(package, tmp_path):
    source = tmp_path / "payload.zip"
    source.write_bytes(_zip({"hello.txt": b"hello"}))
    output = tmp_path / "requested-root"
    result = package.run("extract", "-o", output, source)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "[Complete] [####################] 100%" in result.stdout
    assert "\x1b" not in result.stdout
    actual = next(output.rglob("hello.txt")).parent
    assert f"Output: {actual}\n" in result.stdout


def test_partial_content_policy_uses_verified_members_and_retains_source(package, tmp_path):
    source = tmp_path / "damaged.wrapped"
    with zipfile.ZipFile(source, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("good.txt", b"good")
        archive.writestr("bad.txt", b"damaged")
        bad = archive.getinfo("bad.txt")
        payload_offset = bad.header_offset + 30 + len(bad.filename)
    content = bytearray(source.read_bytes())
    content[payload_offset] ^= 1
    source.write_bytes(content)
    settings_path = package.data / "sunpack_config.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    settings["extraction"] = {"content_requirement": "allow_partial"}
    settings["recursive_extract"] = 1
    settings_path.write_text(json.dumps(settings), encoding="utf-8")

    output = tmp_path / "partial"
    report = package.json("extract", "-d", "-c", "d", "-o", output, source)
    assert report["summary"]["partial_success_count"] == 1
    assert report["summary"]["success_count"] == report["summary"]["failed_count"] == 0
    failure, = report["tasks"][0]["failures"]
    assert failure["kind"] == "damaged"
    assert failure["stage"] == "extraction"
    assert "failure_details" not in report["summary"]
    assert next(output.rglob("good.txt")).read_bytes() == b"good"
    assert source.is_file()

    settings["extraction"]["content_requirement"] = "complete"
    settings_path.write_text(json.dumps(settings), encoding="utf-8")
    rejected_output = tmp_path / "complete"
    result = package.run("extract", "-d", "-c", "d", "-o", rejected_output, source, "-j")
    assert result.returncode != 0
    assert source.is_file()
    assert not list(rejected_output.rglob("good.txt"))


def test_json_recursive_prompt_and_empty_output_keep_main_contract(package, tmp_path):
    inputs = tmp_path / "inputs"
    work = tmp_path / "work"
    inputs.mkdir()
    work.mkdir()
    for answer, name in [("yes\n", "allowed"), ("no\n", "denied")]:
        source = inputs / f"{name}.zip"
        source.write_bytes(_zip({"inner.zip": _zip({"payload.txt": b"nested"})}))
        result = package.run("extract", source, "-nf", "-c", "k", "-r", "?",
                             "-o=", "-j", input=answer, cwd=work)
        assert result.returncode == 0, (result.stdout, result.stderr)
        report = json.loads(result.stdout)
        assert report["command"] == "extract"
        output = inputs / name
        assert output.is_dir()
        assert bool(list(output.rglob("payload.txt"))) == (name == "allowed")
        assert source.exists()
        assert not (work / name).exists()
