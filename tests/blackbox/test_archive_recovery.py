import json
import os
import subprocess
import zipfile
from io import BytesIO
from pathlib import Path

import pytest

from tests.helpers.package import wait_for_output
from tests.helpers.real_archives import zip_bytes


def _two_payload_carrier(package, workspace, carrier):
    fixtures = workspace / "fixtures"
    fixtures.mkdir()

    def encrypted(label, password):
        payload = fixtures / f"{label}.txt"
        content = f"contents of {label}\n".encode()
        payload.write_bytes(content)
        archive = fixtures / f"{label}.7z"
        subprocess.run(
            [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", f"-p{password}",
             str(archive), payload.name],
            cwd=fixtures, check=True, capture_output=True,
        )
        return archive.read_bytes(), content

    first, first_content = encrypted("first", "first-key")
    second, second_content = encrypted("second", "second-key")
    carrier.write_bytes(b"carrier prefix\0" + first + b"between archives\0" + second + b"suffix")
    return first_content, second_content


def _only_output(output, name, content):
    paths = list(output.rglob(name))
    assert len(paths) == 1, paths
    assert paths[0].read_bytes() == content
    return paths[0]


def test_carrier_keeps_each_segments_directory_tree(package, tmp_path):
    package.configure(post_extract={"flatten_single_directory": True})
    carrier = tmp_path / "carrier.bin"
    carrier.write_bytes(
        b"prefix" + zip_bytes({"wrapper/one.txt": b"first"})
        + b"between" + zip_bytes({"wrapper/two.txt": b"second"}) + b"suffix"
    )
    output = tmp_path / "out"

    package.json("extract", "-d", "-r", "1", "-o", output, carrier)

    first = _only_output(output, "one.txt", b"first")
    second = _only_output(output, "two.txt", b"second")
    assert first.parent.name == second.parent.name == "wrapper"
    assert first.parent.parent != second.parent.parent
    assert first.parent.parent.parent == second.parent.parent.parent == output / "carrier"


@pytest.mark.parametrize("nested", [False, True], ids=["root-carrier", "retained-carrier"])
def test_extract_password_retry_resumes_one_logical_input_in_a_carrier(package, tmp_path, nested):
    carrier = tmp_path / "wrapped.data"
    output = tmp_path / "out"
    fixture = tmp_path / "carrier.fixture" if nested else carrier
    first, second = _two_payload_carrier(package, tmp_path, fixture)
    source = carrier
    if nested:
        source = tmp_path / "outer.zip"
        source.write_bytes(zip_bytes({carrier.name: fixture.read_bytes(), "note.txt": b"outer"}))
        package.configure(recursive_authorization={"enabled": False})

    # Both archive identities have the same physical path and format.
    result = package.run(
        "extract", "-d", "-r", "*", "-c", "d", "-o", output, "-npa",
        "-p", "first-key", source, input="y\nsecond-key\n\n",
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    first_path = _only_output(output, "first.txt", first)
    second_path = _only_output(output, "second.txt", second)
    assert first_path.relative_to(output).parts[0] == second_path.relative_to(output).parts[0]
    assert not carrier.exists()


def _kill_watch(package):
    owner = package.runtime_owner()
    workers = owner.children(recursive=True)
    owner.kill()
    owner.wait(timeout=30)
    for worker in workers:
        worker.wait(timeout=30)


@pytest.mark.requires_watch_broker
def test_watch_completed_ranges_survive_single_to_multi_and_another_append(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    package.configure(post_extract={"archive_cleanup_mode": "k", "flatten_single_directory": True})
    sources = [watched / f"{name}.bin" for name in ("gap", "whole", "multi")]
    for index, source in enumerate(sources):
        first = zip_bytes({f"inner-{index}/first-{index}.txt": b"first"})
        source.write_bytes([
            b"prefix" + first + b"between",
            first,
            b"prefix" + first + b"between" + zip_bytes({"peer.txt": b"peer"}),
        ][index])
    package.json("watch", "add", watched, "-d", "-o", output)

    def append(label):
        for source in sources:
            with source.open("ab") as stream:
                stream.write(b"gap" + zip_bytes({f"{source.stem}-{label}.txt": b"new"}))

    with package.watch_session():
        for source in sources:
            package.await_watch_event("done", path=source.name)
        before = {p: p.stat().st_ino for p in output.rglob("*.txt")}
        assert len(before) == 4

    # The first append needs the saved receipt, the next the new mixed layout.
    append("second")
    with package.watch_session():
        # A writer can resume while Watch is still publishing the previous batch.
        for source in sources:
            wait_for_output(output, f"{source.stem}-second.txt", b"new", interval=0.001)
        append("third")
        for source in sources:
            wait_for_output(output, f"{source.stem}-third.txt", b"new")
        package.json("watch", "reload")

    assert all(path.stat().st_ino == identity for path, identity in before.items())
    assert len(list(output.rglob("*.txt"))) == 10


@pytest.mark.requires_watch_broker
def test_watch_reuses_completed_range_when_source_deletion_was_blocked(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    source = watched / "carrier.bin"
    source.write_bytes(b"prefix" + zip_bytes({"first.txt": b"first"}) + b"gap")
    package.configure(post_extract={"archive_cleanup_mode": "d"})
    package.json("watch", "add", watched, "-d", "-o", output)

    # A Windows reader permits extraction but denies deletion until it closes.
    with source.open("rb"), package.watch_session():
        done = package.await_watch_event("done", path=source.name)
    first = _only_output(output, "first.txt", b"first").stat().st_ino
    with source.open("r+b") as stream:
        stream.seek(0, os.SEEK_END)
        stream.write(zip_bytes({"second.txt": b"second"}))
    with package.watch_session():
        package.await_watch_event("done", path=source.name, after=done["ts"])

    assert not source.exists()
    assert _only_output(output, "first.txt", b"first").stat().st_ino == first
    _only_output(output, "second.txt", b"second")


@pytest.mark.requires_watch_broker
def test_watch_appended_carrier_reuses_only_unchanged_segments_across_crash(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    package.configure(extraction={"content_requirement": "complete"},
                      post_extract={"archive_cleanup_mode": "d"})
    first = zip_bytes({"first.txt": b"before"})
    changed = zip_bytes({"first.txt": b"after!"})
    assert len(first) == len(changed)
    tail = zip_bytes({"second.txt": b"second"})
    prefix = b"prefix"
    paths = [watched / f"{name}.wrapped" for name in ("append", "rewrite", "removed")]
    for path in paths:
        path.write_bytes(prefix + first + b"between" + tail[:-1])
    package.json("watch", "add", watched, "-d", "-o", output)
    package.json("daemon", "start", "-nt")
    for path in paths:
        package.await_watch_event("failed_terminal", path=path.name)
        assert path.is_file()
    package.json("watch", "reload")
    outputs = [_only_output(output / path.stem, "first.txt", b"before") for path in paths]
    before = outputs[0].stat()
    _kill_watch(package)

    # Same path, file ID, growth and ZIP boundaries. Only one prior delivery
    # still has both the unchanged prefix and the original output directory.
    outputs[2].parent.rename(tmp_path / "removed-output")
    for path in paths:
        with path.open("r+b") as stream:
            if path == paths[1]:
                stream.seek(len(prefix))
                stream.write(changed)
            stream.seek(0, os.SEEK_END)
            stream.write(tail[-1:])
    with package.watch_session():
        for path in paths:
            package.await_watch_event("done", path=path.name)
    assert not any(path.exists() for path in paths)
    after = _only_output(output / "append", "first.txt", b"before").stat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert outputs[1].read_bytes() == b"before"
    assert (tmp_path / "removed-output" / "first.txt").read_bytes() == b"before"
    for path, expected in zip(paths, (b"before", b"after!", b"before")):
        second, = [p for p in output.rglob("second.txt") if p.relative_to(output).parts[0].startswith(path.stem)]
        assert second.read_bytes() == b"second"
        _only_output(second.parent.parent, "first.txt", expected)
    assert len(list(output.rglob("first.txt"))) == 4


@pytest.mark.requires_watch_broker
@pytest.mark.parametrize("nested", [False, True], ids=["root-carrier", "retained-carrier"])
def test_watch_password_retry_recovers_the_failed_sibling_after_hard_crash(package, tmp_path, nested):
    watched = tmp_path / "watched"
    watched.mkdir()
    carrier = watched / "wrapped.jpg"
    output = tmp_path / "out"
    fixture = tmp_path / carrier.name if nested else carrier
    first, second = _two_payload_carrier(package, tmp_path, fixture)
    if nested:
        # Both logical inputs retain their original physical carrier and
        # committed outputs while the failed sibling awaits its password.
        (watched / "outer.zip").write_bytes(zip_bytes({
            carrier.name: fixture.read_bytes(),
            "note.txt": b"outer archive",
        }))
        package.configure(
            recursive_authorization={"enabled": False},
            post_extract={"archive_cleanup_mode": "k", "flatten_single_directory": False},
        )
    passwords = package.data / "builtin_passwords.json"
    passwords.write_text(json.dumps({"passwords": [{"enabled": True, "value": "first-key"}], "recent_success_history": []}), encoding="utf-8")
    package.json("watch", "add", "-d", "-o", output, watched)

    package.json("daemon", "start", "-nt")
    package.await_watch_event("failed_password", path=carrier.name)
    # Reload acknowledges on the Watch scheduler after the completion's WAL
    # commit. The daemon stays live so the test can terminate it below.
    assert package.json("watch", "reload")["summary"]["running"]
    first_path = _only_output(output, "first.txt", first)
    assert not list(output.rglob("second.txt"))
    if nested:
        assert not carrier.exists()
        carrier, = output.rglob(carrier.name)
    assert carrier.is_file()

    # Unlike graceful shutdown, TerminateProcess cannot flush or retire state.
    # The completed sibling and the password blocker must already be durable.
    _kill_watch(package)
    # Reopening the successful sibling would now fail its password probe.
    passwords.write_text(json.dumps({"passwords": [{"enabled": True, "value": "second-key"}], "recent_success_history": []}), encoding="utf-8")
    with package.watch_session():
        # A retained child completes the original outer task, not a second
        # task for its generated carrier. The root-carrier case is its own owner.
        package.await_watch_event("done", path="outer.zip" if nested else carrier.name)
    assert _only_output(output, "first.txt", first) == first_path
    second_path = _only_output(output, "second.txt", second)
    assert first_path.parent.parent == second_path.parent.parent
    if nested:
        assert not carrier.exists()
        assert (watched / "outer.zip").is_file()


def test_deep_discovery_restores_nested_filters_and_consumes_only_generated_archives(package, tmp_path):
    settings = package.data / "sunpack_config.json"
    config = json.loads(settings.read_text(encoding="utf-8"))
    config["recursive_authorization"] = {"enabled": False}
    config["filesystem"] = {
        "scan_filters_enabled": True,
        "scan_filters": [{
            "name": "blacklist",
            "enabled": True,
            "extensions": [{"value": extension, "regex": False} for extension in ("bin", "apk")],
        }],
    }
    settings.write_text(json.dumps(config), encoding="utf-8")

    apk = zip_bytes({"resource.txt": b"APK payload"})
    inner = zip_bytes({"payload.txt": b"nested payload"})
    carrier = tmp_path / "carrier.bin"
    carrier.write_bytes(b"carrier prefix" * 20 + zip_bytes({
        "client.apk": apk,
        "wrapper/inner.zip": inner,
    }) + b"carrier suffix")
    empty = tmp_path / "empty(1).zip"
    empty.write_bytes(zip_bytes({}))
    output = tmp_path / "out"
    (output / "empty(1)").mkdir(parents=True)

    report = package.json("extract", "-d", "-r", "*", "-c", "k", "-o", output, carrier, empty)
    assert report["summary"]["success_count"] == 3
    assert report["summary"]["failed_count"] == 0
    assert (output / "empty(2)").is_dir()
    _only_output(output, "payload.txt", b"nested payload")
    _only_output(output, "client.apk", apk)
    assert not list(output.rglob("inner.zip"))
    assert not list(output.rglob("resource.txt"))
    assert carrier.is_file()
    assert empty.is_file()


def test_password_retry_deletes_retained_nested_archive_under_keep_mode(package, tmp_path):
    fixtures = tmp_path / "fixtures"
    fixtures.mkdir()
    payload = fixtures / "secret.txt"
    payload.write_bytes(b"nested secret")
    inner = fixtures / "locked.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-pfixture-key",
         str(inner), payload.name],
        cwd=fixtures, check=True, capture_output=True,
    )
    nested_dir = tmp_path / "nested"
    nested_dir.mkdir()
    outer = nested_dir / "outer.zip"
    outer.write_bytes(zip_bytes({"wrapper/locked.7z": inner.read_bytes()}))
    sibling = tmp_path / "plain.zip"
    sibling.write_bytes(zip_bytes({"plain.txt": b"plain payload"}))
    output = tmp_path / "out"

    with package.extract_at_password_prompt(
        "-r", "*", "-c", "k", "-o", output, "-npa", "-p", "wrong", outer, sibling,
        reply="y\nstill-wrong\n\ny\nfixture-key\n\n",
    ):
        busy = package.json("scan", outer, code=1)
        assert busy["summary"]["status"] == "busy"

    _only_output(output, "secret.txt", b"nested secret")
    assert not list(output.rglob(inner.name))
    _only_output(output, "plain.txt", b"plain payload")
    assert outer.is_file()
    assert not (nested_dir / inner.name).exists()


def test_partial_recovery_recurses_into_the_verified_nested_archive(package, tmp_path):
    settings = package.data / "sunpack_config.json"
    config = json.loads(settings.read_text(encoding="utf-8"))
    config["extraction"] = {"content_requirement": "allow_partial"}
    config["recursive_authorization"] = {"enabled": False}
    # Keep the small verified ZIP eligible alongside its many intact siblings.
    config["embedded_scan"] = {"recursive_candidate_ratio": 0}
    settings.write_text(json.dumps(config), encoding="utf-8")

    carrier = tmp_path / "damaged.zip"
    intact_files = 55
    with zipfile.ZipFile(carrier, "w", compression=zipfile.ZIP_STORED) as archive:
        invalid = zip_bytes({"must-not-extract.txt": b"failed parent CRC"})
        archive.writestr("damaged.zip", invalid)
        bad = archive.getinfo("damaged.zip")
        archive.writestr("nested.zip", zip_bytes({"recovered.txt": b"verified payload"}))
        for index in range(intact_files - 1):
            archive.writestr(f"verified-{index}.txt", b"verified payload")
    content = bytearray(carrier.read_bytes())
    content[bad.header_offset + 14] ^= 1
    central = archive.start_dir
    assert content[central + 46:central + 46 + len(bad.filename)] == bad.filename.encode()
    content[central + 16] ^= 1
    carrier.write_bytes(content)

    output = tmp_path / "out"
    report = package.json("extract", "-d", "-r", "*", "-c", "d", "-o", output, carrier)
    assert report["summary"]["success_count"] == 1
    assert report["summary"]["partial_success_count"] == 1
    assert report["summary"]["recovered_outputs"][0]["complete_files"] == intact_files
    _only_output(output, "recovered.txt", b"verified payload")
    assert carrier.is_file()
    assert not list(output.rglob("nested.zip"))
    assert not list(output.rglob("must-not-extract.txt"))


@pytest.mark.parametrize("requirement,nested", [("allow_partial", False), ("allow_partial", True), ("complete", False)])
def test_failed_nonempty_output_is_retained_without_partial_success(package, tmp_path, requirement, nested):
    # Unlike verified-member recovery, a lone CRC-failed member must remain a
    # failure. Its damaged bytes are still useful; retaining them must neither
    # recurse into their ZIP contents nor delete the failed archive source.
    payload = zip_bytes({"must-not-extract.txt": b"damaged member is not verified"})
    data = BytesIO()
    with zipfile.ZipFile(data, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("damaged.zip", payload)
        member = archive.getinfo("damaged.zip")
    damaged = bytearray(data.getvalue())
    # Alter the stored CRC, leaving a valid nested archive as the failed payload.
    damaged[member.header_offset + 14] ^= 1
    central = damaged.index(b"PK\x01\x02", member.header_offset + 30 + len(member.filename) + len(payload))
    damaged[central + 16] ^= 1
    source = tmp_path / "source.zip"
    source.write_bytes(zip_bytes({"inner.zip": damaged}) if nested else damaged)
    package.configure(
        extraction={"content_requirement": requirement},
        recursive_authorization={"enabled": False},
        post_extract={"flatten_single_directory": False},
    )
    output = tmp_path / "out"
    report = package.json("extract", "-d", "-r", "*", "-c", "d", "-o", output, source, code=1)
    assert report["summary"]["failed_count"] == 1, report
    assert report["summary"]["partial_success_count"] == 0, report
    assert report["summary"]["success_count"] == int(nested), report
    assert source.exists() == (not nested)
    if nested:
        _only_output(output, "inner.zip", damaged)
    if requirement == "allow_partial":
        _only_output(output, "damaged.zip", payload)
    else:
        assert not list(output.rglob("damaged.zip"))
    assert not list(output.rglob("must-not-extract.txt"))


@pytest.mark.parametrize("requirement,cleanup", [("complete", "d"), ("allow_partial", "d"), ("complete", "k")])
def test_nested_failure_does_not_revoke_outer_source_cleanup(package, tmp_path, requirement, cleanup):
    # Existing recovery tests retain a damaged *outer* source. This inverse
    # boundary catches coupling its successful extraction to a failed child,
    # while checking that cleanup still retains that child's physical source.
    inner = BytesIO()
    with zipfile.ZipFile(inner, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("good.txt", b"verified inner member")
        archive.writestr("bad.txt", b"damaged inner member")
        bad = archive.getinfo("bad.txt")
    damaged = bytearray(inner.getvalue())
    damaged[bad.header_offset + 30 + len(bad.filename)] ^= 1
    source = tmp_path / "outer.zip"
    source.write_bytes(zip_bytes({"inner.zip": damaged, "outer.txt": b"outer success"}))
    package.configure(
        extraction={"content_requirement": requirement},
        recursive_authorization={"enabled": False},
        post_extract={"flatten_single_directory": False},
    )
    output = tmp_path / "out"
    report = package.json(
        "extract", "-d", "-r", "*", "-c", cleanup, "-o", output, source,
        code=0 if requirement == "allow_partial" else 1,
    )
    assert report["summary"]["success_count"] == 1, report
    assert report["summary"]["partial_success_count"] == (requirement == "allow_partial"), report
    assert report["summary"]["failed_count"] == (requirement == "complete"), report
    assert source.exists() == (cleanup == "k")
    _only_output(output, "outer.txt", b"outer success")
    _only_output(output, "inner.zip", damaged)
    if requirement == "allow_partial":
        _only_output(output, "good.txt", b"verified inner member")
    else:
        assert not list(output.rglob("good.txt"))

def test_scan_preserves_filesystem_diagnostics_across_targets_and_subtrees(package, tmp_path):
    archive = tmp_path / "good.wrapped"
    archive.write_bytes(zip_bytes({"payload.txt": b"valid archive"}))
    plain = tmp_path / "plain.txt"
    plain.write_bytes(b"ordinary text")
    missing = [tmp_path / f"missing-{index:02d}.zip" for index in range(96)]
    roots = [tmp_path / "first-root", tmp_path / "second-root"]
    principal = os.environ["USERNAME"]
    denied = []
    try:
        for root in roots:
            for index in range(3):
                blocked = root / f"blocked-{index}"
                blocked.mkdir(parents=True)
                subprocess.run(["icacls", blocked, "/deny", f"{principal}:(RD)"],
                               check=True, capture_output=True)
                denied.append(blocked)
        inside = roots[0] / "selected.zip"
        inside.write_bytes(zip_bytes({"inside.txt": b"selected directory"}))
        unselected = tmp_path / "unselected.zip"
        unselected.write_bytes(zip_bytes({"unselected.txt": b"relation context only"}))
        report = package.json("scan", "-R", archive, plain, *missing, *roots, code=1)
    finally:
        for blocked in denied:
            subprocess.run(["icacls", blocked, "/remove:d", principal],
                           check=True, capture_output=True)

    assert report["summary"] == {
        "archive_count": 2,
        "failed_count": 0,
        "input_error_count": 0,
        "scan_error_count": 102,
    }
    assert {Path(item["main_path"]) for item in report["items"]} == {archive, inside}
    assert len(report["errors"]) == 102
    assert all(any(str(path) in message for message in report["errors"]) for path in missing)
    assert all(any(message.startswith("Cannot read directory:") and str(path) in message
                   for message in report["errors"]) for path in denied)


def test_distinct_volume_requests_do_not_expand_original_busy_claim(package, tmp_path):
    # The retry prompt is an observable request-lifetime barrier: the first
    # request has discovered the entire family but still owns its original
    # admission claim. A second physical entry must not become an initial busy.
    payload = tmp_path / "payload.bin"
    content = bytes(range(256)) * 32
    payload.write_bytes(content)
    archive = tmp_path / "family.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v1k",
         "-mhe=on", "-pfixture-key", str(archive), payload.name],
        cwd=tmp_path, check=True, capture_output=True,
    )
    parts = sorted(tmp_path.glob("family.7z.*"))
    assert len(parts) >= 2
    first_output = tmp_path / "first-output"
    second_output = tmp_path / "second-output"

    with package.extract_at_password_prompt(
        "-c", "k", "-o", first_output, "-npa", "-p", "wrong", parts[0], reply="y\nfixture-key\n\n",
    ):
        duplicate = package.json("scan", parts[0], code=1)
        assert duplicate["summary"]["status"] == "busy"
        second = package.json("extract", "-c", "k", "-o", second_output,
                              "-p", "fixture-key", parts[1])
        assert second["summary"]["success_count"] == 1
    _only_output(first_output, payload.name, content)
    _only_output(second_output, payload.name, content)
    assert all(part.is_file() for part in parts)
