import io
import json
import msvcrt
import os
import shutil
import subprocess
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import psutil
import pytest

from tests.helpers.native_build import native_build_dir, selected_build
from tests.helpers.package import wait_for


def test_config_reload_and_literal_password_sources(package, tmp_path):
    password_file = tmp_path / "密码.txt"
    long = "长" * 23000  # Cross the native reader's 64 KiB buffer.
    password_file.write_bytes(f"\ufeffbom\r\n  spaces  \r#literal\n\n中文\u2028next\n{long}".encode())
    report = package.json("password", "show", "-p", "  spaces  ", "-P", password_file)
    assert report["items"][0]["combined_passwords"] == ["  spaces  ", "\ufeffbom", "#literal", "中文", "next", long]

    before = package.json("config", "show")
    assert before["items"][0]["cli"]["language"] == "en"
    config_file = package.data / "sunpack_config.json"
    config = json.loads(config_file.read_text(encoding="utf-8"))
    config["cli"]["language"] = "zh"
    pending = config_file.with_suffix(".tmp")
    pending.write_text(json.dumps(config), encoding="utf-8")
    pending.replace(config_file)
    after = package.json("config", "show")
    assert after["items"][0]["cli"]["language"] == "zh"
    assert not after["summary"]["changed"]


def test_doctor_uses_the_packaged_toast_presenter(package, repo_root):
    def toast_check(report):
        assert report["summary"]["checks"] == len(report["items"])
        row, = [item for item in report["items"] if item["name"].startswith("toast")]
        assert row["name"] == "toast"
        return row

    disabled = toast_check(json.loads(package.run("doc", "-j").stdout))
    assert disabled == {"name": "toast", "status": "skip", "detail": "disabled"}
    package.configure(watch={"toast_enabled": True})
    missing = toast_check(package.json("doctor", code=1))
    assert missing["status"] == "fail" and "sunpack_toast.dll" in missing["detail"]

    # This temporary package has a working presenter but no COM registration
    # pointing to it, even if a different SunPack is installed on the host.
    toast = native_build_dir(repo_root, *selected_build(), "toast_host") / "sunpack_toast.dll"
    shutil.copyfile(toast, package.launcher.parents[1] / "tools" / toast.name)
    report = package.json("doctor", code=1)
    check = toast_check(report)
    assert check["status"] == "fail" and check["detail"] in report["errors"]
    assert check["detail"].startswith(("machine COM registration is missing", "activation command is stale:"))
    text = package.run("doc")
    assert text.returncode == 1
    assert [line for line in (text.stdout + text.stderr).splitlines() if "] Toast" in line] == [
        f"[FAIL] Toast: {check['detail']}"
    ]


def test_cli_and_watch_localization_after_config_reload(package):
    # Use one installed launcher and resident runtime while changing the language.
    for language, help_text, watch_text in [
        (" ZH-tw ", "解壓縮", "監控服務已停止"),
        ("ja", "アーカイブを展開", "監視サービスは停止しています"),
        ("ko", "압축 파일 풀기", "모니터링 서비스가 중지되었습니다"),
        ("unknown", "Extract archives", "Watch service is stopped"),
    ]:
        package.configure(cli={"language": language})
        help_result = package.run("-h")
        assert help_result.returncode == 0 and help_text in help_result.stdout
        incomplete = package.run("scan", "input.zip", "-p")
        assert incomplete.returncode == 0 and not incomplete.stderr
        assert incomplete.stdout == package.run("scan", "-h").stdout
        status = package.run("watch", "status")
        assert status.returncode == 0 and watch_text in status.stdout
        report = package.json("watch", "status")
        assert report["command"] == "watch" and report["summary"]["enabled"] is False


@pytest.mark.parametrize("invalid", [
    '{"cli":',
    '{"embedded_scan":{"recursive_candidate_ratio":"many"}}',
    '{"runtime":{"process_mode":42}}',
    '{"extraction":{"content_requirement":true}}',
])
def test_invalid_config_diagnostics_preserve_last_good_request_settings(package, tmp_path, invalid):
    archive = tmp_path / "input.zip"
    with zipfile.ZipFile(archive, "w") as payload:
        payload.writestr("member.txt", "payload")
    assert package.json("scan", archive)["summary"]["archive_count"] == 1
    path = package.data / "sunpack_config.json"
    good = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(invalid, encoding="utf-8")

    for action in ("show", "validate"):
        result = package.json("config", action, code=2)
        # Schema/normalization errors use main's command exception envelope,
        # not the richer scan-filter validation report, even with warm cache.
        assert result["inputs"] == {}
        assert result["summary"] == {}
        assert result["items"] == []
        assert len(result["errors"]) == 1
        assert result["errors"][0].startswith("操作失败：")
        if '"process_mode":42' in invalid:
            assert result["errors"] == [
                "操作失败：runtime.process_mode must be background, normal, or high",
            ]
        if '"content_requirement":true' in invalid:
            assert result["errors"] == [
                "操作失败：extraction.content_requirement must be 'complete' or 'allow_partial'",
            ]
    doctor = package.json("doctor", code=1)
    assert next(row for row in doctor["items"] if row["name"] == "config")["status"] == "fail"
    assert next(row for row in doctor["items"] if row["name"] == "toast")["detail"] == "configuration is invalid"
    assert package.json("scan", archive)["summary"]["archive_count"] == 1

    good["embedded_scan"] = {"enabled": False}
    path.write_text(json.dumps(good), encoding="utf-8")
    assert package.json("config", "show")["items"][0]["embedded_scan"]["enabled"] is False
    assert package.json("config", "validate")["items"][0]["ok"]
    assert package.json("scan", archive)["summary"]["archive_count"] == 1


def test_config_and_password_subcommands_and_append_scopes(package):
    assert package.json("cfg", "s")["inputs"]["action"] == "show"
    assert package.json("config", "v")["items"][0]["ok"]
    for command in ("config", "pw"):
        help_result = package.run(command, "-h")
        assert help_result.returncode == 0 and "edit (e)" in help_result.stdout
        assert package.run(command, "e", "-h").returncode == 0

    path = package.data / "builtin_passwords.json"
    contents = {"passwords": [], "clipboard_history": ["clipboard"], "recent_success_history": ["recent"]}
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(contents, indent=2).encode())
    password = '  -密"码  '
    first_scope = package.data / "-j"
    second_scope = package.data / "second"
    third_scope = package.data / "third"
    assert package.json("pw", "add", "-p", first_scope.name, password)["summary"]["added"]
    assert password not in package.json("password", "s")["items"][0]["combined_passwords"]

    report = package.json(
        "password", "add", password, "-p", first_scope, "-p", second_scope,
        "-p", third_scope, "-p", second_scope.with_name("SECOND"),
    )
    assert report["summary"]["added"] and password not in json.dumps(report, ensure_ascii=False)
    assert not package.json("pw", "add", password, "-p", second_scope)["summary"]["added"]
    assert package.json("password", "add", password)["summary"]["added"]
    saved = path.read_bytes()
    assert not package.json("pw", "add", password)["summary"]["added"]
    assert saved == path.read_bytes() and saved.startswith(b"\xef\xbb\xbf")
    assert json.loads(saved) == {
        **contents,
        "passwords": [
            {"value": password, "enabled": True, "scopes": [str(first_scope)]},
            {"value": password, "enabled": True, "scopes": [str(second_scope), str(third_scope)]},
            {"value": password, "enabled": True},
        ],
    }
    show = package.json("pw", "s")
    assert show["command"] == "password" and show["items"][0]["combined_passwords"] == [password, "clipboard", "recent"]
    show = package.json("pw", "s", "-p", "recent", "-p", "explicit", "-p", "clipboard")
    assert show["items"][0]["combined_passwords"] == ["recent", "explicit", "clipboard", password]
    assert show["summary"]["combined_password_count"] == 4


def test_cli_password_values_and_noninteractive_prompt_contract(package):
    passwords = ["-h", "-pa", "-npa", "--", "-j", "-42", "with spaces"]
    arguments = [argument for password in passwords for argument in ("-p", password)]
    report = package.json("password", "show", *arguments)
    assert report["items"][0]["user_passwords"] == passwords
    help_result = package.run("pw", "show", "-h", "-p", "-h")
    assert help_result.returncode == 0 and not help_result.stderr
    assert help_result.stdout == package.run("pw", "show", "-h").stdout

    runtime = package.launcher.parent.parent / "sunpack-runtime.exe"
    literal = "--_sunpack-runtime-id=literal"
    direct = subprocess.run(
        [str(runtime), "pw", "show", "-p", literal, "-j"], cwd=package.data,
        env=package.env, text=True, encoding="utf-8", capture_output=True, timeout=60,
    )
    assert direct.returncode == 0, direct.stderr
    assert json.loads(direct.stdout)["items"][0]["user_passwords"] == [literal]
    for argument in ("-psecret", "-p=secret", "-vpsecret"):
        assert package.run("password", "show", argument).returncode == 2

    # A command-line field can span multiple pipe reads, with more arguments
    # following immediately in the same request.
    long_argument = "密" * 6000
    report = package.json("password", "show", "-p", long_argument, "-p", "last")
    assert report["items"][0]["combined_passwords"] == [long_argument, "last"]

    prompt = package.json("password", "show", "-a", code=2)
    assert prompt["inputs"]["argv"] == ["password", "show", "-a", "-j"]
    assert prompt["errors"] == ["interactive password input is unavailable in JSON mode"]
    arguments = ("password", "show", "-j", "-a", "-p", "example-password")
    rejected = package.run(*arguments)
    assert rejected.returncode == 2
    assert json.loads(rejected.stdout)["inputs"]["argv"] == list(arguments)

    result = package.run("password", "show", "-a", input="  secret  \rquietQpassword\n\n")
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "['  secret  ', 'quietQpassword']" in result.stdout
    # Main preserves text-source candidates; NUL validation belongs to builtin JSON.
    nul = package.run("password", "show", "-a", input="truncated\x00suffix\n\n")
    assert nul.returncode == 0, nul.stderr
    assert "truncated\\x00suffix" in nul.stdout


def test_running_cli_keeps_last_passwords_until_valid_edit_or_deletion(package):
    path = package.data / "builtin_passwords.json"
    path.write_bytes(b'{"recent_success_history":[],"passwords":[{"enabled":true,"value":"first"}]}')
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == ["first"]

    path.write_bytes(b'{"recent_success_history":[],"passwords":[{"enabled":true,"value":"\xff"}]}')
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == ["first"]

    # Replace a file with the same length and last-write time while the same
    # runtime is running. The file identity must also invalidate its snapshot.
    path.write_bytes(b'{"recent_success_history":[],"passwords":[{"enabled":true,"value":"first"}]}')
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == ["first"]
    before = path.stat()
    replacement = path.with_suffix(".tmp")
    replacement.write_bytes(b'{"recent_success_history":[],"passwords":[{"enabled":true,"value":"other"}]}')
    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
    replacement.replace(path)
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == ["other"]

    path.write_text(json.dumps({
        "passwords": [{"value": "other", "enabled": False}],
        "clipboard_history": ["active"],
        "recent_success_history": [],
    }), encoding="utf-8")
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == ["active"]

    path.unlink()
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == []
    assert not path.exists()


def test_launcher_preserves_flag_like_operands_and_validates_pause_flags(package, tmp_path):
    archive = tmp_path / "-pa"
    flag_like = tmp_path / "--_sunpack-terminal-size=80x24"
    json_name = tmp_path / "-j"
    for source in (archive, flag_like, json_name):
        with zipfile.ZipFile(source, "w") as payload:
            payload.writestr("member.txt", "payload")
    report = package.run("scan", "-j", "--", archive.name, flag_like.name, cwd=tmp_path)
    assert report.returncode == 0, (report.stdout, report.stderr)
    assert json.loads(report.stdout)["summary"]["archive_count"] == 2

    human = package.run("scan", "--", json_name.name, cwd=tmp_path)
    assert human.returncode == 0, human.stderr
    assert str(json_name) in human.stdout and not human.stdout.startswith("{")

    invalid_pause = package.run("version", "-pa")
    assert invalid_pause.returncode == 2 and "unrecognized arguments: -npa" in invalid_pause.stderr

    rejected_prompt = subprocess.run(
        [str(package.launcher), "scan", "-j", "-pa", "-a", "--", archive.name],
        cwd=tmp_path, env=package.env, stdin=subprocess.DEVNULL,
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert rejected_prompt.returncode == 2, rejected_prompt.stderr
    assert json.loads(rejected_prompt.stdout)["inputs"]["argv"] == [
        "scan", "-j", "-npa", "-a", "--", archive.name,
    ]

    for flags in [("-pa", "-npa"), ("-npa", "-pa")]:
        result = package.run("scan", archive, *flags)
        assert result.returncode == 0, (result.stdout, result.stderr)

    password_file = tmp_path / "passwords" / "-pa"
    password_file.parent.mkdir()
    password_file.write_text("from-file\n", encoding="utf-8")
    passwords = package.run("pw", "show", "-jP", password_file.name, cwd=password_file.parent)
    assert passwords.returncode == 0, passwords.stderr
    assert json.loads(passwords.stdout)["items"][0]["user_passwords"] == ["from-file"]

    output_root = tmp_path / "outputs"
    output_root.mkdir()
    package.json("extract", "-vo", "-pa", archive, cwd=output_root)
    assert [path.read_text() for path in (output_root / "-pa").rglob("member.txt")] == ["payload"]


def test_version_uses_package_metadata_only(package, tmp_path):
    assert package.run("version").stdout.strip() == "test"
    package.launcher.parent.parent.joinpath("VERSION.txt").unlink()
    (tmp_path / "VERSION.txt").write_text("version=unrelated\n", encoding="utf-8")
    missing = package.run("version", cwd=tmp_path)
    assert missing.returncode == 3 and not missing.stdout


def test_drive_relative_path_uses_request_directory(package, tmp_path):
    archive = tmp_path / "relative.zip"
    with zipfile.ZipFile(archive, "w") as payload:
        payload.writestr("member.txt", "payload")
    report = package.json("scan", f"{tmp_path.drive.lower()}{archive.name}", cwd=tmp_path)
    assert [Path(item["main_path"]) for item in report["items"]] == [archive]


def test_concurrent_cold_start_clients_share_one_runtime(package):
    # Unlike warm concurrent requests, this starts every launcher with no state
    # file. A losing bootstrap child must not make its client fail.
    package.configure(performance={"persistent_server_idle_seconds": 60})
    for _ in range(3):
        assert package.run("--persistent-shutdown").returncode == 0
        for state in package.data.glob("runtime-*.state"):
            try:
                psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3])).wait(timeout=10)
            except (FileNotFoundError, psutil.NoSuchProcess):
                pass
        gate = Barrier(8)

        def show_config(_):
            gate.wait(timeout=10)
            return package.json("config", "show", timeout=30)

        with ThreadPoolExecutor(max_workers=8) as clients:
            reports = list(clients.map(show_config, range(8)))
        assert all(report["items"][0]["cli"]["language"] == "en" for report in reports)
        state, = package.data.glob("runtime-*.state")
        assert psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3])).is_running()


def test_cold_start_releases_startup_ownership_before_prompt_completion(package):
    assert package.run("--persistent-shutdown").returncode == 0
    for state in package.data.glob("runtime-*.state"):
        try:
            psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3])).wait(timeout=10)
        except (FileNotFoundError, psutil.NoSuchProcess):
            pass
    prompt = subprocess.Popen(
        [str(package.launcher), "password", "show", "-a"],
        cwd=package.data, env=package.env, stdin=subprocess.PIPE,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        # Its pending stdin keeps the first command alive while a second client
        # must still be able to connect and finish through the same host.
        with ThreadPoolExecutor(max_workers=1) as reader:
            first_output = reader.submit(prompt.stdout.read, 1)
            try:
                assert first_output.result(timeout=15)
                assert prompt.poll() is None
                assert package.json("config", "show", timeout=15)["items"]
                prompt.stdin.write(b"\n")
                prompt.stdin.flush()
            except BaseException:
                prompt.kill()  # Unblock the reader before its executor joins.
                raise
        _, error = prompt.communicate(timeout=15)
        assert prompt.returncode == 0, error
    finally:
        if prompt.poll() is None:
            prompt.kill()
            prompt.communicate(timeout=10)


def test_existing_runtime_uses_latest_archive_request_idle_setting(package, tmp_path):
    archive = tmp_path / "input.zip"
    with zipfile.ZipFile(archive, "w") as payload:
        payload.writestr("member.txt", "payload")
    package.configure(performance={"persistent_server_idle_seconds": 60})
    assert package.json("scan", archive)["summary"]["archive_count"] == 1
    state, = package.data.glob("runtime-*.state")
    owner = psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3]))

    package.configure(performance={"persistent_server_idle_seconds": 0})
    assert package.json("scan", archive)["summary"]["archive_count"] == 1
    owner.wait(timeout=10)
    assert not state.exists()


def test_successful_passwords_persist_across_restart_and_respect_limit(package, tmp_path):
    package.configure(passwords={"recent_success_max_entries": 2})
    passwords = package.data / "builtin_passwords.json"
    passwords.write_text('{"passwords":[],"clipboard_history":["second","clipboard-only"],"recent_success_history":[]}', encoding="utf-8")
    payload = tmp_path / "member.txt"
    payload.write_bytes(b"archive password history")
    archives = {}
    for key in ("first", "second", "third"):
        archive = tmp_path / f"{key}.opaque"
        subprocess.run([str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on",
                        f"-p{key}", str(archive), str(payload)], check=True, capture_output=True)
        archives[key] = archive

    report = package.json("scan", "-p", "first", archives["first"])
    assert report["items"][0]["password_used"] == "first"
    assert package.json("password", "show")["items"][0]["recent_passwords"] == []

    for key, archive in archives.items():
        report = package.json("extract", "-p", key, "-c", "k", "-o", tmp_path / "out", archive)
        assert report["summary"]["success_count"] == 1

    assert package.run("--persistent-shutdown").returncode == 0
    document = json.loads(passwords.read_text(encoding="utf-8"))
    assert document["clipboard_history"] == ["second", "clipboard-only"]
    assert document["recent_success_history"] == ["second", "third"]
    sources = package.json("password", "show")["items"][0]
    assert sources["recent_passwords"] == ["second", "third"]
    assert sources["combined_passwords"] == ["second", "clipboard-only", "third"]

    package.configure(passwords={"recent_success_enabled": False})
    destination = tmp_path / "restart-out"
    report = package.json("extract", "-c", "k", "-o", destination, archives["third"])
    assert report["summary"]["success_count"] == 1
    assert next(destination.rglob(payload.name)).read_bytes() == payload.read_bytes()
    report = package.json("extract", "-p", "first", "-c", "k", "-o", destination, archives["first"])
    assert report["summary"]["success_count"] == 1
    assert json.loads(passwords.read_text(encoding="utf-8")) == document


def test_successful_encrypted_archive_can_remember_an_empty_password(package, tmp_path):
    # A stored ZipCrypto member encrypted with the empty key, including a
    # correct encrypted header and payload CRC.
    archive = tmp_path / "empty-password.zip"
    archive.write_bytes(bytes.fromhex(
        "504b0304140001000000000000001d32ba93380000002c0000000b0000007061796c6f61642e747874"
        "ab1b61579be247098bee80e6f2aa1d5d2c9f1edc1e4535d09cbc0ea4d9abe949197788f30f5f5927"
        "24bb9431f746a7eb725a91766d9c6887504b01021400140001000000000000001d32ba9338000000"
        "2c0000000b00000000000000000000000000000000007061796c6f61642e747874504b0506000000"
        "000100010039000000610000000000"
    ))
    output = tmp_path / "out"
    result = package.json("extract", "-p", "", "-c", "k", "-o", output, archive)
    assert result["summary"]["success_count"] == 1
    member, = output.rglob("payload.txt")
    assert member.read_bytes() == b"ZIP member encrypted with an empty password\n"
    assert result["items"][0]["recent_passwords"] == [""]


def test_launcher_restarts_while_previous_runtime_drains(package):
    package.configure(performance={"persistent_server_idle_seconds": 60})
    assert package.json("config", "show")["items"]
    state, = package.data.glob("runtime-*.state")
    owner = psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3]))
    assert package.run("daemon", "stop").returncode == 0

    # Model the retiring runtime's ownership range after its listener closes.
    # The replacement must acquire this range before publishing a new endpoint.
    with open(str(state) + ".lock", "r+b") as lock:
        lock.seek(1)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        replacement = subprocess.Popen(
            [str(package.launcher), "config", "show", "-j"], cwd=package.data,
            env=package.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            try:
                with pytest.raises(subprocess.TimeoutExpired):
                    replacement.wait(timeout=0.3)
                assert not state.exists(), "replacement published before the previous owner drained"
            finally:
                lock.seek(1)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            output, error = replacement.communicate(timeout=15)
        finally:
            if replacement.poll() is None:
                replacement.kill()
                replacement.communicate(timeout=10)
    assert replacement.returncode == 0, error
    assert json.loads(output)["items"]
    assert int(state.read_text(encoding="utf-8").splitlines()[3]) != owner.pid


def test_extract_reports_filesystem_errors_without_archive_failures(package, tmp_path):
    missing = tmp_path / "missing.zip"
    report = package.json("extract", "-d", tmp_path, missing, code=1)
    assert report["summary"]["failed_count"] == 0
    assert report["summary"]["input_error_count"] == 0
    assert report["summary"]["scan_error_count"] == 1

    result = package.run("extract", "-d", tmp_path, missing)
    assert result.returncode == 1
    assert all(label in result.stderr for label in ("[Scan error]", "[Scan incomplete]"))


def test_text_extract_keeps_nested_archive_under_its_carrier_segment(package, tmp_path):
    def zipped(name, data):
        with io.BytesIO() as buffer:
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(name, data)
            return buffer.getvalue()

    carrier = tmp_path / "carrier.opaque"
    carrier.write_bytes(
        b"prefix" + zipped("one.txt", b"one") + b"between" +
        zipped("nested.zip", zipped("two.txt", b"two")) + b"trailer"
    )
    output = tmp_path / "output"
    result = package.run("extract", "-d", "-r", "*", "-c", "k", "-o", output, carrier)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert "\x1b" not in result.stdout
    assert result.stdout.index("├─ Segment 1 (zip)") < result.stdout.index("└─ Segment 2 (zip)")
    assert result.stdout.index("└─ Segment 2 (zip)") < result.stdout.index("   └─ nested.zip")
    assert result.stdout.count("[Complete] [####################] 100%") == 3


def test_watch_relog_alias_rebuilds_log(package):
    rebuilt = package.json("w", "rlg")
    assert rebuilt["inputs"] == {"action": "relog"}
    assert rebuilt["summary"]["rebuilt"] is True


@pytest.mark.requires_watch_broker
def test_watch_persists_completion_across_restart(package, tmp_path):
    if "SUNPACK_WATCH_BROKER_PIPE_NAME" not in package.env:
        pytest.skip("The isolated Watch Broker service is required")
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "watch-output"
    source = watched / "package.wrapped"
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("received.txt", b"watch payload")
    package.json("watch", "add", watched, "-o", output)
    assert package.json("watch", "list")["summary"]["count"] == 1
    assert package.json("watch", "status")["summary"]["running"] is False
    with package.watch_session():
        package.await_watch_event("done", path=source.name)
    assert next(output.rglob("received.txt")).read_bytes() == b"watch payload"
    assert source.is_file()
    assert package.run("--persistent-shutdown").returncode == 0
    with package.watch_session():
        package.await_watch_admission()
    assert len(list(output.rglob("received.txt"))) == 1


def _await_watch(predicate, description):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.025)
    pytest.fail(description)


@pytest.mark.requires_watch_broker
def test_continuous_watch_retries_retained_nested_input_after_password_edit(package, tmp_path):
    if "SUNPACK_WATCH_BROKER_PIPE_NAME" not in package.env:
        pytest.skip("The isolated Watch Broker service is required")

    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    marker = tmp_path / "recovered.txt"
    marker.write_bytes(b"blocked nested payload")
    inner = tmp_path / "inner.7z"
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", "-pnested-key",
         str(inner), marker.name],
        cwd=tmp_path, check=True, capture_output=True,
    )
    incoming = tmp_path / "outer.dat"
    with zipfile.ZipFile(incoming, "w") as archive:
        archive.write(inner, inner.name)
    settings_path = package.data / "sunpack_config.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    settings["post_extract"]["archive_cleanup_mode"] = "d"
    settings["recursive_extract"] = "*"
    settings_path.write_text(json.dumps(settings), encoding="utf-8")
    package.json("watch", "add", watched, "-o", output, "-d")
    started = package.json("daemon", "start", "-nt")["summary"]
    assert started["started"] and started["running"]
    # Main reports false when reload has no semantic configuration change.
    assert package.json("watch", "reload")["summary"]["reloaded"] is False
    same_root = package.json("watch", "add", watched, "-d")["summary"]
    assert same_root["apply"]["applied"] is False
    assert same_root["apply"]["generation"] == started["generation"]

    source = watched / incoming.name
    incoming.replace(source)
    _await_watch(
        lambda: not source.exists() and any(path.is_file() for path in output.rglob(inner.name)),
        "Watch did not retain the blocked nested input before removing its parent",
    )
    retained, = (path for path in output.rglob(inner.name) if path.is_file())
    assert not (watched / inner.name).exists()
    assert not list(output.rglob(marker.name))

    passwords = package.data / "builtin_passwords.json"
    updated = passwords.with_suffix(".tmp")
    updated.write_text(json.dumps({"passwords": [{"enabled": True, "value": "nested-key"}], "recent_success_history": []}), encoding="utf-8")
    updated.replace(passwords)
    _await_watch(
        lambda: not retained.exists() and any(output.rglob(marker.name)),
        "Editing the password table did not resume the retained nested archive",
    )
    status = package.json("watch", "status")["summary"]
    assert status["running"] and status["generation"] == started["generation"]
    assert package.json("daemon", "stop")["summary"]["running"] is False
    extracted = list(output.rglob(marker.name))
    assert len(extracted) == 1
    assert extracted[0].read_bytes() == marker.read_bytes()


@pytest.mark.requires_watch_broker
def test_idle_watch_releases_reader_handles_after_foreground_scan(package, tmp_path):
    settings_path = package.data / "sunpack_config.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    settings["watch"]["runtime_cache_cleanup_idle_seconds"] = 0.25
    settings_path.write_text(json.dumps(settings), encoding="utf-8")
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    for number in range(128):
        with zipfile.ZipFile(inputs / f"archive-{number}.zip", "w") as archive:
            archive.writestr("payload.txt", str(number))

    package.json("daemon", "start", "-nt")
    runtime = package.launcher.parent.parent / "sunpack-runtime.exe"
    owner = next(
        process for process in psutil.process_iter(["exe"])
        if process.info["exe"] and Path(process.info["exe"]) == runtime
    )
    idle_handles = owner.num_handles()
    assert package.json("scan", inputs)["summary"]["archive_count"] == 128
    # Allow worker transport and its threads to remain warm. Idle Watch must
    # release the archive readers even when all archive work came from CLI.
    _await_watch(
        lambda: owner.num_handles() <= idle_handles + 48,
        "Watch retained reader handles after foreground archive work became idle",
    )


def test_gui_password_edits_are_visible_to_running_runtime(package):
    binary = os.environ.get("SUNPACK_GUI_TEST_BINARY")
    if not binary:
        pytest.skip("Build the GUI test binary")
    assert Path(binary).is_file()
    path = package.data / "builtin_passwords.json"
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == []
    result = subprocess.run(
        [binary, "--password-add", str(path), " GUI # 中文 "],
        capture_output=True, check=True, timeout=30,
    )
    assert result.returncode == 0
    assert package.json("password", "show")["items"][0]["builtin_passwords"] == [" GUI # 中文 "]


def test_main_cli_contracts_preserve_parent_flags_and_reject_abbreviations(package, tmp_path):
    for args in [("watch", "-j", "status"), ("config", "-j", "show")]:
        result = package.run(*args)
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout)["command"] == args[0]
    for args in [("extract", "missing.zip", "--cle", "d"),
                 ("scan", "missing.zip", "--recurs")]:
        result = package.run(*args)
        assert result.returncode == 2
        assert "unrecognized" in result.stderr
    abbreviated_help = package.run("--hel")
    assert abbreviated_help.returncode == 2
    assert "unrecognized arguments: --hel" in abbreviated_help.stderr
    empty = package.json("password", "show", "-P=", "-p", "explicit")
    assert empty["items"][0]["user_passwords"] == ["explicit"]


def test_incomplete_cli_commands_show_the_same_help_as_explicit_help(package):
    for scope, arguments in [
        ((), [(), ("--",)]),
        (("extract",), [("e", "-R"), ("e", "input.zip", "-vP"), ("e", "input.zip", "-o")]),
        (("scan",), [("s", "-j")]),
        (("watch",), [("w", "-j")]),
        (("watch", "add"), [("w", "add", "-o", "dest")]),
        (("watch", "remove"), [("w", "rm", "-j")]),
        (("daemon",), [("d", "-j")]),
        (("daemon", "startup"), [("d", "startup", "-j")]),
        (("config",), [("cfg", "--")]),
        (("password",), [("pw", "-j")]),
        (("password", "add"), [("pw", "add"), ("pw", "add", "test-password", "-p")]),
        (("password", "show"), [("pw", "s", "-j", "-p")]),
    ]:
        expected = package.run(*scope, "-h")
        assert expected.returncode == 0 and expected.stdout and not expected.stderr
        for args in arguments:
            actual = package.run(*args)
            assert (actual.returncode, actual.stdout, actual.stderr) == (0, expected.stdout, ""), args


def test_watch_drive_relative_receipts_preserve_client_path_spelling(package, tmp_path):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    # main's _request_paths uses ntpath.join, not abspath: echo the client's
    # same-drive base while retaining the lexical .\ component.
    for operand in ("inbox", r".\inbox", tmp_path.drive + r".\inbox", tmp_path.drive.lower() + r".\inbox"):
        requested = os.path.join(str(tmp_path), operand)
        for action, key in (("add", "added"), ("remove", "removed")):
            report = package.json("watch", action, operand, cwd=tmp_path)
            assert report["inputs"]["paths"] == [requested]
            assert [os.path.normcase(path) for path in report["summary"][key]] == [os.path.normcase(inbox)]

    runtime = package.launcher.parent.parent / "sunpack-runtime.exe"
    direct = subprocess.run(
        [str(runtime), "watch", "add", "-o", "-h", "inbox", "-j"], cwd=tmp_path,
        env=package.env, text=True, encoding="utf-8", capture_output=True, timeout=60,
    )
    assert direct.returncode == 0, direct.stderr
    assert json.loads(direct.stdout)["inputs"]["output_dir"] == "-h"
    assert package.json("watch", "list")["summary"]["count"] == 1
