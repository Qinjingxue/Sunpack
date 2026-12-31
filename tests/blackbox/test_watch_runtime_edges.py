import json
import subprocess
import zipfile
from contextlib import ExitStack
from pathlib import Path

import pytest
import psutil

from tests.helpers.marker_utils import open_shared_file, rename_over_shared_file
from tests.helpers.package import wait_for, wait_for_output
from tests.helpers.real_archives import write_zip_member


pytestmark = pytest.mark.requires_watch_broker


def test_watch_rename_rechecks_filtered_downloads(package, tmp_path):
    watched = tmp_path / "input"
    output = tmp_path / "output"
    watched.mkdir()
    package.configure(filesystem={"scan_filters_enabled": True, "scan_filters": [
        {"name": "blacklist", "enabled": True, "extensions": [{"value": "stage", "regex": False}],
         "files": [{"value": "ready-hidden*", "regex": False}]},
        {"name": "whitelist", "enabled": True, "full_names": [{"value": "^ready", "regex": True}]},
    ]})
    moves = {
        "ready.zip.stage": "ready.zip",
        "ready-hidden.zip": "ready-name.zip",
        "waiting.zip": "ready-list.zip",
        "Ready-case.zip": "ready-case.zip",
    }
    for old, new in moves.items():
        write_zip_member(watched / old, new + ".txt", b"released")
    package.json("watch", "add", watched, "-o", output)
    # Drain even ignored requests. Renaming a still-pending input would
    # exercise a different path that never transfers settled observations.
    with package.watch_session():
        package.await_watch_admission()
    assert not list(output.rglob("*.txt"))
    with package.watch_session():
        for old, new in moves.items():
            (watched / old).rename(watched / new)
            package.await_watch_event("done", path=new, raw=True)
        # A new spelling that still passes the same filters keeps its result.
        (watched / "ready.zip").rename(watched / "ready-renamed.zip")
        write_zip_member(tmp_path / "barrier.zip", "barrier.txt", b"ready")
        (tmp_path / "barrier.zip").rename(watched / "ready-barrier.zip")
        package.await_watch_event("done", path="ready-barrier.zip", raw=True)
        package.await_watch_admission()
    assert sorted(p.name for p in output.rglob("*.txt")) == sorted(
        ["barrier.txt", *(new + ".txt" for new in moves.values())]
    )


def test_rootless_watch_restores_foreground_process_priority(package, tmp_path):
    package.configure(runtime={"process_mode": "normal"})
    package.json("daemon", "start", "-nt")
    source = tmp_path / "archive.zip"
    write_zip_member(source, "payload.txt", b"payload")
    assert package.json("scan", source)["summary"]["archive_count"] == 1

    assert package.runtime_owner().nice() == psutil.NORMAL_PRIORITY_CLASS


@pytest.mark.parametrize("naming", ["inner", "outer"])
def test_watch_recovers_blocked_flatten_after_all_readers_close(package, tmp_path, naming):
    watched = tmp_path / "input"
    watched.mkdir()
    archive = watched / "carrier.zip"
    output = tmp_path / "out"
    delivery = output / ("inner" if naming == "inner" else "carrier")
    first = output / "carrier/wrapper/inner/file000.proof"
    expected = {f"file{i:03}.proof": str(i).encode() for i in range(800)}
    # Raw tails published before the blocked move must survive the parent
    # rename. A same-byte replacement while stopped must lose that permission.
    heads = []
    for name in ("intact", "replaced"):
        payload = tmp_path / f"{name}.payload"
        payload.write_bytes(name.encode() * 600)
        subprocess.run([str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v3k",
                        str(tmp_path / f"{name}.7z"), str(payload)], check=True, capture_output=True)
        head, tail = sorted(tmp_path.glob(f"{name}.7z.*"))
        heads.append(head)
        expected[tail.name] = tail.read_bytes()
    with zipfile.ZipFile(archive, "w") as writer:
        for name, content in expected.items():
            writer.writestr(f"wrapper/inner/{name}", content)
    package.configure(
        recursive_extract=1,
        post_extract={"archive_cleanup_mode": "d", "flatten_single_directory": True, "flatten_directory_name": naming},
    )
    package.json("watch", "add", watched, "-o", output)

    def open_first():
        try:
            return first.open("rb")
        except (FileNotFoundError, PermissionError):
            return None

    # Keep the real reader across both request retirement and a cold restart.
    with ExitStack() as reader:
        with package.watch_session():
            handle = reader.enter_context(wait_for(open_first, "first worker output"))
            assert handle.read() == b"0"
            file_id = first.stat().st_ino
            event = package.await_watch_event("pipeline_cleanup_failed", raw=True)
            assert event["cleanup"]["mode"] == "flatten" and archive.exists()
        with package.watch_session():
            assert first.is_file() and archive.exists()

    replaced = first.parent / "replaced.7z.002"
    replaced.rename(tmp_path / "original-tail")
    replaced.write_bytes(expected[replaced.name])
    with package.watch_session():
        wait_for(lambda: not archive.exists(), "recovered layout and source retirement", timeout=20)
        assert list(output.iterdir()) == [delivery]
        assert (delivery / first.name).stat().st_ino == file_id
        assert {path.name: path.read_bytes() for path in delivery.iterdir()} == expected
        for head in heads:
            head.rename(watched / head.name)
        package.await_watch_event("suspended_missing_volume", path=heads[1].name)
        wait_for(lambda: any(output.rglob("intact.payload")), "recovered generated tail")
    assert [p.read_bytes() for p in output.rglob("intact.payload")] == [(tmp_path / "intact.payload").read_bytes()]
    assert not list(output.rglob("replaced.payload"))
    assert (delivery / replaced.name).read_bytes() == expected[replaced.name]


def test_watch_rearms_the_root_object_after_rename_and_recreation(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    package.json("watch", "add", watched, "-R", "-o", output)
    package.json("daemon", "start", "-nt")

    def wait_for_rebuild(previous):
        def rebuilt_count(display):
            count = sum(
                row["event"] == "catalog_rebuilt" and Path(row.get("root", "")) == watched
                for row in display["history"]
            )
            if count > previous:
                return count

        return package.watch_display(
            rebuilt_count, "catalog rebuild after root replacement", timeout=30, interval=0.05,
        )

    rebuilt = wait_for_rebuild(0)
    # The old directory remains alive, so an old handle can remain healthy
    # even though the configured path now denotes a different object.
    replacement = tmp_path / "replacement"
    nested = replacement / "nested"
    nested.mkdir(parents=True)
    write_zip_member(nested / "first.zip", "first.txt", b"replacement root")
    watched.rename(tmp_path / "old-root")
    replacement.rename(watched)
    nested = watched / "nested"
    # Runtime directory arrival must enumerate archives already present in
    # the new object, unlike startup's missing-catalog conservative baseline.
    wait_for_rebuild(rebuilt)
    wait_for_output(output, "first.txt", b"replacement root")

    # A later change below an already existing subdirectory cannot be rescued
    # by a nonrecursive parent sentinel. The root itself must be reattached.
    write_zip_member(nested / "later.zip", "later.txt", b"reattached subscription")
    wait_for_output(output, "later.txt", b"reattached subscription")
    assert package.json("daemon", "stop")["summary"]["running"] is False


def test_watch_output_home_expansion_in_add_and_roots_file(package, tmp_path):
    home = tmp_path / "profile"
    home.mkdir()
    package.env["USERPROFILE"] = str(home)
    added = tmp_path / "added"
    loaded = tmp_path / "loaded"
    added.mkdir()
    loaded.mkdir()
    write_zip_member(added / "first.zip", "first.txt", b"added output")
    write_zip_member(loaded / "second.zip", "second.txt", b"roots file output")
    package.json("watch", "add", added, "-o", "~/added-output")
    roots = package.data / "sunpack_watch_roots.txt"
    assert str(home / "added-output") in roots.read_text(encoding="utf-8")
    with roots.open("a", encoding="utf-8") as stream:
        stream.write(f"{loaded} | ~\\loaded-output | false | false | false | true\n")
    with package.watch_session():
        wait_for_output(home / "added-output", "first.txt", b"added output")
        wait_for_output(home / "loaded-output", "second.txt", b"roots file output")
    assert [p.read_bytes() for p in (home / "added-output").rglob("first.txt")] == [b"added output"]
    assert [p.read_bytes() for p in (home / "loaded-output").rglob("second.txt")] == [b"roots file output"]
    assert not (added / "~").exists()
    assert not (loaded / "~").exists()


def test_watch_uses_new_success_history_to_retry_another_root(package, tmp_path):
    learning = tmp_path / "learning"
    waiting = tmp_path / "waiting"
    learning.mkdir()
    waiting.mkdir()
    learn_output = tmp_path / "learn-out"
    wait_output = tmp_path / "wait-out"
    key = "watch-learned-key"
    suppressed_key = "watch-suppressed-key"
    passwords = package.data / "builtin_passwords.json"
    passwords.write_text(json.dumps({
        "recent_success_history": [],
        "passwords": [
            {"enabled": True, "value": value, "scopes": [str(learning)]}
            for value in (key, suppressed_key)
        ],
    }), encoding="utf-8")

    for name, destination, password in (
        ("learning", tmp_path, key), ("waiting", waiting, key),
        ("suppressed", tmp_path, suppressed_key),
    ):
        member = tmp_path / f"{name}.txt"
        member.write_bytes(name.encode())
        subprocess.run([str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on",
                        f"-p{password}", str(destination / f"{name}.opaque"), str(member)],
                       check=True, capture_output=True)

    package.json("watch", "add", learning, "-o", learn_output)
    package.json("watch", "add", waiting, "-o", wait_output)
    with package.watch_session():
        package.await_watch_event("failed_password", path="waiting.opaque")
        (tmp_path / "learning.opaque").replace(learning / "learning.opaque")
        wait_for_output(learn_output, "learning.txt", b"learning")
        wait_for_output(wait_output, "waiting.txt", b"waiting")
        package.configure(passwords={"recent_success_enabled": False})
        package.json("watch", "reload")
        (tmp_path / "suppressed.opaque").replace(learning / "suppressed.opaque")
        wait_for_output(learn_output, "suppressed.txt", b"suppressed")
    assert json.loads(passwords.read_text(encoding="utf-8"))["recent_success_history"] == [key]


def test_watch_reloads_password_after_startup_sharing_conflict(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    member = tmp_path / "payload.txt"
    content = b"retry after the password file unlocks"
    member.write_bytes(content)
    archive = watched / "waiting.zip"
    key = "unlocked-password-file"
    subprocess.run([str(package.tools / "7z.exe"), "a", "-tzip", "-mem=ZipCrypto",
                    f"-p{key}", str(archive), str(member)], check=True, capture_output=True)
    package.json("watch", "add", watched, "-o", output)
    with package.watch_session():
        package.await_watch_event("failed_password", path=archive.name)

    # USN must relocate the blocker before startup discards missing names.
    archive.rename(watched / "renamed.zip")
    passwords = package.data / "builtin_passwords.json"
    passwords.write_text(json.dumps({"passwords": [], "recent_success_history": [key]}), encoding="utf-8")
    locked = open_shared_file(passwords, "rb", share=0)
    with locked, package.watch_session():
        package.await_watch_event("watch_password_reload_failed")
        assert not list(output.rglob(member.name))
        locked.close()
        wait_for_output(output, member.name, content)


def _run_clipboard_script(package, script, **variables):
    """Start the STA owner and Watch on the same noninteractive window station."""
    import ctypes as ct
    import shutil
    from ctypes.wintypes import HANDLE
    from scripts.unelevated_windows import (
        CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION, STARTUPINFOW,
        NativeProcess, _environment_block,
    )

    user = ct.WinDLL("user32", use_last_error=True)
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    user.GetProcessWindowStation.restype = user.CreateWindowStationW.restype = HANDLE
    user.CreateDesktopW.restype = HANDLE

    def checked(value):
        if not value:
            raise ct.WinError(ct.get_last_error())
        return value

    with ExitStack() as cleanup:
        # A desktop alone still shares WinSta0's clipboard. NULL selects the
        # current logon's noninteractive station without requiring elevation.
        original = HANDLE(checked(user.GetProcessWindowStation()))
        station = HANDLE(checked(user.CreateWindowStationW(None, 0, 0xF037F, None)))
        cleanup.callback(user.CloseWindowStation, station)
        name = ct.create_unicode_buffer(256)
        checked(user.GetUserObjectInformationW(station, 2, name, ct.sizeof(name), None))
        assert name.value and name.value.lower() != "winsta0"
        checked(user.SetProcessWindowStation(station))
        try:
            desktop = HANDLE(checked(user.CreateDesktopW("Default", None, None, 0, 0xF01FF, None)))
            cleanup.callback(user.CloseDesktop, desktop)
        finally:
            checked(user.SetProcessWindowStation(original))

        startup = STARTUPINFOW(cb=ct.sizeof(STARTUPINFOW), lpDesktop=name.value + r"\Default")
        process = PROCESS_INFORMATION()
        command = ct.create_unicode_buffer(subprocess.list2cmdline([
            shutil.which("powershell.exe"), "-NoProfile", "-NonInteractive", "-STA", "-Command", script,
        ]))
        environment = _environment_block({**package.env, **variables})
        checked(kernel.CreateProcessW(
            None, command, None, None, False, CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            environment, str(package.data), ct.byref(startup), ct.byref(process),
        ))
        kernel.CloseHandle(HANDLE(process.hThread))
        child = NativeProcess(process.hProcess, process.dwProcessId)
        cleanup.callback(child.close)
        result = child.wait(60)
        if result is None:
            child.terminate()
            pytest.fail("Clipboard test process did not exit")
        error = package.data / "clipboard-error.txt"
        assert result == 0, error.read_text(encoding="utf-8-sig") if error.exists() else result


def test_watch_imports_clipboard_passwords_after_adding_a_root(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    payloads = {
        "startup.txt": ("startup-key", b"clipboard password on startup"),
        "secret.txt": ("clipboard-only-key", b"clipboard password after update"),
    }
    for name, (password, content) in payloads.items():
        payload = tmp_path / name
        payload.write_bytes(content)
        subprocess.run(
            [str(package.tools / "7z.exe"), "a", "-t7z", "-mhe=on", f"-p{password}",
             str((watched / name).with_suffix(".7z")), str(payload)],
            check=True, capture_output=True,
        )
    package.configure(watch={"clipboard_monitor_enabled": True, "clipboard_builtin_max_entries": 2})
    script = r"""
$ErrorActionPreference = 'Stop'
trap {
    ($_ | Out-String) + $_.ScriptStackTrace | Set-Content -LiteralPath 'clipboard-error.txt' -Encoding UTF8
    exit 1
}
Add-Type -AssemblyName System.Windows.Forms
Add-Type @'
using System;
using System.Runtime.InteropServices;

public static class ClipboardContention {
    [DllImport("user32.dll")]
    public static extern bool OpenClipboard(IntPtr window);

    [DllImport("user32.dll")]
    public static extern bool CloseClipboard();

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint processId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wparam,
        IntPtr lparam, uint flags, uint timeout, out UIntPtr result);

    public static void WaitForMessagePump(uint processId) {
        IntPtr window = IntPtr.Zero;
        while ((window = FindWindowEx(IntPtr.Zero, window, null, null)) != IntPtr.Zero) {
            uint owner;
            GetWindowThreadProcessId(window, out owner);
            if (owner != processId) continue;
            // WM_NULL synchronizes with the window's message pump without changing the clipboard.
            UIntPtr result;
            if (SendMessageTimeout(window, 0, UIntPtr.Zero, IntPtr.Zero, 0, 5000, out result) != IntPtr.Zero)
                return;
            throw new InvalidOperationException("Watch window did not process WM_NULL");
        }
        throw new InvalidOperationException("Watch window was not registered");
    }
}
'@
try {
    [System.Windows.Forms.Clipboard]::SetText("rootless-value")
    # A rootless Watch has no clipboard monitor until its first root is added.
    & $env:SUNPACK_CLIPBOARD_TEST_LAUNCHER daemon start -nt -j
    if ($LASTEXITCODE -ne 0) { throw "rootless Watch failed to start" }
    $passwords = Get-Content -Raw $env:SUNPACK_CLIPBOARD_TEST_PASSWORDS | ConvertFrom-Json
    if (@($passwords.clipboard_history).Count -gt 0 -and $null -ne $passwords.clipboard_history) {
        throw "rootless Watch imported clipboard passwords"
    }
    $runtimeState = Get-ChildItem -LiteralPath . -Filter 'runtime-*.state' -File
    $runtimePid = [uint32](Get-Content -LiteralPath $runtimeState.FullName)[3]
    [System.Windows.Forms.Clipboard]::SetText("startup-key")
    # Hold the clipboard across Watch's startup read. Closing a read-only handle
    # leaves the clipboard unchanged, so there is no second copy to trigger recovery.
    $lockWindow = New-Object System.Windows.Forms.Form
    try {
        if (-not [ClipboardContention]::OpenClipboard($lockWindow.Handle)) {
            throw "Could not acquire the test clipboard lock"
        }
        try {
            & $env:SUNPACK_CLIPBOARD_TEST_LAUNCHER watch add $env:SUNPACK_CLIPBOARD_TEST_ROOT -o $env:SUNPACK_CLIPBOARD_TEST_OUTPUT -j
            if ($LASTEXITCODE -ne 0) { throw "watch add failed" }
            [ClipboardContention]::WaitForMessagePump($runtimePid)
        } finally {
            if (-not [ClipboardContention]::CloseClipboard()) { throw "Could not release the test clipboard lock" }
        }
    } finally {
        $lockWindow.Dispose()
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    function Wait-ForExtraction([string]$name) {
        while (-not (Get-ChildItem $env:SUNPACK_CLIPBOARD_TEST_OUTPUT -Filter $name -File -Recurse -ErrorAction SilentlyContinue)) {
            [System.Windows.Forms.Application]::DoEvents()
            if ([DateTime]::UtcNow -ge $deadline) { throw "Watch did not extract $name using the clipboard" }
            Start-Sleep -Milliseconds 25
        }
    }
    Wait-ForExtraction startup.txt
    # Keep ownership on this STA. Flushing a persistent OLE copy after
    # notifying Watch competes with its immediate clipboard read.
    $text = ("discarded", "retained", "clipboard-only-key") -join [Environment]::NewLine
    [System.Windows.Forms.Clipboard]::SetDataObject($text, $false)
    Wait-ForExtraction secret.txt
} finally {
    & $env:SUNPACK_CLIPBOARD_TEST_LAUNCHER daemon stop -j
    $result = $LASTEXITCODE
}
exit $result
"""
    _run_clipboard_script(
        package, script, SUNPACK_CLIPBOARD_TEST_LAUNCHER=str(package.launcher),
        SUNPACK_CLIPBOARD_TEST_ROOT=str(watched), SUNPACK_CLIPBOARD_TEST_OUTPUT=str(output),
        SUNPACK_CLIPBOARD_TEST_PASSWORDS=str(package.data / "builtin_passwords.json"),
    )
    for name, (_, content) in payloads.items():
        assert [p.read_bytes() for p in output.rglob(name)] == [content]
    document = json.loads((package.data / "builtin_passwords.json").read_text(encoding="utf-8"))
    assert document["clipboard_history"] == ["retained", "clipboard-only-key"]


def test_watch_stop_leaves_busy_pending_file_for_restart(package, tmp_path):
    import ctypes
    from ctypes import wintypes

    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    busy = watched / "busy.zip"
    write_zip_member(busy, "busy.txt", b"recover after unlock")
    write_zip_member(watched / "ready.zip", "ready.txt", b"drain this round")
    package.json("watch", "add", watched, "-o", output)

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                                  wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.CloseHandle.restype = wintypes.BOOL
    # Share metadata reads so Watch can durably observe the candidate, while
    # our WRITE access conflicts with its exclusive readiness boundary.
    handle = kernel.CreateFileW(str(busy), 0x40000000, 7, None, 3, 0x80, None)
    assert handle != wintypes.HANDLE(-1).value, ctypes.get_last_error()
    try:
        with package.watch_session():
            wait_for_output(output, "ready.txt", b"drain this round")
        assert [path.read_bytes() for path in output.rglob("ready.txt")] == [b"drain this round"]
        assert not list(output.rglob("busy.txt"))
        assert not package.json("watch", "status")["summary"]["running"]
        # Close/reopen stores, not merely the scheduler: deferred work must be
        # in the journal, rather than surviving only in a resident pending map.
        assert package.run("--persistent-shutdown").returncode == 0
    finally:
        assert kernel.CloseHandle(handle), ctypes.get_last_error()
    with package.watch_session():
        wait_for_output(output, "busy.txt", b"recover after unlock")
    assert [path.read_bytes() for path in output.rglob("busy.txt")] == [b"recover after unlock"]
    assert [path.read_bytes() for path in output.rglob("ready.txt")] == [b"drain this round"]


def test_watch_observes_edits_to_config_symlink_target(package, tmp_path):
    config = package.data / "sunpack_config.json"
    real_config = tmp_path / "watch-settings.json"
    config.replace(real_config)
    try:
        config.symlink_to(real_config)
    except OSError as error:
        if error.winerror != 1314:
            raise
        pytest.skip("Creating file symlinks requires Windows Developer Mode or SeCreateSymbolicLinkPrivilege")

    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    package.json("watch", "add", watched, "-o", output)
    package.json("daemon", "start", "-nt")

    first = watched / "keep.zip"
    write_zip_member(first, "kept.txt", b"keep the first source")
    wait_for_output(output, "kept.txt", b"keep the first source")
    assert first.is_file()

    payload = json.loads(real_config.read_text(encoding="utf-8"))
    payload["post_extract"]["archive_cleanup_mode"] = "d"
    replacement = real_config.with_suffix(".tmp")
    replacement.write_text(json.dumps(payload), encoding="utf-8")
    replacement.replace(real_config)
    # Use the real reload signal so an explicit config command cannot mask a
    # missing subscription on the link's destination.
    package.watch_display(
        lambda display: any(row["event"] == "service_reloaded" for row in display["history"]),
        "reload after editing the config symlink target", timeout=30, interval=0.05,
    )
    second = watched / "delete.zip"
    write_zip_member(second, "deleted.txt", b"delete the second source")
    wait_for_output(output, "deleted.txt", b"delete the second source")
    package.json("daemon", "stop")
    assert not second.exists()


@pytest.mark.parametrize("origin", ["foreground", "watch"])
@pytest.mark.parametrize("layout", ["outside-alias", "inside-alias", "direct"])
def test_settled_outputs_ignore_old_writes_but_admit_changes_after_restart(
    package, tmp_path, origin, layout,
):
    """Output baselines survive restart; additions and edits remain ordinary inputs."""
    watched = tmp_path / "watched"
    real = watched / "physical"
    real.mkdir(parents=True)
    if layout == "direct":
        alias = real
    else:
        alias = (watched if layout == "inside-alias" else tmp_path) / "junction"
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/J", str(alias), str(real)],
            check=True, capture_output=True,
        )
    inner = tmp_path / "inner.zip"
    write_zip_member(inner, "generated.txt", b"must stay inside the nested archive")
    source = tmp_path / "outer.zip"
    write_zip_member(source, inner.name, inner.read_bytes())
    package.configure(recursive_extract=1, post_extract={"flatten_single_directory": False})
    package.json("watch", "add", watched, "-R", "-o", alias / "results")
    try:
        package.json("daemon", "start", "-nt")
        if origin == "foreground":
            package.json("extract", "-r", "1", "-o", alias / "results", source)
        else:
            source.replace(watched / source.name)
        wait_for_output(real, inner.name, inner.read_bytes())
        assert package.json("daemon", "stop")["summary"]["running"] is False
        assert not list(real.rglob("generated.txt"))
        package.json("daemon", "start", "-nt")
        package.await_watch_admission()
        assert not list(real.rglob("generated.txt"))
        history = package.watch_display()["history"]
        assert not [row for row in history if row["event"] in {"candidate_active", "pipeline_request_started"}
                    and Path(row.get("path", "")).name == inner.name], history
        nested, = real.rglob(inner.name)
        output = nested.parent
        incoming = tmp_path / "external.zip"
        write_zip_member(incoming, "external.txt", b"new input at the old output path")
        incoming.replace(output / incoming.name)
        wait_for_output(real, "external.txt", b"new input at the old output path")
        replacement = tmp_path / "replacement.zip"
        write_zip_member(replacement, "changed.txt", b"changed nested archive is now an input")
        rename_over_shared_file(replacement, nested)
        wait_for_output(real, "changed.txt", b"changed nested archive is now an input")
        assert package.json("daemon", "stop")["summary"]["running"] is False
        assert not list(real.rglob("generated.txt"))
    finally:
        package.run("daemon", "stop")
        if alias != real:
            alias.rmdir()


def test_watch_retries_unobserved_candidate_after_acl_only_recovery(package, tmp_path):
    # No data/rename event occurs after permission is restored. Validate real
    # metadata-visible but identity-unreadable candidate and an idle, empty queue
    # before the SECURITY-only repair. A raw SYNCHRONIZE deny is necessary:
    # FileSystemAccessRule strips SYNCHRONIZE from Deny rules, and denying
    # parent enumeration would fail is_file before reaching the observation.
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    source = watched / "restricted.zip"
    write_zip_member(source, "restored.txt", b"ACL-only arrival recovery")
    acl_script = tmp_path / "candidate-acl.ps1"
    acl_script.write_text(r"""
param([string]$Path, [string]$Saved, [switch]$Restore)
$ErrorActionPreference = 'Stop'
$access = [Security.AccessControl.AccessControlSections]::Access
$acl = [IO.File]::GetAccessControl($Path, $access)
if ($Restore) {
    $acl.SetSecurityDescriptorSddlForm([IO.File]::ReadAllText($Saved), $access)
} else {
    # Save a protected DACL so restoring it cannot merge inherited parent ACEs.
    $acl.SetAccessRuleProtection($true, $true)
    [IO.File]::SetAccessControl($Path, $acl)
    $acl = [IO.File]::GetAccessControl($Path, $access)
    if (-not $acl.AreAccessRulesProtected) { throw "Test DACL still inherits from its parent" }
    [IO.File]::WriteAllText($Saved, $acl.GetSecurityDescriptorSddlForm($access))
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $raw = New-Object Security.AccessControl.RawSecurityDescriptor($acl.GetSecurityDescriptorSddlForm($access))
    $ace = New-Object Security.AccessControl.CommonAce([Security.AccessControl.AceFlags]::None, [Security.AccessControl.AceQualifier]::AccessDenied, 0x100000, $sid, $false, $null)
    $raw.DiscretionaryAcl.InsertAce(0, $ace)
    $acl.SetSecurityDescriptorSddlForm($raw.GetSddlForm($access), $access)
}
# Persist only the modified DACL. Set-Acl can also try to write the SACL
# when the target DACL is protected, requiring SeSecurityPrivilege.
[IO.File]::SetAccessControl($Path, $acl)
if ($Restore) {
    $actual = [IO.File]::GetAccessControl($Path, $access).GetSecurityDescriptorSddlForm($access)
    if ($actual -ne [IO.File]::ReadAllText($Saved)) { throw "Original DACL was not restored" }
}
""", encoding="utf-8")
    saved = tmp_path / "original-acl.txt"

    def acl(path, restore=False):
        command = ["powershell.exe", "-NoProfile", "-File", str(acl_script),
                   "-Path", str(path), "-Saved", str(saved)]
        if restore:
            command.append("-Restore")
        result = subprocess.run(command, capture_output=True, text=True)
        assert result.returncode == 0, (result.stdout, result.stderr)

    package.json("watch", "add", watched, "-R", "-o", output)
    current = source
    try:
        acl(source)
        package.json("daemon", "start", "-nt")
        assert current.is_file() and current.stat().st_size > 0
        # Assert that this machine/token really reaches the required failure:
        # FILE_READ_ATTRIBUTES alone may remain available through parent list.
        import ctypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                                      ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        kernel.CreateFileW.restype = ctypes.c_void_p
        handle = kernel.CreateFileW(str(current), 0x80, 7, None, 3, 0, None)
        error = ctypes.get_last_error()
        if handle != ctypes.c_void_p(-1).value:
            kernel.CloseHandle(ctypes.c_void_p(handle))
            pytest.fail("ACL fixture did not deny FILE_READ_ATTRIBUTES")
        assert error == 5, error
        package.watch_display(
            lambda display: any(
                item.get("event") == "candidate_ignored" and item.get("reason") == "observation_error"
                and Path(item.get("path", "")) == current for item in display["history"]
            ),
            "identity denial during the initial Watch scan", timeout=30, interval=0.01,
        )
        assert package.json("watch", "status")["summary"]["pending"] == 0
        # The failed observation has drained from the queue. Completed readers
        # are now released with their owners, so retaining one until idle
        # maintenance is no longer a valid synchronization condition.
        assert not list(output.rglob("restored.txt"))
        acl(current, restore=True)
        wait_for_output(output, "restored.txt", b"ACL-only arrival recovery")
        assert len(list(output.rglob("restored.txt"))) == 1
    finally:
        if saved.exists():
            acl(current, restore=True)
        package.json("daemon", "stop")


def test_password_blocked_split_group_retires_departed_non_head_member(package, tmp_path):
    import random

    watched = tmp_path / "watched"
    watched.mkdir()
    payload = tmp_path / "payload.bin"
    payload.write_bytes(random.Random(105).randbytes(8192))
    subprocess.run(
        [str(package.tools / "7z.exe"), "a", "-t7z", "-mx=0", "-v1k", "-mhe=on",
         "-pdeparted-member-only", str(watched / "locked.7z"), str(payload)],
        check=True, capture_output=True,
    )
    parts = sorted(watched.glob("locked.7z.*"))
    assert len(parts) >= 3
    package.json("watch", "add", watched, "-o", tmp_path / "out")
    package.json("daemon", "start", "-nt")

    def wait_members(expected, status):
        def confirmed(display):
            blocked = [row for row in display["live"]
                       if row.get("event") in {"failed_password", "suspended_missing_volume"}
                       and Path(row.get("path", "")) == parts[0]]
            if len(blocked) == 1 and blocked[0]["event"] == status and {
                Path(member) for member in blocked[0].get("group", {}).get("members", [])
            } == expected:
                return blocked[0]["ts"]

        return package.watch_display(
            confirmed, f"{status} for members {expected!r}", timeout=30, interval=0.05,
        )

    try:
        attempt = wait_members(set(parts), "failed_password")
        # A rename updates the live blocker without a new attempt. Check both
        # the member aliases and the canonical path before removing a volume.
        for index in (-1, 0):
            original = parts[index]
            parts[index] = original.rename(original.with_suffix(".renamed"))
            assert wait_members(set(parts), "failed_password") == attempt
            parts[index] = parts[index].rename(original)
            assert wait_members(set(parts), "failed_password") == attempt
        # No write to the head or password change accompanies this departure.
        away = parts[-1].replace(tmp_path / parts[-1].name)
        wait_members(set(parts[:-1]), "suspended_missing_volume")
        away.replace(parts[-1])
        wait_members(set(parts), "failed_password")
    finally:
        package.json("daemon", "stop")
