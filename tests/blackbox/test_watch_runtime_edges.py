import json
import subprocess
import time
import zipfile
from contextlib import ExitStack
from pathlib import Path

import pytest
import psutil

from tests.helpers.marker_utils import open_shared_file, rename_over_shared_file
from tests.helpers.native_fixture import native_fixture
from tests.helpers.package import wait_for


pytestmark = pytest.mark.requires_watch_broker


def test_rootless_watch_restores_foreground_process_priority(package, tmp_path):
    package.configure(runtime={"process_mode": "normal"})
    package.json("daemon", "start", "-nt")
    source = tmp_path / "archive.zip"
    _zip(source, "payload.txt", b"payload")
    assert package.json("scan", source)["summary"]["archive_count"] == 1

    state = next(package.data.glob("runtime-*.state"))
    owner = psutil.Process(int(state.read_text(encoding="utf-8").splitlines()[3]))
    assert owner.nice() == psutil.NORMAL_PRIORITY_CLASS


def _zip(path, name, content):
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(name, content)


def _wait_for_output(output, name, expected):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        paths = list(output.rglob(name))
        try:
            if len(paths) == 1 and paths[0].read_bytes() == expected:
                return
        except OSError:
            pass  # The worker can still hold the output open while writing.
        time.sleep(0.05)
    pytest.fail(f"Watch did not produce {name} in {output}")


def test_watch_recovers_blocked_flatten_after_all_readers_close(package, tmp_path):
    watched = tmp_path / "input"
    watched.mkdir()
    archive = watched / "carrier.zip"
    output = tmp_path / "out"
    delivery = output / "carrier"
    first = delivery / "wrapper/inner/file000.proof"
    expected = {f"file{i:03}.proof": str(i).encode() for i in range(800)}
    with zipfile.ZipFile(archive, "w") as writer:
        for name, content in expected.items():
            writer.writestr(f"wrapper/inner/{name}", content)
    package.configure(
        recursive_extract=1,
        post_extract={"archive_cleanup_mode": "d", "flatten_single_directory": True, "flatten_directory_name": "outer"},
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
        assert package.run("--persistent-shutdown").returncode == 0
        with package.watch_session():
            assert first.is_file() and archive.exists()
        assert package.run("--persistent-shutdown").returncode == 0

    with package.watch_session():
        wait_for(lambda: not archive.exists(), "recovered layout and source retirement", timeout=20)
    assert (delivery / first.name).stat().st_ino == file_id
    assert {path.name: path.read_bytes() for path in delivery.iterdir()} == expected


def test_watch_rearms_the_root_object_after_rename_and_recreation(package, tmp_path):
    watched = tmp_path / "watched"
    watched.mkdir()
    output = tmp_path / "out"
    package.json("watch", "add", watched, "-R", "-o", output)
    package.json("daemon", "start", "-nt")
    events = package.data / ".sunpack_watch" / "events.json"

    def wait_for_rebuild(previous):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                history = native_fixture("display_events", path=str(events))["history"]
            except subprocess.CalledProcessError:
                pass  # The display store may still be publishing its manifest.
            else:
                count = sum(
                    row["event"] == "catalog_rebuilt" and Path(row.get("root", "")) == watched
                    for row in history
                )
                if count > previous:
                    return count
            time.sleep(0.05)
        pytest.fail("Watch did not rebuild the configured root after its directory changed")

    rebuilt = wait_for_rebuild(0)
    # The old directory remains alive, so an old handle can remain healthy
    # even though the configured path now denotes a different object.
    replacement = tmp_path / "replacement"
    nested = replacement / "nested"
    nested.mkdir(parents=True)
    _zip(nested / "first.zip", "first.txt", b"replacement root")
    watched.rename(tmp_path / "old-root")
    replacement.rename(watched)
    nested = watched / "nested"
    # Runtime directory arrival must enumerate archives already present in
    # the new object, unlike startup's missing-catalog conservative baseline.
    wait_for_rebuild(rebuilt)
    _wait_for_output(output, "first.txt", b"replacement root")

    # A later change below an already existing subdirectory cannot be rescued
    # by a nonrecursive parent sentinel. The root itself must be reattached.
    _zip(nested / "later.zip", "later.txt", b"reattached subscription")
    _wait_for_output(output, "later.txt", b"reattached subscription")
    assert package.json("daemon", "stop")["summary"]["running"] is False


def test_watch_output_home_expansion_in_add_and_roots_file(package, tmp_path):
    home = tmp_path / "profile"
    home.mkdir()
    package.env["USERPROFILE"] = str(home)
    added = tmp_path / "added"
    loaded = tmp_path / "loaded"
    added.mkdir()
    loaded.mkdir()
    _zip(added / "first.zip", "first.txt", b"added output")
    _zip(loaded / "second.zip", "second.txt", b"roots file output")
    package.json("watch", "add", added, "-o", "~/added-output")
    roots = package.data / "sunpack_watch_roots.txt"
    assert str(home / "added-output") in roots.read_text(encoding="utf-8")
    with roots.open("a", encoding="utf-8") as stream:
        stream.write(f"{loaded} | ~\\loaded-output | false | false | false | true\n")
    with package.watch_session():
        _wait_for_output(home / "added-output", "first.txt", b"added output")
        _wait_for_output(home / "loaded-output", "second.txt", b"roots file output")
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
        _wait_for_output(learn_output, "learning.txt", b"learning")
        _wait_for_output(wait_output, "waiting.txt", b"waiting")
        package.configure(passwords={"recent_success_enabled": False})
        package.json("watch", "reload")
        (tmp_path / "suppressed.opaque").replace(learning / "suppressed.opaque")
        _wait_for_output(learn_output, "suppressed.txt", b"suppressed")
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

    passwords = package.data / "builtin_passwords.json"
    passwords.write_text(json.dumps({"passwords": [], "recent_success_history": [key]}), encoding="utf-8")
    locked = open_shared_file(passwords, "rb", share=0)
    with locked, package.watch_session():
        package.await_watch_event("watch_password_reload_failed")
        assert not list(output.rglob(member.name))
        locked.close()
        _wait_for_output(output, member.name, content)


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
    # Keep the STA owner alive while Watch reads the real clipboard, then
    # restore all formats captured before the test changed it.
    script = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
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
$previous = [System.Windows.Forms.Clipboard]::GetDataObject()
$saved = New-Object System.Windows.Forms.DataObject
if ($null -ne $previous) {
    foreach ($format in $previous.GetFormats($false)) {
        $saved.SetData($format, $false, $previous.GetData($format, $false))
    }
}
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
        $lockDeadline = [DateTime]::UtcNow.AddSeconds(5)
        while (-not [ClipboardContention]::OpenClipboard($lockWindow.Handle)) {
            if ([DateTime]::UtcNow -ge $lockDeadline) { throw "Could not acquire the test clipboard lock" }
            Start-Sleep -Milliseconds 10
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
            if ([DateTime]::UtcNow -ge $deadline) { throw "Watch did not extract $name using the clipboard" }
            Start-Sleep -Milliseconds 25
        }
    }
    Wait-ForExtraction startup.txt
    [System.Windows.Forms.Clipboard]::SetText(("discarded", "retained", "clipboard-only-key") -join [Environment]::NewLine)
    Wait-ForExtraction secret.txt
} finally {
    & $env:SUNPACK_CLIPBOARD_TEST_LAUNCHER daemon stop -j
    $result = $LASTEXITCODE
    if ($saved.GetFormats($false).Count -gt 0) {
        [System.Windows.Forms.Clipboard]::SetDataObject($saved, $true)
    } else {
        [System.Windows.Forms.Clipboard]::Clear()
    }
}
exit $result
"""
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-STA", "-Command", script],
        cwd=package.data,
        env={**package.env, "SUNPACK_CLIPBOARD_TEST_LAUNCHER": str(package.launcher),
             "SUNPACK_CLIPBOARD_TEST_ROOT": str(watched),
             "SUNPACK_CLIPBOARD_TEST_OUTPUT": str(output),
             "SUNPACK_CLIPBOARD_TEST_PASSWORDS": str(package.data / "builtin_passwords.json")},
        text=True, encoding="utf-8", errors="backslashreplace", capture_output=True, timeout=60,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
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
    _zip(busy, "busy.txt", b"recover after unlock")
    _zip(watched / "ready.zip", "ready.txt", b"drain this round")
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
            _wait_for_output(output, "ready.txt", b"drain this round")
        assert [path.read_bytes() for path in output.rglob("ready.txt")] == [b"drain this round"]
        assert not list(output.rglob("busy.txt"))
        assert not package.json("watch", "status")["summary"]["running"]
        # Close/reopen stores, not merely the scheduler: deferred work must be
        # in the journal, rather than surviving only in a resident pending map.
        assert package.run("--persistent-shutdown").returncode == 0
    finally:
        assert kernel.CloseHandle(handle), ctypes.get_last_error()
    with package.watch_session():
        _wait_for_output(output, "busy.txt", b"recover after unlock")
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
    _zip(first, "kept.txt", b"keep the first source")
    _wait_for_output(output, "kept.txt", b"keep the first source")
    assert first.is_file()

    payload = json.loads(real_config.read_text(encoding="utf-8"))
    payload["post_extract"]["archive_cleanup_mode"] = "d"
    replacement = real_config.with_suffix(".tmp")
    replacement.write_text(json.dumps(payload), encoding="utf-8")
    replacement.replace(real_config)
    # Use the real reload signal so an explicit config command cannot mask a
    # missing subscription on the link's destination.
    events = package.data / ".sunpack_watch" / "events.json"
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            history = native_fixture("display_events", path=str(events))["history"]
        except subprocess.CalledProcessError:
            pass  # The display store may still be publishing its manifest.
        else:
            if any(row["event"] == "service_reloaded" for row in history):
                break
        time.sleep(0.05)
    else:
        pytest.fail("Watch did not reload after editing the config symlink target")
    second = watched / "delete.zip"
    _zip(second, "deleted.txt", b"delete the second source")
    _wait_for_output(output, "deleted.txt", b"delete the second source")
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
    _zip(inner, "generated.txt", b"must stay inside the nested archive")
    source = tmp_path / "outer.zip"
    _zip(source, inner.name, inner.read_bytes())
    package.configure(recursive_extract=1, post_extract={"flatten_single_directory": False})
    package.json("watch", "add", watched, "-R", "-o", alias / "results")
    try:
        package.json("daemon", "start", "-nt")
        if origin == "foreground":
            package.json("extract", "-r", "1", "-o", alias / "results", source)
        else:
            source.replace(watched / source.name)
        _wait_for_output(real, inner.name, inner.read_bytes())
        assert package.json("daemon", "stop")["summary"]["running"] is False
        assert not list(real.rglob("generated.txt"))
        assert package.run("--persistent-shutdown").returncode == 0
        package.json("daemon", "start", "-nt")
        package.await_watch_admission()
        assert not list(real.rglob("generated.txt"))
        history = package.watch_display()["history"]
        assert not [row for row in history if row["event"] in {"candidate_active", "pipeline_request_started"}
                    and Path(row.get("path", "")).name == inner.name], history
        nested, = real.rglob(inner.name)
        output = nested.parent
        incoming = tmp_path / "external.zip"
        _zip(incoming, "external.txt", b"new input at the old output path")
        incoming.replace(output / incoming.name)
        _wait_for_output(real, "external.txt", b"new input at the old output path")
        replacement = tmp_path / "replacement.zip"
        _zip(replacement, "changed.txt", b"changed nested archive is now an input")
        rename_over_shared_file(replacement, nested)
        _wait_for_output(real, "changed.txt", b"changed nested archive is now an input")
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
    _zip(source, "restored.txt", b"ACL-only arrival recovery")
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
    events = package.data / ".sunpack_watch" / "events.json"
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
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                history = native_fixture("display_events", path=str(events))["history"]
                if any(item.get("event") == "candidate_ignored"
                       and item.get("reason") == "observation_error"
                       and Path(item.get("path", "")) == current for item in history):
                    break
            except (OSError, subprocess.CalledProcessError):
                pass
            time.sleep(0.01)
        else:
            pytest.fail("Watch did not observe the identity denial during its initial scan")
        assert package.json("watch", "status")["summary"]["pending"] == 0
        # The failed observation has drained from the queue. Completed readers
        # are now released with their owners, so retaining one until idle
        # maintenance is no longer a valid synchronization condition.
        assert not list(output.rglob("restored.txt"))
        acl(current, restore=True)
        _wait_for_output(output, "restored.txt", b"ACL-only arrival recovery")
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
    events = package.data / ".sunpack_watch" / "events.json"

    def wait_members(expected, status):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                rows = native_fixture("display_events", path=str(events))["live"]
            except subprocess.CalledProcessError:
                pass
            else:
                blocked = [row for row in rows if row.get("event") in {"failed_password", "suspended_missing_volume"}
                           and Path(row.get("path", "")) == parts[0]]
                if len(blocked) == 1 and blocked[0]["event"] == status and {
                    Path(member) for member in blocked[0].get("group", {}).get("members", [])
                } == expected:
                    return blocked[0]["ts"]
            time.sleep(0.05)
        pytest.fail(f"Expected {status} for the current member set, got {rows!r}")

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
