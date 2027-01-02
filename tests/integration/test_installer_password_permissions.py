from __future__ import annotations

import json
import re
import subprocess
import uuid
import winreg

from tests.helpers.installer import inno_compiler


def test_installer_applies_upgrade_policy_before_replacing_application(tmp_path, repo_root):
    # Runtime/ACL tests cannot catch version gating, selective cleanup or install
    # order. Without this harness those failures go undetected; one small build
    # covers that independent boundary, including use of advanced settings before old app deletion.
    compiler = inno_compiler()
    source = (repo_root / "installer/SunPack.iss").read_text(encoding="utf-8-sig")
    registry_key = "Software\\SunPackInstallerTests\\" + uuid.uuid4().hex
    uninstall_key = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{9E8C73E5-C540-4E68-93E0-1FBAAFB89713}_is1"
    routines = []
    for name in (
        "NormalizePathEntry", "PopPathEntry", "PathContains",
        "RegGetValueW", "WritePath", "AddUserPath", "RemovePathEntries", "RemoveSunPackPaths",
        "PowerShellSingleQuotedString", "InstalledVersion",
        "RemoveDataDirectory", "ExistingApplicationDirectory",
        "ExistingLauncherPath", "IsDaemonRunning", "RestoreDaemonAfterUpgrade",
        "HasExplicitTaskSelection", "HasContextMenu", "ApplyShellTaskDefaults", "ShouldSkipPage", "ApplySelectedContextMenuState",
        "UpgradeConfigurationFields", "PrepareToInstall",
    ):
        match = re.search(rf"^(?:function|procedure) {name}\b.*?(?:^end;|external '[^']+';)", source, re.M | re.S)
        assert match is not None, name
        routines.append(match.group().replace("HKLM64", "HKCU").replace("HKLM", "HKCU").replace("HKU", "HKCU")
                        .replace(uninstall_key, registry_key)
                        .replace(r"{commonappdata}\SunPack", r"{param:Data}")
                        .replace("sunpack.exe", "sunpack.cmd"))
    default_files = [line.replace("{#SourceDir}", str(repo_root))
                     .replace(r"{commonappdata}\SunPack", r"{param:Data}")
                     for line in source.splitlines() if line.startswith('Source: "{#SourceDir}\\')
                     and 'DestDir: "{commonappdata}' in line
                     and ('\\sunpack_config.json";' in line or '\\builtin_passwords.json";' in line)]
    assert len(default_files) == 2
    temporary_files = [line.replace("{#SourceDir}", str(repo_root))
                       for line in source.splitlines() if line.startswith('Source: "{#SourceDir}\\')
                       and 'DestDir: "{tmp}' in line
                       and ("upgrade_config.ps1" in line or "sunpack_config.json" in line)]
    assert len(temporary_files) == 2
    harness = tmp_path / "reset.iss"
    harness.write_text(f"""
[Setup]
AppName=SunPack reset regression
AppVersion=1.4.0
DefaultDirName={{tmp}}\\SunPackResetRegression
PrivilegesRequired=lowest
Uninstallable=no
UsePreviousAppDir=no
DisableDirPage=yes
DisableProgramGroupPage=yes
CloseApplications=no
OutputDir={tmp_path}
OutputBaseFilename=reset
[Tasks]
Name: "addtopath"; Description: "User PATH"
Name: "contextmenu"; Description: "Context menu"
Name: "autostart"; Description: "Startup"; Flags: unchecked
[Files]
{chr(10).join(default_files + temporary_files)}
Source: "{repo_root / 'sunpack_advanced_config.json'}"; DestDir: "{{app}}"; Flags: ignoreversion
[CustomMessages]
PrepareRuntimeRunning=Runtime still running
PrepareBrokerRemoveFailed=Broker still running
PrepareOldFilesRemoveFailed=Cannot remove old files
PrepareDataUpgradeFailed=Cannot upgrade configuration
TaskUpdatePathFailed=Cannot update PATH
TaskContextMenuFailed=Cannot register the menu
TaskContextMenuRemoveFailed=Cannot remove the menu
[Code]
const
  SunPackRegistryKey = '{registry_key}\\integration';
  EnvironmentRegistryKey = '{registry_key}\\machine';
  DesktopUser = '{registry_key}';
  StartupRegistryKey = 'Run';
  StartupValueName = 'SunPackWatchService';
  PathMarkerName = 'PathAddedByInstaller';
var
  StopStage: Integer;
  ShellTaskDefaultsApplied, RestoreContextMenu: Boolean;
  DaemonStateCaptured: Boolean;
  RestartDaemon: Boolean;
  InitializeLanguageOnInstall, UpgradePrepared: Boolean;
function ResolveDesktopUser: Boolean;
begin
  Result := True;
end;
function RunInstallerIntegration(const Action: string; var ResultCode: Integer): Boolean;
begin
  ResultCode := 0;
  if Pos('ContextMenu', Action) > 0 then
    Result := SaveStringToFile(ExpandConstant('{{param:Fixture}}\\menu-action'), Action, True)
  else Result := SaveStringToFile(ExpandConstant('{{param:Fixture}}\\watch-action'), Action, True);
end;
function StopExistingProcessesAndWait: Boolean;
begin
  StopStage := 1;
  Result := ExpandConstant('{{param:StopFailure|0}}') <> '1';
end;
function StopAndDeleteBrokerService: Boolean;
begin
  if StopStage <> 1 then RaiseException('Broker stopped before runtime');
  StopStage := 2;
  Result := True;
end;
{chr(10).join(routines)}
procedure CurPageChanged(PageID: Integer);
begin
  if PageID <> wpSelectTasks then Exit;
  {{ The first visible state matters. A later refresh must not undo a manual choice. }}
  if WizardIsTaskSelected('addtopath') <> (ExpandConstant('{{param:ExpectPath|1}}') = '1') then
    RaiseException('Unexpected PATH default on entry');
  if ExpandConstant('{{param:UncheckPath|0}}') = '1' then WizardSelectTasks('!addtopath');
  if ExpandConstant('{{param:SelectMenu|0}}') = '1' then WizardSelectTasks('contextmenu');
end;
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if StopStage <> 2 then RaiseException('Installed before runtime/broker stop');
    ApplySelectedContextMenuState;
    RestoreDaemonAfterUpgrade;
    if WizardIsTaskSelected('addtopath') then
      if not AddUserPath then RaiseException('Cannot add PATH');
    if InitializeLanguageOnInstall then
      SaveStringToFile(ExpandConstant('{{param:Fixture}}\\completed'), 'initialize language', False)
    else
      SaveStringToFile(ExpandConstant('{{param:Fixture}}\\completed'), 'ok', False);
  end;
end;
""", encoding="utf-8-sig")
    result = subprocess.run([compiler, "/Qp", str(harness)], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr

    fresh = tmp_path / "fresh install"
    fresh.mkdir()
    log = fresh / "setup.log"
    result = subprocess.run([
        str(harness.with_suffix(".exe")), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/SP-", "/NORESTART",
        f"/DIR={fresh / 'app'}", f"/Fixture={fresh}", f"/Data={fresh / 'data'}", f"/LOG={log}",
    ], capture_output=True, text=True)
    assert result.returncode == 0, log.read_text(encoding="utf-8-sig", errors="replace")
    assert (fresh / "completed").read_text() == "initialize language"
    assert (fresh / "menu-action").read_text() == "InstallContextMenu"

    cases = [("v1.2.5", False, False), ("v1.2.6", True, False),
             ("v1.3.5-2-gabcdef0", True, False), ("1.4.0", True, False),
             ("1.10.0", True, False), (None, False, True), ("f0df1e68", False, True),
             ("1.3.5", True, True), ("v1.5.4", True, False)]
    try:
        for index, (version, migrate, failure) in enumerate(cases):
            fixture = tmp_path / f"case {index} ' [data]"
            app, data, custom, installed = (fixture / name for name in
                                            ("app", "data", "custom ' [watch]", "previous app"))
            for directory in (app, data, custom, installed):
                directory.mkdir(parents=True)
                (directory / "unrelated.txt").write_bytes(b"user owned")
            (installed / "bin").mkdir()
            # Reuse the upgrade matrix to exercise the actual status query before
            # cleanup. An active daemon can be paused even when running is true.
            status = {"1.4.0": {"running": True}, "1.10.0": {"running": False, "enabled": False},
                      "v1.5.4": {"running": True, "enabled": False}}.get(version)
            if status:
                (installed / "bin/sunpack.cmd").write_text(
                    '@echo ' + json.dumps({"summary": status}) + '\n@exit /b 0\n', encoding="ascii")
            (custom / "state.snapshot").write_bytes(b"old state")
            (data / ".sunpack_watch").mkdir()
            (data / ".sunpack_watch/state.snapshot").write_bytes(b"old state")
            if version == "v1.5.4":
                (data / "sunpack_watch.paused").touch()
            config = {"cli": {"language": "en"}, "watch": {"tray_enabled": False}}
            (data / "sunpack_config.json").write_text(json.dumps(config), encoding="utf-8")
            (data / "builtin_passwords.json").write_bytes(b'{"passwords": [{"value":"old"}],"clipboard_history":["from clipboard"]}\r\n')
            (data / "sunpack_watch_roots.txt").write_bytes(
                b"# keep\r\nC:\\Downloads | D:\\out | true | true | false\r\n")
            (installed / "sunpack_advanced_config.json").write_text(json.dumps({
                "watch": {"state_dir": str(custom), "toast_enabled": False}
            }), encoding="utf-8")
            originals = {str(p.relative_to(fixture)): p.read_bytes()
                         for p in fixture.rglob("*") if p.is_file()}
            # A moved installation can leave both kinds of registration, even without a marker.
            keep = f"%SystemRoot%\\System32;;{installed}\\bin-other"
            machine = keep if index in (1, 2) else f"{keep};{installed};{installed / 'bin'}"
            user = keep if index in (0, 2) else f' "{installed}\\BIN/" ;{keep};{app / "bin"}'
            # System only, user only, neither, then both with manual or explicit deselection.
            selection = {1: ["/MERGETASKS=addtopath"], 2: ["/MERGETASKS=contextmenu"],
                         3: ["/UncheckPath=1", "/SelectMenu=1"], 4: ["/TASKS=contextmenu"]}.get(index, [])
            # Enabled but empty, off with retained choices, custom, off then added.
            menu_state = (1, 2, 3, 0)[index % 4]
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_key + r"\Software\SunPack\GUI") as key:
                winreg.SetValueEx(key, "ContextMenu", 0, winreg.REG_DWORD, menu_state)
            default_path = index not in (2, 4)
            for suffix, value, kind in ((r"\machine", machine, winreg.REG_SZ), (r"\Environment", user, winreg.REG_EXPAND_SZ)):
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_key + suffix) as key:
                    winreg.SetValueEx(key, "Path", 0, kind, value)
            if index == 0:
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_key + r"\integration") as key:
                    winreg.SetValueEx(key, "PathAddedByInstaller", 0, winreg.REG_DWORD, 1)
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, registry_key) as key:
                winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, str(installed))
                if version is None:
                    try:
                        winreg.DeleteValue(key, "DisplayVersion")
                    except FileNotFoundError:
                        pass
                else:
                    winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, version)
            log = fixture / "setup.log"
            result = subprocess.run(
                [str(harness.with_suffix(".exe")), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/SP-",
                 "/NORESTART", f"/DIR={app}", f"/Fixture={fixture}", f"/Data={data}",
                 f"/StopFailure={int(index == 7)}", f"/ExpectPath={int(default_path)}", *selection, f"/LOG={log}"],
                capture_output=True, text=True,
            )
            if failure:
                assert result.returncode != 0
                assert not (fixture / "completed").exists()
                for name, content in originals.items():
                    assert (fixture / name).read_bytes() == content
            else:
                assert result.returncode == 0, log.read_text(encoding="utf-8-sig", errors="replace")
                assert (fixture / "completed").read_text() == ("ok" if migrate else "initialize language")
                expected_menu = "InstallContextMenu" if index in (2, 3, 4) else (
                    "EnableContextMenu" if menu_state & 1 else "DisableContextMenu")
                assert (fixture / "menu-action").read_text() == expected_menu
                action = fixture / "watch-action"
                expected_action = "StartDaemon" if status and status["running"] else None
                assert (action.read_text() if action.exists() else None) == expected_action
                assert not installed.exists()
                assert not (app / "unrelated.txt").exists()
                assert (app / "sunpack_advanced_config.json").read_bytes() == (
                    repo_root / "sunpack_advanced_config.json").read_bytes()
                if migrate:
                    updated = json.loads((data / "sunpack_config.json").read_text(encoding="utf-8-sig"))
                    assert updated["cli"]["language"] == "en"
                    assert updated["watch"]["tray_enabled"] is False
                    # This value comes from the OLD install, proving the script
                    # completed before that application's directory was deleted.
                    if index in (1, 2):
                        assert updated["watch"]["toast_enabled"] is False
                    assert (data / "sunpack_watch_roots.txt").read_bytes() == originals["data\\sunpack_watch_roots.txt"].replace(b"false\r\n", b"false | true\r\n")
                    assert json.loads((data / "builtin_passwords.json").read_bytes()) == {
                        "passwords": [{"value": "old", "enabled": True}],
                        "clipboard_history": ["from clipboard"],
                        "recent_success_history": [],
                    }
                    retained = {"sunpack_config.json", "builtin_passwords.json", "sunpack_watch_roots.txt"}
                    if version == "v1.5.4":
                        retained.add("sunpack_watch.paused")
                    assert {p.name for p in data.iterdir()} == retained
                    assert not (custom / "state.snapshot").exists()
                    assert (custom / "unrelated.txt").read_bytes() == b"user owned"
                else:
                    assert {p.name for p in data.iterdir()} == {"sunpack_config.json", "builtin_passwords.json"}
                    for name in ("sunpack_config.json", "builtin_passwords.json"):
                        assert (data / name).read_bytes() == (repo_root / name).read_bytes()
                    assert not (custom / "state.snapshot").exists()
                    assert (custom / "unrelated.txt").read_bytes() == b"user owned"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_key + r"\machine") as key:
                assert winreg.QueryValueEx(key, "Path") == (machine if failure else keep, winreg.REG_SZ)
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, registry_key + r"\Environment") as key:
                expected = f"{keep};{app / 'bin'}" if default_path and index != 3 else keep
                assert winreg.QueryValueEx(key, "Path") == (user if failure else expected, winreg.REG_EXPAND_SZ)
    finally:
        for suffix in (r"\machine", r"\Environment", r"\integration", r"\Software\SunPack\GUI",
                       r"\Software\SunPack", r"\Software"):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, registry_key + suffix)
            except FileNotFoundError:
                pass
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, registry_key)
