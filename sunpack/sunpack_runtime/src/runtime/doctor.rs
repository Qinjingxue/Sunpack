use super::windows;
use crate::core::{config::Config, i18n::Language, resources};
use crate::path_keys::path_key;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

fn check(name: &str, status: &str, detail: impl Into<String>) -> Value {
    let mut row = json!({"name":name,"status":status});
    let detail = detail.into();
    if !detail.is_empty() {
        row["detail"] = json!(detail);
    }
    row
}

fn checked(name: &str, result: io::Result<String>) -> Value {
    match result {
        Ok(detail) => check(name, "ok", detail),
        Err(error) => check(name, "fail", error.to_string()),
    }
}

pub(super) fn checks(cwd: &Path, settings: io::Result<(PathBuf, Config)>, language: Language) -> Vec<Value> {
    let config_check = match &settings {
        Ok((path, settings)) => {
            let errors = settings.validate_scan_filters();
            if errors.is_empty() {
                check("config", "ok", path.display().to_string())
            } else {
                let mut row = check("config", "fail", errors.join("; "));
                row["config_path"] = json!(path);
                row["errors"] = json!(errors);
                row
            }
        }
        Err(error) => check("config", "fail", error.to_string()),
    };
    let config_valid = config_check["status"] == "ok";
    let mut checks = vec![
        config_check,
        checked(
            "native",
            std::env::current_exe().map(|path| path.display().to_string()),
        ),
        checked(
            "sevenzip_worker",
            resources::worker_path(cwd).map(|path| path.display().to_string()),
        ),
    ];
    if let Some(root) = resources::package_root() {
        checks.push(checked("data_dir", data_directory()));
        checks.push(checked("broker_service", broker_service(root, language)));
        checks.push(
            machine_path(root, language)
                .unwrap_or_else(|error| check("machine_path", "fail", error.to_string())),
        );
        checks.push(
            context_menu(root, language)
                .unwrap_or_else(|error| check("context_menu", "fail", error.to_string())),
        );
        checks.push(match windows::startup_status() {
            Ok(Some(command)) => match windows::startup_command() {
                Ok(expected) if command_matches(&command, &expected) => {
                    check("startup", "ok", command)
                }
                _ => check(
                    "startup",
                    "fail",
                    language.translate("cli.doctor.detail.startup_stale", &[("command", &command)]),
                ),
            },
            Ok(None) => check("startup", "skip", language.text("cli.doctor.detail.disabled")),
            Err(error) => check("startup", "fail", error.to_string()),
        });
    }
    checks.push(match settings {
        Ok((_, settings)) if config_valid && settings.watch.toast_enabled => {
            checked("toast", toast(cwd, language))
        }
        _ if config_valid => check("toast", "skip", language.text("cli.doctor.detail.disabled")),
        _ => check("toast", "skip", language.text("cli.doctor.detail.config_invalid")),
    });
    match super::watch::diagnostic_roots(cwd) {
        Ok(roots) => {
            checks.extend(roots.into_iter().map(|path| {
                let exists = path.is_dir();
                let mut row = check(
                    "watch_root",
                    if exists { "ok" } else { "warn" },
                    if exists { "" } else { language.text("cli.doctor.detail.root_missing") },
                );
                row["path"] = json!(path);
                row
            }));
        }
        Err(error) => checks.push(check(
            "watch_root",
            "warn",
            language.translate("cli.doctor.detail.roots_unreadable", &[("error", &error.to_string())]),
        )),
    }
    checks
}

fn data_directory() -> io::Result<String> {
    let directory = resources::program_data_dir()?;
    let unique = windows::random_bytes::<8>()?;
    let path = directory.join(format!(
        ".sunpack-doctor-{:016x}",
        u64::from_ne_bytes(unique)
    ));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    drop(file);
    fs::remove_file(path)?;
    Ok(directory.display().to_string())
}

fn normalized_path(value: &str) -> String {
    path_key(value.trim().trim_matches('"').trim_end_matches(['\\', '/']))
}

// SunPack quotes its paths. Match those as Windows paths, and everything
// else literally (including Explorer placeholders and case-sensitive flags).
fn command_matches(actual: &str, expected: &str) -> bool {
    let mut fields = actual.split('"');
    for (i, wanted) in expected.split('"').enumerate() {
        let Some(field) = fields.next() else { return false };
        if field != wanted && (i % 2 == 0 || wanted.starts_with('%') || path_key(field) != path_key(wanted)) {
            return false;
        }
    }
    fields.next().is_none()
}

fn required_file(path: &Path, language: Language) -> io::Result<String> {
    let path_text = path.display().to_string();
    if !path.is_file() {
        return Err(io::Error::other(language.translate("cli.doctor.detail.file_missing", &[("path", &path_text)])));
    }
    Ok(path_text)
}

fn broker_service(root: &Path, language: Language) -> io::Result<String> {
    let command = windows::registry_text(
        HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\SunPackWatchBroker", "ImagePath",
    )?.ok_or_else(|| io::Error::other(language.text("cli.doctor.detail.service_missing")))?;
    let target = root.join(r"service\sunpack-watch-broker.exe");
    if !command_matches(&command, &format!(r#""{}""#, target.display())) {
        return Err(io::Error::other(language.translate("cli.doctor.detail.service_wrong_path", &[("command", &command)])));
    }
    required_file(&target, language)
}

fn toast(cwd: &Path, language: Language) -> io::Result<String> {
    windows::ToastLibrary::load(cwd)
        .and_then(|library| library.presenter().map(drop))
        .map_err(|error| io::Error::other(language.translate(
            "cli.doctor.detail.presenter_failed", &[("error", &error.to_string())],
        )))?;
    if resources::package_root().is_some() {
        const CLSID: &str = "{C5A6B4E9-3184-44E2-9F15-6A71804F7A36}";
        let server = format!(r"Software\Classes\CLSID\{CLSID}\LocalServer32");
        let launcher = resources::launcher_path(cwd)?;
        for name in ["", "ServerExecutable"] {
            let value = windows::registry_text(HKEY_LOCAL_MACHINE, &server, name)?
                .ok_or_else(|| io::Error::other(language.text("cli.doctor.detail.com_missing")))?;
            let valid = if name.is_empty() {
                command_matches(&value, &format!(r#""{}" --toast-activated"#, launcher.display()))
            } else {
                path_key(&value) == path_key(&launcher.to_string_lossy())
            };
            if !valid {
                return Err(io::Error::other(language.translate("cli.doctor.detail.activation_stale", &[("command", &value)])));
            }
        }
        let activator = windows::registry_text(
            HKEY_CURRENT_USER, r"Software\Classes\AppUserModelId\SunPack.Watch.Toast", "CustomActivator",
        )?;
        if !activator.is_some_and(|value| value.eq_ignore_ascii_case(CLSID)) {
            return Err(io::Error::other(language.text("cli.doctor.detail.activator_invalid")));
        }
    }
    Ok(String::new())
}

fn machine_path(root: &Path, language: Language) -> io::Result<Value> {
    match windows::registry_dword(
        HKEY_LOCAL_MACHINE,
        r"Software\SunPack",
        "PathAddedByInstaller",
    )? {
        None => return Ok(check("machine_path", "skip", language.text("cli.doctor.detail.not_enabled_by_installer"))),
        Some(1) => {}
        Some(value) => {
            return Ok(check(
                "machine_path",
                "fail",
                language.translate("cli.doctor.detail.install_marker_invalid", &[("value", &value.to_string())]),
            ))
        }
    }
    let path = windows::registry_text(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        "Path",
    )?
    .ok_or_else(|| io::Error::other(language.text("cli.doctor.detail.path_unavailable")))?;
    let entries: Vec<_> = path.split(';').map(normalized_path).collect();
    if entries.contains(&normalized_path(&root.to_string_lossy())) {
        return Ok(check(
            "machine_path",
            "fail",
            language.text("cli.doctor.detail.path_exposes_dlls"),
        ));
    }
    if !entries.contains(&normalized_path(&root.join("bin").to_string_lossy())) {
        return Ok(check(
            "machine_path",
            "fail",
            language.text("cli.doctor.detail.install_marker_missing_launcher"),
        ));
    }
    Ok(check(
        "machine_path",
        "ok",
        root.join("bin").display().to_string(),
    ))
}

// Match the three entry points published by gui/src/context_menu.cpp.
// A leftover class or a parent without its link is a partial installation.
fn context_menu(root: &Path, language: Language) -> io::Result<Value> {
    let menus = [
        (r"Directory", "SunPack.FolderContextMenu", r#""%1\.""#),
        (r"Directory\Background", "SunPack.BackgroundContextMenu", r#""%V\.""#),
        ("*", "SunPack.FileContextMenu", r#""%1""#),
    ];
    let mut installed = 0;
    for (surface, class, _) in menus {
        let parent = format!(r"Software\Classes\{surface}\shell\SunPack");
        match windows::registry_text(HKEY_CURRENT_USER, &parent, "ExtendedSubCommandsKey")? {
            Some(link) if link.eq_ignore_ascii_case(class) => installed += 1,
            None if !windows::registry_key_exists(HKEY_CURRENT_USER, &parent)?
                && !windows::registry_key_exists(HKEY_CURRENT_USER, &format!(r"Software\Classes\{class}"))? => {}
            _ => return Ok(check("context_menu", "fail", language.text("cli.doctor.detail.menu_incomplete"))),
        }
    }
    if installed == 0 {
        return Ok(check("context_menu", "skip", language.text("cli.doctor.detail.not_installed")));
    }
    if installed != menus.len() {
        return Ok(check("context_menu", "fail", language.text("cli.doctor.detail.menu_incomplete")));
    }

    let cli = required_file(&root.join(r"bin\sunpack.exe"), language)?;
    let gui = required_file(&root.join("SunPackGUI.exe"), language)?;
    let watch = format!(r#""{gui}" --cli "{cli}" --app-root "{}" --shell-watch"#, root.display());
    for (surface, class, target) in menus {
        let verify = |verb: &str, expected: String| -> io::Result<()> {
            let key = format!(r"Software\Classes\{class}\shell\{verb}\command");
            let command = windows::registry_text(HKEY_CURRENT_USER, &key, "")?
                .ok_or_else(|| io::Error::other(language.translate("cli.doctor.detail.command_missing", &[("key", &key)])))?;
            if !command_matches(&command, &expected) {
                return Err(io::Error::other(language.translate(
                    "cli.doctor.detail.command_invalid", &[("key", &key), ("command", &command)],
                )));
            }
            Ok(())
        };
        let extract = format!(r#""{cli}" extract {target}"#);
        if surface == "*" {
            verify("DirectExtract", format!("{extract} -d -pa"))?;
            verify("PromptPassword", format!("{extract} -a -d -pa"))?;
        } else {
            let base = format!("{extract} -o {target}");
            verify("DirectExtract", format!("{base} -pa"))?;
            verify("PromptPassword", format!("{base} -a -pa"))?;
            verify("RecursiveExtract", format!("{base} -R -pa"))?;
            verify("WatchFolder", format!("{watch} add {target}"))?;
            verify("WatchFolderRecursive", format!("{watch} add {target} -R"))?;
            verify("UnwatchFolder", format!("{watch} remove {target}"))?;
        }
    }
    Ok(check("context_menu", "ok", ""))
}

pub(super) fn label(name: &str, language: Language) -> String {
    let key = format!("cli.doctor.check.{name}");
    language.lookup(&key).map_or(key, str::to_owned)
}

#[cfg(test)]
#[path = "../../tests/unit/runtime/doctor/tests.rs"]
mod tests;
