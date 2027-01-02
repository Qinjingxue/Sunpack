use super::windows;
use crate::core::{config::Inspection, i18n::Language, resources};
use crate::path_keys::path_key;
use serde::Serialize;
use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use windows_sys::Win32::System::Registry::{HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

#[derive(Serialize)]
pub(super) struct Check {
    pub(super) name: &'static str,
    pub(super) status: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub(super) detail: Cow<'static, str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) path: Option<PathBuf>,
    #[serde(flatten)]
    config: Option<Box<ConfigErrors>>,
}

#[derive(Serialize)]
struct ConfigErrors {
    config_path: PathBuf,
    errors: Vec<String>,
}

fn check(name: &'static str, status: &'static str, detail: impl Into<Cow<'static, str>>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
        path: None,
        config: None,
    }
}

fn checked(name: &'static str, result: io::Result<String>) -> Check {
    match result {
        Ok(detail) => check(name, "ok", detail),
        Err(error) => check(name, "fail", error.to_string()),
    }
}

pub(super) fn checks(settings: io::Result<Inspection>, language: Language) -> Vec<Check> {
    let (config_check, toast_enabled) = match settings {
        Ok(inspection) => {
            let errors = inspection.config().validate_scan_filters();
            if errors.is_empty() {
                (check("config", "ok", inspection.path.display().to_string()), Some(inspection.config().watch.toast_enabled))
            } else {
                let mut row = check("config", "fail", errors.join("; "));
                row.config = Some(Box::new(ConfigErrors { config_path: inspection.path, errors }));
                (row, None)
            }
        }
        Err(error) => (check("config", "fail", error.to_string()), None),
    };
    let package_root = resources::package_root();
    let mut checks = Vec::with_capacity(if package_root.is_some() { 9 } else { 4 });
    checks.extend([
        config_check,
        checked(
            "native",
            std::env::current_exe().map(|path| path.display().to_string()),
        ),
        checked(
            "sevenzip_worker",
            resources::worker_path().map(|path| path.display().to_string()),
        ),
    ]);
    if let Some(root) = package_root {
        checks.push(checked("data_dir", data_directory()));
        checks.push(checked("broker_service", broker_service(root, language)));
        checks.push(
            user_path(root, language)
                .unwrap_or_else(|error| check("user_path", "fail", error.to_string())),
        );
        checks.push(
            context_menu(HKEY_CURRENT_USER, root, language)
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
    checks.push(match toast_enabled {
        Some(true) => checked("toast", toast(language)),
        Some(false) => check("toast", "skip", language.text("cli.doctor.detail.disabled")),
        None => check("toast", "skip", language.text("cli.doctor.detail.config_invalid")),
    });
    match super::watch::diagnostic_roots() {
        Ok(roots) => {
            checks.extend(roots.into_iter().map(|path| {
                let exists = path.is_dir();
                let mut row = check(
                    "watch_root",
                    if exists { "ok" } else { "warn" },
                    if exists { "" } else { language.text("cli.doctor.detail.root_missing") },
                );
                row.path = Some(path);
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

fn toast(language: Language) -> io::Result<String> {
    windows::ToastLibrary::load()
        .and_then(|library| library.presenter().map(drop))
        .map_err(|error| io::Error::other(language.translate(
            "cli.doctor.detail.presenter_failed", &[("error", &error.to_string())],
        )))?;
    if resources::package_root().is_some() {
        const CLSID: &str = "{C5A6B4E9-3184-44E2-9F15-6A71804F7A36}";
        let server = format!(r"Software\Classes\CLSID\{CLSID}\LocalServer32");
        let launcher = resources::launcher_path()?;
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

fn user_path(root: &Path, language: Language) -> io::Result<Check> {
    let path = windows::registry_text(HKEY_CURRENT_USER, "Environment", "Path")?.unwrap_or_default();
    let launcher = root.join("bin");
    let root_key = normalized_path(&root.to_string_lossy());
    let launcher_key = normalized_path(&launcher.to_string_lossy());
    let mut found = false;
    for entry in path.split(';').map(normalized_path) {
        if entry == root_key {
            return Ok(check("user_path", "fail", language.text("cli.doctor.detail.path_exposes_dlls")));
        }
        found |= entry == launcher_key;
    }
    if !found {
        return Ok(check("user_path", "skip", language.text("cli.doctor.detail.disabled")));
    }
    required_file(&launcher.join("sunpack.exe"), language)?;
    Ok(check("user_path", "ok", launcher.display().to_string()))
}

// gui/src/context_menu.cpp stores the master bit followed by a byte per scope.
// Empty scopes must have neither an Explorer parent nor a command class.
fn context_menu(user: HKEY, root: &Path, language: Language) -> io::Result<Check> {
    let state = windows::registry_dword(user, r"Software\SunPack\GUI", "ContextMenu")?.unwrap_or(0);
    let selected = if state & 1 != 0 { state >> 1 } else { 0 };
    let menus = [
        (r"Directory", "SunPack.FolderContextMenu", r#""%1\.""#, selected & 0x3f),
        (r"Directory\Background", "SunPack.BackgroundContextMenu", r#""%V\.""#, (selected >> 8) & 0x3f),
        ("*", "SunPack.FileContextMenu", r#""%1""#, (selected >> 16) & 0x03),
    ];
    let incomplete = || check("context_menu", "fail", language.text("cli.doctor.detail.menu_incomplete"));
    for (surface, class, _, items) in menus {
        let parent = format!(r"Software\Classes\{surface}\shell\SunPack");
        if items == 0 {
            if windows::registry_key_exists(user, &parent)?
                || windows::registry_key_exists(user, &format!(r"Software\Classes\{class}"))? {
                return Ok(incomplete());
            }
            continue;
        }
        if !windows::registry_text(user, &parent, "ExtendedSubCommandsKey")?
            .is_some_and(|link| link.eq_ignore_ascii_case(class)) {
            return Ok(incomplete());
        }
    }
    if menus.iter().all(|menu| menu.3 == 0) {
        return Ok(check("context_menu", "skip", language.text("cli.doctor.detail.not_installed")));
    }
    let cli = required_file(&root.join(r"bin\sunpack.exe"), language)?;
    let gui = required_file(&root.join("SunPackGUI.exe"), language)?;
    let watch = format!(r#""{gui}" --cli "{cli}" --app-root "{}" --shell-watch"#, root.display());
    for (surface, class, target, items) in menus {
        if items == 0 {
            continue;
        }
        let verify = |bit: u32, verb: &str, expected: String| -> io::Result<()> {
            let key = format!(r"Software\Classes\{class}\shell\{verb}");
            if items & bit == 0 {
                if windows::registry_key_exists(user, &key)? {
                    return Err(io::Error::other(language.text("cli.doctor.detail.menu_incomplete")));
                }
                return Ok(());
            }
            let key = format!(r"{key}\command");
            let command = windows::registry_text(user, &key, "")?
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
            verify(1, "DirectExtract", format!("{extract} -d -pa"))?;
            verify(2, "PromptPassword", format!("{extract} -a -d -pa"))?;
        } else {
            let base = format!("{extract} -o {target}");
            verify(1, "DirectExtract", format!("{base} -pa"))?;
            verify(2, "PromptPassword", format!("{base} -a -pa"))?;
            verify(4, "RecursiveExtract", format!("{base} -R -pa"))?;
            verify(8, "WatchFolder", format!("{watch} add {target}"))?;
            verify(16, "WatchFolderRecursive", format!("{watch} add {target} -R"))?;
            verify(32, "UnwatchFolder", format!("{watch} remove {target}"))?;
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
