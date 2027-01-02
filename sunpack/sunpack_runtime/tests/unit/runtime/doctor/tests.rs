use super::*;

#[test]
fn registered_commands_fold_only_paths_and_require_the_complete_command() {
    let toast = r#""C:\Program Files\SunPack\bin\sunpack.exe" --toast-activated"#;
    assert!(command_matches(r#""c:/program files/SunPack/bin/SunPack.exe" --toast-activated"#, toast));
    for wrong in [
        format!(r#""old.exe" {toast}"#),
        format!("{toast}-old"),
        toast.replace(".exe", ".exe.old"),
        toast.replace("Program Files", "Program  Files"),
    ] {
        assert!(!command_matches(&wrong, toast));
    }
    let watch = r#""C:\SunPackGUI.exe" --cli "C:\bin\sunpack.exe" --shell-watch add "%V\." -R"#;
    assert!(command_matches(&watch.replace("bin", "BIN"), watch));
    assert!(!command_matches(&watch.replace("bin", "old"), watch));
    assert!(!command_matches(&watch.replace("-R", "-r"), watch));
    assert!(!command_matches(&watch.replace("%V", "%1"), watch));
}

// Exercise the actual registry reader without overriding HKCU for parallel tests.
// A valid one-command install, a missing selection and an orphan must differ.
#[test]
fn explorer_check_distinguishes_custom_menus_from_partial_registrations() {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegSetKeyValueW, KEY_ALL_ACCESS, REG_DWORD, REG_SZ,
    };
    let name = format!("SunPack.MenuTest.{}.{}", std::process::id(), crate::io::display_store::utc_us());
    let root = std::env::temp_dir().join(&name);
    let key = windows::wide(format!(r"Software\{name}").as_ref());
    let mut user = null_mut();
    assert_eq!(unsafe {
        RegCreateKeyExW(HKEY_CURRENT_USER, key.as_ptr(), 0, null(), 0, KEY_ALL_ACCESS, null(), &mut user, null_mut())
    }, 0);
    struct Fixture(HKEY, Vec<u16>, PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            unsafe { RegCloseKey(self.0); RegDeleteTreeW(HKEY_CURRENT_USER, self.1.as_ptr()); }
            let _ = fs::remove_dir_all(&self.2);
        }
    }
    let _fixture = Fixture(user, key, root.clone());
    fs::create_dir_all(root.join("bin")).unwrap();
    fs::write(root.join(r"bin\sunpack.exe"), []).unwrap();
    fs::write(root.join("SunPackGUI.exe"), []).unwrap();
    let set = |key: &str, name: &str, kind, bytes: &[u8]| {
        assert_eq!(unsafe {
            RegSetKeyValueW(user, windows::wide(key.as_ref()).as_ptr(), windows::wide(name.as_ref()).as_ptr(),
                kind, bytes.as_ptr().cast(), bytes.len() as u32)
        }, 0);
    };
    let text = |key: &str, name: &str, value: &str| {
        let bytes: Vec<_> = windows::wide(value.as_ref()).into_iter().flat_map(u16::to_le_bytes).collect();
        set(key, name, REG_SZ, &bytes);
    };
    let inspect = || context_menu(user, &root, Language::En);
    let select = |mask: u32| set(r"Software\SunPack\GUI", "ContextMenu", REG_DWORD, &mask.to_le_bytes());
    select(1);
    assert_eq!(inspect().unwrap().status, "skip");
    select(1 | (2 << 17));
    assert_eq!(inspect().unwrap().status, "fail");
    text(r"Software\Classes\*\shell\SunPack", "ExtendedSubCommandsKey", "SunPack.FileContextMenu");
    text(r"Software\Classes\SunPack.FileContextMenu\shell\PromptPassword\command", "",
        &format!(r#""{}\bin\sunpack.exe" extract "%1" -a -d -pa"#, root.display()));
    assert_eq!(inspect().unwrap().status, "ok");
    select(1 | (3 << 17));
    assert!(inspect().is_err());
    select(2 << 17);
    assert_eq!(inspect().unwrap().status, "fail");
}
