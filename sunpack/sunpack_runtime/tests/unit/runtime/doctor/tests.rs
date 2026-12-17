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
