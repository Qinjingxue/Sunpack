use super::*;

#[test]
fn sfx_profile_uses_only_markers_inside_the_executable_image() {
    for (marker, expected) in [("7-Zip SFX", "seven_zip_sfx"), ("WinRAR SFX", "winrar_sfx")] {
        let image = "MZ ordinary application";
        let reader = ManagedReader::from_bytes(format!("{image} {marker}").into_bytes());
        assert_eq!(executable_sfx_stub_profile(&reader, image.len() as u64).unwrap(), "");
        assert_eq!(executable_sfx_stub_profile(&reader, reader.len()).unwrap(), expected);
    }
}
