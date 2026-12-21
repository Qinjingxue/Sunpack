use super::*;
use crate::formats::zip::{CD_SIG, EOCD_SIG};
use crate::test_support::temp_file;
use std::fs;

#[test]
fn zip_scan_honors_utf8_filename_flag() {
    let (raw_name, _, invalid) = SHIFT_JIS.encode("更新履歴.txt");
    assert!(!invalid);
    let local = b"local payload before central directory".to_vec();
    let central_offset = local.len() as u32;
    let mut central = vec![0; 46];
    central[0..4].copy_from_slice(CD_SIG);
    central[8..10].copy_from_slice(&ZIP_UTF8_FLAG.to_le_bytes());
    central[28..30].copy_from_slice(&(raw_name.len() as u16).to_le_bytes());
    central.extend_from_slice(&raw_name);
    let eocd = [
        EOCD_SIG,
        &[0, 0, 0, 0],
        &1u16.to_le_bytes(),
        &1u16.to_le_bytes(),
        &(central.len() as u32).to_le_bytes(),
        &central_offset.to_le_bytes(),
        &((2 * EOCD_SIG.len()) as u16).to_le_bytes(),
        EOCD_SIG,
        EOCD_SIG,
    ]
    .concat();
    let mut contents = [local, central, eocd].concat();
    let path = temp_file("zip_names", &contents);
    let archive = ArchiveInput::file(
        path.to_string_lossy().into_owned(),
        "zip".into(),
        "zip_names".into(),
    );
    assert_eq!(analyze_zip_filename_encoding(&archive).unwrap(), None);
    // A broken directory walk would also return None for the flagged name.
    // Clear only that flag and require the Shift-JIS kanji to be detected.
    contents[central_offset as usize + 8..central_offset as usize + 10].fill(0);
    fs::write(&path, contents).unwrap();
    assert_eq!(analyze_zip_filename_encoding(&archive).unwrap(), Some("932"));
    fs::remove_file(path).unwrap();
}

#[test]
fn zip_eocd_prefers_exact_tail_and_falls_back_to_latest_record() {
    use crate::formats::zip::find_eocd_prefer_exact;

    let mut end_record = [0; 22];
    end_record[..4].copy_from_slice(EOCD_SIG);
    let mut with_comment = end_record;
    with_comment[20..].copy_from_slice(&23u16.to_le_bytes());
    let mut tail = [with_comment.as_slice(), &end_record, b"x"].concat();
    assert_eq!(find_eocd_prefer_exact(&tail).unwrap().offset, 0);
    tail.push(b'y');
    assert_eq!(find_eocd_prefer_exact(&tail).unwrap().offset, 22);
}

#[test]
fn zip_scan_validates_unicode_path_extra_field() {
    let raw_name = "日本語.txt".as_bytes().to_vec();
    let unicode_name = "正しい名前.txt".as_bytes();
    let mut extra = Vec::new();
    extra.extend_from_slice(&ZIP_UNICODE_PATH_EXTRA_FIELD.to_le_bytes());
    extra.extend_from_slice(&((5 + unicode_name.len()) as u16).to_le_bytes());
    extra.push(1);
    extra.extend_from_slice(&crc32fast::hash(&raw_name).to_le_bytes());
    extra.extend_from_slice(unicode_name);

    assert!(valid_unicode_path_name(&raw_name, &extra));
    let valid = extra.clone();
    extra[5] ^= 1;
    assert!(!valid_unicode_path_name(&raw_name, &extra));
    extra.extend_from_slice(&valid);
    assert!(valid_unicode_path_name(&raw_name, &extra));
    assert!(!valid_unicode_path_name(&raw_name, &extra[..extra.len() - 1]));
}

#[test]
fn scoring_keeps_repeated_shift_jis_parent_from_looking_like_gbk() {
    let parent = "無知_製品0519c";
    let mut owned = Vec::new();
    for index in 0..2500 {
        let value = format!("{parent}/assets/file_{index:04}.bin");
        let (bytes, _, had_errors) = SHIFT_JIS.encode(&value);
        assert!(!had_errors);
        owned.push(bytes.into_owned());
    }
    let refs = owned.iter().map(Vec::as_slice).collect::<Vec<_>>();
    assert_eq!(select_codepage(&refs), Some("932"));
}

#[test]
fn numbered_names_do_not_repeat_encoding_evidence() {
    let (first, _, first_invalid) = BIG5.encode("風景_001.jpg");
    let (second, _, second_invalid) = BIG5.encode("風景_002.jpg");
    assert!(!first_invalid && !second_invalid);
    let single = select_codepage(&[first.as_ref()]);
    assert!(matches!(single, None | Some("950")));
    assert_eq!(select_codepage(&[first.as_ref(), second.as_ref()]), single);
}

#[test]
fn scoring_distinguishes_hangul_from_cjk_decoding_collisions() {
    let (korean, _, korean_invalid) = EUC_KR.encode("한글.txt");
    let (chinese, _, chinese_invalid) = GBK.encode("工程进度.xlsx");
    assert!(!korean_invalid && !chinese_invalid);
    assert_eq!(select_codepage(&[korean.as_ref()]), Some("949"));
    assert_eq!(select_codepage(&[chinese.as_ref()]), Some("936"));
    assert_eq!(select_codepage(&["한글.txt".as_bytes()]), Some("65001"));
}
