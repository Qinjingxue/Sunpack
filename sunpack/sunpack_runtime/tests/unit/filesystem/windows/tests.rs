use super::*;

#[test]
fn watch_requires_both_a_supported_filesystem_and_extended_attributes() {
    use windows_sys::Win32::System::SystemServices::FILE_SUPPORTS_EXTENDED_ATTRIBUTES as EA;
    for (name, flags, supported) in [
        ("NTFS", EA, true), ("ReFS", EA, true), ("exFAT", EA, false),
        ("NTFS", 0, false), ("ReFS", 0, false),
    ] {
        let mount = WatchMount::from_volume(Vec::new(), name.into(), flags);
        assert_eq!(matches!(mount, WatchMount::Supported(_)), supported, "{name} flags {flags}");
    }
}

#[test]
fn readiness_allows_rename_but_rejects_an_open_writer() {
    let staged = crate::test_support::temp_file("watch_publish", b"payload");
    let published = staged.with_extension("published");
    let writer = std::fs::OpenOptions::new().append(true).open(&staged).unwrap();
    assert!(matches!(watch_ready_file_snapshot_status(&staged, None, |_, _| Ok(())).unwrap(),
        WatchSnapshotResult::Busy));
    drop(writer);
    let snapshot = watch_ready_file_snapshot(&staged, None, |_, _| {
        std::fs::rename(&staged, &published)
    }).unwrap().unwrap();
    assert_eq!(snapshot.metadata.len(), std::fs::metadata(&published).unwrap().len());
    with_readable_watch_file(&published, false, |_| std::fs::rename(&published, &staged))
        .unwrap().unwrap();
    std::fs::remove_file(staged).unwrap();
}

#[test]
fn reclaim_only_abandoned_empty_output() {
    use crate::filesystem::unpublished_output::{clear, open_root, reclaim_empty};
    let fixture = crate::test_support::temp_file("unpublished_root", b"");
    let root = fixture.with_extension("dir");
    let task = Path::new("archive.zip");
    std::fs::create_dir(&root).unwrap();
    assert!(!reclaim_empty(task, &root)); // User-owned empty directory.
    std::fs::remove_dir(&root).unwrap();

    let publisher = open_root(task, &root, true).unwrap().unwrap();
    assert!(!reclaim_empty(task, &root)); // Live publisher still owns its handle.
    drop(publisher);
    assert!(!reclaim_empty(Path::new("other.zip"), &root));
    let foreign = root.join("concurrent.txt");
    std::fs::write(&foreign, b"keep").unwrap();
    assert!(!reclaim_empty(task, &root));
    assert_eq!(std::fs::read(&foreign).unwrap(), b"keep");
    std::fs::remove_file(foreign).unwrap();
    // An indexer can keep reading the old directory while Watch reuses its name.
    let reader = std::fs::OpenOptions::new().read(true).share_mode(SHARE_ALL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(&root).unwrap();
    assert!(reclaim_empty(task, &root));
    assert!(!root.exists());

    let publisher = open_root(task, &root, true).unwrap().unwrap();
    drop(reader);
    clear(&publisher).unwrap();
    drop(publisher);
    assert!(!reclaim_empty(task, &root)); // An intentionally empty completed output.
    std::fs::remove_dir(root).unwrap();
    std::fs::remove_file(fixture).unwrap();
}

#[test]
fn file_usn_observation_preserves_identity_without_a_journal_record() {
    for (version, length, usn_offset, width) in [
        (2u16, 64usize, 24usize, 8),
        (3, 80, 40, 16),
    ] {
        let mut record = vec![0u8; length];
        record[..4].copy_from_slice(&(length as u32).to_le_bytes());
        record[4..6].copy_from_slice(&version.to_le_bytes());
        record[8..16].copy_from_slice(&0x1234u64.to_le_bytes());
        if version == 3 { record[16..24].copy_from_slice(&7u64.to_le_bytes()); }
        for usn in [0i64, 127] {
            record[usn_offset..usn_offset + 8].copy_from_slice(&usn.to_le_bytes());
            let observation = parse_file_usn_record(&record)
                .expect("zero USN is valid for an unchanged pre-existing file or directory");
            let encoded = rmp_serde::to_vec(&observation.file_id).unwrap();
            let saved: FileId = rmp_serde::from_slice(&encoded).unwrap();
            assert_eq!(saved, observation.file_id);
            assert_eq!(saved.encoded(), &record[8..8 + width]);
            if version == 2 {
                assert_eq!(saved, FileId::from_bytes(&0x1234u128.to_le_bytes()));
            }
            assert_eq!(observation.change_usn, usn);
        }
        record[..4].copy_from_slice(&(usn_offset as u32).to_le_bytes());
        assert!(parse_file_usn_record(&record).is_err());
        record[..4].copy_from_slice(&(length as u32).to_le_bytes());
        record[usn_offset..usn_offset + 8].copy_from_slice(&(-1i64).to_le_bytes());
        assert!(parse_file_usn_record(&record).is_err());
    }
}

#[test]
fn unreachable_unc_path_never_resolves_to_a_local_volume() {
    let missing = Path::new(r"\\sunpack-nonexistent-host\share\out");
    let resolved = resolve_output_volume(missing);
    assert!(
        resolved.is_err(),
        "an unreachable share resolved to {resolved:?} instead of failing"
    );
}

#[test]
fn resolve_output_volume_handles_a_not_yet_created_directory() {
    let root = std::env::temp_dir();
    let pending = root
        .join("sunpack-volume-anchor-probe")
        .join("parent-does-not-exist")
        .join("output-does-not-exist");
    assert!(!pending.exists(), "probe path must not exist");
    let from_pending = resolve_output_volume(&pending).expect("volume for a pending path");
    let from_root = resolve_output_volume(&root).expect("volume for the existing root");
    // Same temp root, even when temp is a junction to another volume.
    assert_eq!(from_pending, from_root);
    assert!(from_pending.contains("volume{") || from_pending.contains("\\\\"));
}
