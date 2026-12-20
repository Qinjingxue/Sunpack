use super::*;

#[test]
fn nested_authorization_requires_both_root_and_local_scope() {
    use crate::scan::directory::DirectoryEntryRecord;

    let allowed = r"C:\out\allowed\first.zip";
    let sibling = r"C:\out\allowed\wrapper\second.bin";
    let denied = r"C:\out\denied\wrapper\small.7z";
    let direct = r"C:\out\root.rar";
    let records = [
        (allowed, 1000),
        (sibling, 1000),
        (denied, 1),
        (r"C:\out\denied\large.dat", 10),
        (direct, 1000),
    ].map(|(path, size)| DirectoryEntryRecord {
        path: path.into(),
        size: Some(size),
        ..Default::default()
    });
    let (_, snapshot) = NativeDirectorySnapshot::from_views(
        Vec::new(), records, Default::default(), Vec::new(),
    );
    let candidates = [allowed, denied, direct, sibling, r"C:\outlier\outside.rar"];
    let scope = Path::new(r"c:\OUT\");
    let decisions = |minimum_authorization_score| authorize_nested_candidates(
        &snapshot,
        scope,
        candidates.iter().copied().map(|path| (path, std::iter::empty())),
        AuthorizationConfig {
            enabled: true,
            byte_ratio_exponent: 1.0,
            project_ratio_exponent: 1.0,
            minimum_authorization_score,
        },
    );
    assert_eq!(decisions(0.85), [true, false, true, true, false]);
    assert_eq!(decisions(1.0), [false; 5]);
}

#[test]
fn split_members_share_one_project_and_empty_entries_still_count() {
    use crate::scan::directory::DirectoryEntryRecord;

    let head = r"C:\out\Pack\head.bin";
    let tail = r"C:\out\Pack\tail.bin";
    let records = [
        (head, 550, false),
        (tail, 550, false),
        (r"C:\out\Pack\notes.dat", 100, false),
        (r"C:\out\Pack\empty", 0, true),
        (r"C:\out\Pack\zero.bin", 0, false),
    ].map(|(path, size, is_dir)| DirectoryEntryRecord {
        path: path.into(), size: Some(size), is_dir, ..Default::default()
    });
    let (_, snapshot) = NativeDirectorySnapshot::from_views(
        Vec::new(), records, Default::default(), Vec::new(),
    );

    // Bytes count each physical source once, including repeated views of
    // the head. The root score is 11/13, the Pack score is 11/14.
    for (minimum_authorization_score, expected) in [(0.78, true), (0.80, false)] {
        let decision = authorize_nested_candidates(
            &snapshot, Path::new(r"C:\out"),
            std::iter::once((head, [head, tail, r"c:\OUT\pack\HEAD.bin"].into_iter())),
            AuthorizationConfig {
                enabled: true,
                byte_ratio_exponent: 1.0,
                project_ratio_exponent: 1.0,
                minimum_authorization_score,
            },
        );
        assert_eq!(decision, [expected]);
    }
}

#[test]
fn odds_fusion_accelerates_at_extreme_ratios() {
    let score = |bytes, projects| odds_fusion_score(bytes, projects, 1.0, 1.0);
    assert!(score(0.99, 1.0 / 6.0) > 0.95);
    assert!((score(0.99, 0.05) - 0.839).abs() < 0.002);
    assert!(score(0.99, 1.0 / 31.0) < 0.77);
    assert!(score(0.999, 0.05) > score(0.99, 0.05));
}
