impl super::NativeWatchCatalog {
    pub(crate) fn observation(&self, path: &str) -> Option<super::NativeWatchObservation> {
        self.observation_by_key(&crate::path_keys::path_key(path))
    }
}

#[test]
fn dedup_baseline_cutover_excludes_a_late_hard_link() {
    use super::*;
    use crate::scan::scope::NativeDiscoveryScope;

    let root = crate::test_support::temp_file("dedup_baseline_cutover", b"");
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let original = root.join("original.zip");
    let arrival = root.join("arrival.zip");
    let fresh = root.join("fresh.zip");
    let fresh_alias = root.join("fresh-alias.zip");
    fs::write(&original, b"stable archive bytes").unwrap();
    let scope = NativeDiscoveryScope::new(root.to_str().unwrap().to_owned(), None, Vec::new());
    let state = crate::watch_store::NativeWatchState::new();
    let catalog = NativeWatchCatalog::new(&state, None);
    let options = NativeDirectoryScanOptions::default();
    assert!(options.catalog_update(&catalog, &scope, None, CatalogUpdate::Refresh).unwrap().0.is_empty());
    let frozen = catalog.dedup_baseline_paths(std::iter::once(&scope));

    fs::hard_link(&original, &arrival).unwrap();
    fs::write(&fresh, b"new archive bytes").unwrap();
    fs::hard_link(&fresh, &fresh_alias).unwrap();
    assert!(options.catalog_update(&catalog, &scope, None, CatalogUpdate::Refresh).unwrap().0.is_empty());
    let existing = crate::path_keys::path_key(original.to_str().unwrap());
    let refreshed = catalog.dedup_baseline_paths(std::iter::once(&scope));
    assert!(frozen.contains(existing.as_str()));
    assert!(refreshed.contains(existing.as_str()));
    for path in [arrival, fresh, fresh_alias] {
        let late = crate::path_keys::path_key(path.to_str().unwrap());
        assert!(refreshed.contains(late.as_str()));
        assert!(!frozen.contains(late.as_str()));
        fs::remove_file(path).unwrap();
    }
    // Reconcile the removals without sweeping the unchanged sibling or
    // confusing the newly removed hard link with its original.
    let (errors, arrivals, removed) = options.catalog_update(&catalog, &scope, None, CatalogUpdate::Refresh).unwrap();
    assert!(errors.is_empty() && arrivals.is_empty());
    assert_eq!(removed.len(), 3);
    assert_eq!(catalog.candidate_paths(&scope), [original.to_str().unwrap()]);
    fs::remove_file(original).unwrap();
    fs::remove_dir(root).unwrap();
}

#[test]
fn queued_relation_probe_does_not_block_same_root_promotion() {
    use super::*;
    use crate::io::resource_lifecycle::Promotion;
    use std::sync::{Barrier, mpsc};
    use std::time::Duration;

    let root = crate::test_support::temp_file("queued_relation_probe", b"");
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let source = root.join("source.zip");
    fs::write(&source, b"source bytes").unwrap();

    let caller = rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap();
    let probes = cheap_fast_probe_pool();
    let entered = Arc::new(Barrier::new(probes.current_num_threads() + 1));
    let resume = Arc::new(Barrier::new(probes.current_num_threads() + 1));
    let queued = Arc::clone(&entered);
    let blocked = Arc::clone(&resume);
    probes.spawn_broadcast(move |_| {
        queued.wait();
        blocked.wait();
    });
    entered.wait();

    let (started, starting) = mpsc::channel();
    let (probe_done, probe_result) = mpsc::channel();
    let root_path = root.to_str().unwrap().to_owned();
    let source_path = source.to_str().unwrap().to_owned();
    caller.spawn(move || {
        let record = DirectoryEntryRecord {
            path: source_path,
            is_dir: false,
            size: Some(12),
            mtime_ns: None,
            relation_member_eligible: true,
            relation_anchor: None,
        };
        // Two rows exercise the cross-pool batch; a singleton probes inline.
        let mut records = [record.clone(), record];
        started.send(()).unwrap();
        DirectoryProbes { views: Some(Default::default()), target: None }
            .populate(&mut records, &mut [], &root_path);
        probe_done.send(records.iter().all(|record| record.relation_anchor.is_some())).unwrap();
    });
    starting.recv().unwrap();

    // The caller pool has one worker. It can service this second job only
    // by re-entering while the first waits for the still-blocked probe pool.
    let (reentered, reentry) = mpsc::channel();
    caller.spawn(move || reentered.send(()).unwrap());
    reentry.recv().unwrap();

    let (promotion_done, promotion_result) = mpsc::channel();
    let target = source.clone();
    let promotion = std::thread::spawn(move || {
        let result = Promotion::begin([target]).map(drop);
        promotion_done.send(result).unwrap();
    });
    let before_probe = promotion_result.recv_timeout(Duration::from_secs(5));
    // Always release the probe workers, including when the old ownership
    // causes the promotion to wait. The test can then fail without hanging.
    resume.wait();
    promotion.join().unwrap();
    assert!(probe_result.recv().unwrap());
    fs::remove_file(source).unwrap();
    fs::remove_dir(root).unwrap();
    before_probe.expect("promotion waited on a probe that had not started").unwrap();
}

#[test]
fn refresh_rescans_when_output_is_published_after_enumeration() {
    use super::*;
    use crate::scan::scope::NativeDiscoveryScope;

    let root = crate::test_support::temp_file("catalog_publish_during_scan", b"");
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let scope = NativeDiscoveryScope::new(root.to_str().unwrap().to_owned(), None, Vec::new());
    let output = root.join("output");
    fs::create_dir(&output).unwrap();
    let file = output.join("result.zip");
    fs::write(&file, b"settled output").unwrap();
    let path = output.to_str().unwrap();

    let state = crate::watch_store::NativeWatchState::new();
    state.register_output_paths(&[path.to_owned()], &[]);
    let cache = root.with_extension("catalog");
    let cache_path = cache.to_str().unwrap();
    let catalog = Arc::new(NativeWatchCatalog::new(&state, Some(cache_path.to_owned())));
    let options = NativeDirectoryScanOptions::default();
    let during = Arc::clone(&catalog);
    // Publication and refresh must address the same catalog with either spelling.
    let publish_scope = NativeDiscoveryScope::new(format!("{}\\", scope.root), None, Vec::new());
    let publish_options = options.clone();
    let publish_key = crate::path_keys::resolved_path_key(&output);
    AFTER_CATALOG_SCAN.with(|hook| hook.set(Some(Box::new(move || {
        assert!(during.catalogs.try_lock().is_ok());
        assert!(during.candidate_paths(&publish_scope).is_empty());
        let published = during.publish_outputs([publish_key], std::slice::from_ref(&publish_scope), &publish_options, OutputOrigin::Foreground).unwrap();
        assert_eq!(published.len(), 1);
        let targets = &published[0].1;
        assert_eq!(targets.len(), 1);
        assert_eq!(during.published_stems(&publish_scope, targets), HashSet::from([String::from("result")]));
    }))));

    let (errors, arrivals, _) = options.catalog_update(&catalog, &scope, None, CatalogUpdate::Refresh).unwrap();
    assert!(errors.is_empty());
    // Published output retains its identity baseline for ordinary admission;
    // returning it for observation does not make it a new arrival.
    assert_eq!(arrivals, vec![file.to_str().unwrap().to_owned()]);
    assert_eq!(catalog.path_is_directory(&scope, path), Some(true));
    assert!(catalog.generated_observation(file.to_str().unwrap()).is_some());
    assert!(!catalog.is_owned(path));
    assert_eq!(catalog.candidate_paths(&scope), arrivals);
    let limited_scope = NativeDiscoveryScope::new(scope.root.clone(), Some(0), Vec::new());
    assert!(catalog.candidate_paths(&limited_scope).is_empty());

    catalog.commit(false);
    let mut policy = scope.clone();
    policy.exclude_roots(["ignored", "cache"].map(|name| root.join(name).to_string_lossy().into_owned()).into_iter());
    catalog.set_cursor(&policy, (1, [1; 16]), "volume".into(), 42, 99);
    let file_path = file.to_str().unwrap();
    let observation = catalog.observation(file_path).unwrap();
    catalog.remember_observation(file_path, observation.baseline, true);
    assert!(!catalog.commit_pending());

    catalog.close();
    assert!(catalog.error().is_none());
    let reopened = NativeWatchCatalog::new(&state, Some(cache_path.to_owned()));
    let mut reordered = scope.clone();
    reordered.exclude_roots(["CACHE", "ignored"].map(|name| root.join(name).to_string_lossy().into_owned()).into_iter());
    assert_eq!(reopened.cursor(&reordered, (1, [1; 16])), Some(("volume".into(), 42, 99)));
    assert_eq!(reopened.cursor(&scope, (1, [1; 16])), None);
    let output_key = crate::path_keys::path_key(&path.to_ascii_uppercase());
    assert!(reopened.generated_under_key(&scope, &output_key));
    assert!(reopened.generated_under_key(&scope, &crate::path_keys::path_key(file_path)));
    assert!(!reopened.generated_under_key(&scope, &crate::path_keys::path_key(root.join("out").to_str().unwrap())));
    // One event can cover an entire tree. Its child may also be named by
    // the same notification batch, but must only be validated once.
    let tree = reopened.generated_baselines(&scope, Some(std::iter::once(output.as_path())));
    assert_eq!(tree.len(), 1);
    assert_eq!(tree[0].1, file_path);
    assert_eq!(tree, reopened.generated_baselines(&scope, Some([file.as_path(), output.as_path()].into_iter())));

    // A newly configured nested root owns its own observation. Its parent's
    // generated baseline still matters to the original archive's retries.
    let nested = NativeDiscoveryScope::new(path.to_owned(), None, Vec::new());
    reopened.retain_roots(&[scope.clone(), nested]);
    assert!(reopened.observation(file_path).is_none());
    assert!(reopened.generated_observation(file_path).is_some());

    fs::remove_file(&file).unwrap();
    reopened.retire_consumed(std::iter::once(file.as_path()));
    reopened.flush().unwrap();
    drop(reopened);
    let reopened = NativeWatchCatalog::new(&state, Some(cache_path.to_owned()));
    assert!(!reopened.generated_under_key(&scope, &output_key));
    assert_eq!(reopened.path_is_directory(&scope, path), Some(true));
    drop(reopened);
    fs::remove_dir_all(cache).unwrap();
    fs::remove_dir(&output).unwrap();
    fs::remove_dir(&root).unwrap();
}

#[test]
fn paused_catalog_baseline_adopts_content_without_claiming_generated_output() {
    use super::*;
    use crate::scan::scope::NativeDiscoveryScope;

    let root = crate::test_support::temp_file("catalog_paused_baseline", b"");
    fs::remove_file(&root).unwrap();
    fs::create_dir(&root).unwrap();
    let file = root.join("kept.zip");
    fs::write(&file, b"completed original").unwrap();
    let scope = NativeDiscoveryScope::new(root.to_str().unwrap().to_owned(), None, Vec::new());
    let state = crate::watch_store::NativeWatchState::new();
    let catalog = NativeWatchCatalog::new(&state, None);
    let options = NativeDirectoryScanOptions::default();
    options.catalog_update(&catalog, &scope, None, CatalogUpdate::Adopt).unwrap();
    let original = catalog.observation(file.to_str().unwrap()).unwrap().baseline;
    fs::write(&file, b"changed while explicitly paused").unwrap();
    options.catalog_update(&catalog, &scope, file.to_str(), CatalogUpdate::Adopt).unwrap();
    let adopted = catalog.observation(file.to_str().unwrap()).unwrap().baseline;
    assert_ne!(adopted.size, original.size);
    let current = crate::postprocess::watch_candidate_for_path(&file, Some(adopted.change_usn)).unwrap().unwrap();
    assert!(!adopted.content_changed(&current));
    assert!(!catalog.is_owned(file.to_str().unwrap()));
    assert!(catalog.generated_observation(file.to_str().unwrap()).is_none());
    fs::write(&file, b"a later active edit remains eligible").unwrap();
    let (errors, arrivals, _) = options.catalog_update(&catalog, &scope, file.to_str(), CatalogUpdate::Refresh).unwrap();
    assert!(errors.is_empty());
    assert_eq!(arrivals, vec![file.to_str().unwrap().to_owned()]);
    let current = crate::postprocess::watch_candidate_for_path(&file, Some(adopted.change_usn)).unwrap().unwrap();
    assert!(adopted.content_changed(&current));
    // A deletion between enumeration and identity capture must retire the
    // earlier observation, even if the enumerated size and mtime match.
    let departing = file.clone();
    AFTER_CATALOG_SCAN.with(|hook| hook.set(Some(Box::new(move || fs::remove_file(departing).unwrap()))));
    options.catalog_update(&catalog, &scope, None, CatalogUpdate::Adopt).unwrap();
    assert!(catalog.observation(file.to_str().unwrap()).is_none());
    assert!(catalog.candidate_paths(&scope).is_empty());
    fs::remove_dir(&root).unwrap();
}

#[test]
fn concurrent_directory_probes_keep_filtered_rows_with_their_archive_evidence() {
    use super::*;
    use crate::scan::scope::NativeDiscoveryScope;

    let directory = crate::test_support::temp_file("directory_probe_projection", b"");
    fs::remove_file(&directory).unwrap();
    fs::create_dir(&directory).unwrap();
    let mut expected = HashSet::new();
    let empty_zip = [b"PK\x05\x06".as_slice(), &[0; 18]].concat();
    // The short part belongs to the first subtree. Keep it searchable by
    // row number without admitting the same suffix on a different stem.
    let tail = directory.join("a/payload.7z.003");
    for branch in ["a", "b", "c"] {
        let child = directory.join(branch);
        fs::create_dir(&child).unwrap();
        for index in 0..23 {
            let path = match (branch, index) {
                ("a", 0) => child.join("payload.7z.001"),
                ("a", 1) => tail.clone(),
                ("a", 3) => child.join("other.7z.003"),
                _ => child.join(format!("{index}.opaque")),
            };
            if index % 2 == 0 {
                fs::write(&path, &empty_zip).unwrap();
                expected.insert(path);
            } else {
                fs::write(path, b"other").unwrap();
            }
        }
    }
    expected.insert(tail.clone());
    let scope = NativeDiscoveryScope::new(directory.to_string_lossy().into_owned(), None, Vec::new());
    let size = empty_zip.len() as u64;
    let config = crate::core::config::Config::parse(&serde_json::json!({
        "filesystem": {"scan_filters_enabled": true, "scan_filters": [
            {"name":"size_range", "enabled":true, "min_bytes":size},
            {"name":"size_range", "enabled":true, "max_bytes":size},
            {"name":"mtime_range", "enabled":true, "start_utc":"1969-12-31T23:59Z", "end_utc":"9999-12-31T23:59Z"}
        ]}
    })).unwrap();
    let options = crate::pipeline::scan_options(&config, false).unwrap();
    let (filtered, raw) = options.scan_scope(&scope, None, true).unwrap();
    assert_eq!(raw.rows().len(), 72);
    assert!(filtered.rows().is_sorted());
    for row in filtered.rows().filter(|&row| !filtered.table.is_dir(row)) {
        let path = Path::new(&filtered.table.paths[row]);
        assert!(expected.remove(path), "{path:?}");
        assert!(filtered.contains_row(row));
        if path == tail { continue; }
        assert!(filtered.table.relation_anchors[row].as_ref().and_then(CheapAnchor::anchor)
            .is_some_and(|anchor| anchor.format == "zip"), "{path:?}");
    }
    assert!(expected.is_empty());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn recursive_manifest_projects_relative_files_and_filters_lossy_collisions() {
    use super::*;
    let files = [
        ("old�", 10, 1), ("dir/kept�", 10, 1), ("old�", 1, 1), (r"dir\kept�", 10, 1),
        ("dir/kept(1).bin", 10, 1), ("dir/failed", 10, 2), ("", 10, 2),
        ("../outside", 10, 1), (r"c:\outside", 10, 1), (r"\outside", 10, 2),
    ]
        .map(|(name, size, status)| (name, size, status, None, &[][..]));
    let pages = files.chunks(3).map(ManifestPage::new).collect();
    let (inventory, excluded) = NativeWorkerManifest::from_parts(pages, false, 91)
        .partial_inventory(r"\\?\C:\output\", true, true);
    assert_eq!(excluded, [r"\\?\C:\output\dir\failed"]);
    let (OutputSnapshot { filtered, raw, .. }, _) = inventory.unwrap().into_snapshot(&NativeDirectoryScanOptions {
        probe_plain: false, size_range: Some(NumericBounds { min: 10, max: 10 }), ..Default::default()
    });
    assert_eq!(raw.rows().len(), 5);
    assert_eq!(filtered.rows().collect::<Vec<_>>(), [3, 4]);
    assert_eq!(filtered.table.paths[3], r"\\?\C:\output\dir\kept�");
    assert_eq!(filtered.table.paths[4], r"\\?\C:\output\dir\kept(1).bin");
}

#[test]
fn rename_reuse_respects_parent_rules_and_short_volume_families() {
    use super::*;
    let config = crate::core::config::Config::parse(&serde_json::json!({
        "filesystem": {"scan_filters_enabled": true, "scan_filters": [
            {"name": "blacklist", "enabled": true, "paths": [{"value": "hold", "regex": false}]},
            {"name": "size_range", "enabled": true, "min_bytes": 100}
        ]}
    })).unwrap();
    let root = Path::new(r"C:\input");
    for deep in [false, true] {
        let options = crate::pipeline::scan_options(&config, deep).unwrap();
        let mut scratch = None;
        let mut reuse = |old: &str, new: &str, size| options.rename_preserves_filters(
            &mut scratch, root, &root.join(old), &root.join(new), size);
        assert_eq!(reuse(r"hold\sub\a.zip", r"sub\a.zip", 100), deep);
        assert_eq!(reuse(r"sub\a.zip", r"hold\sub\a.zip", 100), deep);
        assert_eq!(reuse("a.7z.002", "b.7z.002", 10), deep);
        assert!(reuse("a.7z.002", "a.7z.003", 10));
        assert!(reuse("a.7z.002", "b.7z.002", 100));
    }
}

#[test]
fn recursive_mtime_exclusion_precedes_split_size_exceptions() {
    use super::*;
    let files = [
        ("sub/same.7z.001", 100, 1), ("sub/same.7z.002", 1, 2), ("sub/old", 1, 1),
        ("keep.zip", 100, 2), ("keep.Z01", 1, 2), ("keep.zip.0000", 1, 2),
        ("keep.zip.001", 1, 2), ("keep.r01", 1, 2),
        ("good.7z", 100, 2), ("good.7z.1", 1, 2),
    ].map(|(name, size, time)| (name, size, 1, Some(time), &[][..]));
    let total = files.iter().map(|file| file.1).sum();
    let inventory = NativeWorkerManifest::from_parts(vec![ManifestPage::new(&files)], true, total)
        .into_output_stats(r"C:\out", true).unwrap().inventory.unwrap();
    let (OutputSnapshot { filtered, raw, .. }, _) = inventory.into_snapshot(&NativeDirectoryScanOptions {
        probe_plain: false,
        size_range: Some(NumericBounds { min: 100, max: 100 }),
        mtime_range: Some(NumericBounds { min: 2, max: 2 }),
        ..Default::default()
    });
    // Keep all three ZIP numbering schemes and the short 7z part.
    // A RAR part with the same stem has no matching anchor.
    assert_eq!(filtered.rows().collect::<Vec<_>>(), [3, 4, 5, 6, 8, 9]);
    assert_eq!(raw.rows().filter(|&i| raw.table.relation_member_eligible(i)).collect::<Vec<_>>(),
        [1, 3, 4, 5, 6, 7, 8, 9]);
}
