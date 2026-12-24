//! Completion counters must survive the real event writer, per physical root.
use serde_json::{json, Value};
use super::*;
use super::tests::completion_archive;
use std::fs;

#[test]
fn done_counts_survive_disk_per_root_without_counting_volume_aliases_twice() {
    const CHILD: &str = "SUNPACK_WATCH_DONE_COUNTS_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        // Isolate process-wide writable-data lookup in a copied child EXE.
        let marker = crate::test_support::temp_file("done_counts", b"");
        let base = marker.with_extension("workspace");
        fs::create_dir_all(&base).unwrap();
        let exe = base.join("sunpack-watch-test.exe");
        fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        let test = concat!("runtime::watch::completion_tests::",
            "done_counts_survive_disk_per_root_without_counting_volume_aliases_twice");
        let output = std::process::Command::new(exe).args(["--exact", test, "--nocapture"])
            .env(CHILD, &base).output().unwrap();
        assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        fs::remove_dir_all(base).unwrap();
        fs::remove_file(marker).unwrap();
        return;
    };
    let base = PathBuf::from(base);
    fs::create_dir_all(base.join("sunpack")).unwrap();
    fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
    fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
    let directory = base.join("state");
    let settings = Arc::new(Config::default());
    let journal = Arc::new(journal::Journal::open(&directory, 7).unwrap());
    // Completion does not need a broker or an SCM service. Keep the real
    // scheduler completion/WAL/log path without installing a system service.
    let mut scheduler = Scheduler {
        dedup_rebuild: None, dedup_job_id: 0,
        dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
        resuming: false, baseline_roots: HashSet::new(),
        candidate_diagnostics: CandidateDiagnostics::default(), admission_checkpoint: None,
        root_scope_records: HashMap::new(),
        cwd: base.clone(), root_file: base.join(ROOTS_FILE),
        roots: BTreeMap::new(), available_roots: HashSet::new(),
        settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
        catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
        options: None,
        deep_options: NativeDirectoryScanOptions::default(),
        passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
        root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
        parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
        pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
        active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
        tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
        external: Arc::default(), broker_lease: None,
    };
    let head_path = base.join("outer.001");
    let tail_path = base.join("outer.002");
    let other_path = base.join("other.zip");
    let shared = base.join("other.tail");
    let head = head_path.as_path();
    let tail = tail_path.as_path();
    let other = other_path.as_path();
    let mixed = base.join("mixed.001");
    let peer = base.join("mixed.002");
    let paths = [head, tail, other, &shared, &mixed, &peer];
    for path in paths { fs::write(path, b"archive").unwrap(); }
    let inputs = tests::admitted_inputs(paths.into_iter().map(|path|
        watch_candidate_for_path(path, None).unwrap().unwrap()));
    let group = |head: &Path, tail: &Path| Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![head.to_string_lossy().into(), tail.to_string_lossy().into()],
    });
    let outer = group(head, tail);
    let carrier = group(&mixed, &peer);
    // Retiring the provisional tail must not republish the terminal head
    // as a live blocker. Both segments still belong in history exactly once.
    scheduler.journal.commit(false, |_| {
        let mut old = observed_entry(&inputs[&key(&peer)].candidate, EntryStatus::SuspendedMissingVolume);
        old.payload_mut().source_group = Some(Arc::clone(&carrier));
        let mut changes = crate::watch_store::NativeWatchOperations::empty();
        changes.put_entry(Arc::new(old));
        Ok(changes)
    }).unwrap();
    // A shared candidate triggered both heads, but selection used it only
    // for "other". No admitted path is left to represent the second group.
    let sibling = base.join("sibling.001");
    let last = base.join("sibling.002");
    let groups = HashMap::from([
        (key(&sibling), group(&sibling, &shared)),
        (key(head), Arc::clone(&outer)), (key(tail), outer),
        (key(&mixed), Arc::clone(&carrier)), (key(&peer), carrier),
    ]);
    let outputs = BTreeMap::from([(key(&base.join("outer")), tail.to_string_lossy().into_owned())]);
    let mut full = completion_archive(head.to_str().unwrap(), 1, None);
    full.source_paths.push(tail.into());
    let mut partial = completion_archive(head.to_str().unwrap(), 1, Some(FailureKind::Damaged));
    partial.offset = 100;
    partial.partial = true;
    partial.source_paths.push(tail.into());
    let mut outcome = Outcome::default();
    // Shared discovery aliases have no unique group until actual selection.
    let mut selected = completion_archive(other.to_str().unwrap(), 1, None);
    selected.source_paths.push(shared.clone());
    let mut damaged = completion_archive(mixed.to_str().unwrap(), 1, Some(FailureKind::Damaged));
    damaged.offset = 100;
    damaged.source_paths.push(peer.clone());
    let mut discovered = completion_archive(sibling.to_str().unwrap(), 1, None);
    discovered.source_paths.push(last.clone());
    outcome.archives = vec![full, partial, discovered,
        completion_archive(base.join("outer/inner.zip").to_str().unwrap(), 2, None), selected,
        completion_archive(mixed.to_str().unwrap(), 1, None), damaged];
    let context = CompletionContext {
        batch: &WatchBatch {
            deep: true,
            password_signature: scheduler.passwords.snapshot().scope_signature(&base),
            ..tests::watch_batch("one-batch", &base)
        },
        inputs,
        dirty: HashMap::new(), groups,
    };
    scheduler.apply_completion(context, Completed {
        cancelled: false, result: Ok(outcome),  outputs,
    }).unwrap();
    scheduler.journal.flush().unwrap();
    let retained = scheduler.journal.state().entry_by_key(&key(&mixed)).unwrap();
    assert_eq!(retained.status, EntryStatus::FailedTerminal);
    assert!(retained.waits_for_layout());
    assert!(scheduler.journal.state().entry_by_key(&key(&peer)).is_none());
    // Read the actual compressed disk records, not the in-memory submitted JSON.
    let manifest: crate::io::display_store::Manifest = serde_json::from_slice(
        &fs::read(directory.join("events.json")).unwrap()).unwrap();
    let mut recorded = HashMap::new();
    let mut mixed_events = Vec::new();
    unsafe extern "C" {
        fn LZ4_decompress_safe(src: *const u8, dst: *mut u8, size: i32, capacity: i32) -> i32;
    }
    for run in &manifest.runs {
        let store = directory.join("events.json.store");
        let data = fs::read(store.join(format!("{}.data", run.name))).unwrap();
        let index = fs::read(store.join(format!("{}.index", run.name))).unwrap();
        for row in index.chunks_exact(crate::io::display_store::ENTRY_BYTES)
            .skip(run.head as usize).take((run.count - run.head) as usize)
        {
            let offset = u64::from_le_bytes(row[8..16].try_into().unwrap()) as usize;
            let packed = u32::from_le_bytes(row[16..20].try_into().unwrap()) as usize;
            let size = u32::from_le_bytes(row[20..24].try_into().unwrap()) as usize;
            assert!(packed > 0 && size > 0, "small completion record uses a normal block");
            let mut raw = vec![0; size];
            let block = &data[offset..offset + packed];
            assert_eq!(unsafe { LZ4_decompress_safe(block.as_ptr(), raw.as_mut_ptr(), packed as i32, size as i32) }, size as i32);
            let value: Value = rmp_serde::from_slice(&raw).unwrap();
            if value["path"].as_str() == mixed.to_str() && value.get("members").is_some() {
                assert_eq!(value["owner"], "one-batch");
                mixed_events.push(value["event"].as_str().unwrap().to_owned());
            }
            if value["event"] != "done" || value.get("members").is_some() { continue; }
            assert!(recorded.insert(key(value["path"].as_str().unwrap()), value).is_none());
        }
    }
    mixed_events.sort_unstable();
    assert_eq!(mixed_events, ["done", "failed_terminal"]);
    assert_eq!(recorded.len(), 3);
    assert_eq!(recorded[&key(&sibling)]["group"]["members"], json!([sibling, last]));
    assert_eq!(recorded[&key(head)]["success_count"], 2);
    assert_eq!(recorded[&key(head)]["partial_success_count"], 1);
    assert_eq!(recorded[&key(other)]["success_count"], 1);
    assert_eq!(recorded[&key(other)]["partial_success_count"], 0);
    drop(scheduler);
}

#[test]
#[ignore = "requires the real sunpack_gui_tests.exe; run by GUI/runtime CI"]
fn carrier_segments_keep_individual_cards_and_volume_sets() {
    use crate::event_log::{gui_contract::{gui_binary, project}, NativeEventLog};
    use crate::test_support::Directory;
    use crate::watch_store::{NativeWatchOperations, NativeWatchState};

    let binary = gui_binary();
    let root = Directory::new("gui_carrier_segments");
    let path = root.0.join("events.json");
    let carrier = root.0.join("carrier.bin");
    let primary = root.0.join("first.001");
    let tail = root.0.join("second.002");
    let other = root.0.join("third.001");
    for path in [&carrier, &primary, &tail, &other] {
        fs::write(path, b"source").unwrap();
    }
    let group = Arc::new(TaskGroup { multipart: true, path: primary.to_string_lossy().into_owned(),
        members: [&carrier, &primary, &tail, &other].map(|path| path.to_string_lossy().into_owned()).into(),
    });
    let groups = [&carrier, &primary, &tail, &other].into_iter()
        .map(|path| (key(path), Arc::clone(&group))).collect();
    let archive = |path: &Path, extra: &Path, offset, failure| {
        let mut result = completion_archive(path.to_str().unwrap(), 1, failure);
        result.source_paths.push(extra.into());
        result.offset = offset;
        result
    };
    let mut outcome = Outcome::default();
    outcome.archives = vec![
        archive(&carrier, &primary, 10, None),
        archive(&carrier, &tail, 100, Some(FailureKind::MissingVolume)),
        archive(&other, &carrier, 5, Some(FailureKind::Damaged)),
    ].into();
    let segments = |outcome: &Outcome| {
        let failures = outcome.input_failures();
        let (projected, _) = completion_archives(outcome, &BTreeMap::new(), &groups, &failures);
        let (rows, blockers) = completion_segments(projected[&key(&primary)].as_slice(), 1, &failures,
            crate::core::i18n::Language::Zh).unwrap();
        (rows, blockers.retryable())
    };
    let (blocked, retryable) = segments(&outcome);
    assert!(retryable);
    let layouts = blocked.iter().map(|row| TaskSegment {
        group: row.group.clone(), ..Default::default()
    }).collect();
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    log.shared().submit(TaskEvent {
        owner: Some("batch".into()), segments: Some(layouts),
        ..TaskEvent::processing(Arc::clone(&group))
    }).unwrap();
    log.flush().unwrap();
    let query = |name, status| project(&binary, &path, name, "", "", status)["rows"].as_array().unwrap().clone();
    let processing = query("", "taskProcessing");
    assert_eq!(processing.len(), 3);
    assert_eq!(processing.iter().filter(|row| row["name"] == "carrier.bin").count(), 2);
    assert_eq!(query("second.002", "taskProcessing")[0]["parts"], json!(["carrier.bin", "second.002"]));

    let watch = NativeWatchState::new();
    let candidate = watch_candidate_for_path(&primary, None).unwrap().unwrap();
    let mut entry = observed_entry(&candidate, EntryStatus::SuspendedMissingVolume);
    entry.payload_mut().source_group = Some(Arc::clone(&group));
    entry.payload_mut().segments = Some(blocked);
    let mut changes = NativeWatchOperations::empty();
    changes.put_entry(Arc::new(entry));
    watch.apply(&changes);
    log.recover(&watch);
    log.flush().unwrap();
    assert_eq!(query("", "taskWaiting")[0]["parts"], json!(["carrier.bin", "second.002"]));
    assert_eq!(query("", "taskSucceeded")[0]["parts"], json!(["carrier.bin", "first.001"]));
    assert_eq!(query("", "taskFailed")[0]["parts"], json!(["third.001", "carrier.bin"]));
    assert_eq!(query("", "").len(), 3);

    fs::remove_file(&tail).unwrap();
    log.shared().departed(&tail.to_string_lossy(), false);
    log.flush().unwrap();
    assert_eq!(query("", "taskWaiting")[0]["parts"], json!(["carrier.bin"]));
    log.recover(&watch);
    log.flush().unwrap();
    assert!(query("second.002", "").is_empty());
    assert_eq!(query("", "taskWaiting")[0]["parts"], json!(["carrier.bin"]));
    assert_eq!(query("", "taskSucceeded").len(), 1);

    outcome.archives = vec![
        archive(&carrier, &primary, 10, None),
        archive(&carrier, &tail, 100, None),
        archive(&other, &carrier, 5, Some(FailureKind::Damaged)),
    ].into();
    let (finished, retryable) = segments(&outcome);
    assert!(!retryable);
    log.shared().submit(TaskEvent {
        segments: Some(finished),
        ..TaskEvent::fixture(TaskKind::FailedTerminal, "", &primary)
    }).unwrap();
    log.flush().unwrap();
    drop(log);
    assert_eq!(query("", "").len(), 3);
    assert!(query("", "taskWaiting").is_empty());
    assert_eq!(query("", "taskSucceeded").len(), 2);
    assert_eq!(query("", "taskFailed").len(), 1);
}
