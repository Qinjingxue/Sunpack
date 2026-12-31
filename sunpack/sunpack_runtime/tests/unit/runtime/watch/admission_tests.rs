//! Real admission methods with a checkpoint-local barrier, not a simulated queue.
use serde_json::{json};
use super::*;
use std::os::windows::fs::OpenOptionsExt;
use std::process::Command;

type ReadinessHook = (String, Box<dyn FnOnce() + Send>);
static READINESS_HOOK: Mutex<Option<ReadinessHook>> = Mutex::new(None);

pub(super) fn before_readiness(path: &str) {
    let hook = {
        let mut slot = READINESS_HOOK.lock().unwrap();
        if slot.as_ref().is_some_and(|(target, _)| target == path) { slot.take() } else { None }
    };
    if let Some((_, hook)) = hook { hook(); }
}

pub(super) fn audit_scheduler(base: &Path, worker: PathBuf) -> Scheduler {
    let watched = base.join("input");
    fs::create_dir_all(&watched).unwrap();
    let root = key(&watched);
    let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
    let mut settings = Config::default();
    settings.post_extract.archive_cleanup_mode = crate::core::config::CleanupMode::Keep;
    let journal = Arc::new(journal::Journal::open(&base.join("state"), 7).unwrap());
    Scheduler {
        dedup_rebuild: None, dedup_job_id: 0,
        dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
        resuming: false, baseline_roots: HashSet::new(),
        candidate_diagnostics: CandidateDiagnostics::default(), admission_checkpoint: None,
        root_scope_records: HashMap::new(),
        cwd: base.into(), root_file: base.join(ROOTS_FILE),
        roots: BTreeMap::from([(root.clone(), (Root { enabled: true, path: watched, output: Some(base.join("output")),
            recursive: true, deep: false, scanned: true }, scope))]),
        available_roots: HashSet::from([root]),
        settings: Arc::new(settings), engine: Arc::new(Engine::new(worker)),
        catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
        options: Some(NativeDirectoryScanOptions::default()),
        deep_options: NativeDirectoryScanOptions::default(),
        passwords: BuiltinStore::fixture(base), hub: Arc::new(Hub::new()),
        root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
        parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
        pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
        active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
        tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
        external: Arc::default(), broker_lease: None,
    }
}

#[test]
fn dropping_scheduler_releases_published_catalog_for_only_its_journal() {
    let marker = crate::test_support::temp_file("watch_failed_start_catalog", b"");
    let base = marker.with_extension("watch");
    let mut old = audit_scheduler(&base.join("old"), base.join("unused-worker.exe"));
    let next = audit_scheduler(&base.join("next"), base.join("unused-worker.exe"));
    old.external = Arc::clone(&next.external);
    let external = Arc::clone(&next.external);
    let catalog = Arc::downgrade(&next.catalog);
    *external.current.write().unwrap() = Some(ExternalOutputs {
        journal: Arc::downgrade(&next.journal), catalog: Arc::clone(&next.catalog),
        scopes: Arc::from([]), options: next.deep_options.clone(), hub: Arc::downgrade(&next.hub),
    });
    drop(old);
    assert!(external.current.read().unwrap().is_some());
    // Opening can return after publishing this route, before run owns cleanup.
    drop(next);
    assert!(external.current.read().unwrap().is_none());
    assert!(catalog.upgrade().is_none());
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn dedup_rebuild_keeps_current_baseline_and_replaces_stale_generation() {
    let marker = crate::test_support::temp_file("watch_dedup_generation", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let mode = config::WatchDeduplication::FileId;
    Arc::make_mut(&mut scheduler.settings).watch.deduplication = mode;
    scheduler.roots.clear();
    let stamps = |generation| [("scope".into(), "volume".into(), generation)];
    let generation = {
        let mut index = scheduler.dedup.lock().unwrap();
        index.reset(mode, config::WatchDeduplicationScope::Root, Default::default()).unwrap();
        assert!(index.reconcile_journals(&stamps(1)).unwrap());
        index.begin_rebuild().unwrap();
        index.generation()
    };
    let cancel = Cancellation::new();
    scheduler.dedup_job_id = 1;
    scheduler.dedup_rebuild = Some(DedupRebuild {
        id: 1, generation, cancel: cancel.clone(), handle: None, roots: VecDeque::new(),
        baseline_paths: None,
    });
    scheduler.rebuild_dedup(false, false, false).unwrap();
    assert_eq!(scheduler.dedup_rebuild.as_ref().unwrap().generation, generation);
    assert!(!cancel.cancelled());

    assert!(scheduler.dedup.lock().unwrap().reconcile_journals(&stamps(2)).unwrap());
    scheduler.rebuild_dedup(false, false, false).unwrap();
    assert!(cancel.cancelled());
    assert!(scheduler.dedup_rebuild.is_none());
    assert!(!scheduler.dedup.lock().unwrap().needs_rebuild());
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn ordinary_commit_keeps_usn_identity_cache_until_idle_commit() {
    const CHILD: &str = "SUNPACK_USN_CACHE_LIFETIME_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("ordinary_commit_keeps_usn_identity_cache_until_idle_commit", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    scheduler.recovery_ids.insert("volume".into(), Default::default());
    scheduler.catalog.commit(false);
    assert_eq!(scheduler.recovery_ids.len(), 1);
    scheduler.commit_idle_catalog();
    assert!(scheduler.recovery_ids.is_empty());
}

#[test]
fn startup_catalog_rebuild_observes_replacements_before_skipping_blockers() {
    const CHILD: &str = "SUNPACK_CATALOG_REPLACEMENT_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("startup_catalog_rebuild_observes_replacements_before_skipping_blockers", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    scheduler.catalog = Arc::new(NativeWatchCatalog::new(scheduler.journal.state(),
        Some(base.join("catalog").to_string_lossy().into_owned())));
    let scope = scheduler.roots.values().next().unwrap().1.clone();
    let directory = base.join("input/intake");
    let incoming = base.join("incoming");
    fs::create_dir_all(&directory).unwrap();
    fs::create_dir(&incoming).unwrap();
    let unchanged = base.join("input/unchanged.zip");
    fs::write(&unchanged, b"unchanged").unwrap();
    let mut replaced = Vec::new();
    for (index, status) in [None, Some(EntryStatus::FailedPassword), Some(EntryStatus::SuspendedMissingVolume)].into_iter().enumerate() {
        let name = format!("archive-{index}.zip");
        let path = directory.join(&name);
        fs::write(&path, b"old bytes").unwrap();
        let original = fs::metadata(&path).unwrap();
        let replacement = incoming.join(name);
        fs::write(&replacement, b"new bytes").unwrap();
        fs::File::options().write(true).open(&replacement).unwrap()
            .set_times(fs::FileTimes::new().set_modified(original.modified().unwrap())).unwrap();
        let before = watch_candidate_for_path(&path, None).unwrap().unwrap();
        let after = watch_candidate_for_path(&replacement, None).unwrap().unwrap();
        assert_eq!((before.baseline.size, before.baseline.mtime), (after.baseline.size, after.baseline.mtime));
        assert_ne!(before.baseline.file_id, after.baseline.file_id);
        if let Some(status) = status {
            scheduler.journal.commit(false, |_| {
                let mut operations = crate::watch_store::NativeWatchOperations::empty();
                operations.put_entry(Arc::new(observed_entry(&before, status)));
                Ok(operations)
            }).unwrap();
        }
        replaced.push((before, after.baseline.file_id));
    }
    scheduler.options.as_ref().unwrap().catalog_update(&scheduler.catalog, &scope, None, CatalogUpdate::Inventory).unwrap();
    let stable = watch_candidate_for_path(&unchanged, None).unwrap().unwrap();
    for before in replaced.iter().map(|(before, _)| before).chain([&stable]) {
        scheduler.catalog.remember_observation(&before.path, before.baseline, true);
    }
    // An invalid journal forces the full recovery path without relying on a
    // Broker or timing a journal rollover. Ordinary USN replay is black-box tested.
    scheduler.catalog.set_cursor(&scope, output_identity(&scope.root).unwrap(), "retired-volume".into(), 0, 0);
    fs::rename(&directory, base.join("retired")).unwrap();
    fs::rename(&incoming, &directory).unwrap();
    scheduler.checkpoint_blocking(&HashMap::new(), true, true, &HashMap::new()).unwrap();
    assert_eq!(scheduler.pending.len(), replaced.len());
    assert!(!scheduler.pending.contains_key(&key(&unchanged)));
    for (before, current_id) in replaced {
        assert_eq!(scheduler.pending[&key(&before.path)].candidate.baseline.file_id, current_id);
    }
}

#[test]
fn watch_replays_a_generated_file_change_after_output_promotion() {
    const CHILD: &str = "SUNPACK_GENERATED_PROMOTION_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("watch_replays_a_generated_file_change_after_output_promotion", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let scope = scheduler.roots.values().next().unwrap().1.clone();
    let slot = base.join("output/retained");
    let sibling = base.join("output/sibling");
    let member = slot.join("member.txt");
    let other = sibling.join("other.txt");
    for path in [&member, &other] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"generated output").unwrap();
    }
    fs::write(slot.join("empty.txt"), b"").unwrap();
    let rewritten = slot.join("rewritten.txt");
    fs::write(&rewritten, b"old").unwrap();
    let outputs = [&slot, &sibling].map(|path| path.to_string_lossy().into_owned());
    scheduler.journal.state().register_output_paths(&outputs, &[]);
    scheduler.catalog.publish_outputs(&outputs, std::slice::from_ref(&scope),
        &scheduler.deep_options, OutputOrigin::Watch(scope.key())).unwrap();

    assert!(scheduler.catalog.bucket_keys(&scope, "empty").is_empty());
    assert_eq!(scheduler.catalog.bucket_keys(&scope, "rewritten").len(), 1);
    scheduler.content_changed(&key(&rewritten), false);
    assert!(scheduler.catalog.bucket_keys(&scope, "rewritten").is_empty());
    // Hold the real cleanup gate during the notification pass. Keep the old
    // member on disk so validating its identity necessarily hits the gate.
    let promotion = crate::io::resource_lifecycle::Promotion::begin([slot.clone()]).unwrap();
    fs::remove_file(&other).unwrap();
    let mut changes = RootChanges::default();
    changes.root_changed(scope.key(), [&member, &other].map(|path| (path.clone(), PathChange::default())));
    scheduler.observe_root_changes(&mut changes).unwrap();
    assert!(scheduler.catalog.generated_observation(member.to_str().unwrap()).is_some());
    assert!(scheduler.catalog.generated_observation(other.to_str().unwrap()).is_none());
    assert!(scheduler.hub.signals.lock().unwrap().changes.changed_roots.is_empty());

    crate::postprocess::remove_owned_tree(&slot).unwrap();
    drop(promotion);
    let mut resumed = std::mem::take(&mut scheduler.hub.signals.lock().unwrap().changes);
    assert_eq!(resumed.changed_roots.get(scope.key()), Some(&HashSet::from([member.clone()])));
    // A coalesced overflow still needs a root scan after the generated path
    // has been routed outside the ordinary input scope.
    let arrival = base.join("input/arrival.zip");
    fs::write(&arrival, b"new archive").unwrap();
    resumed.topology_changed(scope.key().to_owned());
    scheduler.observe_root_changes(&mut resumed).unwrap();
    assert!(scheduler.catalog.generated_observation(member.to_str().unwrap()).is_none());
    assert!(scheduler.pending.contains_key(&key(&arrival)));
}

#[test]
fn admission_rejects_capture_during_readiness_without_losing_deadline() {
    const CHILD: &str = "SUNPACK_READINESS_GENERATION_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("admission_rejects_capture_during_readiness_without_losing_deadline", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let source = base.join("input/disguised.part");
    fs::write(&source, b"first generation").unwrap();
    let id = key(&source);
    let root = key(&base.join("input"));
    scheduler.enqueue(&root, source.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    let tracker = scheduler.pending[&id].quiet.clone();
    tracker.set_seconds(30.0);
    let captured_tracker = tracker.clone();
    let hub = Arc::clone(&scheduler.hub);
    let changed_path = source.clone();
    *READINESS_HOOK.lock().unwrap() = Some((scheduler.pending[&id].candidate.path.clone(), Box::new(move || {
        // Publish on the native callback side after the quiet snapshot, before
        // readability returns. No timer or race-probability assertion.
        std::thread::spawn(move || {
            fs::write(&changed_path, b"second generation with more data").unwrap();
            captured_tracker.capture(&changed_path, &hub.claims, &key(&changed_path)).unwrap().unwrap();
        }).join().unwrap();
    })));
    let prepared = scheduler.prepare_ready_blocking(Instant::now(), 1).unwrap();
    assert!(READINESS_HOOK.lock().unwrap().is_none());
    assert!(prepared.is_empty(), "stale candidate bypassed the new quiet generation");
    let deadline = tracker.deadline().unwrap();
    assert!(deadline > Instant::now());
    assert_eq!(scheduler.pending[&id].due, deadline);
    assert!(scheduler.due.contains_key(&(deadline, id.clone())));
    // Expire the logical quiet deadline without a sleep. The current candidate
    // is admitted once, proving rejection did not strand the next generation.
    let ready = scheduler.prepare_ready_blocking(deadline, 1).unwrap();
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].1.candidate.baseline.size, fs::metadata(&source).unwrap().len());
    assert!(scheduler.pending.is_empty());
}

#[test]
fn sharing_backoff_recalculates_each_delay_and_limits_close_acceleration() {
    let now = Instant::now();
    let mut retry = BusyRetry::default();
    let at = |delay| now + Duration::from_millis(delay);
    assert!(retry.close_can_accelerate(at(100), now));

    retry.update(Readiness::Busy, Some(0.070), || now);
    assert_eq!(retry.until, Some(at(99)));
    retry.update(Readiness::Busy, Some(0.080), || now);
    assert_eq!(retry.until, Some(at(139)));
    assert!(!retry.close_can_accelerate(at(100), now));
    retry.update(Readiness::Busy, Some(0.240), || now);
    assert_eq!(retry.until, Some(at(209)));
    assert!(retry.close_can_accelerate(at(100), now));
    retry.update(Readiness::Busy, Some(0.070), || now);
    assert_eq!(retry.until, Some(at(185)));
    retry.update(Readiness::Busy, Some(0.240), || now);
    assert_eq!(retry.until, Some(at(220)));
    retry.update(Readiness::Busy, Some(0.070), || now);
    assert_eq!(retry.until, Some(at(185)));

    retry.update(Readiness::Ready, None, || now);
    assert_eq!(retry.until, None);
    retry.update(Readiness::Busy, None, || now);
    assert_eq!(retry.until, Some(at(107)));
}

#[test]
fn sharing_backoff_survives_writes_and_admits_after_release() {
    const CHILD: &str = "SUNPACK_WATCH_SHARING_RETRY_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("sharing_backoff_survives_writes_and_admits_after_release", CHILD);
        return;
    };
    use std::io::Write;
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let root = key(&base.join("input"));
    let source = base.join("input/download.001");
    let name = source.to_string_lossy().into_owned();
    let id = key(&source);
    let mut writer = fs::OpenOptions::new().create_new(true).write(true)
        .share_mode(7).open(&source).unwrap();
    writer.write_all(b"first chunk").unwrap();
    scheduler.enqueue(&root, name.clone(), CandidateAdmission::Retry).unwrap();

    // No notification or enqueue for this write. The strict open must fail
    // while the handle is held, but the fallback must still observe the bytes.
    writer.write_all(b" without notification").unwrap();
    let first = scheduler.pending[&id].due;
    assert!(scheduler.prepare_ready_blocking(first, 1).unwrap().is_empty());
    assert_eq!(scheduler.pending[&id].candidate.baseline.size, b"first chunk without notification".len() as u64);
    let retry = scheduler.pending[&id].busy_retry.until.unwrap();
    let first_delay = scheduler.pending[&id].busy_retry.delay_ms;
    assert!(first_delay > 0);

    // A normal same-object write can requeue the input but cannot force
    // a strict open before the busy floor.
    writer.write_all(b" more data").unwrap();
    scheduler.enqueue(&root, name, CandidateAdmission::Retry).unwrap();
    assert_eq!(scheduler.pending[&id].busy_retry.until, Some(retry));
    assert!(scheduler.prepare_ready_blocking(retry - Duration::from_millis(1), 1).unwrap().is_empty());
    assert_eq!(scheduler.pending[&id].busy_retry.delay_ms, first_delay);

    // Overlap two writers. Closing the first does not release the file or
    // start a new content timer while the second still holds write access.
    let mut resumed = fs::OpenOptions::new().write(true).share_mode(7).open(&source).unwrap();
    let reader = fs::File::open(&source).unwrap();
    drop(writer);
    let pending = &scheduler.pending[&id];
    pending.quiet.set_seconds(30.0);
    let content_due = pending.quiet.deadline().unwrap();
    let check_at = pending.due.max(content_due).max(retry);
    assert!(scheduler.prepare_ready_blocking(check_at, 1).unwrap().is_empty());
    let pending = &scheduler.pending[&id];
    assert!(pending.busy_retry.delay_ms > first_delay);
    assert_eq!(pending.due, content_due.max(pending.busy_retry.until.unwrap()));

    let due = scheduler.pending[&id].due;
    scheduler.candidate_diagnostics.admit(due, &id, 0);
    assert!(scheduler.candidate_diagnostics.paths.contains_key(id.as_str()));

    // The final in-place patch restores the timestamp and loses its directory
    // notification. The pending check must seal this version even with a
    // lingering reader. No extra capture or explicit CLOSE drives the check.
    let before = scheduler.pending[&id].candidate.baseline;
    let mtime = resumed.metadata().unwrap().modified().unwrap();
    resumed.write_all(b"final").unwrap();
    resumed.set_times(fs::FileTimes::new().set_modified(mtime)).unwrap();
    drop(resumed);
    let current = watch_candidate_for_path(&source, None).unwrap().unwrap().baseline;
    assert_eq!((current.size, current.mtime), (before.size, before.mtime));
    assert_ne!(current.change_usn, before.change_usn);
    let mut ready = scheduler.prepare_ready_blocking(due, 1).unwrap();
    if ready.is_empty() {
        let due = scheduler.pending[&id].due;
        ready = scheduler.prepare_ready_blocking(due, 1).unwrap();
    }
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].1.candidate.baseline, current);
    drop(reader);
    assert!(ready[0].1.busy_retry.until.is_none());
    assert!(scheduler.pending.is_empty());
    assert!(scheduler.candidate_diagnostics.deadline().is_none());
}

#[test]
fn retiring_last_pending_candidate_arms_idle_cleanup() {
    const CHILD: &str = "SUNPACK_RETIRED_ADMISSION_IDLE_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("retiring_last_pending_candidate_arms_idle_cleanup", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let source = base.join("input/disguised.part");
    fs::write(&source, b"archive generation").unwrap();
    scheduler.enqueue(&key(&base.join("input")), source.to_string_lossy().into_owned(),
        CandidateAdmission::Retry).unwrap();
    assert_eq!(scheduler.pending.len(), 1);
    assert!(scheduler.cache_deadline.is_none());
    fs::remove_file(source).unwrap();
    scheduler.dispatch_ready().unwrap();
    assert!(scheduler.pending.is_empty());
    assert!(scheduler.cache_deadline.is_some());

    // A file truncated before admission stays on disk. It must release
    // the transient catalog row even without a later deletion event.
    let empty = base.join("input/empty.part");
    let path = empty.to_str().unwrap();
    fs::write(&empty, b"unfinished").unwrap();
    scheduler.enqueue(&key(&base.join("input")), path.to_owned(), CandidateAdmission::Retry).unwrap();
    assert!(scheduler.catalog.observation(path).is_some());
    fs::write(&empty, b"").unwrap();
    scheduler.dispatch_ready().unwrap();
    assert!(scheduler.pending.is_empty() && scheduler.catalog.observation(path).is_none());
    assert!(scheduler.cache_deadline.is_some());

    let directory = base.join("input/removed");
    fs::create_dir(&directory).unwrap();
    let root = key(&base.join("input"));
    let paths = ["queued.zip", "recover.zip", "memory-only.zip"].map(|name| directory.join(name));
    for (path, admission) in paths.iter().zip([CandidateAdmission::Observe, CandidateAdmission::Retry]) {
        fs::write(path, b"archive generation").unwrap();
        scheduler.enqueue(&root, path.to_string_lossy().into_owned(), admission).unwrap();
    }
    scheduler.persist_candidates(BTreeMap::new(), true).unwrap();
    // A cursor checkpoint must preserve a durable observation while still
    // publishing a changed forced retry in the same transaction.
    let ordinary = key(&paths[0]);
    let saved = scheduler.journal.state().pending_by_key(&ordinary).unwrap();
    let forced = key(&paths[1]);
    scheduler.pending.get_mut(&forced).unwrap().candidate.baseline.change_usn += 1;
    scheduler.unpublished.extend([ordinary.clone(), forced.clone()]);
    let cursor = (1, 33);
    scheduler.persist_candidates(BTreeMap::from([("volume".to_owned(), cursor)]), true).unwrap();
    let state = scheduler.journal.state();
    assert_eq!(state.watch_cursor("volume"), Some(cursor));
    assert!(Arc::ptr_eq(&saved, &state.pending_by_key(&ordinary).unwrap()));
    assert!(state.pending_by_key(&forced).unwrap().baseline == scheduler.pending[&forced].candidate.baseline);
    let owner = paths[1].to_str().unwrap();
    let output = base.join("output/recover").to_string_lossy().into_owned();
    scheduler.journal.commit(true, |state| Ok(state.output_operation(owner,
        owner.to_owned(), output,
        OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap())).unwrap();
    fs::write(&paths[2], b"not yet committed").unwrap();
    scheduler.enqueue(&root, paths[2].to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    // A settled mixed carrier has no pending admission or volume waiter.
    let carrier = directory.join("settled.bin");
    fs::write(&carrier, b"carrier").unwrap();
    let candidate = watch_candidate_for_path(&carrier, None).unwrap().unwrap();
    let delivered = directory.join("delivered.bin");
    fs::write(&delivered, b"delivered").unwrap();
    let done = watch_candidate_for_path(&delivered, None).unwrap().unwrap();
    scheduler.journal.commit(true, |_| {
        let mut operations = crate::watch_store::NativeWatchOperations::empty();
        operations.put_entry(Arc::new(observed_entry(&candidate, EntryStatus::FailedTerminal)));
        operations.put_entry(Arc::new(observed_entry(&done, EntryStatus::Done)));
        Ok(operations)
    }).unwrap();
    fs::remove_dir_all(&directory).unwrap();
    let before = scheduler.journal.frontier_seq_for_test();
    scheduler.departed(directory.to_str().unwrap(), true, None).unwrap();
    assert!(scheduler.pending.is_empty() && scheduler.due.is_empty());
    assert_eq!(scheduler.journal.frontier_seq_for_test(), before + 1);
    assert!(scheduler.journal.state().pending(paths[0].to_str().unwrap()).is_none());
    assert!(scheduler.journal.state().entry(&candidate.path).is_none());
    assert!(scheduler.journal.state().entry(&done.path).is_none());
    assert!(scheduler.journal.state().pending(owner).unwrap().has_output_work());
}

#[test]
fn output_create_failure_recovers_durable_input_after_restart() {
    const CHILD: &str = "SUNPACK_OUTPUT_RECOVERY_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("output_create_failure_recovers_durable_input_after_restart", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let worker = crate::test_support::built_worker().expect("staged native worker required");
    let mut scheduler = audit_scheduler(&base, worker.clone());
    let source = base.join("input").join("archive.7z");
    let payload = base.join("payload.txt");
    fs::write(&payload, b"restored output permission").unwrap();
    let mut archive = sevenz_rust2::ArchiveWriter::create(&source).unwrap();
    archive.push_archive_entry(sevenz_rust2::ArchiveEntry::from_path(
        &payload, "payload.txt".into()), Some(fs::File::open(&payload).unwrap())).unwrap();
    archive.finish().unwrap();
    let original = fs::metadata(&source).unwrap().modified().unwrap();
    let output = base.join("output");
    fs::create_dir(&output).unwrap();
    struct DenyCreate(PathBuf);
    impl Drop for DenyCreate {
        fn drop(&mut self) {
            assert!(Command::new("icacls").arg(&self.0).args(["/remove:d", "*S-1-1-0"])
                .output().unwrap().status.success());
        }
    }
    assert!(Command::new("icacls").arg(&output).args(["/deny", "*S-1-1-0:(AD)"])
        .output().unwrap().status.success());
    let denied = DenyCreate(output.clone());
    assert_eq!(fs::create_dir(output.join("probe")).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    let root = key(&base.join("input"));
    scheduler.enqueue(&root, source.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    scheduler.dispatch_ready().unwrap();
    scheduler.drain_active(&mut Ok(())).unwrap();
    scheduler.journal.flush().unwrap();
    assert!(scheduler.journal.state().pending(source.to_str().unwrap()).is_some(),
        "mkdir failure deleted durable work: {}",
        display_events::read(&base.join("state/events.json")).unwrap());
    drop(scheduler);
    drop(denied);
    let mut restarted = audit_scheduler(&base, worker);
    assert!(restarted.roots[&root].0.scanned);
    // Invoke startup recovery directly, so no full scan or broker fallback can
    // rescue a lost pending record and make this test falsely pass.
    restarted.recover_pending(None).unwrap();
    assert!(restarted.pending.contains_key(&key(&source)));
    restarted.dispatch_ready().unwrap();
    restarted.drain_active(&mut Ok(())).unwrap();
    assert_eq!(fs::read(output.join("archive/payload.txt")).unwrap(), b"restored output permission");
    assert!(restarted.journal.state().pending(source.to_str().unwrap()).is_none());
    assert_eq!(fs::metadata(&source).unwrap().modified().unwrap(), original);
}

#[test]
fn stopped_watch_saves_conflicting_outputs_for_runtime_validation() {
    const CHILD: &str = "SUNPACK_WATCH_OUTPUT_CONFIG_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        let watch = Watch::new(Arc::new(|| {}));
        let first = base.join("first");
        let second = base.join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let output = base.join("output");
        let nested = output.join("nested");
        for (root, output) in [(&first, &output), (&second, &nested)] {
            let result = block_on(watch.add_async(
                &base, std::slice::from_ref(root), output.to_str(), false, false,
            )).unwrap();
            assert_eq!(result.paths.added, std::slice::from_ref(root));
        }
        let roots = read_roots(&roots_path(&base).unwrap()).unwrap();
        let error = validate_outputs(&roots).unwrap_err().to_string();
        for (root, output) in [(&first, &output), (&second, &nested)] {
            assert!(error.contains(&format!("{} -> {}", root.display(), output.display())));
        }
        let trailing = PathBuf::from(format!("{}\\", first.display()));
        let paths = std::slice::from_ref(&trailing);
        let added = block_on(watch.add_async(&base, paths, None, true, false)).unwrap();
        assert!(added.paths.added.is_empty());
        assert_eq!(added.paths.updated, std::slice::from_ref(&first));
        let removed = block_on(watch.remove_async(&base, paths)).unwrap();
        assert_eq!(removed.paths.removed, [first]);
        return;
    }
    run_isolated("stopped_watch_saves_conflicting_outputs_for_runtime_validation", CHILD);
}

#[test]
fn checkpoint_submits_the_first_ready_generation() {
    const CHILD: &str = "SUNPACK_ADMISSION_CHECKPOINT_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        for case in ["stable", "resnapshot", "content", "claim", "owned", "owned_content", "error", "stop"] {
            let directory = base.join(case);
            let watched = directory.join("watched");
            fs::create_dir_all(&watched).unwrap();
            let source = watched.join("input.zip");
            fs::write(&source, b"initial archive bytes").unwrap();
            let id = key(source.to_str().unwrap());
            let root_id = key(&watched);
            let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
            let settings = Arc::new(Config::default());
            let journal = Arc::new(journal::Journal::open(&directory.join("state"), 7).unwrap());
            let mut scheduler = Scheduler {
                dedup_rebuild: None, dedup_job_id: 0,
                dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
                resuming: false, baseline_roots: HashSet::new(),
                candidate_diagnostics: CandidateDiagnostics::default(),
                root_scope_records: HashMap::new(),
                admission_checkpoint: None,
                cwd: base.clone(), root_file: directory.join(ROOTS_FILE),
                roots: BTreeMap::from([(root_id.clone(), (Root { enabled: true, path: watched.clone(), output: None,
                    recursive: true, deep: false, scanned: true }, scope))]),
                available_roots: HashSet::from([root_id.clone()]),
                settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
                catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
                options: Some(NativeDirectoryScanOptions::default()),
                deep_options: NativeDirectoryScanOptions::default(),
                passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
                root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
                parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
                pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
                active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
                tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
                external: Arc::default(), broker_lease: None,
            };
            let source_text = source.to_str().unwrap();
            if case == "stable" {
                let candidate = watch_candidate_for_path(&source, None).unwrap().unwrap();
                scheduler.journal.commit(true, |_| {
                    let mut operations = crate::watch_store::NativeWatchOperations::empty();
                    operations.put_entry(Arc::new(observed_entry(&candidate, EntryStatus::Interrupted)));
                    Ok(operations)
                }).unwrap();
                scheduler.enqueue(&root_id, source_text.to_owned(), CandidateAdmission::Observe).unwrap();
                assert!(scheduler.pending.is_empty());
                scheduler.enqueue(&root_id, source_text.to_owned(), CandidateAdmission::ExplicitRetry).unwrap();
                assert!(scheduler.journal.state().entry(source_text).is_none());
            } else {
                scheduler.enqueue(&root_id, source_text.to_owned(), CandidateAdmission::Retry).unwrap();
            }
            let admitted = scheduler.pending[&id].candidate.clone();
            let held = Arc::new(Mutex::new(None));
            let held_in_check = Arc::clone(&held);
            let check_source = source.clone();
            let check_id = id.clone();
            scheduler.admission_checkpoint = Some(Box::new(move |scheduler| {
                assert!(!scheduler.pending.contains_key(&check_id), "ready generation was reinserted: {case}");
                assert!(scheduler.journal.state().pending(check_source.to_str().unwrap()).is_some(),
                    "admission must be durable before checkpoint/submit");
                if matches!(case, "content" | "owned_content") {
                    fs::write(&check_source, b"new and larger archive generation written after checkpoint").unwrap();
                    scheduler.enqueue(&root_id, check_source.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
                }
                if case == "claim" {
                    scheduler.hub.claims.lock().unwrap().insert(check_id.clone(), SmallOrderedSet::One(Arc::from("foreground")));
                }
                if case == "resnapshot" {
                    let file = fs::OpenOptions::new().write(true).open(&check_source).unwrap();
                    file.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(20)).unwrap();
                }
                if matches!(case, "owned" | "owned_content") {
                    let output = check_source.parent().unwrap().to_string_lossy().into_owned();
                    let identity = output_identity(&output).unwrap();
                    scheduler.journal.state().register_output_paths(&[output], &[&identity]);
                }
                if case == "stop" { scheduler.hub.stopped.store(true, Ordering::Release); }
                // Every case now conflicts with a second readiness probe. main
                // still submits its first batch, including new checkpoint events.
                *held_in_check.lock().unwrap() = Some(fs::OpenOptions::new().write(true)
                    .share_mode(7).open(&check_source).unwrap());
                assert!(!filesystem::watch_file_is_ready(check_source.to_str().unwrap()).unwrap());
                if case == "error" { return Err(io::Error::other("checkpoint publication failed")); }
                Ok(())
            }));
            let result = scheduler.dispatch_ready();
            assert_eq!(result.is_err(), case == "error", "{case}: {result:?}");
            assert!(scheduler.admission_checkpoint.is_none(), "checkpoint barrier not reached: {case}");
            if matches!(case, "error" | "stop") {
                assert!(scheduler.active.is_empty());
                assert!(scheduler.journal.state().pending(source_text).unwrap().baseline == admitted.baseline,
                    "failed/stopped admission lost its durable generation");
            } else if matches!(case, "owned" | "owned_content") {
                assert!(scheduler.active.is_empty());
                assert!(scheduler.journal.state().pending(source_text).is_none());
                if case == "owned_content" {
                    assert!(scheduler.pending[&id].candidate.baseline.size > admitted.baseline.size);
                    assert!(scheduler.unpublished.contains(&id), "retiring old admission cleared new generation's persistence");
                }
            } else if case == "claim" {
                assert!(scheduler.active.is_empty());
                assert_eq!(scheduler.pending[&id].candidate.baseline.size, admitted.baseline.size);
            } else {
                let active = scheduler.active.values().next().expect("first prepared batch was not submitted");
                let candidate = &active.inputs[&id].candidate;
                assert!(candidate.baseline.size == admitted.baseline.size && candidate.baseline.mtime == admitted.baseline.mtime,
                    "checkpoint substituted a different generation: {case}");
                if case == "stable" {
                    assert!(scheduler.catalog.observation_by_key(&id).unwrap().baseline == candidate.baseline,
                        "first checkpoint lost the accepted observation after submission");
                }
                if matches!(case, "content" | "owned_content") {
                    assert!(scheduler.pending[&id].candidate.baseline.size > admitted.baseline.size,
                        "checkpoint's new generation was lost");
                }
            }
            held.lock().unwrap().take();
            scheduler.hub.claims.lock().unwrap().clear();
            scheduler.hub.stop();
            scheduler.drain_active(&mut Ok(())).unwrap();
        }
        return;
    }
    run_isolated("checkpoint_submits_the_first_ready_generation", CHILD);
}

fn run_isolated(name: &str, child: &str) {
    // Isolate writable-data lookup and the existing empty BrokerLease drop,
    // like the Watch process-boundary tests.
    let marker = crate::test_support::temp_file("watch_admission", b"");
    let base = marker.with_extension("work");
    fs::create_dir_all(&base).unwrap();
    let module = module_path!().split_once("::").unwrap().1;
    let test = format!("{module}::{name}");
    let exe = base.join("sunpack-watch-test.exe");
    fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
    let output = Command::new(exe).args(["--exact", &test, "--nocapture"])
        .env(child, &base).output().unwrap();
    assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn usn_before_native_rename_keeps_the_blocker_on_the_new_path() {
    if std::env::var_os(sunpack_usn_core::PIPE_NAME_ENV).is_none() { return; }
    const CHILD: &str = "SUNPACK_WATCH_USN_BEFORE_RENAME";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("usn_before_native_rename_keeps_the_blocker_on_the_new_path", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    scheduler.broker_lease = Some(BrokerLease::acquire().unwrap());
    scheduler.catalog = Arc::new(NativeWatchCatalog::new(scheduler.journal.state(),
        Some(base.join("catalog").to_string_lossy().into_owned())));
    let watched = base.join("input");
    let old = watched.join("locked.zip");
    let new = watched.join("renamed.zip");
    fs::write(&old, b"awaiting password").unwrap();
    scheduler.checkpoint(&HashMap::new(), true, true).unwrap();
    let before = watch_candidate_for_path(&old, None).unwrap().unwrap();
    scheduler.catalog.remember_observation(&before.path, before.baseline, true);
    scheduler.journal.commit(false, |_| {
        let mut ops = crate::watch_store::NativeWatchOperations::empty();
        ops.put_entry(Arc::new(observed_entry(&before, EntryStatus::FailedPassword)));
        Ok(ops)
    }).unwrap();

    fs::rename(&old, &new).unwrap();
    scheduler.checkpoint(&HashMap::new(), true, false).unwrap();
    assert!(scheduler.pending.is_empty());
    let mut signals = Signals::default();
    signals.changes.root_changed(&key(&watched), [
        (old.clone(), PathChange::default()),
        (new.clone(), PathChange { event: Some(CandidateEvent::Moved(old)), ..PathChange::default() }),
    ]);
    scheduler.observe_root_changes(&mut signals.changes).unwrap();
    assert!(scheduler.pending.is_empty());
    let state = scheduler.journal.state();
    assert!(state.entry(&before.path).is_none());
    let moved = state.entry_by_key(&key(&new)).unwrap();
    assert_eq!(moved.status, EntryStatus::FailedPassword);
    assert_eq!(moved.baseline.file_id, before.baseline.file_id);
}

#[test]
fn rename_after_admission_keeps_the_undelivered_input_runnable() {
    let Ok(worker) = crate::test_support::built_worker() else { return; };
    let marker = crate::test_support::temp_file("watch_rename_admitted", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, worker);
    let watched = base.join("input");
    let root = key(&watched);
    let old = watched.join("sample.zip.part");
    let new = watched.join("sample.zip");
    fs::write(&old, b"download").unwrap();
    scheduler.options.as_ref().unwrap().catalog_update(&scheduler.catalog, &scheduler.roots[&root].1, None, CatalogUpdate::Refresh).unwrap();
    scheduler.enqueue(&root, old.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
    // The writer closes and renames after admission. Discovery loses the
    // old path before the scheduler receives the directory notification.
    let paths = (old.clone(), new.clone());
    scheduler.admission_checkpoint = Some(Box::new(move |_| fs::rename(paths.0, paths.1)));
    scheduler.dispatch_ready().unwrap();
    // Shutdown would first checkpoint the rename and mask the race.
    while !scheduler.active.is_empty() {
        let completed = scheduler.hub.wait_drain();
        scheduler.complete_roots(completed.roots).unwrap();
        scheduler.complete_requests(completed.completed).unwrap();
    }
    assert!(new.is_file());
    // A missing broker conservatively treats a new USN as a content change.
    // The old observation must also be gone when the rename is known to be pure.
    assert!(scheduler.catalog.observation_by_key(&key(&old)).is_none());
    let mut signals = Signals::default();
    signals.changes.root_changed(&root, [
        (old.clone(), PathChange::default()),
        (new.clone(), PathChange { event: Some(CandidateEvent::Moved(old)), ..PathChange::default() }),
    ]);
    scheduler.observe_root_changes(&mut signals.changes).unwrap();
    assert!(scheduler.pending.contains_key(&key(&new)));
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn watch_discovery_read_failure_retries_only_its_archive() {
    // Use the actual native worker at the same executable boundary as Watch.
    // Its installation is optional for standalone Rust library test runs.
    let Ok(worker) = crate::test_support::built_worker() else { return; };
    let marker = crate::test_support::temp_file("watch_discovery_io", b"");
    let base = marker.with_extension("work");
    let watched = base.join("input");
    let output = base.join("output");
    fs::create_dir_all(&watched).unwrap();
    let bad = watched.join("blocked.rar");
    let good = watched.join("blocked.7z");
    use crate::password::rar::rar5_header_decryption_tests::{hex_bytes, SINGLE_HP_HEX};
    fs::write(&bad, hex_bytes(SINGLE_HP_HEX)).unwrap();
    let payload = base.join("payload.txt");
    fs::write(&payload, b"independent input").unwrap();
    let mut archive = sevenz_rust2::ArchiveWriter::create(&good).unwrap();
    archive.push_archive_entry(sevenz_rust2::ArchiveEntry::from_path(
        &payload, "payload.txt".into()), Some(fs::File::open(&payload).unwrap())).unwrap();
    archive.finish().unwrap();

    let root = key(&watched);
    let mut scheduler = audit_scheduler(&base, worker);
    Arc::get_mut(&mut scheduler.settings).unwrap().embedded_scan.enabled = false;
    scheduler.passwords.append_password("secret", &[]).unwrap();
    scheduler.passwords.reload().unwrap();
    scheduler.options.as_ref().unwrap().catalog_update(&scheduler.catalog, &scheduler.roots[&root].1, None, CatalogUpdate::Refresh).unwrap();
    for path in [&good, &bad] {
        scheduler.enqueue(&root, path.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    }
    let protected = Arc::new(Mutex::new(None));
    let hold = Arc::clone(&protected);
    let failing = bad.clone();
    scheduler.admission_checkpoint = Some(Box::new(move |scheduler| {
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_WRITE};
        assert!(!scheduler.pending.contains_key(&key(&failing)));
        assert!(scheduler.journal.state().pending(failing.to_str().unwrap()).is_some());
        // Cache the native header in the checkpoint's current catalog. Hold
        // a real sharing conflict through the worker's password session open.
        let scope = &scheduler.roots[&root].1;
        scheduler.options.as_ref().unwrap().catalog_snapshot(
            &scheduler.catalog, scope, &crate::scan::catalog::catalog_stem(failing.to_str().unwrap()), |_| true,
        )?;
        *hold.lock().unwrap() = Some(fs::OpenOptions::new().write(true)
            .share_mode(FILE_SHARE_WRITE | FILE_SHARE_DELETE).open(&failing)?);
        Ok(())
    }));
    scheduler.dispatch_ready().unwrap();
    scheduler.drain_active(&mut Ok(())).unwrap();
    drop(protected);
    assert!(scheduler.pending.contains_key(&key(&bad)), "sharing error must requeue the affected archive");
    assert!(!scheduler.pending.contains_key(&key(&good)), "independent archive was retried");
    assert_eq!(fs::read(output.join("blocked/payload.txt")).unwrap(), b"independent input");
    drop(scheduler);
    crate::io::reader::release_reader_resources_under_roots(vec![watched.to_string_lossy().into_owned()]).unwrap();
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn recovery_scans_surviving_outputs_while_requeueing_missing_output_owner() {
    const CHILD: &str = "SUNPACK_SURVIVING_OUTPUT_RECOVERY_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        for case in ["source", "missing", "active"] {
            let directory = base.join(case);
            let watched = directory.join("watched");
            fs::create_dir_all(&watched).unwrap();
            let source = watched.join("owner.zip");
            fs::write(&source, b"outer archive").unwrap();
            let root_id = key(&watched);
            let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
            let settings = Arc::new(Config::default());
            let journal = Arc::new(journal::Journal::open(&directory.join("state"), 7).unwrap());
            let mut scheduler = Scheduler {
                dedup_rebuild: None, dedup_job_id: 0,
                dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
                resuming: false, baseline_roots: HashSet::new(),
                admission_checkpoint: None,
                candidate_diagnostics: CandidateDiagnostics::default(),
                root_scope_records: HashMap::new(),
                cwd: base.clone(), root_file: directory.join(ROOTS_FILE),
                roots: BTreeMap::from([(root_id.clone(), (Root { enabled: true, path: watched.clone(), output: None,
                    recursive: true, deep: false, scanned: true }, scope))]),
                available_roots: HashSet::from([root_id.clone()]),
                settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
                catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
                options: Some(NativeDirectoryScanOptions::default()),
                deep_options: NativeDirectoryScanOptions::default(),
                passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
                root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
                parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
                pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
                active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
                tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
                external: Arc::default(), broker_lease: None,
            };
            let owner = source.to_str().unwrap();
            let candidate = watch_candidate_for_path(&source, None).unwrap().unwrap();
            scheduler.journal.commit(true, |_| {
                Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                    [(owner.into(), candidate.baseline,
                        watched.to_string_lossy().into_owned(), None)],
                    false, watched.to_str().unwrap(), false,
                ))
            }).unwrap();
            if case == "active" {
                // The surviving outer archive cannot stand in for a nested
                // task that disappeared while owning uncommitted output.
                let output = watched.join("unfinished-output");
                let task = watched.join("missing-nested.zip");
                scheduler.journal.commit(true, |state| Ok(state.output_operation(owner,
                    task.to_string_lossy().into_owned(), output.to_string_lossy().into_owned(),
                    OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap())).unwrap();
                scheduler.recover_pending(None).unwrap();
                assert!(!output.exists());
                assert!(scheduler.journal.state().pending(owner).is_some());
                assert!(scheduler.pending.is_empty());
                continue;
            }
            let surviving = watched.join("surviving");
            let missing = watched.join("missing");
            for output in [&surviving, &missing] {
                for keep in [None, Some(true)] {
                    scheduler.journal.commit(true, |state| Ok(state.output_operation(owner,
                        output.to_string_lossy().into_owned(), output.to_string_lossy().into_owned(),
                        keep.map_or(OutputAction::Start { exclusive: false, unpublished: &mut None }, OutputAction::Finish))?.unwrap())).unwrap();
                }
            }
            let nested = surviving.join("unfinished.zip");
            fs::write(&nested, b"nested archive").unwrap();
            fs::remove_dir(&missing).unwrap();
            if case == "missing" { fs::remove_file(&source).unwrap(); }
            scheduler.recover_pending(None).unwrap();
            assert!(scheduler.journal.state().pending(owner).is_some(), "owner intent must survive");
            if case == "source" {
                assert_eq!(scheduler.pending.len(), 2);
                assert!(scheduler.pending.contains_key(&key(&source)));
                let recovery = scheduler.pending[&key(&nested)].recovery.as_ref().unwrap();
                assert_eq!(recovery.scope.key(), key(&surviving));
                assert_eq!(recovery.password_scope, watched);
                assert!(scheduler.journal.state().pending(nested.to_str().unwrap()).is_some());
            } else {
                assert!(scheduler.pending.is_empty(), "unrebuildable owner must remain durable");
            }
        }
        return;
    }
    run_isolated("recovery_scans_surviving_outputs_while_requeueing_missing_output_owner", CHILD);
}

#[test]
fn semantic_reload_recovers_pending_after_output_unlock() {
    use std::os::windows::fs::OpenOptionsExt;
    const CHILD: &str = "SUNPACK_RELOAD_PENDING_RECOVERY_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        let configuration = base.join("sunpack_advanced_config.json");
        fs::write(&configuration, br#"{"cli":{"language":"en"}}"#).unwrap();
        let directory = base.join("recovery");
        let watched = directory.join("watched");
        fs::create_dir_all(&watched).unwrap();
        let source = watched.join("owner.zip");
        fs::write(&source, b"outer archive").unwrap();
            let root_id = key(&watched);
            let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
            let settings = config::load_snapshot(&base).unwrap().config;
            let journal = Arc::new(journal::Journal::open(&directory.join("state"), 7).unwrap());
            let lease = BrokerLease::acquire().unwrap();
            let mut scheduler = Scheduler {
                dedup_rebuild: None, dedup_job_id: 0,
                dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
                resuming: false, baseline_roots: HashSet::new(),
                admission_checkpoint: None,
                candidate_diagnostics: CandidateDiagnostics::default(),
                root_scope_records: HashMap::new(),
                cwd: base.clone(), root_file: directory.join(ROOTS_FILE),
                roots: BTreeMap::from([(root_id.clone(), (Root { enabled: true, path: watched.clone(), output: None,
                    recursive: true, deep: false, scanned: true }, scope))]),
                available_roots: HashSet::from([root_id.clone()]),
                settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
                catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
                options: Some(NativeDirectoryScanOptions::default()),
                deep_options: NativeDirectoryScanOptions::default(),
                passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
                root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
                parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
                pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
                active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
                tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
                external: Arc::default(), broker_lease: Some(lease),
            };
            let owner = source.to_str().unwrap();
            let candidate = watch_candidate_for_path(&source, None).unwrap().unwrap();
            scheduler.journal.commit(true, |_| {
                Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                    [(owner.into(), candidate.baseline,
                        watched.to_string_lossy().into_owned(), None)],
                    false, watched.to_str().unwrap(), false,
                ))
            }).unwrap();

        write_roots(&scheduler.root_file, &[scheduler.roots[&root_id].0.clone()]).unwrap();
        let output = watched.join("interrupted-output");
        scheduler.journal.commit(true, |state| Ok(state.output_operation(owner,
            owner.to_owned(), output.to_string_lossy().into_owned(),
            OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap())).unwrap();
        let member = output.join("locked.txt");
        fs::write(&member, b"unfinished extraction").unwrap();
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&member).unwrap();
        scheduler.recover_pending(None).unwrap();
        assert!(scheduler.pending.is_empty());
        assert!(scheduler.journal.state().pending(owner).is_some());
        drop(lock);
        // Exercise the real shutdown checkpoint with an observer installed.
        // Its fallback scan can admit this source before WAL recovery runs.
        scheduler.rearm_root_observers(None).unwrap();
        fs::write(&configuration, br#"{"cli":{"language":"zh"}}"#).unwrap();
        assert!(scheduler.reload(&mut Some(Instant::now())).unwrap());
        assert!(!output.exists(), "semantic restart must retry interrupted cleanup");
        assert!(scheduler.pending.contains_key(&key(&source)), "unchanged durable work must be admitted again");

        // The live subscription must survive a root validation error during
        // an otherwise semantic reload.
        let original = Arc::clone(&scheduler.root_observers[&root_id].observer.changes);
        fs::write(&scheduler.root_file, format!("{} | | invalid\n", watched.display())).unwrap();
        fs::write(&configuration, br#"{"cli":{"language":"en"}}"#).unwrap();
        assert!(scheduler.reload(&mut Some(Instant::now())).is_err());
        let observer = &scheduler.root_observers[&root_id].observer;
        assert!(observer.alive() && Arc::ptr_eq(&observer.changes, &original));

        // Removing the last root must release the data scheduler, not discard
        // unfinished output ownership. Re-adding it loads the same durable work.
        let root = scheduler.roots[&root_id].0.clone();
        let old_journal = Arc::clone(&scheduler.journal);
        let old_scopes = Arc::from([scheduler.roots[&root_id].1.clone()]);
        write_roots(&scheduler.root_file, std::slice::from_ref(&root)).unwrap();
        let held_output = watched.join("held-output");
        scheduler.journal.commit(true, |state| Ok(state.output_operation(owner,
            owner.to_owned(), held_output.to_string_lossy().into_owned(), OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap())).unwrap();
        let held_member = held_output.join("locked.txt");
        fs::write(&held_member, b"unfinished output").unwrap();
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(&held_member).unwrap();
        let receipt = Arc::downgrade(&scheduler.journal.state().pending(owner).unwrap());
        let broker = Arc::downgrade(scheduler.broker_lease.as_ref().unwrap());
        write_roots(&scheduler.root_file, &[]).unwrap();
        scheduler.reload(&mut Some(Instant::now())).unwrap();
        assert!(scheduler.journal.suspended());
        assert!(broker.upgrade().is_none(), "rootless shell retained the Broker lease");
        assert!(scheduler.pending.is_empty() && scheduler.journal.state().pending_items().is_empty());
        assert!(receipt.upgrade().is_none(), "idle shell retained recovery receipts");
        assert!(scheduler.external.current.read().unwrap().is_none());
        // A CLI create that captured the prior publication must still create
        // its output if the final root is removed before it reaches the gate.
        let watch = Watch::new(Arc::new(|| {}));
        *watch.external.current.write().unwrap() = Some(ExternalOutputs {
            journal: Arc::downgrade(&old_journal), scopes: old_scopes,
            catalog: Arc::clone(&scheduler.catalog), options: scheduler.deep_options.clone(), hub: Arc::downgrade(&scheduler.hub),
        });
        let foreground_output = watched.join("foreground-output");
        crate::pipeline::block_on(watch.register_external_output(&foreground_output, true)).unwrap();
        assert!(foreground_output.is_dir());
        fs::remove_dir(&foreground_output).unwrap();
        scheduler.password_update(false).unwrap();
        scheduler.journal.rebuild_log().unwrap();
        scheduler.journal.flush().unwrap();
        drop(held);
        write_roots(&scheduler.root_file, &[root]).unwrap();
        scheduler.reload(&mut Some(Instant::now())).unwrap();
        assert!(!scheduler.journal.suspended());
        assert!(scheduler.broker_lease.is_some());
        assert!(!held_output.exists(), "re-attached scheduler lost output cleanup intent");
        assert!(scheduler.pending.contains_key(&key(&source)));
        return;
    }
    run_isolated("semantic_reload_recovers_pending_after_output_unlock", CHILD);
}

#[test]
fn password_retry_keeps_existing_quiet_and_checks_failure_snapshot() {
    use std::time::Duration;
    const CHILD: &str = "SUNPACK_PASSWORD_RETRY_QUIET_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        let directory = base.join("password");
        let watched = directory.join("watched");
        fs::create_dir_all(&watched).unwrap();
        let source = watched.join("input.7z.001");
        fs::write(&source, b"old archive").unwrap();
        let id = key(source.to_str().unwrap());
        let root_id = key(&watched);
        let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
        let settings = Arc::new(Config::default());
        let journal = Arc::new(journal::Journal::open(&directory.join("state"), 7).unwrap());
        let mut scheduler = Scheduler {
            dedup_rebuild: None, dedup_job_id: 0,
            dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
            resuming: false, baseline_roots: HashSet::new(),
            candidate_diagnostics: CandidateDiagnostics::default(),
            root_scope_records: HashMap::new(),
            admission_checkpoint: None,
            cwd: base.clone(), root_file: directory.join(ROOTS_FILE),
            roots: BTreeMap::from([(root_id.clone(), (Root { enabled: true, path: watched.clone(), output: None,
                recursive: true, deep: false, scanned: true }, scope))]),
            available_roots: HashSet::from([root_id.clone()]),
            settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
            catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
            options: Some(NativeDirectoryScanOptions::default()),
            deep_options: NativeDirectoryScanOptions::default(),
            passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
            root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
            parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
            pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
            active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
            tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
            external: Arc::default(), broker_lease: None,
        };
        let path = source.to_str().unwrap();
        let failed = watch_candidate_for_path(&source, None).unwrap().unwrap();
        let password_failure = |row: &WatchCandidateRow| {
            let mut entry = observed_entry(row, EntryStatus::FailedPassword);
            entry.failure_kind = Some(FailureKind::WrongPassword);
            entry.payload_mut().password_signature = Some("".into());
            let mut operations = crate::watch_store::NativeWatchOperations::empty();
            operations.put_entry(Arc::new(entry));
            Ok(operations)
        };
        scheduler.journal.commit(true, |_| password_failure(&failed)).unwrap();
        fs::write(&source, b"archive still being downloaded").unwrap();
        scheduler.enqueue(&root_id, path.into(), CandidateAdmission::Observe).unwrap();
        let pending = scheduler.pending.get_mut(&id).unwrap();
        scheduler.due.remove(&(pending.due, id.clone()));
        pending.quiet.set_seconds(10.0);
        pending.due = Instant::now() + Duration::from_secs(10);
        scheduler.due.insert((pending.due, id.clone()), ());
        let before = Instant::now();
        scheduler.retry_password_failures(&scheduler.passwords.snapshot(), None, "password_retry").unwrap();
        assert!(scheduler.pending[&id].due >= before + Duration::from_secs(9));

        // A new pending also must not use the old password failure shortcut
        // when only its latest catalog observation matches the input.
        let pending = scheduler.pending.remove(&id).unwrap();
        scheduler.due.remove(&(pending.due, id.clone()));
        let before = Instant::now();
        scheduler.observe_candidate_with_quiet(&root_id, path.into(),
            CandidateAdmission::PasswordRetry, None, None, Some(pending.quiet)).unwrap();
        assert!(scheduler.pending[&id].due >= before + Duration::from_secs(9));

        // A stable, matching password failure with no pending remains immediate.
        let candidate = scheduler.pending[&id].candidate.clone();
        scheduler.journal.commit(true, |_| password_failure(&candidate)).unwrap();
        let pending = scheduler.pending.remove(&id).unwrap();
        scheduler.due.remove(&(pending.due, id.clone()));
        scheduler.retry_password_failures(&scheduler.passwords.snapshot(), None, "password_retry").unwrap();
        drop(pending);
        assert!(scheduler.pending[&id].due <= Instant::now());

        // A newly arrived volume retries its stable head. This must keep the
        // learned wait without recording a new content event for the head.
        let pending = scheduler.pending.remove(&id).unwrap();
        scheduler.due.remove(&(pending.due, id.clone()));
        drop(pending);
        let (_, scope) = &scheduler.roots[&root_id];
        scheduler.scan_options(false).unwrap()
            .catalog_update(&scheduler.catalog, scope, None, CatalogUpdate::Inventory).unwrap();
        scheduler.catalog.remember_observation(path, candidate.baseline, false);
        let summary = crate::scan::catalog::QuietSummary {
            seconds: 10.0, last: Some(2.0), cadence: 1.0, tentative: 0.0,
        };
        scheduler.catalog.retire_observation(path, summary, true);
        assert_eq!(scheduler.catalog.observation(path).unwrap().quiet, summary);
        scheduler.journal.commit(true, |_| {
            let entry = observed_entry(&candidate, EntryStatus::SuspendedMissingVolume);
            let mut operations = crate::watch_store::NativeWatchOperations::empty();
            operations.put_entry(Arc::new(entry));
            Ok(operations)
        }).unwrap();
        let tail = watched.join("input.7z.002");
        fs::write(&tail, b"new split volume").unwrap();
        let before = Instant::now();
        scheduler.observe_file_changes_blocking(
            &HashMap::from([(root_id.clone(), HashSet::from([tail.clone()]))]),
            &mut HashMap::from([(tail, PathChange { event: Some(CandidateEvent::Created), ..PathChange::default() })]),
            &HashSet::new(),
        ).unwrap();
        assert!(!scheduler.pending.contains_key(&id), "an unrelated invalid tail must not execute the blocker");
        scheduler.observe_candidate_with_event(&root_id, path.into(), CandidateAdmission::Retry,
            None, None, None, Some(&CandidateEvent::Business("volume_changed")), None).unwrap();
        assert!(scheduler.pending[&id].due >= before + Duration::from_secs(9),
            "quiet summary after volume arrival: {:?}", scheduler.pending[&id].quiet.summary());
        assert_eq!(scheduler.pending[&id].quiet.summary(), summary);
        let pending = scheduler.pending.remove(&id).unwrap();
        scheduler.due.remove(&(pending.due, id.clone()));
        scheduler.observe_candidate_with_quiet(&root_id, path.into(),
            CandidateAdmission::CrashRecovery, None, None, Some(pending.quiet)).unwrap();
        assert!(scheduler.pending[&id].due <= Instant::now());
        return;
    }
    run_isolated("password_retry_keeps_existing_quiet_and_checks_failure_snapshot", CHILD);
}

#[test]
fn volume_retry_retires_only_the_tail_version_it_extracted() {
    let marker = crate::test_support::temp_file("watch_volume_retry", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let dir = base.join("input");
    let head = dir.join("split.001");
    let tail = dir.join("split.003");
    let snapshot = |path: &Path, bytes: &[u8]| {
        fs::write(path, bytes).unwrap();
        watch_candidate_for_path(path, None).unwrap().unwrap()
    };
    let first = snapshot(&head, b"head");
    let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![first.path.clone(), tail.to_string_lossy().into_owned()] });
    let peer = snapshot(&dir.join("split.other"), b"peer");
    for (shared, later_write) in [(false, false), (true, false), (true, true), (false, true)] {
        let mut claimed = ClaimedSources::default();
        let partial = snapshot(&tail, b"part");
        claimed.capture(&group.path, &group.members, vec![Some(first.clone()), Some(partial)]).unwrap();
        // A queued write predates the replacement's lease. A subsequent
        // write, if any, belongs to another delivery.
        let queued = snapshot(&tail, b"partial");
        scheduler.pending.insert(key(&tail), Pending {
            candidate: queued, root: key(&dir), quiet: quiet::Activity::default(),
            due: Instant::now(), busy_retry: BusyRetry::default(), force: false, recovery: None,
        });
        let final_tail = snapshot(&tail, b"partial plus end");
        let mut groups = SourceGroups::default();
        let keys = claimed.capture(&group.path, &group.members, vec![Some(first.clone()), Some(final_tail.clone())]).unwrap();
        groups.insert_claim(group.clone(), &keys);
        let mut archive = super::tests::completion_archive(&first.path, 1, None);
        archive.source_paths.push(tail.clone());
        let mut outcome = Outcome::default();
        outcome.archives.push(archive);
        let mut generations: SourceGenerations = [&head, &tail].into_iter()
            .map(|path| (key(path), crate::io::reader::capture_file_generation(path).unwrap())).collect();
        let latest = if later_write { snapshot(&tail, b"partial plus NEW") } else { final_tail };
        if shared && later_write {
            // Model two writes in the same filesystem clock tick, independent of host speed.
            generations.get_mut(&key(&tail)).unwrap().change_time =
                crate::io::reader::capture_file_generation(&tail).unwrap().change_time;
        }
        scheduler.hub.completed_families.remember(generations.clone(), false, 1, &outcome.archives, None);
        if shared {
            // Both heads lease the tail but only the first actually reads it.
            // The other lease may already see a same-length replacement.
            let other = Arc::new(TaskGroup { multipart: true, path: peer.path.clone(),
                members: vec![peer.path.clone(), latest.path.clone()] });
            let keys = claimed.capture(&other.path, &other.members, vec![Some(peer.clone()), Some(latest)]).unwrap();
            groups.insert_claim(other, &keys);
        }
        scheduler.apply_completion(CompletionContext {
            batch: &WatchBatch { max_depth: 1, claimed: Mutex::new(claimed), ..tests::watch_batch("retry", &dir) },
            inputs: tests::admitted_inputs([first.clone()]),
            dirty: HashMap::from([(key(&tail), DeferredChange::default())]),
            groups: groups.into_aliases(),
        }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
        if !later_write {
            assert!(scheduler.prepare_ready(Instant::now(), 4).unwrap().is_empty());
            assert!(scheduler.hub.completed_families.contains(&generations, false, 1),
                "stale pending tail invalidated the delivered group, shared={shared}");
        }
        assert_eq!(scheduler.pending.contains_key(&key(&tail)), later_write);
        scheduler.hub.completed_families.invalidate(&key(&tail), false);
    }
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn completing_volume_alias_preserves_independently_admitted_head() {
    let marker = crate::test_support::temp_file("watch_alias_owner", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let directory = base.join("input");
    let head = directory.join("archive.part1.exe");
    let tail = directory.join("archive.part2.rar");
    let candidates = [&head, &tail].map(|path| {
        fs::write(path, b"volume").unwrap();
        watch_candidate_for_path(path, None).unwrap().unwrap()
    });
    scheduler.journal.commit(true, |_| Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
        candidates.iter().map(|c| (c.path.clone(), c.baseline, directory.to_string_lossy().into_owned(), None)),
        false, "", false,
    ))).unwrap();
    let [first, last] = candidates;
    scheduler.active_paths.insert(key(&head), Arc::from("head-request"));
    scheduler.active_paths.insert(key(&tail), Arc::from("tail-request"));
    let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(), members: vec![first.path.clone(), last.path.clone()] });
    let mut archive = super::tests::completion_archive(&first.path, 1, None);
    archive.source_paths.push(tail.clone());
    // Before scheduler completion the output callback only sees this
    // request's admissions. Its selected peer is still another WAL owner.
    let winner = WatchObserver {
        dedup: None, catalog: Arc::clone(&scheduler.catalog),
        journal: Arc::clone(&scheduler.journal), outputs: Mutex::default(), hub: Arc::clone(&scheduler.hub),
        batch: Arc::new(WatchBatch {
            groups: Mutex::new(SourceGroups {
                owners: HashMap::from([(key(&tail), SourceOwner::from(last.path.as_str()))]), ..Default::default()
            }),
            ..tests::watch_batch("tail-request", &directory)
        }),
    };
    winner.claim_sources(&head, &group.members, 1, std::iter::empty(), vec![Some(first.clone()), Some(last.clone())]).unwrap();
    scheduler.hub.claims.lock().unwrap().get_mut(&key(&head)).unwrap().insert(Arc::from("head-request"));
    let output = base.join("winner");
    block_on(winner.register_output(&archive, &output, true)).unwrap();
    archive.output = Some(output);
    winner.prepare_finished_output(&archive, None, Some(CleanupReceipt { id: 1, sources: &[] })).unwrap();
    drop(winner);
    let mut outcome = Outcome::default();
    outcome.archives.push(archive);
    let (outcome, _) = scheduler.apply_completion(CompletionContext {
        batch: &WatchBatch { max_depth: 1, ..tests::watch_batch("tail-request", &directory) },
        inputs: tests::admitted_inputs([last]), dirty: HashMap::new(),
        groups: HashMap::from([(key(&tail), Arc::clone(&group)), (key(&head), group)]),
    }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
    assert!(scheduler.journal.state().pending(tail.to_str().unwrap()).is_none());
    assert!(scheduler.hub.claims.lock().unwrap()[&key(&head)].iter().map(AsRef::as_ref).eq(["head-request"]));
    let observer = WatchObserver {
        dedup: None, catalog: Arc::clone(&scheduler.catalog),
        journal: Arc::clone(&scheduler.journal), outputs: Mutex::default(), hub: Arc::clone(&scheduler.hub),
        batch: Arc::new(WatchBatch {
            groups: Mutex::new(SourceGroups {
                owners: HashMap::from([(key(&head), SourceOwner::from(first.path.as_str()))]), ..Default::default()
            }),
            ..tests::watch_batch("head-request", &directory)
        }),
    };
    crate::pipeline::block_on(observer.register_output(&outcome.archives[0], &base.join("extracted"), true)).unwrap();
    // An invalidated recovery source can be reported while extraction owns
    // the output. Its rollback receipt must remain with the in-flight request.
    scheduler.retire_recovery(std::iter::once(first.path.clone())).unwrap();
    assert!(scheduler.journal.state().pending(&first.path).unwrap().has_output_work());
    drop(observer);
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn password_reload_during_extraction_retries_the_completed_blocker() {
    let marker = crate::test_support::temp_file("watch_password_during_request", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let directory = base.join("input");
    let source = directory.join("locked.7z");
    fs::write(&source, b"input").unwrap();
    let source = source.to_str().unwrap();
    let signature = scheduler.passwords.snapshot().scope_signature(&directory);
    let context = CompletionContext {
        batch: &WatchBatch { max_depth: 1, password_signature: signature.clone(), ..tests::watch_batch("request", &directory) },
        inputs: tests::admitted_inputs([watch_candidate_for_path(Path::new(source), None).unwrap().unwrap()]), dirty: HashMap::new(), groups: HashMap::new(),
    };
    scheduler.passwords.append_password("added after admission", std::slice::from_ref(&directory)).unwrap();
    scheduler.passwords.reload().unwrap();
    let mut outcome = Outcome::default();
    outcome.archives.push(super::tests::completion_archive(source, 1, Some(FailureKind::WrongPassword)));
    scheduler.apply_completion(context, Completed {
        cancelled: false, result: Ok(outcome), outputs: BTreeMap::new(),
    }).unwrap();
    let entry = scheduler.journal.state().entry(source).unwrap();
    assert_eq!(entry.password_signature(), Some(signature.as_str()));
    assert!(scheduler.pending.contains_key(&key(source)));
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[path = "../../../fixtures/support/display_events.rs"]
mod display_events;

#[test]
fn watch_display_reader_requires_a_committed_live_revision() {
    use crate::test_support::Directory;
    use crate::io::display_store::Store;
    use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;

    let root = Directory::new("watch_display_revision");
    let path = root.0.join("events.json");
    let mut store = Store::open(path.clone()).unwrap();
    let update = |store: &mut Store, ts| {
        let event = TaskEvent { ts: ts as f64, ..TaskEvent::new(TaskKind::ProcessingStarted, "task.zip") };
        store.update_live([("task".into(), Some(Arc::new(event)))], false, None).unwrap();
    };
    update(&mut store, 1);
    store.publish().unwrap();
    update(&mut store, 2);
    // The new row already decodes, but the manifest still describes the old one.
    let error = display_events::read(&path).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION as i32));
    store.publish().unwrap();
    let events = display_events::read(&path).unwrap();
    assert_eq!(events["live"].as_array().unwrap().len(), 1);
    assert_eq!(events["live"][0]["ts"], 2.0);
}

#[test]
fn native_event_provenance_survives_ordinary_and_checkpoint_admission() {
    const CHILD: &str = "SUNPACK_WATCH_EVENT_PROVENANCE_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        // This child owns its environment. Force the real missing-Broker
        // fallback regardless of the parent's installed test service.
        unsafe {
            let suffix = format!("MissingCursor_{}", std::process::id());
            std::env::set_var(sunpack_usn_core::SERVICE_NAME_ENV,
                format!("{}{suffix}", sunpack_usn_core::TEST_SERVICE_NAME_PREFIX));
            std::env::set_var(sunpack_usn_core::PIPE_NAME_ENV,
                format!("{}{suffix}", sunpack_usn_core::TEST_PIPE_NAME_PREFIX));
        }
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        let directory = base.join("events");
        let watched = directory.join("watched");
        fs::create_dir_all(&watched).unwrap();
        let root_id = key(&watched);
        let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
        let settings = Arc::new(Config::default());
        let journal = Arc::new(journal::Journal::open(&directory.join("state"), 7).unwrap());
        let mut scheduler = Scheduler {
            dedup_rebuild: None, dedup_job_id: 0,
            dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
            resuming: false, baseline_roots: HashSet::new(),
            candidate_diagnostics: CandidateDiagnostics::default(),
            root_scope_records: HashMap::new(),
            admission_checkpoint: None,
            cwd: base.clone(), root_file: directory.join(ROOTS_FILE),
            roots: BTreeMap::from([(root_id.clone(), (Root { enabled: true, path: watched.clone(), output: None,
                recursive: true, deep: false, scanned: true }, scope))]),
            available_roots: HashSet::from([root_id.clone()]),
            settings, engine: Arc::new(Engine::new(base.join("unused-worker.exe"))),
            catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)), recovery_ids: HashMap::new(), journal,
            options: Some(NativeDirectoryScanOptions::default()),
            deep_options: NativeDirectoryScanOptions::default(),
            passwords: BuiltinStore::shared(&base).unwrap(), hub: Arc::new(Hub::new()),
            root_observers: HashMap::new(), root_progress: RootPolicyProgress::default(),
            parent_observers: HashMap::new(), dependency_observers: HashMap::new(), config_observers: Vec::new(),
            pending: HashMap::new(), unpublished: HashSet::new(), due: BTreeMap::new(),
            active: HashMap::new(), active_paths: HashMap::new(), tray_enabled: false,
            tray: None, monitor: None, toast: None, flatten_retries: HashMap::new(), cache_deadline: None, password_reload: PasswordReload::default(),
            external: Arc::default(), broker_lease: None,
        };

        let fail_identity = |_: &Path| {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected identity observation failure"))
        };
        let mut expected = Vec::new();
        for (name, event) in [("created.zip", CandidateEvent::Created), ("modified.zip", CandidateEvent::Modified)] {
            let path = watched.join(name);
            fs::write(&path, b"archive").unwrap();
            let kind = event.kind();
            let mut signals = Signals::default();
            let id = key(&path);
            let activity = scheduler.hub.activities.bind(&id, quiet::Activity::default);
            let observation = activity.capture(&path, &scheduler.hub.claims, &id).unwrap().unwrap();
            signals.changes.root_changed(&root_id, [(path.clone(), PathChange {
                modified_only: kind == "modified", event: Some(event),
                observation: Some(Box::new((activity, observation))),
            })]);
            // A second identity lookup would fail. The event already has the
            // matching observation, and readiness still rechecks on admission.
            *crate::postprocess::WATCH_OBSERVATION_HOOK.lock().unwrap() = Some((path.clone(), fail_identity));
            let result = scheduler.observe_root_changes(&mut signals.changes);
            *crate::postprocess::WATCH_OBSERVATION_HOOK.lock().unwrap() = None;
            result.unwrap();
            assert!(scheduler.pending.contains_key(&key(&path)));
            expected.push((path, "candidate_active", kind, String::new()));
        }
        for fail in [false, true] {
            let old = watched.join(if fail { "failed-old.zip" } else { "old.zip" });
            let new = watched.join(if fail { "failed-new.zip" } else { "new.zip" });
            fs::write(&old, b"archive").unwrap();
            fs::rename(&old, &new).unwrap();
            // Native rename supplies both old (now missing) and new paths,
            // selecting the actual checkpoint branch rather than ordinary enqueue.
            let mut signals = Signals::default();
            signals.changes.root_changed(&root_id, [
                (old.clone(), PathChange::default()),
                (new.clone(), PathChange { event: Some(CandidateEvent::Moved(old.clone())), ..PathChange::default() }),
            ]);
            if fail { *crate::postprocess::WATCH_OBSERVATION_HOOK.lock().unwrap() = Some((new.clone(), fail_identity)); }
            scheduler.observe_root_changes(&mut signals.changes).unwrap();
            *crate::postprocess::WATCH_OBSERVATION_HOOK.lock().unwrap() = None;
            assert_eq!(scheduler.pending.contains_key(&key(&new)), !fail);
            expected.push((new, if fail { "candidate_ignored" } else { "candidate_active" },
                "moved", old.to_string_lossy().into_owned()));
        }
        // A catalog/USN-only discovery keeps its business origin, not a native event.
        let recovery = watched.join("recovery.zip");
        fs::write(&recovery, b"archive").unwrap();
        // A known file departure updates only that catalog row, even with no
        // USN Broker. An unrelated arrival belongs to a subsequent checkpoint.
        let departed = &expected[0].0;
        assert!(scheduler.catalog.path_is_directory(
            &scheduler.roots[&root_id].1, departed.to_str().unwrap()) == Some(false));
        fs::remove_file(departed).unwrap();
        let mut signals = Signals::default();
        signals.changes.root_changed(&root_id, [(departed.clone(), PathChange::default())]);
        scheduler.observe_root_changes(&mut signals.changes).unwrap();
        assert!(!scheduler.pending.contains_key(&key(departed)));
        assert!(!scheduler.pending.contains_key(&key(&recovery)));
        scheduler.checkpoint(&HashMap::new(), true, false).unwrap();
        expected.push((recovery.clone(), "candidate_active", "usn_recovery", String::new()));
        scheduler.journal.flush().unwrap();
        let records = display_events::read(&directory.join("state/events.json")).unwrap();
        let history = records["history"].as_array().unwrap();
        for (path, action, kind, source) in expected {
            let record = history.iter().find(|record| record["event"] == action
                && record["path"].as_str().is_some_and(|value| Path::new(value) == path)).unwrap();
            assert_eq!(record["event_type"], kind);
            assert_eq!(record["src_path"], source);
            if action == "candidate_ignored" {
                assert_eq!(record["reason"], "observation_error");
                assert!(record["error"].as_str().unwrap().starts_with("PermissionError:"));
            }
        }

        // A readable initial inventory is complete independently of a USN
        // cursor. Its pending intent must already be durable at publication.
        let root = &mut scheduler.roots.get_mut(&root_id).unwrap().0;
        root.scanned = false;
        write_roots(&scheduler.root_file, std::slice::from_ref(root)).unwrap();
        assert!(filesystem::watch_volume_device(&watched)
            .and_then(|volume| filesystem::watch_volume_cursor(&volume))
            .is_err());
        scheduler.checkpoint(&HashMap::new(), true, false).unwrap();
        assert!(read_roots(&scheduler.root_file).unwrap()[0].scanned);
        assert!(scheduler.journal.state().pending(recovery.to_str().unwrap()).is_some());
        scheduler.journal.flush().unwrap();
        let records = display_events::read(&directory.join("state/events.json")).unwrap();
        assert!(records["history"].as_array().unwrap().iter().any(|record| {
            record["event"] == "initial_scan_completed" && record["roots"] == json!([watched])
        }));
        return;
    }
    run_isolated("native_event_provenance_survives_ordinary_and_checkpoint_admission", CHILD);
}

#[test]
fn scheduler_fault_keeps_reload_control_and_reopens_the_store() {
    const CHILD: &str = "SUNPACK_SCHEDULER_FAULT_SERVICE_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), br#"{"watch":{"clipboard_monitor_enabled":false,"toast_enabled":false}}"#).unwrap();
        let watched = base.join("watched");
        fs::create_dir_all(&watched).unwrap();
        write_roots(&roots_path(&base).unwrap(), &[Root { enabled: true, path: watched,
            output: None, recursive: true, deep: false, scanned: true }]).unwrap();
        let hub = Arc::new(Hub::new());
        let mut scheduler = Scheduler::open(base.clone(), Arc::new(Engine::new(base.join("unused-worker.exe"))),
            Arc::clone(&hub), false, Arc::default(), config::load_snapshot(&base).unwrap()).unwrap();
        // This test drives explicit reloads deterministically; do not race the
        // native filesystem notification against the corresponding waiter.
        scheduler.config_observers.clear();
        let original = Arc::downgrade(&scheduler.journal);
        let broker_lease = Arc::downgrade(scheduler.broker_lease.as_ref().unwrap());
        scheduler.journal.fail_for_test();
        let last_error = Arc::new(Mutex::new(None));
        let error = Arc::clone(&last_error);
        let (rebuild, rebuild_wait) = command_reply();
        hub.update(|signals| signals.rebuild.push(rebuild));
        let thread = std::thread::spawn(move || scheduler.run_service(&error));
        assert!(block_on(rebuild_wait.wait()).unwrap(), "the service log outlives its faulted WAL");
        assert!(!hub.stopped.load(Ordering::Acquire));
        assert!(original.upgrade().is_none(), "faulted Journal must be released before reload");
        assert!(broker_lease.upgrade().is_some(), "the repair shell keeps the original Broker lease");
        assert!(last_error.lock().unwrap().is_some());
        // Service-only configuration still applies while the data scheduler is
        // unavailable, without attempting to reopen its failed state stream.
        fs::write(base.join("sunpack_advanced_config.json"), br#"{"runtime":{"process_mode":"background"},"watch":{"clipboard_monitor_enabled":false,"toast_enabled":false,"tray_enabled":false}}"#).unwrap();
        let (shell_reload, shell_wait) = command_reply();
        hub.queue_reload(Some(shell_reload));
        assert!(block_on(shell_wait.wait()).unwrap());
        assert!(last_error.lock().unwrap().is_some(), "shell-only reload must not rebuild scheduler");
        assert_eq!(crate::core::process::effective_mode(), crate::core::config::ProcessMode::Background);
        let (reload, reload_wait) = command_reply();
        hub.queue_reload(Some(reload));
        assert!(block_on(reload_wait.wait()).unwrap());
        assert!(broker_lease.upgrade().is_some(), "reopening reuses the service's Broker lease");
        hub.stop();
        thread.join().unwrap().unwrap();
        assert!(broker_lease.upgrade().is_none(), "service shutdown releases the Broker lease");
        return;
    }
    run_isolated("scheduler_fault_keeps_reload_control_and_reopens_the_store", CHILD);
}

#[test]
fn a_retired_toast_activation_is_successful_and_leaves_current_request_running() {
    const CHILD: &str = "SUNPACK_WATCH_RETIRED_TOAST_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        let mut scheduler = Scheduler::open(base.clone(), Arc::new(Engine::new(base.join("unused-worker.exe"))),
            Arc::new(Hub::new()), false, Arc::default(), config::load_snapshot(&base).unwrap()).unwrap();
        let retired = "80000000000000000000000000000000";
        assert!(!scheduler.cancel_display_batch(retired).unwrap());
        let toast = super::super::toast::Toast::start(
            &base, Arc::clone(&scheduler.engine), base.join("state/failures"),
            7, |_, _| {},
        ).unwrap();
        let current = toast.register(Arc::from("00000000000000000000000000000001"), crate::core::i18n::Language::En);
        scheduler.toast = Some(toast);
        assert!(scheduler.cancel_display_batch(retired).unwrap());
        // The active request can still finish through its original activity.
        assert!(current.prepare_finish(&Ok(Outcome::default()), false, false, |_| None).is_some());
        return;
    }
    run_isolated("a_retired_toast_activation_is_successful_and_leaves_current_request_running", CHILD);
}

#[test]
fn coalesced_watch_completion_keeps_the_leaders_blocker() {
    const CHILD: &str = "SUNPACK_WATCH_COALESCED_TEST";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        let watched = base.join("watched");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        let mut scheduler = Scheduler::open(
            base.clone(), Arc::new(Engine::new(base.join("unused-worker.exe"))),
            Arc::new(Hub::new()), false, Arc::default(),
            config::load_snapshot(&base).unwrap(),
        ).unwrap();
        scheduler.journal.resume().unwrap();
        let source = watched.join("family.7z.002");
        fs::write(&source, b"follower generation").unwrap();
        let candidate = watch_candidate_for_path(&source, None).unwrap().unwrap();
        let id = key(&candidate.path);
        let blocker = Arc::new(observed_entry(&candidate, EntryStatus::FailedPassword));
        scheduler.journal.commit(true, |_| {
            let mut operations = crate::watch_store::NativeWatchOperations::pending_fixture(
                [(candidate.path.clone(), candidate.baseline, String::new(), None)],
                false, "", false,
            );
            operations.put_entry(Arc::clone(&blocker));
            Ok(operations)
        }).unwrap();
        scheduler.active_paths.insert(id.clone(), Arc::from("follower"));
        let release = Arc::new(super::super::cli::reporting::Reply::default());
        let wait = Arc::clone(&release);
        let cancel = Cancellation::new();
        let request = scheduler.engine.spawn_control(Origin::Watch, &cancel, async move {
            wait.wait().await.unwrap();
            let mut outcome = Outcome::default();
            outcome.coalesced_from = Some(1);
            Completed {
                cancelled: false,
                result: Ok(outcome),
                 outputs: BTreeMap::new(),
            }
        }).unwrap();
        scheduler.active.insert("follower".into(), Active {
            batch: Arc::new(WatchBatch {
                claimed: Mutex::new(ClaimedSources { coalesced: true, ..Default::default() }),
                password_signature: scheduler.passwords.snapshot().scope_signature(&watched),
                ..tests::watch_batch("follower", &watched)
            }),
            inputs: HashMap::from([(id.clone(), AdmittedInput {
                candidate: candidate.clone(), quiet: quiet::Activity::default(),
            })]),
            dirty: HashMap::new(), cancel: cancel.clone(), request,
        });
        // The leader has already released its physical claim but the follower
        // still awaits request completion. Stop must preserve the blocker.
        let stopped = scheduler.cancel_batch("follower");
        release.complete(Ok(()));
        assert!(stopped && cancel.cancelled());
        assert!(Arc::ptr_eq(&blocker, &scheduler.journal.state().entry(&candidate.path).unwrap()));
        scheduler.complete("follower").unwrap();
        assert!(!scheduler.active_paths.contains_key(&id));
        assert!(scheduler.journal.state().pending(&candidate.path).is_none());
        assert!(Arc::ptr_eq(&blocker, &scheduler.journal.state().entry(&candidate.path).unwrap()));
        return;
    }
    run_isolated("coalesced_watch_completion_keeps_the_leaders_blocker", CHILD);
}

#[test]
fn monitor_disable_preserves_accepted_intent_without_accepting_offline_files() {
    const CHILD: &str = "SUNPACK_DISABLE_INTENT_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("monitor_disable_preserves_accepted_intent_without_accepting_offline_files", CHILD);
        return;
    };
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    Arc::make_mut(&mut scheduler.settings).watch.toast_enabled = false;
    let source = base.join("input/accepted.zip");
    fs::write(&source, b"accepted before disable").unwrap();
    let root = key(&base.join("input"));
    scheduler.enqueue(&root, source.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    assert!(scheduler.candidate_diagnostics.admit(admission_now(), &key(&source), 0));
    scheduler.set_enabled(false).unwrap();
    assert!(!scheduler.enabled());
    assert_eq!(scheduler.pending.capacity(), 0);
    assert!(scheduler.candidate_diagnostics.paths.is_empty());
    assert!(scheduler.journal.state().pending(source.to_str().unwrap()).is_some());
    let offline = base.join("input/offline.zip");
    fs::write(&offline, b"arrived while explicitly disabled").unwrap();
    scheduler.checkpoint(&HashMap::new(), true, false).unwrap();
    assert!(scheduler.pending.is_empty());
    assert!(scheduler.journal.state().pending(offline.to_str().unwrap()).is_none());
    scheduler.set_enabled(false).unwrap();
    drop(scheduler);
    let journal = journal::Journal::open(&base.join("state"), 7).unwrap();
    assert!(!saved_enabled(&base.join(PAUSED)).unwrap());
    assert!(journal.state().pending(source.to_str().unwrap()).is_some());
    assert!(journal.state().pending(offline.to_str().unwrap()).is_none());
}


#[test]
fn changed_volume_already_in_flight_retries_its_carriers_after_release() {
    let marker = crate::test_support::temp_file("watch_active_peer", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let watched = base.join("input");
    let root = key(&watched);
    let heads = [watched.join("carrier.001"), watched.join("other.001")];
    let peer = watched.join("carrier.002");
    for head in &heads { fs::write(head, b"embedded head").unwrap(); }
    fs::write(&peer, b"finished peer").unwrap();
    // The peer's own request has already sampled the final bytes. It has no
    // archive of its own and will not receive another filesystem notification.
    scheduler.enqueue(&root, peer.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
    let due = scheduler.pending[&key(&peer)].due;
    let inputs = scheduler.prepare_ready_blocking(due, 8).unwrap().into_iter()
        .map(|(id, p)| (id, AdmittedInput { candidate: p.candidate, quiet: p.quiet })).collect();
    let cancel = Cancellation::new();
    let request = scheduler.engine.spawn_control(Origin::Watch, &cancel, async {
        Completed { cancelled: false, result: Ok(Outcome::default()), outputs: BTreeMap::new() }
    }).unwrap();
    scheduler.active_paths.insert(key(&peer), "peer".into());
    scheduler.active.insert("peer".into(), Active {
        batch: Arc::new(tests::watch_batch("peer", &watched)), inputs, dirty: HashMap::new(), cancel, request,
    });
    // Overlapping proposals may share the same physical member.
    for head in [&heads[0], &heads[1], &heads[0]] {
        let mut outcome = Outcome::default();
        outcome.errors.push(crate::pipeline::InputError {
            path: head.clone(), message: String::new(), failure: None, scan_operation: None,
            kind: crate::pipeline::InputErrorKind::WatchInputChanged(Arc::new(crate::pipeline::WatchInputChange {
                entry: head.clone(), members: vec![peer.clone()],
            })),
        });
        scheduler.apply_completion(CompletionContext {
            batch: &tests::watch_batch("stale", &watched),
            inputs: tests::admitted_inputs([watch_candidate_for_path(head, None).unwrap().unwrap()]),
            dirty: HashMap::new(), groups: HashMap::new(),
        }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
    }
    assert!(scheduler.next_admission().is_none());
    scheduler.complete("peer").unwrap();
    let due = scheduler.next_admission().expect("the changed member must still wake its head");
    let ready = scheduler.prepare_ready_blocking(due, 8).unwrap();
    assert_eq!(ready[0].0, key(&peer));
    assert_eq!(ready.len(), 3);
    assert!(heads.iter().all(|head| ready[1..].iter().any(|(id, _)| *id == key(head))));
    assert!(scheduler.pending.is_empty() && scheduler.due.is_empty());
    let now = admission_now();
    let links = Arc::downgrade(&ready[0].1.quiet.admit(now, now).unwrap().unwrap());
    drop(ready);
    assert!(links.upgrade().is_none(), "no retry ownership should remain in the running scheduler");
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn changed_unclaimed_peer_wakes_only_unresolved_seeds_in_its_bucket() {
    let marker = crate::test_support::temp_file("watch_scan_peer", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let watched = base.join("input");
    let [head, done, other, peer] = ["set.qtw", "set.jvd", "else.001", "set.mkb"].map(|name| watched.join(name));
    for path in [&head, &done, &other, &peer] { fs::write(path, b"data").unwrap(); }
    let inputs = tests::admitted_inputs([&head, &done, &other].map(|p| watch_candidate_for_path(p, None).unwrap().unwrap()));
    let mut outcome = Outcome::default();
    outcome.archives.push(tests::completion_archive(done.to_str().unwrap(), 1, None));
    outcome.errors.push(crate::pipeline::InputError::changed_source(peer.clone()));
    scheduler.apply_completion(CompletionContext {
        batch: &tests::watch_batch("scan", &watched), inputs, dirty: HashMap::new(), groups: HashMap::new(),
    }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
    let pending = &scheduler.pending[&key(&peer)];
    let heads = Arc::downgrade(&pending.quiet.admit(Instant::now(), Instant::now()).unwrap().unwrap());
    let ready = scheduler.prepare_ready_blocking(pending.due, 8).unwrap();
    assert_eq!(ready.iter().map(|(id, _)| id.clone()).collect::<Vec<_>>(), [key(&peer), key(&head)]);
    drop(ready);
    assert!(heads.upgrade().is_none(), "the catalog must not retain completed retry dependencies");
    assert!(scheduler.pending.is_empty() && scheduler.due.is_empty());
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn changed_volume_gates_one_rediscovery_of_the_carrier_head() {
    use std::io::Write;
    let marker = crate::test_support::temp_file("watch_changed_peer", b"");
    let base = marker.with_extension("watch");
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let watched = base.join("input");
    let root = key(&watched);
    let head = watched.join("carrier.001");
    let peer = watched.join("carrier.002");
    fs::write(&head, b"stable carrier").unwrap();
    let mut writer = fs::OpenOptions::new().create_new(true).write(true).share_mode(7).open(&peer).unwrap();
    writer.write_all(b"first part").unwrap();
    let mut outcome = Outcome::default();
    let change = Arc::new(crate::pipeline::WatchInputChange { entry: head.clone(), members: vec![peer.clone()] });
    for path in [&head, &peer] {
        outcome.errors.push(crate::pipeline::InputError {
            path: path.clone(), message: String::new(), failure: None, scan_operation: None,
            kind: crate::pipeline::InputErrorKind::WatchInputChanged(Arc::clone(&change)),
        });
    }
    scheduler.apply_completion(CompletionContext {
        batch: &tests::watch_batch("stale", &watched),
        inputs: tests::admitted_inputs([watch_candidate_for_path(&head, None).unwrap().unwrap()]), dirty: HashMap::new(),
        groups: HashMap::new(),
    }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
    assert_eq!(scheduler.pending.len(), 1);
    assert!(scheduler.prepare_ready_blocking(scheduler.pending[&key(&peer)].due, 8).unwrap().is_empty());
    assert!(!scheduler.pending.contains_key(&key(&head)));
    writer.write_all(b"last part").unwrap();
    drop(writer);
    scheduler.enqueue(&root, peer.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
    // A write refreshes the content deadline without cancelling the
    // previous sharing conflict. Advance both clocks without sleeping.
    let pending = &scheduler.pending[&key(&peer)];
    let due = pending.due.max(pending.busy_retry.until.unwrap());
    let ready = scheduler.prepare_ready_blocking(due, 8).unwrap();
    assert_eq!(ready.iter().map(|(path, _)| path.clone()).collect::<Vec<_>>(), [key(&peer), key(&head)]);
    assert!(scheduler.pending.is_empty() && scheduler.due.is_empty());
    // A second reopen races discovery before it can claim a source group.
    // Only a dirty peer survives the empty result, and it must still wake the head.
    let inputs = ready.into_iter().map(|(id, pending)| (id, AdmittedInput {
        candidate: pending.candidate, quiet: pending.quiet,
    })).collect();
    fs::write(&peer, b"the replacement contains more data").unwrap();
    scheduler.apply_completion(CompletionContext {
        batch: &tests::watch_batch("reopened", &watched),
        inputs, dirty: HashMap::from([(key(&peer), DeferredChange::default())]),
        groups: HashMap::new(),
    }, Completed { cancelled: false, result: Ok(Outcome::default()), outputs: BTreeMap::new() }).unwrap();
    let due = scheduler.pending[&key(&peer)].due;
    let ready = scheduler.prepare_ready_blocking(due, 8).unwrap();
    assert_eq!(ready.iter().map(|(path, _)| path.clone()).collect::<Vec<_>>(), [key(&peer), key(&head)]);
    assert!(scheduler.pending.is_empty() && scheduler.due.is_empty());
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn readiness_seals_post_close_usn_before_discovery_without_reauthorizing_recovery() {
    const CHILD: &str = "SUNPACK_READINESS_SEALED_USN_TEST";
    let Some(base) = std::env::var_os(CHILD) else {
        run_isolated("readiness_seals_post_close_usn_before_discovery_without_reauthorizing_recovery", CHILD);
        return;
    };
    use std::io::Write;
    let base = PathBuf::from(base);
    let mut scheduler = audit_scheduler(&base, base.join("unused-worker.exe"));
    let root = key(&base.join("input"));
    let source = base.join("input/archive.001");
    let partial = source.with_extension("downloading");
    let mut writer = fs::OpenOptions::new().create(true).truncate(true).write(true)
        .share_mode(7).open(&partial).unwrap();
    writer.write_all(b"complete bytes").unwrap(); writer.sync_all().unwrap();
    fs::rename(&partial, &source).unwrap();
    scheduler.enqueue(&root, source.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    let id = key(&source);
    let before = scheduler.pending[&id].candidate.baseline.change_usn;
    *READINESS_HOOK.lock().unwrap() = Some((scheduler.pending[&id].candidate.path.clone(), Box::new(move || drop(writer))));
    let mut ready = scheduler.prepare_ready_blocking(scheduler.pending[&id].quiet.deadline().unwrap_or(scheduler.pending[&id].due).max(scheduler.pending[&id].due), 1).unwrap();
    assert!(READINESS_HOOK.lock().unwrap().is_none());
    if ready.is_empty() {
        ready = scheduler.prepare_ready_blocking(scheduler.pending[&id].quiet.deadline().unwrap_or(scheduler.pending[&id].due).max(scheduler.pending[&id].due), 1).unwrap();
    }
    assert_eq!(ready.len(), 1);
    let current = watch_candidate_for_path(&source, None).unwrap().unwrap();
    assert_ne!(before, current.baseline.change_usn, "fixture must advance the close/rename USN");
    let admitted = &ready[0].1.candidate;
    assert_eq!(admitted.baseline, current.baseline);
    let entry = observed_entry(admitted, EntryStatus::SuspendedMissingVolume);
    assert!(!entry.baseline.source_changed(&current));

    // A genuine same-size overwrite with restored mtime during the identical
    // boundary must invalidate old recovery, not be blessed as a close event.
    scheduler.journal.commit(false, |_| {
        let mut operations = crate::watch_store::NativeWatchOperations::empty();
        operations.put_entry(Arc::new(entry)); Ok(operations)
    }).unwrap();
    scheduler.enqueue(&root, source.to_string_lossy().into_owned(), CandidateAdmission::Retry).unwrap();
    scheduler.pending.get_mut(&id).unwrap().recovery = Some(Arc::new(Recovery {
        max_depth: None, scope: scheduler.roots[&root].1.clone(), password_scope: base.join("input"), parent: None,
    }));
    let rewritten = source.clone(); let mtime = fs::metadata(&source).unwrap().modified().unwrap();
    *READINESS_HOOK.lock().unwrap() = Some((scheduler.pending[&id].candidate.path.clone(), Box::new(move || {
        fs::write(&rewritten, b"rewritten data").unwrap();
        fs::File::options().write(true).open(&rewritten).unwrap()
            .set_times(fs::FileTimes::new().set_modified(mtime)).unwrap();
    })));
    assert!(scheduler.prepare_ready_blocking(scheduler.pending[&id].quiet.deadline().unwrap_or(scheduler.pending[&id].due).max(scheduler.pending[&id].due), 1).unwrap().is_empty());
    assert!(READINESS_HOOK.lock().unwrap().is_none());
    assert!(scheduler.journal.state().entry(source.to_str().unwrap()).is_none());
}
