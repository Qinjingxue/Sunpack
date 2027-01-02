use super::*;

impl NativeWatchState {
    pub(crate) fn pending(&self, path: &str) -> Option<Arc<PendingRecord>> {
        self.pending_by_key(&watch_path_key(path))
    }
}

impl EntryRecord {
    pub(crate) fn fixture(path: impl Into<String>, status: EntryStatus, size: u64) -> Self {
        Self {
            path: path.into(), status, baseline: FileBaseline { size, mtime: 1.0, ..Default::default() },
            failure_payload: matches!(status, EntryStatus::FailedPassword | EntryStatus::SuspendedMissingVolume)
                .then(|| Box::new(FailurePayload { last_attempt_at: 1.0, ..Default::default() })),
            input_checkpoints: Default::default(),
        }
    }
}

impl NativeWatchOperations {
    pub(crate) fn pending_fixture(
        updates: impl IntoIterator<Item = PendingUpdate>, force: bool, password_scope: &str, recovery: bool,
    ) -> Self {
        let mut operations = Self::empty();
        for update in updates {
            operations.observe_pending(update, force, password_scope.to_owned(), recovery);
        }
        operations
    }
}

#[test]
fn finish_binds_the_directory_that_survives_an_earlier_attempt() {
    use std::fs;

    let marker = crate::test_support::temp_file("output_identity_reuse", b"");
    let base = marker.with_extension("outputs");
    let output = base.join("item");
    let old = base.join("previous");
    let owner = base.join("item.zip").to_string_lossy().into_owned();
    let path = output.to_string_lossy().into_owned();
    fs::create_dir_all(&base).unwrap();

    let state = NativeWatchState::new();
    state.apply(&crate::watch_store::NativeWatchOperations::pending_fixture(
        [(owner.clone(), FileBaseline::default(), String::new(), None)],
        false, "", false,
    ));
    let started = state.output_operation(&owner, owner.clone(), path.clone(), OutputAction::Start { exclusive: true, unpublished: &mut None }).unwrap().unwrap();
    state.apply(&started);
    let registered = state.pending(&owner).unwrap().outputs().paths[watch_path_key(&path).as_str()].identity;

    // Keep the first object alive so even immediate NTFS ID reuse cannot
    // disguise a second attempt that materializes the same output name.
    fs::rename(&output, &old).unwrap();
    fs::create_dir(&output).unwrap();
    let current = crate::filesystem::directory_identity(&path).unwrap();
    assert_ne!(registered, current);
    let completed = state.output_operation(&owner, owner.clone(), path.clone(), OutputAction::Finish(true))
        .unwrap().unwrap();
    assert_eq!(completed.finished_output_identity(), Some(current));
    state.apply(&completed);
    assert_eq!(state.pending(&owner).unwrap().outputs().paths[watch_path_key(&path).as_str()].identity, current);

    fs::remove_dir(&output).unwrap();
    fs::remove_dir(&old).unwrap();
    fs::remove_dir(&base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn carrier_outputs_survive_snapshot_and_incremental_replay() {
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    let snapshot = crate::test_support::temp_file("carrier_owner_snapshot", b"");
    fs::remove_file(&snapshot).unwrap();
    let journal = snapshot.with_extension("wal");
    let base = snapshot.with_extension("outputs");
    let owner = base.join("outer.zip").to_string_lossy().into_owned();
    let task = base.join("nested.data").to_string_lossy().into_owned();
    let container = base.join("carrier").to_string_lossy().into_owned();
    let first = base.join("carrier").join("first").to_string_lossy().into_owned();
    let second = base.join("carrier").join("second").to_string_lossy().into_owned();
    let moved = base.join("relocated").to_string_lossy().into_owned();
    let state = NativeWatchState::new();
    let mut operations = crate::watch_store::NativeWatchOperations::pending_fixture(
        [(owner.clone(), FileBaseline::default(), String::new(), None)],
        false, "", false,
    );
    operations.0.push(Operation::Output(watch_path_key(&owner), OutputChange::Start {
        task: task.clone(),
        output: container.clone(),
        identity: (1, [1; 16]),
    }));
    state.apply(&operations);
    assert!(state.pending(&owner).unwrap().outputs().paths[watch_path_key(&container).as_str()].tasks.contains(task.as_str()));
    fs::write(&journal, wal::file_header(Kind::TaskWal)).unwrap();
    let outputs = |changes: Vec<OutputChange>| NativeWatchOperations(changes.into_iter()
        .map(|change| Operation::Output(watch_path_key(&owner), change)).collect());
    let append = |seq, operations: NativeWatchOperations| {
        let mut file = OpenOptions::new().append(true).open(&journal).unwrap();
        wal::append_frame(&mut file, &mut Vec::new(), seq, |out| {
            operations.encode(out)
        }).unwrap();
        file.flush().unwrap();
    };
    // The completion path can prepare an observation before a different
    // worker publishes a new output. Replay must merge the observation into
    // the ownership present at its WAL position.
    let peer = base.join("peer.zip").to_string_lossy().into_owned();
    let scope = crate::scan::scope::NativeDiscoveryScope::new(
        base.to_string_lossy().into_owned(), None, vec![container.clone()],
    );
    let scope = Arc::new(StoredScope { discovery: (&scope).into(), extract_depth: None, parent: None });
    let refresh = crate::watch_store::NativeWatchOperations::pending_fixture(
        [
            (owner.clone(), FileBaseline { size: 42, mtime: 1.0, file_id: crate::filesystem::FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 7 }, String::new(), Some(Arc::clone(&scope))),
            (peer.clone(), FileBaseline::default(), String::new(), Some(scope)),
        ],
        false, "", false,
    );
    let mut operations = outputs(vec![
        OutputChange::Start { task: task.clone(), output: first.clone(), identity: (1, [2; 16]) },
        OutputChange::Start { task: task.clone(), output: second.clone(), identity: (1, [3; 16]) },
    ]);
    operations.extend(refresh);
    append(2, operations);
    state.replay_segment(&journal, 1, 2).unwrap();
    let shared_scope = |state: &NativeWatchState| Arc::ptr_eq(
        state.pending(&owner).unwrap().discovery_scope.as_ref().unwrap(),
        state.pending(&peer).unwrap().discovery_scope.as_ref().unwrap(),
    );
    assert!(shared_scope(&state));
    assert_eq!(state.pending(&owner).unwrap().outputs().uncommitted().count(), 3);
    state.capture(2).write(&snapshot).unwrap();
    let resumed = NativeWatchState::new();
    assert_eq!(resumed.load_snapshot(&snapshot).unwrap(), 2);
    assert!(shared_scope(&resumed));
    assert_eq!(resumed.pending(&owner).unwrap().outputs().uncommitted().count(), 3);
    assert_eq!(resumed.pending(&owner).unwrap().baseline.change_usn, 7);
    append(3, outputs(vec![OutputChange::Finish {
        task: task.clone(), output: first.clone(), keep: true, identity: None,
    }]));
    resumed.replay_segment(&journal, 2, 3).unwrap();
    let record = resumed.pending(&owner).unwrap();
    let pending = record.outputs();
    assert!(pending.paths[watch_path_key(&container).as_str()].tasks.contains(task.as_str()));
    assert!(pending.paths[watch_path_key(&second).as_str()].tasks.contains(task.as_str()));
    assert!(!pending.paths.contains_key(watch_path_key(&first).as_str()));
    assert!(pending.paths[watch_path_key(&container).as_str()].committed);
    assert!(!pending.completed_sources.contains(&task));
    assert_eq!(pending.paths[watch_path_key(&container).as_str()].identity, (1, [1; 16]));
    // Recovery preserves the carrier holding the committed first segment,
    // but the unfinished sibling remains an independently disposable root.
    assert_eq!(pending.uncommitted().map(|(key, row)| row.path(key)).collect::<Vec<_>>(), [second.as_str()]);
    // Rollback may still discard the committed child after its active
    // reservation is retired. It must preserve the enclosing carrier.
    let rollback = resumed.output_operation(&owner, task.clone(), first.clone(), OutputAction::Finish(false))
        .unwrap().unwrap();
    resumed.apply(&rollback);
    assert!(resumed.pending(&owner).unwrap().outputs().paths[watch_path_key(&container).as_str()].committed);
    append(4, outputs(vec![OutputChange::Finish {
        task: task.clone(), output: second.clone(), keep: false, identity: None,
    }, OutputChange::Relocate {
        source: container.to_ascii_uppercase(), leaf: container.clone(), destination: moved.clone(), identity: (1, [4; 16]),
    }]));
    resumed.replay_segment(&journal, 3, 4).unwrap();
    let record = resumed.pending(&owner).unwrap();
    let pending = record.outputs();
    assert_eq!(pending.paths.len(), 1);
    let container = &pending.paths[watch_path_key(&moved).as_str()];
    assert!(container.committed && container.tasks.contains(task.as_str()));
    assert_eq!(container.identity, (1, [4; 16]));
    drop(record);
    // Recovery can replay both the original and work-directory spelling.
    // Once they converge, neither task's active output may disappear.
    let work = base.join("work").to_string_lossy().into_owned();
    append(5, outputs(vec![
        OutputChange::Start { task: moved.clone(), output: first.clone(), identity: (1, [5; 16]) },
        OutputChange::Start { task: work.clone(), output: second.clone(), identity: (1, [6; 16]) },
        OutputChange::Start { task: work.clone(), output: first.clone(), identity: (1, [5; 16]) },
        OutputChange::Start { task: peer.clone(), output: first.to_ascii_uppercase(), identity: (1, [5; 16]) },
        OutputChange::Relocate {
            source: work.clone(), leaf: work, destination: moved.clone(), identity: (1, [4; 16]),
        },
    ]));
    resumed.replay_segment(&journal, 4, 5).unwrap();
    let record = resumed.pending(&owner).unwrap();
    let pending = record.outputs();
    assert_eq!(pending.active[moved.as_str()], 2);
    assert!(pending.paths[watch_path_key(&first).as_str()].tasks.contains(moved.as_str()));
    assert!(pending.paths[watch_path_key(&second).as_str()].tasks.contains(moved.as_str()));
    drop(record);
    // One alias drops its claim. The other still owns the same directory,
    // including after a second snapshot. The last finish releases it.
    resumed.capture(5).write(&snapshot).unwrap();
    let resumed = NativeWatchState::new();
    resumed.load_snapshot(&snapshot).unwrap();
    let finish = |task: &str, output: &str| OutputChange::Finish {
        task: task.to_owned(), output: output.to_owned(), keep: false, identity: None,
    };
    resumed.apply(&outputs(vec![finish(&moved, &first), finish(&moved, &second)]));
    let record = resumed.pending(&owner).unwrap();
    let pending = record.outputs();
    assert!(!pending.active.contains_key(moved.as_str()));
    assert_eq!(pending.uncommitted().count(), 1);
    assert!(pending.paths[watch_path_key(&first).as_str()].tasks.contains(peer.as_str()));
    drop(record);
    resumed.apply(&outputs(vec![finish(&peer, &first)]));
    assert_eq!(resumed.pending(&owner).unwrap().outputs().uncommitted().count(), 0);
    let mut operations = NativeWatchOperations::empty();
    let blocker = Arc::new(EntryRecord::fixture(&owner, EntryStatus::FailedPassword, 42));
    operations.finish_pending(&owner, Some(blocker));
    operations.complete_entry(&peer, None, false, false);
    append(6, operations);
    resumed.replay_segment(&journal, 5, 6).unwrap();
    assert!(resumed.pending(&owner).is_none() && resumed.entry(&owner).is_some());
    assert!(resumed.pending(&peer).is_some());
    let mut operations = NativeWatchOperations::empty();
    operations.complete_entry(&owner, None, true, false);
    operations.finish_pending(&peer, None);
    append(7, operations);
    resumed.replay_segment(&journal, 6, 7).unwrap();
    assert!(resumed.entry(&owner).is_none());
    assert_eq!(resumed.lock().pending.capacity(), 0);
    fs::remove_file(snapshot).unwrap();
    fs::remove_file(journal).unwrap();
}

#[test]
fn recovery_publication_orders_concurrent_blocker_changes() {
    use crate::event_log::TaskKind;
    // Exercise both deletion and status change in one concurrent WAL batch
    // while the initial projection is still being published.
    let error = format!("{}末尾诊断", "密码不在密码列表中".repeat(512));
    let state = Arc::new(NativeWatchState::new());
    let path = r"c:\input\opaque.001";
    let removed = r"c:\input\removed.zip";
    let mut record = EntryRecord::fixture(path, EntryStatus::FailedPassword, 1);
    record.payload_mut().last_error = error.clone().into();
    record.payload_mut().failure_kind = Some(FailureKind::WrongPassword);
    let mut initial = NativeWatchOperations::empty();
    initial.put_entry(Arc::new(record.clone()));
    initial.put_entry(Arc::new(EntryRecord::fixture(removed, EntryStatus::FailedPassword, 1)));
    state.apply(&initial);
    let (captured, start) = std::sync::mpsc::channel();
    let (finished, done) = std::sync::mpsc::channel();
    let worker_state = state.clone();
    let worker = std::thread::spawn(move || {
        let mut update = NativeWatchOperations::retire_entries([watch_path_key(removed)]);
        record.status = EntryStatus::SuspendedMissingVolume;
        update.put_entry(Arc::new(record));
        start.recv().unwrap();
        worker_state.apply(&update);
        finished.send(()).unwrap();
    });
    state.with_event_projection(|rows| {
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].event, TaskKind::FailedPassword);
        assert_eq!(rows[0].error_kind, Some(FailureKind::WrongPassword));
        assert_eq!(rows[0].error.as_deref(), Some(error.as_str()));
        captured.send(()).unwrap();
        assert_eq!(
            done.recv_timeout(std::time::Duration::from_millis(100)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
    });
    done.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    worker.join().unwrap();
    state.with_event_projection(|rows| {
        assert_eq!(rows.len(), 1);
        assert_eq!((rows[0].path.as_str(), rows[0].event), (path, TaskKind::SuspendedMissingVolume));
    });
    state.apply(&NativeWatchOperations::retire_entries([watch_path_key(path)]));
    assert_eq!(state.lock().entries.capacity(), 0);
}

#[test]
fn missing_volume_retry_gate_follows_entry_replacement_removal_and_snapshot() {
    let state = NativeWatchState::new();
    let path = r"C:\input\archive.bin";
    let record = |path: &str, status, size| Arc::new(EntryRecord::fixture(path, status, size));
    let set = |path, status, size| {
        let record = record(path, status, size);
        let mut operations = NativeWatchOperations::empty();
        operations.put_entry(Arc::clone(&record));
        state.apply(&operations);
        record
    };
    set(path, EntryStatus::FailedPassword, 1);
    assert!(!state.has_volume_waiters());
    let first = set(path, EntryStatus::SuspendedMissingVolume, 1);
    let key = watch_path_key(path);
    state.record_volume_check(key.clone(), &first, 1, None);
    let refreshed = set(path, EntryStatus::SuspendedMissingVolume, 1);
    assert!(!state.volume_check_needed(&key, &refreshed, 1, false));
    assert!(state.volume_check_needed(&key, &refreshed, 2, false));
    assert!(state.has_volume_waiters());

    let snapshot = crate::test_support::temp_file("missing_volume_retry_gate", b"");
    let mut damaged = (*record(r"C:\input\multipart.bin", EntryStatus::FailedTerminal, 3)).clone();
    damaged.payload_mut().source_group = Some(Arc::new(crate::event_log::TaskGroup {
        multipart: true, ..Default::default()
    }));
    damaged.payload_mut().layout_checked_at = 42;
    let mut operations = NativeWatchOperations::empty();
    operations.put_entry(Arc::new(damaged));
    state.apply(&operations);
    state.capture(1).write(&snapshot).unwrap();
    let resumed = NativeWatchState::new();
    resumed.load_snapshot(&snapshot).unwrap();
    assert!(resumed.has_volume_waiters());
    let before = resumed.entry(path).unwrap();
    assert!(resumed.volume_check_needed(&key, &before, 1, false));
    let displayed = |record: &EntryRecord| {
        let event = entry_event(record);
        assert!(event.error_kind.is_none());
        (event.path, event.event, event.ts, event.error, event.group, event.segments)
    };
    let expected_event = displayed(&before);
    let refresh = resumed.refresh_entry_observation(&key, &before, 2.0, 37);
    let journal = snapshot.with_extension("wal");
    let mut bytes = wal::file_header(Kind::TaskWal).to_vec();
    wal::append_frame(&mut bytes, &mut Vec::new(), 2, |out| {
        refresh.encode(out)
    }).unwrap();
    std::fs::write(&journal, bytes).unwrap();
    resumed.replay_segment(&journal, 1, 2).unwrap();
    std::fs::remove_file(journal).unwrap();
    let current = resumed.entry(path).unwrap();
    assert_eq!((current.baseline.mtime, current.baseline.change_usn), (2.0, 37));
    assert_eq!(displayed(&current), expected_event);
    assert!(resumed.refresh_entry_observation(&key, &before, 3.0, 40).is_empty());
    resumed.apply(&NativeWatchOperations::retire_entries([watch_path_key(path)]));
    let restored = resumed.entry(r"C:\input\multipart.bin").unwrap();
    assert!(restored.waits_for_volume());
    assert_eq!(restored.failure_payload.as_ref().unwrap().layout_checked_at, 0);
    resumed.apply(&NativeWatchOperations::retire_entries([watch_path_key(&restored.path)]));
    state.apply(&NativeWatchOperations::retire_entries([watch_path_key(&restored.path)]));
    assert!(!resumed.has_volume_waiters());

    let other = set(r"C:\input\other.bin", EntryStatus::SuspendedMissingVolume, 1);
    let other_key = watch_path_key(&other.path);
    state.record_volume_check(other_key.clone(), &other, 1, None);
    let replaced = set(path, EntryStatus::SuspendedMissingVolume, 2);
    // A lookup finishing for an older entry cannot mark the replacement checked.
    state.record_volume_check(key.clone(), &refreshed, 1, None);
    assert!(state.volume_check_needed(&key, &replaced, 1, false));
    state.record_volume_check(key.clone(), &replaced, 1, None);
    state.apply(&NativeWatchOperations::retire_entries([key.clone()]));
    assert!(!state.lock().volume_checks.contains_key(&key));
    assert!(!state.volume_check_needed(&other_key, &other, 1, false));
    set(&other.path, EntryStatus::FailedPassword, 1);
    assert!(!state.has_volume_waiters());
    assert!(state.lock().volume_checks.is_empty());
    std::fs::remove_file(snapshot).unwrap();
}

#[test]
fn path_under_requires_a_component_boundary() {
    assert!(is_path_under("c:\\a\\b", "c:\\a"));
    assert!(is_path_under("c:\\a\\b", "c:\\a\\"));
    assert!(!is_path_under("c:\\ab", "c:\\a"));
    assert!(!is_path_under("c:\\a", "c:\\a"));
    assert!(is_path_under("c:\\a", "c:\\"));
}
