use super::*;
use serde_json::{json, Value};
use std::path::Path;

impl TaskEvent {
    pub(crate) fn fixture(kind: TaskKind, owner: &str, path: impl AsRef<Path>) -> Self {
        let mut event = Self::new(kind, path.as_ref().to_string_lossy());
        event.owner = (!owner.is_empty()).then(|| Arc::from(owner));
        event
    }

    pub(crate) fn claim(owner: &str, path: impl AsRef<Path>, members: &[impl AsRef<Path>]) -> Self {
        let mut event = Self::fixture(TaskKind::ProcessingStarted, owner, path);
        event.group = Some(Arc::new(TaskGroup {
            path: event.path.clone(),
            members: members.iter().map(|m| m.as_ref().to_string_lossy().into_owned()).collect(),
            multipart: members.len() > 1,
        }));
        event
    }
}

fn history_record(ts: i64) -> DisplayRecord {
    let mut event = TaskEvent::new(TaskKind::Done, "archive.zip");
    event.ts = ts as f64 / 1_000_000.0;
    DisplayRecord::task(&event, "id", None).unwrap()
}


#[test]
fn history_expiration_trims_overlapping_runs_and_reopens_the_surviving_run() {
    use std::io::Write;

    let root = crate::test_support::Directory::new("history_overlap");
    let path = root.0.join("events.json");
    let mut store = Store::open(path.clone()).unwrap();
    for ts in [1000, 2000, 1500] {
        store.append(&history_record(ts)).unwrap();
    }
    assert_eq!(store.expire(999).unwrap(), Some(1000));
    assert_eq!(store.expire(1500).unwrap(), Some(2000));
    store.publish().unwrap();

    store.append(&history_record(3000)).unwrap();
    let [run] = store.manifest.runs.as_slice() else {
        panic!("expected one surviving run");
    };
    assert_eq!((run.head, run.first, run.last, run.count), (1, 2000, 3000, 3));
    let folder = root.0.join("events.json.store");
    let data = folder.join(format!("{}.data", run.name));
    let index = folder.join(format!("{}.index", run.name));
    store.publish().unwrap();
    let committed = std::fs::metadata(&data).unwrap().len();
    drop(store);
    std::fs::OpenOptions::new().append(true).open(&data).unwrap().write_all(b"uncommitted").unwrap();
    let mut store = Store::open(path).unwrap();
    store.append(&history_record(4000)).unwrap();
    let rows = std::fs::read(&index).unwrap();
    let entry_bytes = crate::io::display_store::ENTRY_BYTES;
    let stamps: Vec<_> = rows.chunks_exact(entry_bytes)
        .map(|entry| i64::from_le_bytes(entry[..8].try_into().unwrap()))
        .collect();
    assert_eq!(stamps, [0, 2000, 3000, 4000]);
    let offset_start = 3 * entry_bytes + 8;
    assert_eq!(u64::from_le_bytes(rows[offset_start..offset_start + 8].try_into().unwrap()), committed);
    assert_eq!(store.expire(3000).unwrap(), Some(4000));
    assert_eq!(store.expire(4000).unwrap(), None);
    store.publish().unwrap();
    store.append(&history_record(5000)).unwrap();
    assert_eq!(store.expire(4000).unwrap(), Some(5000));
}

#[test]
fn zero_retention_accepts_old_history_and_live_tasks_until_reconfigured() {
    let root = crate::test_support::Directory::new("history_unlimited");
    let path = root.0.join("events.json");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    log.configure_retention(0);
    log.record(|_| Ok(history_record(1_000_000))).unwrap();
    log.shared().submit(TaskEvent {
        ts: 1.0, ..TaskEvent::claim("run", "old.zip", &["old.zip"])
    }).unwrap();
    for days in [0, 7] {
        log.configure_retention(days);
        log.flush().unwrap();
        let manifest: crate::io::display_store::Manifest =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(manifest.runs.len(), usize::from(days == 0));
        assert_eq!(manifest.live.is_some(), days == 0);
    }
}

#[test]
fn a_failed_manifest_publication_preserves_appended_history() {
    let root = crate::test_support::Directory::new("manifest_retry");
    let path = root.0.join("events.json");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    log.record(history!("pipeline_request_started", owner: "run", path: "x.zip")).unwrap();
    log.flush().unwrap();
    // Refuse publication after the append, independently of sharing violations.
    let blocked = root.0.join("events.json.tmp");
    std::fs::create_dir(&blocked).unwrap();
    log.shared().submit(TaskEvent::fixture(TaskKind::Done, "run", "x.zip")).unwrap();
    assert!(log.flush().is_err());
    std::fs::remove_dir(blocked).unwrap();
    log.flush().unwrap();
    let manifest: crate::io::display_store::Manifest =
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    assert_eq!(manifest.runs.iter().map(|run| run.count).sum::<u64>(), 2);
}

#[test]
fn history_cleanup_retries_a_locked_run_without_pinning_other_runs() {
    use std::os::windows::fs::OpenOptionsExt;

    let root = crate::test_support::Directory::new("history_cleanup");
    let mut store = Store::open(root.0.join("events.json")).unwrap();
    for ts in [2000, 1000] {
        store.append(&history_record(ts)).unwrap();
    }
    store.publish().unwrap();

    let folder = root.0.join("events.json.store");
    let [first, second] = store.manifest.runs.as_slice() else {
        panic!("expected two runs");
    };
    let locked = folder.join(format!("{}.index", first.name));
    let other = folder.join(format!("{}.index", second.name));
    let handle = std::fs::OpenOptions::new().read(true).share_mode(3).open(&locked).unwrap();

    store.expire(2000).unwrap();
    assert!(crate::io::atomic_file::sharing_conflict(&store.publish().unwrap_err()));
    assert!(locked.exists());
    assert!(!other.exists());
    drop(handle);

    store.publish().unwrap();
    assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 0);
}

#[test]
fn archive_diagnostics_do_not_expand_or_change_shared_recovery_receipts() {
    let input = crate::io::archive_state::ArchiveInput::file("C:/input.zip".into(), "zip".into(), "input.zip".into());
    let checkpoint = json!({"input":input,"sources":[],
        "report":{"input_id":"item","position":1,"input_count":1,"output":"C:/output",
            "files":1,"bytes":1,"recovered_complete_files":0}});
    let evidence = "error details".repeat(1000);
    let mut expected = None;
    for count in [1, 1024] {
        let failure: crate::pipeline::Failure = serde_json::from_value(json!({
            "kind":"damaged","message":"CRC error",
            "evidence":{"classification_evidence":evidence,"stage":"item_extract"},
            "recovery":{"inputs":vec![checkpoint.clone();count],"output":"C:/output",
                "input_count":count,"had_checkpoints":true,"retry_output":true}
        })).unwrap();
        let output: Value = rmp_serde::from_slice(&rmp_serde::to_vec_named(&DiagnosticFailure(&failure)).unwrap()).unwrap();
        assert_eq!(output["kind"], "damaged");
        assert_eq!(output["evidence"]["stage"], "item_extract");
        assert_eq!(output["evidence"]["classification_evidence"], evidence);
        assert!(output.get("recovery").is_none());
        if let Some(expected) = &expected { assert_eq!(&output, expected); }
        else { expected = Some(output); }
        // Ordinary failure serialization still owns the complete durable
        // contract. Only the per-archive diagnostic view omits the group.
        assert_eq!(serde_json::to_value(&failure).unwrap()["recovery"]["inputs"].as_array().unwrap().len(), count);
    }
}

// Hold a writer snapshot across member retirement and completion. Existing
// disk tests cannot force this overlap; this checks snapshot isolation and
// release of both group generations without threads or disk I/O.
#[test]
fn queued_groups_survive_live_mutation_and_release_after_completion() {
    let mut projection = Projection::default();
    let path = "C:/nested.fake";
    let member = "C:/opaque.002";
    let missing = "C:/gone/opaque.003";
    projection.apply(TaskEvent::claim("run", path, &[path,member,missing]));
    projection.apply(TaskEvent::fixture(TaskKind::SuspendedMissingVolume, "run", path));
    let old = projection.updates().0.pop().unwrap().1.unwrap().group.clone().unwrap();
    let old_lifetime = Arc::downgrade(&old);

    // Only the head may transfer ownership of a group.
    let peer = "C:/peer.fake";
    projection.apply(TaskEvent::claim("run", peer, &[peer,member]));
    assert_eq!(projection.tasks.len(), 2);
    projection.departed("C:/gone", true);
    assert!(projection.alias_id(&key(missing)).is_none());
    let (_, done) = projection.apply(TaskEvent::fixture(TaskKind::Done, "run", member)).unwrap();
    assert_eq!(done.path, peer);
    projection.release("run", Some(peer));
    let mut waiting = TaskEvent::claim("", path, &[path,member]);
    waiting.event = TaskKind::SuspendedMissingVolume;
    projection.apply(waiting);
    projection.apply(TaskEvent::fixture(TaskKind::NoTasksFound, "run", member));
    assert_eq!(projection.tasks.len(), 1);
    projection.updates();
    projection.departed(member, false);
    let current = projection.updates().0.pop().unwrap().1.unwrap().group.clone().unwrap();
    let current_lifetime = Arc::downgrade(&current);
    assert_eq!(old.members, [path, member, missing]);
    assert_eq!(current.members, [path]);

    // The worker consumed the original group even though a peer departed.
    let mut row = TaskEvent::fixture(TaskKind::Done, "run", path);
    row.group = Some(Arc::clone(&old));
    let (_, row) = projection.apply(row).unwrap();
    assert_eq!(row.group.as_deref(), Some(old.as_ref()));
    drop(row);
    assert!(projection.tasks.is_empty());
    projection.release("run", Some(path));
    assert!(projection.aliases.is_empty() && projection.retiring.is_empty());
    drop(old);
    drop(current);
    assert!(old_lifetime.upgrade().is_none());
    assert!(current_lifetime.upgrade().is_none());
}

#[test]
fn transferred_delivery_survives_a_new_claim_without_retiring_it() {
    let mut projection = Projection::default();
    let head = "C:/first.fake";
    let tail = "C:/tail.002";
    let writer = TaskEvent::claim("writer", head, &[head, tail]);
    let group = writer.group.clone();
    projection.apply(writer);
    projection.apply(TaskEvent::claim("peer", head, &[head]));
    let live = projection.alias_id(&key(head)).unwrap().clone();
    let delivery = TaskEvent {
        group: group.clone(),
        counts: Some(CompletionSuccessCounts { success_count: 1, ..Default::default() }),
        output: Some("C:/out".into()),
        ..TaskEvent::fixture(TaskKind::Done, "writer", head)
    };
    let (id, row) = projection.apply(delivery.clone()).unwrap();
    assert_eq!(row.group, group);
    assert_ne!(id, live);
    assert!(projection.apply(delivery).is_none());
    assert!(projection.apply(TaskEvent::fixture(TaskKind::FailedTerminal, "writer", head)).is_none());
    assert_eq!(projection.tasks[&live].owner_name(), "peer");
    assert!(!projection.owner_tasks.contains_key("writer"));
    projection.release("peer", None);
    assert!(projection.tasks.is_empty() && projection.aliases.is_empty()
        && projection.owner_tasks.is_empty() && projection.retiring.is_empty());
}

#[test]
fn expired_processing_row_releases_payload_and_still_routes_completion() {
    let mut projection = Projection::default();
    let path = "C:/archive.fake";
    let member = "C:/archive.002";
    projection.apply(TaskEvent { ts: 1.0, ..TaskEvent::claim("run", path, &[path, member]) });
    let (id, row) = projection.updates().0.pop().unwrap();
    let lifetime = Arc::downgrade(&row.unwrap());
    assert!(lifetime.upgrade().is_some());

    projection.expire_live(vec![Arc::clone(&id)], 1_000_000);
    assert!(lifetime.upgrade().is_none());
    projection.mark_all();
    assert!(projection.updates().0.is_empty());

    projection.departed(member, false);
    let (task_id, completion) = projection.apply(TaskEvent::fixture(TaskKind::Done, "run", member)).unwrap();
    assert_eq!(task_id, id);
    assert_eq!(completion.path, path);
}

#[test]
fn completed_families_leave_no_resident_history_or_aliases() {
    let mut projection = Projection::default();
    let first = "C:/first.zip";
    let sibling = "C:/sibling.zip";
    for path in [first, sibling, "C:/abandoned.zip"] {
        projection.apply(TaskEvent::claim("parallel", path, &[path]));
    }
    let (_, duplicate) = projection.apply(TaskEvent::fixture(TaskKind::WatchDeduplicated, "parallel", first)).unwrap();
    assert_eq!(duplicate.event, TaskKind::WatchDeduplicated);
    assert!(duplicate.output.is_none());
    assert_eq!(projection.tasks.len(), 2);
    projection.release("parallel", Some(first));
    assert!(projection.alias_id(&key(first)).is_none());
    let done = TaskEvent::fixture(TaskKind::Done, "parallel", sibling);
    assert!(projection.apply(done.clone()).is_some());
    assert!(projection.apply(done).is_none());
    projection.release("parallel", None);
    assert!(projection.tasks.is_empty() && projection.owner_tasks.is_empty()
        && projection.aliases.is_empty() && projection.retiring.is_empty());

    for index in 0..64 {
        let path = format!("C:/carrier-{index}.fake");
        let sibling = format!("C:/opaque-{index}.002");
        projection.apply(TaskEvent::claim("batch", &path, &[&path, &sibling]));
        let (_, row) = projection.apply(TaskEvent::fixture(TaskKind::Done, "batch", &sibling)).unwrap();
        assert_eq!(row.group.unwrap().members.len(), 2);
        assert!(projection.tasks.is_empty());
        assert!(projection.apply(TaskEvent::fixture(TaskKind::Done, "batch", &path)).is_none());
    }
    // Suppress a late result without affecting a newer claim on the same path.
    let path = "C:/opaque-0.002";
    projection.apply(TaskEvent::claim("next", path, &[path]));
    let next_id = projection.alias_id(&key(path)).unwrap().clone();
    assert!(projection.apply(TaskEvent::fixture(TaskKind::Done, "batch", path)).is_none());
    projection.release("batch", None);
    assert_eq!(projection.aliases.len(), 1);
    assert!(projection.retiring.is_empty() && !projection.owner_tasks.contains_key("batch"));
    let (id, _) = projection.apply(TaskEvent::fixture(TaskKind::Done, "next", path)).unwrap();
    assert_eq!(id, next_id);
    projection.release("next", None);
    assert!(projection.aliases.is_empty() && projection.retiring.is_empty() && projection.owner_tasks.is_empty());

    // A waiting peer can temporarily use a live head as a middle volume.
    // Reclaiming the original head must retire aliases no longer in its group.
    projection.apply(TaskEvent::claim("retry", first, &[first, sibling]));
    let other = "C:/other.zip";
    let mut waiting = TaskEvent::claim("", other, &[other, first]);
    waiting.event = TaskKind::SuspendedMissingVolume;
    projection.apply(waiting);
    projection.apply(TaskEvent::claim("retry", first, &[first]));
    projection.release("retry", None);
    projection.clear_blocker(other);
    assert!(projection.tasks.is_empty() && projection.aliases.is_empty() && projection.owner_tasks.is_empty());

    // A discovery failure before claim never creates an outstanding route.
    assert!(projection.apply(TaskEvent::fixture(TaskKind::FailedTerminal, "failed-discovery", "C:/unclaimed.zip")).is_some());
    assert!(projection.aliases.is_empty() && projection.retiring.is_empty() && projection.owner_tasks.is_empty());
    projection.apply(TaskEvent::new(TaskKind::SuspendedMissingVolume, "C:/abandoned.002"));
    let id = projection.tasks.keys().next().unwrap().clone();
    projection.expire_live(vec![id], 2_000_000);
    assert!(projection.tasks.is_empty() && projection.aliases.is_empty());
}
