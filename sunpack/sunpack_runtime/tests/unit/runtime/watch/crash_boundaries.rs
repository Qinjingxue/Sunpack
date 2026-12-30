use super::*;
use crate::postprocess::FileBaseline;
use crate::io::reader::capture_file_generation;
use crate::watch_store::NativeWatchOperations;
use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::time::Duration;

const CRASH_READY: &str = "sunpack-journal-crash-ready";

pub(super) fn wait_for_test_process_death() -> ! {
    println!("{CRASH_READY}");
    io::stdout().flush().unwrap();
    let mut byte = [0];
    io::stdin().read_exact(&mut byte).unwrap();
    panic!("the parent must kill the journal owner without unwinding");
}

pub(super) fn kill_test_journal_owner(module: &str, test: &str, configure: impl FnOnce(&mut Command)) {
    let module = module.split_once("::").unwrap().1;
    let mut command = Command::new(std::env::current_exe().unwrap());
    command.args(["--exact", &format!("{module}::{test}"), "--include-ignored", "--nocapture"])
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
    configure(&mut command);
    let mut child = command.spawn().unwrap();
    let stdout = child.stdout.take().unwrap();
    let (send, ready) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        for line in io::BufReader::new(stdout).lines() {
            if line.unwrap().contains(CRASH_READY) {
                let _ = send.send(());
                return;
            }
        }
    });
    let reached = ready.recv_timeout(Duration::from_secs(30));
    // Kill on timeout too, so a failed boundary cannot strand an owner
    // or its exclusive state lock.
    let killed = child.kill();
    let status = child.wait().unwrap();
    reader.join().unwrap();
    reached.expect("journal child did not reach the requested crash boundary");
    killed.unwrap();
    assert!(!status.success());
}

#[test]
fn recycle_replay_preserves_replacement_and_ordinary_recycle_named_directory() {
    let original = crate::test_support::temp_file("recycle_replay_identity", b"archive");
    let base = original.with_extension("tree");
    let apparent_bin = base.join("$Recycle.Bin").join(crate::runtime::current_user_sid().unwrap());
    fs::create_dir_all(&apparent_bin).unwrap();
    let source = CleanupSource { path: original.clone(), generation: capture_file_generation(&original).unwrap(), recycle: true };
    fs::rename(&original, apparent_bin.join("$Rsample.bin")).unwrap();
    fs::write(&original, b"replacement").unwrap();
    let info = apparent_bin.join("$Isample.bin");
    fs::write(&info, [0; 88]).unwrap();
    assert!(!crate::pipeline::cleanup::clean_source(&source, true).unwrap());
    assert_eq!(fs::read(&info).unwrap(), [0; 88]);
    assert_eq!(fs::read(&original).unwrap(), b"replacement");
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(original).unwrap();
}

// A normal Journal drop can finish persistence and conceal a crash ordering
// defect. This owner is killed with real WAL, directory identities alive. No production fault hook or timing race is involved.
#[test]
fn hard_death_recovers_flatten_publication_and_rebase_boundaries() {
    const CHILD: &str = "SUNPACK_FLATTEN_CRASH_CHILD";
    const PHASE: &str = "SUNPACK_FLATTEN_CRASH_PHASE";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        let owner = base.join("carrier.bin");
        let root = base.join("output");
        let phase = std::env::var(PHASE).unwrap();
        let outer = phase.starts_with("outer_");
        let work = base.join("work");
        let destination = if outer { root.clone() } else { base.join("inner(1)") };
        let leaf = root.join("wrapper/inner");
        let nested = leaf.join("nested.zip");
        let settled_child = leaf.join("settled.zip");
        let nested_output = leaf.join("nested");
        fs::create_dir_all(&nested_output).unwrap();
        fs::write(&owner, b"carrier input").unwrap();
        fs::write(&nested, b"nested archive").unwrap();
        fs::write(&settled_child, b"completed child archive").unwrap();
        fs::write(nested_output.join("payload"), b"committed payload").unwrap();
        fs::hard_link(nested_output.join("payload"), leaf.join("alias")).unwrap();
        fs::create_dir(leaf.join("empty-dir")).unwrap();
        fs::write(leaf.join("empty-file"), b"").unwrap();
        fs::create_dir(base.join("inner")).unwrap();
        fs::write(base.join("inner/alias"), b"pre-existing user file").unwrap();
        let payload_identity = output_identity(nested_output.to_str().unwrap()).unwrap();
        fs::write(base.join("identity"), payload_identity).unwrap();
        let journal = journal::Journal::open(&base.join("state"), 7).unwrap();
        let owner_text = owner.to_str().unwrap();
        journal.commit(true, |_| {
            Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                [(owner_text.into(), FileBaseline { size: 13, mtime: 1.0, ..Default::default() },
                    String::new(), None)], false, "", false,
            ))
        }).unwrap();
        journal.commit(true, |state| {
            let mut operations = NativeWatchOperations::empty();
            let wrapper = leaf.parent().unwrap();
            let segment = base.join("segment.bin");
            for (task, output) in [(owner.as_path(), root.as_path()),
                (segment.as_path(), wrapper), (nested.as_path(), nested_output.as_path())] {
                operations.extend(state.output_operation(owner_text, task.to_string_lossy().into_owned(),
                    output.to_string_lossy().into_owned(), OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap());
            }
            store_source_cleanup(&mut operations, source_cleanup_id("crashed", 2), owner_text,
                (nested_output.to_str().unwrap(), &fs::read_to_string(base.join("identity"))?),
                None, &[CleanupSource { recycle: false, path: settled_child.clone(), generation: capture_file_generation(&settled_child)? }]);
            Ok(operations)
        }).unwrap();
        let deletes = [CleanupSource { recycle: false, path: owner.clone(), generation: capture_file_generation(&owner).unwrap() }];
        let plan = Flatten::new(&root, &leaf, &destination, outer.then_some(work.as_path()));
        FlattenPlan::new(plan).unwrap().prepare(&journal, owner_text, None,
            Some(("crashed", Some(CleanupReceipt { id: 1, sources: &deletes })))).unwrap();
        if phase.ends_with("prepared") {
            // Windows rejects a parent-directory rename while any descendant
            // file is open, even with delete sharing. Finishing the intact
            // output must leave both recovery intent and its source intact.
            let _reader = fs::File::open(&nested).unwrap();
            assert!(crate::io::atomic_file::rename_no_replace(&leaf, plan.staging.unwrap_or(&destination)).is_err());
            finish_flatten(&journal, root.to_str().unwrap()).unwrap();
            recover_source_cleanup(&journal, &Engine::new(base.join("unused-worker.exe")), SOURCE_DELETE_PREFIX,
                std::iter::once(base.as_path()), |_, _| true);
            assert!(owner.exists());
            assert!(journal.state().runtime_record(&format!("flatten|{}", key(&root))).is_some());
        } else if outer {
            crate::io::atomic_file::rename_no_replace(&leaf, &work).unwrap();
            if phase != "outer_staged" {
                fs::remove_dir(leaf.parent().unwrap()).unwrap();
                fs::remove_dir(&root).unwrap();
            }
            if phase == "outer_published" {
                crate::io::atomic_file::rename_no_replace(&work, &destination).unwrap();
            }
        } else {
            crate::io::atomic_file::rename_no_replace(&leaf, &destination).unwrap();
        }
        if phase == "rebased" {
            // The wrappers are still present, so the durable intent remains
            // with outputs_rebased=true until the recovery cleanup completes.
            finish_flatten(&journal, root.to_str().unwrap()).unwrap();
            let record = journal.state().runtime_record(&format!("flatten|{}", key(&root))).unwrap();
            assert!(matches!(record, RuntimeRecord::Flatten(row) if row.outputs_rebased));
        }
        wait_for_test_process_death();
    }

    for phase in ["prepared", "published", "rebased", "outer_prepared", "outer_staged", "outer_vacated", "outer_published"] {
        let fixture = crate::test_support::Directory::new("flatten_hard_death");
        let base = &fixture.0;
        kill_test_journal_owner(module_path!(), "hard_death_recovers_flatten_publication_and_rebase_boundaries", |command| {
            command.env(CHILD, base).env(PHASE, phase);
        });
        let owner = base.join("carrier.bin");
        let root = base.join("output");
        let destination = if phase.starts_with("outer_") { root.clone() } else { base.join("inner(1)") };
        let work = base.join("work");
        let leaf = root.join("wrapper/inner");
        for reopen in 0..2 {
            let journal = journal::Journal::open(&base.join("state"), 7).unwrap();
            recover_flattens(&journal, journal.state().runtime_keys("flatten|"), |_| true, |_, _| {}).unwrap();
            recover_source_cleanup(&journal, &Engine::new(base.join("unused-worker.exe")), SOURCE_DELETE_PREFIX,
                std::iter::once(base.as_path()), |_, _| true);
            assert!(!owner.exists(), "{phase}/{reopen}: committed carrier was not cleaned up");
            assert!(!leaf.join("settled.zip").exists() && !destination.join("settled.zip").exists(),
                "{phase}/{reopen}: pending child cleanup did not follow its output");
            assert_eq!(fs::read(leaf.join("nested.zip")).or_else(|_| fs::read(destination.join("nested.zip"))).unwrap(),
                b"nested archive", "the pending child was not an authorized cleanup member");
            assert_eq!(fs::read(destination.join("nested/payload")).unwrap(), b"committed payload");
            assert_eq!(capture_file_generation(&destination.join("nested/payload")).unwrap().object_id(),
                capture_file_generation(&destination.join("alias")).unwrap().object_id());
            assert_eq!(fs::read(destination.join("empty-file")).unwrap(), b"");
            assert!(fs::read_dir(destination.join("empty-dir")).unwrap().next().is_none());
            assert_eq!(fs::read(base.join("inner/alias")).unwrap(), b"pre-existing user file");
            assert_eq!(root.exists(), destination == root);
            assert_eq!(output_identity(destination.join("nested").to_str().unwrap()).unwrap(),
                fs::read_to_string(base.join("identity")).unwrap());
            assert!(!work.exists(), "{phase}/{reopen}");
            assert!(journal.state().runtime_keys("flatten|").is_empty());
            let pending = journal.state().pending(owner.to_str().unwrap()).unwrap();
            assert!(recovery_output_matches(&pending, destination.to_str().unwrap()));
            assert!(pending.outputs().active_outputs.iter().any(|(task, output)|
                Path::new(task) == base.join("segment.bin") && Path::new(output) == destination));
            assert!(pending.outputs().active_outputs.iter().any(|(task, output)|
                Path::new(task) == destination.join("nested.zip") && Path::new(output) == destination.join("nested")));
            // Only the recovering process reserves the live output. The
            // second cold open reads the committed receipt without replay.
            assert_eq!(journal.state().owns_path(destination.to_str().unwrap()), reopen == 0, "{phase}/{reopen}");
            if destination != root { assert!(!journal.state().owns_path(root.to_str().unwrap())); }
            assert!(!journal.state().owns_path(work.to_str().unwrap()));
        }
    }
}

#[test]
fn hard_death_replays_delete_receipt_without_reissuing_wal_or_deleting_replacements() {
    const CHILD: &str = "SUNPACK_DELETE_CRASH_CHILD";
    const CASE: &str = "SUNPACK_DELETE_CRASH_CASE";
    let id = source_cleanup_id("crashed", 1);
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        let source = base.join("archive.zip");
        let output = base.join("output");
        let path = source.to_str().unwrap();
        let target = output.to_str().unwrap();
        fs::write(&source, b"archive").unwrap();
        let case = std::env::var(CASE).unwrap();
        let mut deletes = vec![CleanupSource { recycle: false, path: source.clone(), generation: capture_file_generation(&source).unwrap() }];
        if case == "busy" {
            for name in ["empty/part2.bin", "shared/part3.bin"] {
                let path = base.join(name);
                fs::create_dir(path.parent().unwrap()).unwrap();
                fs::write(&path, b"selected part").unwrap();
                deletes.push(CleanupSource { recycle: false, generation: capture_file_generation(&path).unwrap(), path });
            }
        }
        let journal = Arc::new(journal::Journal::open(&base.join("state"), 7).unwrap());
        journal.commit(true, |_| Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
            [(path.into(), FileBaseline { size: 7, mtime: 1.0, ..Default::default() }, String::new(), None)],
            false, "", false,
        ))).unwrap();
        let catalog = Arc::new(NativeWatchCatalog::new(journal.state(), None));
        let observer = WatchObserver {
            dedup: None,
            catalog, journal: Arc::clone(&journal),
            outputs: Mutex::new(ObservedOutputs::from(BTreeMap::new())),
            hub: Arc::new(Hub::new()),
            batch: Arc::new(WatchBatch {
                groups: Mutex::new(SourceGroups {
                    owners: HashMap::from([(key(&source), path.into())]),
                    ..SourceGroups::default()
                }),
                ..tests::watch_batch("crashed", source.parent().unwrap())
            }),
        };
        let mut archive = super::tests::completion_archive(path, 1, None);
        archive.source_paths.extend(deletes.iter().skip(1).map(|source| source.path.clone()));
        crate::pipeline::block_on(observer.register_output(&archive, &output, true)).unwrap();
        fs::write(output.join("payload"), b"delivered").unwrap();
        fs::write(base.join("output_identity"), output_identity(target).unwrap()).unwrap();
        archive.output = Some(output);
        let before = journal.frontier_seq_for_test();
        crate::pipeline::block_on(observer.after_outputs(std::iter::once((&archive, None)), Some(CleanupReceipt { id: 1, sources: &deletes }))).unwrap();
        assert_eq!(journal.frontier_seq_for_test(), before + 1);
        assert!(journal.state().runtime_record(&id).is_some());
        if case == "after_delete" {
            assert!(crate::pipeline::cleanup::clean_source(&deletes[0], true).unwrap());
            observer.source_cleanup_done(1);
            assert!(journal.state().runtime_record(&id).is_none());
            assert_eq!(journal.frontier_seq_for_test(), before + 1);
        }
        wait_for_test_process_death();
    }

    use std::os::windows::fs::OpenOptionsExt;
    for case in ["ordinary", "busy", "changed_in_place", "replace_source", "replace_output", "after_delete"] {
        let fixture = crate::test_support::Directory::new("delete_hard_death");
        let base = &fixture.0;
        kill_test_journal_owner(module_path!(), "hard_death_replays_delete_receipt_without_reissuing_wal_or_deleting_replacements", |command| {
            command.env(CHILD, base).env(CASE, case);
        });
        let output = base.join("output");
        let source = base.join("archive.zip");
        if case == "replace_source" { fs::rename(&source, base.join("original.zip")).unwrap(); }
        if matches!(case, "replace_source" | "after_delete") { fs::write(&source, b"replacement").unwrap(); }
        if case == "replace_output" {
            fs::rename(&output, base.join("original_output")).unwrap();
            fs::create_dir(&output).unwrap();
            fs::write(output.join("payload"), b"replacement").unwrap();
        }
        if case == "busy" {
            fs::write(base.join("shared/user.bin"), b"unselected").unwrap();
        }
        let held = matches!(case, "busy" | "changed_in_place").then(|| {
            fs::OpenOptions::new().write(true).share_mode(7).open(&source).unwrap()
        });
        let engine = Engine::new(base.join("unused-worker.exe"));
        let state_dir = base.join("state");
        {
            let journal = journal::Journal::open(&state_dir, 7).unwrap();
            let before = journal.frontier_seq_for_test();
            recover_source_cleanup(&journal, &engine, SOURCE_DELETE_PREFIX, std::iter::once(base.as_path()), |_, _| true);
            assert_eq!(journal.frontier_seq_for_test(), before, "{case}: replay appended a WAL record");
            assert_eq!(journal.state().runtime_record(&id).is_none(), held.is_none(), "{case}: incorrect receipt status");
            if held.is_some() { assert!(source.exists()); }
        }
        if case == "changed_in_place" { held.as_ref().unwrap().set_len(1).unwrap(); }
        drop(held);
        if case == "busy" {
            // The busy head kept the entire receipt live. Replay it again
            // after a successfully removed peer's name has been reused.
            assert!(!base.join("empty").exists());
            assert!(!base.join("shared/part3.bin").exists());
            assert_eq!(fs::read(base.join("shared/user.bin")).unwrap(), b"unselected");
            fs::write(base.join("shared/part3.bin"), b"new occupant!").unwrap();
        }
        {
            let journal = journal::Journal::open(&state_dir, 7).unwrap();
            recover_source_cleanup(&journal, &engine, SOURCE_DELETE_PREFIX, std::iter::once(base.as_path()), |_, _| true);
            assert!(journal.state().runtime_record(&id).is_none(), "{case}: did not settle the original receipt");
            if case != "replace_output" {
                assert_eq!(output_identity(output.to_str().unwrap()).unwrap(),
                    fs::read_to_string(base.join("output_identity")).unwrap());
            }
            if matches!(case, "ordinary" | "busy") { assert!(!source.exists()); }
            if matches!(case, "replace_source" | "after_delete") { assert_eq!(fs::read(&source).unwrap(), b"replacement"); }
            if case == "changed_in_place" { assert_eq!(fs::read(&source).unwrap(), b"a"); }
            if case == "replace_output" {
                assert_eq!(fs::read(&source).unwrap(), b"archive");
                assert_eq!(fs::read(output.join("payload")).unwrap(), b"replacement");
            }
            journal.flush().unwrap();
        }
        let journal = journal::Journal::open(&state_dir, 7).unwrap();
        assert!(journal.state().runtime_record(&id).is_none(), "{case}: flush did not persist receipt retirement");
        if case == "busy" {
            assert_eq!(fs::read(base.join("shared/part3.bin")).unwrap(), b"new occupant!");
            assert_eq!(fs::read(base.join("shared/user.bin")).unwrap(), b"unselected");
            assert_eq!(fs::read(output.join("payload")).unwrap(), b"delivered");
        }
    }
}



#[test]
fn claimed_release_reobserves_cancelled_replacement_and_remembers_late_sibling() {
    const CHILD: &str = "SUNPACK_CLAIM_RELEASE_CHILD";
    if let Some(base) = std::env::var_os(CHILD) {
        let base = PathBuf::from(base);
        let watched = base.join("watched");
        fs::create_dir_all(&watched).unwrap();
        fs::create_dir_all(base.join("sunpack")).unwrap();
        fs::write(base.join("sunpack/Cargo.toml"), b"").unwrap();
        fs::write(base.join("sunpack_advanced_config.json"), b"{}").unwrap();
        let source = watched.join("source.001");
        let sibling = watched.join("source.002");
        fs::write(&source, b"old generation").unwrap();
        fs::write(&sibling, b"unchanged sibling").unwrap();
        let old = watch_candidate_for_path(&source, None).unwrap().unwrap();
        let same = watch_candidate_for_path(&sibling, None).unwrap().unwrap();
        let mut captured = ClaimedSources::default();
        captured.capture(&old.path, &[old.path.clone(), same.path.clone()],
            vec![Some(old.clone()), Some(same.clone())]).unwrap();
        let journal = Arc::new(journal::Journal::open(&base.join("state"), 7).unwrap());
        let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None, Vec::new());
        let settings = Arc::new(Config::default());
            let mut scheduler = Scheduler {
                dedup_rebuild: None, dedup_job_id: 0,
                dedup: Arc::new(Mutex::new(dedup::Index::open(&base.join("state"), crate::core::config::WatchDeduplication::None, crate::core::config::WatchDeduplicationScope::Root, Default::default()).unwrap())),
                resuming: false, baseline_roots: HashSet::new(),
                candidate_diagnostics: CandidateDiagnostics::default(),
                root_scope_records: HashMap::new(),
                admission_checkpoint: None,
                cwd: base.clone(), root_file: base.join(ROOTS_FILE),
                roots: BTreeMap::from([(key(&watched), (Root { enabled: true, path: watched.clone(), output: None,
                    recursive: true, deep: true, scanned: true }, scope))]),
                available_roots: HashSet::from([key(&watched)]),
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

        let mut interrupted = NativeWatchOperations::empty();
        interrupted.put_entry(Arc::new(observed_entry(&old, EntryStatus::Interrupted)));
        scheduler.journal.commit(true, |_| Ok(interrupted)).unwrap();
        fs::write(&source, b"replacement generation with a different size").unwrap();
        let group = Arc::new(TaskGroup { multipart: true, path: source.to_string_lossy().into_owned(),
            members: vec![old.path.clone(), same.path.clone()] });
        let groups: HashMap<_, _> = group.members.iter().map(|path| (key(path), Arc::clone(&group))).collect();
        scheduler.hub.claims.lock().unwrap().extend(groups.keys().map(|path| (path.clone(), SmallOrderedSet::One(Arc::<str>::from("owner")))));
        let dirty = [key(&source), key(&sibling)].map(|id| (id, DeferredChange::default())).into();
        scheduler.apply_completion(CompletionContext {
            batch: &WatchBatch { claimed: Mutex::new(captured), ..tests::watch_batch("owner", &watched) },
            inputs: tests::admitted_inputs([old, same]), dirty, groups,
        }, Completed { cancelled: true, result: Err(io::Error::other("cancelled owner")),
             outputs: BTreeMap::new() }).unwrap();
        assert_eq!(scheduler.pending.len(), 1);
        assert_eq!(scheduler.pending[&key(&source)].candidate.baseline.size, fs::metadata(&source).unwrap().len());
        assert!(!scheduler.pending.contains_key(&key(&sibling)));
        assert!(scheduler.catalog.observation(sibling.to_str().unwrap()).is_some());
        // A late notification no longer carries the sealed claim observation.
        scheduler.enqueue(&key(&watched), sibling.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
        assert_eq!(scheduler.pending.len(), 1);
        assert_eq!(scheduler.due.len(), 1);

        // A stale queued sibling already consumed by the worker must not run
        // twice. A later write must defeat both kinds of blocker even when the
        // change notification has not reached the scheduler yet.
        for kind in [None, Some(FailureKind::MissingVolume), Some(FailureKind::WrongPassword)] {
            let head = watched.join(format!("claim-{kind:?}.001"));
            let tail = watched.join(format!("claim-{kind:?}.002"));
            fs::write(&head, b"head").unwrap();
            fs::write(&tail, b"partial").unwrap();
            if kind.is_none() {
                scheduler.enqueue(&key(&watched), tail.to_string_lossy().into_owned(), CandidateAdmission::Observe).unwrap();
                fs::write(&tail, b"complete tail").unwrap();
            }
            let candidate = watch_candidate_for_path(&head, None).unwrap().unwrap();
            let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
                members: vec![candidate.path.clone(), tail.to_string_lossy().into_owned()] });
            let mut claimed = ClaimedSources::default();
            claimed.capture(&group.path, &group.members, Vec::new()).unwrap();
            if kind.is_some() { fs::write(&tail, b"complete tail").unwrap(); }
            let mut archive = super::tests::completion_archive(head.to_str().unwrap(), 1, kind);
            archive.source_paths.push(tail.clone());
            let mut outcome = Outcome::default();
            outcome.archives.push(archive);
            scheduler.apply_completion(CompletionContext {
                batch: &WatchBatch { claimed: Mutex::new(claimed), ..tests::watch_batch("claim", &watched) },
                inputs: tests::admitted_inputs([candidate]), dirty: HashMap::new(),
                groups: group.members.iter().map(|path| (key(path), Arc::clone(&group))).collect(),
            }, Completed { cancelled: false, result: Ok(outcome), outputs: BTreeMap::new() }).unwrap();
            assert!(scheduler.journal.state().entry(&head.to_string_lossy()).is_none());
            assert!(!scheduler.pending.contains_key(&key(&head)));
            assert_eq!(scheduler.pending.contains_key(&key(&tail)), kind.is_some());
            if kind.is_some() {
                let now = Instant::now();
                let heads = scheduler.pending[&key(&tail)].quiet.admit(now, now).unwrap().unwrap();
                assert!(heads.iter().eq([&head]));
            }
            assert_eq!(scheduler.catalog.observation(tail.to_str().unwrap()).unwrap().baseline.size, 13);
        }

        // The old request is already released and awaiting its root report.
        // A later complete family is recorded through the production observer
        // before the old result reaches the actual completion/WAL path.
        for kind in [FailureKind::MissingVolume, FailureKind::WrongPassword] {
            let head = watched.join(format!("late-{kind:?}.001"));
            let tail = watched.join(format!("late-{kind:?}.002"));
            let output = watched.join(format!("late-{kind:?}-output"));
            fs::write(&head, b"same head retained after successful extraction").unwrap();
            let candidate = watch_candidate_for_path(&head, None).unwrap().unwrap();
            let old = super::tests::completion_archive(head.to_str().unwrap(), 1, Some(kind));
            fs::write(&tail, b"new complete tail").unwrap();
            fs::create_dir(&output).unwrap();
            let generations: SourceGenerations = [&head, &tail].into_iter().map(|path|
                (key(path), capture_file_generation(path).unwrap())).collect();
            let observer = WatchObserver {
                dedup: None,
                catalog: Arc::clone(&scheduler.catalog),
                journal: Arc::clone(&scheduler.journal),
                outputs: Mutex::new(ObservedOutputs::from(BTreeMap::new())),
                batch: Arc::new(tests::watch_batch("new-success", &watched)), hub: Arc::clone(&scheduler.hub),
            };
            observer.sources_processed(generations.clone(), 1, &[], None);
            assert!(observer.completed_sources(&generations, 1, None));
            let mut outcome = Outcome::default();
            outcome.archives.push(old);
            scheduler.apply_completion(CompletionContext {
                batch: &tests::watch_batch("late-old-failure", &watched),
                inputs: tests::admitted_inputs([candidate.clone()]), dirty: HashMap::new(),
                groups: HashMap::new(),
            }, Completed { cancelled: false, result: Ok(outcome),
                 outputs: BTreeMap::new() }).unwrap();
            assert!(scheduler.journal.state().entry(&candidate.path).is_none());
            assert!(scheduler.journal.state().pending(&candidate.path).is_none());
            assert!(!scheduler.pending.contains_key(&key(&head)));
        }
        // Reopen the durable journal: this assertion is not just live-map state.
        let state = base.join("state");
        drop(scheduler);
        let reopened = journal::Journal::open(&state, 7).unwrap();
        for kind in [FailureKind::MissingVolume, FailureKind::WrongPassword] {
            let head = watched.join(format!("late-{kind:?}.001"));
            assert!(reopened.state().entry(&head.to_string_lossy()).is_none());
            assert!(reopened.state().pending(&head.to_string_lossy()).is_none());
        }
        return;
    }
    let base = std::env::temp_dir().join(format!("sunpack-claim-release-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    fs::create_dir_all(&base).unwrap();
    let base = PathBuf::from(crate::path_keys::normalize_windows_extended_prefix(
        fs::canonicalize(&base).unwrap().to_string_lossy().into_owned(),
    ));
    let test = format!("{}::claimed_release_reobserves_cancelled_replacement_and_remembers_late_sibling", module_path!().split_once("::").unwrap().1);
    let output = Command::new(std::env::current_exe().unwrap()).args(["--exact", &test, "--nocapture"])
        .env(CHILD, &base).output().unwrap();
    assert!(output.status.success(), "{}\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    fs::remove_dir_all(base).unwrap();
}
