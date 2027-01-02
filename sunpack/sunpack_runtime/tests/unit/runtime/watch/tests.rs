use serde_json::{json};
use super::*;
use crate::postprocess::FileBaseline;
use crate::io::reader::capture_file_generation;
use crate::watch_store::NativeWatchOperations;

#[test]
fn tray_refresh_follows_running_phase_even_when_monitoring_remains_enabled() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, PeekMessageW, HWND_MESSAGE, MSG, PM_REMOVE, WM_USER,
    };

    let window = unsafe { CreateWindowExW(0, windows_sys::core::w!("STATIC"),
        std::ptr::null(), 0, 0, 0, 0, 0, HWND_MESSAGE, std::ptr::null_mut(),
        std::ptr::null_mut(), std::ptr::null()) };
    assert!(!window.is_null());
    let refreshed = || unsafe {
        PeekMessageW(&mut MSG::default(), window, WM_USER, 0x7fff, PM_REMOVE) != 0
    };
    let hub = Hub::new();
    hub.set_tray_window(Some(window as usize));
    for (phase, green, changed) in [
        ("starting", false, false), ("running", true, true), ("error", false, true),
        ("disabled", false, false), ("enabling", false, false), ("running", true, true),
        ("running", true, false), ("disabling", false, true),
    ] {
        hub.set_phase(phase);
        assert_eq!((hub.monitoring(), refreshed()), (green, changed), "{phase}");
    }
    hub.set_tray_window(None);
    hub.set_phase("running");
    assert!(!refreshed());
    unsafe { DestroyWindow(window); }
}

#[test]
fn cancelling_watch_status_removes_only_the_cancelled_waiter() {
    use std::future::Future;
    use std::task::{Context, Wake};

    #[derive(Default)]
    struct Count(AtomicUsize);
    impl Wake for Count {
        fn wake(self: Arc<Self>) { self.0.fetch_add(1, Ordering::Relaxed); }
    }

    let watch = Watch::new(Arc::new(|| {}));
    let cancelled = Cancellation::new();
    let retry = Cancellation::new();
    let revision = watch.status_revision();
    let mut first = std::pin::pin!(watch.wait_status_change(revision, &cancelled));
    let mut second = std::pin::pin!(watch.wait_status_change(revision, &retry));
    let wake_count = Arc::new(Count::default());
    let waker = Waker::from(Arc::clone(&wake_count));
    let mut cx = Context::from_waker(&waker);
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    cancelled.cancel();
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 1);
    assert_eq!(watch.status.waiters.wakers.lock().unwrap().len(), 1);
    assert!(matches!(first.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
    watch.status.notify();
    assert_eq!(wake_count.0.load(Ordering::Relaxed), 2);
    assert!(matches!(second.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
}

#[test]
fn foreground_output_reservation_survives_scheduler_replacement_and_is_published_once() {
    let marker = crate::test_support::temp_file("output_publication_handoff", b"");
    let root = marker.with_extension("watch");
    let output = root.join("output");
    let state_dir = marker.with_extension("state");
    let watch = Watch::new(Arc::new(|| {}));
    let physical = |path: &Path| Arc::<str>::from(crate::path_keys::resolved_path_key(path));
    // With Watch detached, retire all aliases except ones reassigned by a newer writer.
    let old = [root.join("old"), root.join("moved"), root.join("other-alias")]
        .map(|path| path.to_string_lossy().into_owned());
    let reservations = &watch.external.reservations;
    active_outputs::register(reservations, &old, &[], Registration::Create);
    active_outputs::register(reservations, &old[1..2], &[], Registration::Relocate);
    watch.finish_external_outputs(vec![physical(Path::new(&old[0]))]).unwrap();
    assert!(!active_outputs::covers_path(reservations, &old[0]));
    assert!(active_outputs::covers_path(reservations, &old[1]));
    assert!(!active_outputs::covers_path(reservations, &old[2]));
    watch.finish_external_outputs(vec![physical(Path::new(&old[1]))]).unwrap();
    // Publishing an inventory pins the current target, both before Watch
    // attaches and while it is active. Independent registrations must proceed.
    let register_during_publication = |path: &Path| {
        std::thread::scope(|threads| {
            let publication = watch.external.current.read().unwrap();
            let (registered, receive) = mpsc::channel();
            let watch = &watch;
            threads.spawn(move || {
                let _ = registered.send(crate::pipeline::block_on(watch.register_external_output(path, true)));
            });
            let result = receive.recv_timeout(std::time::Duration::from_secs(5));
            drop(publication);
            result.expect("output registration waited on publication").unwrap();
        });
    };
    register_during_publication(&output);
    let member = output.join("nested.zip");
    fs::write(&member, b"generated content").unwrap();
    let leaf = output.join("leaf");
    fs::create_dir(&leaf).unwrap();
    let work = root.join("flatten-work");
    crate::pipeline::block_on(watch.prepare_external_flatten(Flatten::new(&output, &leaf, &output, Some(&work)))).unwrap();
    // A replacement Watch may be attached by a different spelling while the
    // original foreground writer is still running in the physical directory.
    let link = marker.with_extension("junction");
    let previous = marker.with_extension("previous");
    fs::create_dir(&previous).unwrap();
    let point = |destination: &Path| {
        let junction = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"]).arg(&link).arg(destination).output().unwrap();
        assert!(junction.status.success(), "{}", String::from_utf8_lossy(&junction.stderr));
    };
    point(&previous);
    let reused = link.join("same-name");
    crate::pipeline::block_on(watch.register_external_output(&reused, true)).unwrap();
    fs::remove_dir(&link).unwrap();
    point(&root);
    let extended = fs::canonicalize(&root).unwrap();
    let options = NativeDirectoryScanOptions::default();
    for watched in [&extended, &link] {
        let member = watched.join("output").join("nested.zip");
        let hidden = watched.join("output").join("leaf");
        let scope = NativeDiscoveryScope::new(watched.to_string_lossy().into_owned(), None,
            vec![watched.join("excluded").to_string_lossy().into_owned(), hidden.to_string_lossy().into_owned()]);
        let mut aliases = crate::watch_store::active_outputs::OutputRoots::default();
        aliases.update(std::iter::once(&scope));
        watch.external.reservations.lock().unwrap().roots = Arc::new(aliases);
        let journal = Arc::new(journal::Journal::open_with_outputs(&state_dir, 7,
            Arc::clone(&watch.external.reservations)).unwrap());
        let catalog = Arc::new(NativeWatchCatalog::new(journal.state(), None));
        options.catalog_update(&catalog, &scope, None, CatalogUpdate::Inventory).unwrap();
        assert!(catalog.is_owned(member.to_str().unwrap()));
        assert!(catalog.candidate_paths(&scope).is_empty());
        *watch.external.current.write().unwrap() = Some(ExternalOutputs {
            journal: Arc::downgrade(&journal), scopes: Arc::from([scope.clone()]),
            catalog: Arc::clone(&catalog), options: options.clone(), hub: Weak::new(),
        });
        if watched == &link {
            fs::create_dir(&reused).unwrap();
            let unrelated = reused.join("arrival.zip");
            fs::write(&unrelated, b"new arrival").unwrap();
            assert!(!catalog.is_owned(unrelated.to_str().unwrap()));
            watch.finish_external_outputs(vec![physical(&previous.join("same-name"))]).unwrap();
            assert!(catalog.generated_observation(unrelated.to_str().unwrap()).is_none());
            let filter = journal.owned_event_filter(std::iter::once(member.as_path()), watched).unwrap();
            assert!(filter.contains(&member));
            assert!(!filter.contains(&watched.join("output2").join("nested.zip")));
            let hidden_file = hidden.join("unrelated.zip");
            fs::write(&hidden_file, b"outside this scope").unwrap();
            assert!(!filter.contains(&hidden_file));
            let concurrent = root.join("other-output");
            register_during_publication(&concurrent);
            let leaf = concurrent.join("inner");
            let work = root.join("other-work");
            fs::create_dir(&leaf).unwrap();
            let mut plan = Flatten::new(&concurrent, &leaf, &concurrent, Some(&work));
            crate::pipeline::block_on(watch.prepare_external_flatten(plan)).unwrap();
            assert_eq!(journal.state().runtime_keys("flatten|").len(), 1);
            plan.publish().unwrap();
            finish_flatten(&journal, concurrent.to_str().unwrap()).unwrap();
            let excluded = root.join("excluded");
            crate::pipeline::block_on(watch.register_external_output(&excluded, true)).unwrap();
            assert!(!catalog.is_owned(watched.join("excluded").to_str().unwrap()));
            let excluded_leaf = excluded.join("leaf");
            fs::create_dir(&excluded_leaf).unwrap();
            crate::pipeline::block_on(watch.prepare_external_flatten(
                Flatten::new(&excluded, &excluded_leaf, &excluded, Some(&excluded.join("work"))))).unwrap();
            assert!(journal.state().runtime_keys("flatten|").is_empty());
            watch.finish_external_outputs(vec![physical(&output), physical(&concurrent), physical(&excluded)]).unwrap();
            assert!(!catalog.is_owned(member.to_str().unwrap()));
            assert!(catalog.generated_observation(hidden_file.to_str().unwrap()).is_none());
            let before = catalog.observation(member.to_str().unwrap()).unwrap().baseline;
            let current = watch_candidate_for_path(&member, Some(before.change_usn)).unwrap().unwrap();
            assert!(catalog.generated_observation(member.to_str().unwrap()).is_some());
            assert!(!before.content_changed(&current));
            assert!(journal.state().active_output_keys().is_empty());
        }
        watch.external.retire(&journal);
    }
    fs::remove_dir(link).unwrap();
    fs::remove_dir_all(previous).unwrap();
    fs::remove_dir_all(root).unwrap();
    fs::remove_dir_all(state_dir).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn completed_family_follows_sources_independently_of_output() {
    let directory = std::env::temp_dir().join(format!("sunpack-completed-family-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    fs::create_dir_all(&directory).unwrap();
    let head = directory.join("archive.001");
    let tail = directory.join("archive.002");
    let output = directory.join("output");
    fs::write(&head, b"head").unwrap();
    fs::write(&tail, b"tail").unwrap();
    fs::create_dir(&output).unwrap();
    let generations: SourceGenerations = [&head, &tail].into_iter().map(|path|
        (key(path), crate::io::reader::capture_file_generation(path).unwrap())).collect();
    let cache = CompletedFamilies::default();
    cache.remember(generations.clone(), false, 1, &[], None);
    assert!(cache.contains(&generations, false, 1));
    assert!(!cache.contains(&generations, false, 2));
    assert!(!cache.contains(&generations, true, 1));
    let subset = HashMap::from([(key(&head), generations[&key(&head)].clone())]);
    assert!(!cache.contains(&subset, false, 1));
    assert!(cache.covers(&head, false, None));
    assert!(cache.covers(&tail, false, None));
    assert!(!cache.covers(&head, true, None));
    let mut mapped = completion_archive(head.to_str().unwrap(), 1, Some(FailureKind::MissingVolume));
    let view = crate::io::archive_state::ViewReport { method: crate::io::view::ViewMethod::Apate, depth: 1 };
    mapped.scan_layout.get_or_insert_default().head_view = Some(view);
    assert!(!cache.covers(&head, false, Some(&mapped)));
    let mapped_cache = CompletedFamilies::default();
    mapped_cache.remember(generations.clone(), false, 2, std::slice::from_ref(&mapped), None);
    assert!(mapped_cache.covers(&head, false, Some(&mapped)));
    mapped.scan_layout.as_mut().unwrap().head_view = None;
    assert!(!mapped_cache.covers(&head, false, Some(&mapped)));
    assert!(!cache.covers(&head, false, Some(&mapped)));
    fs::rename(&tail, directory.join("away")).unwrap();
    assert!(!cache.covers(&head, false, None));
    fs::rename(directory.join("away"), &tail).unwrap();
    assert!(cache.covers(&head, false, None));
    fs::write(&tail, b"changed tail generation").unwrap();
    assert!(!cache.covers(&head, false, None));
    let refreshed: SourceGenerations = [&head, &tail].into_iter().map(|path|
        (key(path), crate::io::reader::capture_file_generation(path).unwrap())).collect();
    assert!(!cache.contains(&refreshed, false, 1));
    cache.remember(refreshed.clone(), false, 1, &[], None);
    assert!(cache.contains(&refreshed, false, 1));
    assert!(cache.covers(&head, false, None));
    assert!(cache.covers(&tail, false, None));
    fs::remove_dir(&output).unwrap();
    assert!(cache.contains(&refreshed, false, 1));
    assert!(cache.covers(&head, false, None));
    cache.invalidate(&key(&tail), false);
    assert!(!cache.contains(&refreshed, false, 1));
    assert!(!cache.covers(&head, false, None));
    let stored = cache.0.lock().unwrap();
    assert!(stored.is_empty());
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn completed_volume_reuses_only_the_winning_order_when_other_disks_arrive() {
    use crate::io::archive_state::{ArchiveInput, InputExtent, VolumeAttemptPlan, VolumeDomain, VolumeLayout, VolumeSlot};
    let head = crate::test_support::temp_file("completed_volume", b"head");
    let tail = head.with_extension("tail");
    let other = head.with_extension("other");
    let output = head.with_extension("output");
    fs::create_dir(&output).unwrap();
    fs::write(&tail, b"tail").unwrap();
    let mut generations: SourceGenerations = [&head, &tail].into_iter().map(|p|
        (key(p), capture_file_generation(p).unwrap())).collect();
    let mut archive = completion_archive(head.to_str().unwrap(), 1, None);
    // The worker specializes the generic RAR discovery hint on success.
    archive.format = "rar4".into();
    archive.source_paths.push(tail.clone());
    let cache = CompletedFamilies::default();
    cache.remember(generations.clone(), false, 1, std::slice::from_ref(&archive), None);

    fs::write(&other, b"late").unwrap();
    generations.insert(key(&other), capture_file_generation(&other).unwrap());
    let mut input = ArchiveInput::file(head.to_string_lossy().into_owned(), "rar".into(), "bundle".into());
    input.volume_attempts = Some(Arc::new(VolumeAttemptPlan {
        sources: [&head, &other, &tail].map(|p| InputExtent {
            path: p.to_string_lossy().into_owned(), start: 0, end: None, view: None, unconfirmed_volume: false,
        }).into(),
        layouts: Box::new([VolumeLayout {
            slots: [0, 1].map(|domain| VolumeSlot {
                number: domain as u32 + 1, domain, canonical_name: String::new(),
            }).into(),
            minimum_slots: 0,
        }]),
        domains: [vec![0], vec![1, 2]].map(|choices| VolumeDomain { choices: Arc::new(choices) }).into(),
        minimum_size: None, head_size_from_total: None, tail_totals: Box::new([]),
    }));
    assert!(cache.volume(&generations, false, &input).is_some());
    // A fixed order reads to EOF. A late candidate makes discovery spell
    // the same end explicitly, but a proper prefix is a different archive.
    let plan = Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap();
    plan.sources[0].end = Some(3);
    assert!(cache.volume(&generations, false, &input).is_none());
    Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap().sources[0].end = Some(4);
    assert!(cache.volume(&generations, false, &input).is_some());
    // The same order with a shortened tail is not the delivered archive.
    Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap().sources[2].end = Some(3);
    assert!(cache.volume(&generations, false, &input).is_none());
    let trimmed = CompletedFamilies::default();
    let mut selected = input.clone();
    selected.select_volumes(&crate::io::archive_state::VolumeSelection { layout: 0, sources: vec![0, 2] }).unwrap();
    let mut winning = generations.clone();
    winning.remove(&key(&other));
    trimmed.remember(winning, false, 1, std::slice::from_ref(&archive), Some(&selected));
    assert!(trimmed.volume(&generations, false, &input).is_some());
    assert!(trimmed.volume(&generations, false, &selected).is_some());
    Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap().sources[2].end = Some(4);
    assert!(trimmed.volume(&generations, false, &input).is_none());
    // Conversely a disappearing alternative can leave only a fixed order.
    let mut fixed = input.clone();
    fixed.select_volumes(&crate::io::archive_state::VolumeSelection { layout: 0, sources: vec![0, 2] }).unwrap();
    assert!(cache.volume(&generations, false, &fixed).is_some());
    fixed.parts[1].extent.path = other.to_string_lossy().into_owned();
    assert!(cache.volume(&generations, false, &fixed).is_none());

    // A competing head can block before or after this exact selection.
    // Its unresolved alternatives must still wake it, but never alias it.
    let peer = head.with_extension("peer");
    fs::write(&peer, b"peer").unwrap();
    let row = watch_candidate_for_path(&peer, None).unwrap().unwrap();
    let mut entry = observed_entry(&row, EntryStatus::SuspendedMissingVolume);
    entry.payload_mut().source_group = Some(Arc::new(crate::event_log::TaskGroup {
        path: row.path.clone(), multipart: true,
        members: [&peer, &other, &tail].map(|path| path.to_string_lossy().into_owned()).into(),
    }));
    let mut proposal = input.volume_attempts.as_deref().unwrap().clone();
    proposal.sources[0].path = row.path.clone();
    proposal.minimum_size = Some(12);
    for source in &mut proposal.sources { source.end = Some(4); }
    entry.partition_volumes(&proposal);
    entry.resolve_volume_candidates(|_| false);
    let state = crate::watch_store::NativeWatchState::new();
    let mut ops = NativeWatchOperations::empty();
    ops.put_entry(Arc::new(entry.clone()));
    state.apply(&ops);
    assert_eq!(entry.source_group().unwrap().members, [peer.to_str().unwrap()]);
    assert_eq!(state.volume_entries(&key(&tail), false).len(), 1);
    let mut selection = NativeWatchOperations::empty();
    selection.update_volume_candidates(&state, std::iter::once(key(&tail)), |entry| cache.resolve(entry, false));
    state.apply(&selection);
    cache.resolve(&mut entry, false);
    assert_eq!(entry.source_group().unwrap().members,
        [peer.to_str().unwrap(), other.to_str().unwrap()]);
    let updated = state.entry(&row.path).unwrap();
    assert_eq!(updated.source_group(), entry.source_group());
    assert!(updated.volume_candidates().is_none());
    assert!(state.volume_entries(&key(&tail), false).is_empty());
    assert_eq!(state.volume_entries(&key(&other), false).len(), 1);
    let mut sibling = entry.clone();
    sibling.path = head.with_extension("sibling").to_string_lossy().into_owned();
    let mut operations = NativeWatchOperations::empty();
    operations.put_entry(Arc::new(sibling.clone()));
    state.apply(&operations);
    let snapshot = head.with_extension("snapshot");
    state.capture(1).write(&snapshot).unwrap();
    let reopened = crate::watch_store::NativeWatchState::new();
    reopened.load_snapshot(&snapshot).unwrap();
    let restored = CompletedFamilies::default();
    restored.restore(&reopened);
    let first = reopened.entry(&entry.path).unwrap();
    let second = reopened.entry(&sibling.path).unwrap();
    assert!(Arc::ptr_eq(&first.failure_payload.as_ref().unwrap().selections[0],
        &second.failure_payload.as_ref().unwrap().selections[0]));
    assert!(restored.volume(&generations, false, &input).is_some());
    // A second blocker can carry an independently decoded copy of the same
    // selection while it still has more candidates to resolve.
    entry.payload_mut().volume_candidates = Some(Box::new(crate::watch_store::VolumeCandidates {
        slots: 1, members: vec![other.to_string_lossy().into_owned()],
    }));
    assert!(!restored.live(&entry.payload_mut().selections[0]));
    restored.resolve(&mut entry, false);
    assert!(restored.live(&entry.payload_mut().selections[0]));
    fs::remove_file(snapshot).unwrap();
    fs::remove_file(peer).unwrap();
    input.format_hint = "zip".into();
    assert!(cache.volume(&generations, false, &input).is_none());
    input.format_hint = "rar".into();
    let plan = Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap();
    plan.domains[1].choices = Arc::new(vec![1]);
    assert!(cache.volume(&generations, false, &input).is_none());
    Arc::get_mut(input.volume_attempts.as_mut().unwrap()).unwrap().domains[1].choices = Arc::new(vec![1, 2]);
    // An offline rewrite can keep both the file ID and its length.
    fs::write(&tail, b"edit").unwrap();
    let changed = CompletedFamilies::default();
    changed.restore(&reopened);
    assert!(changed.0.lock().unwrap().is_empty());
    for path in [&entry.path, &sibling.path] {
        assert!(reopened.entry(path).unwrap().failure_payload.as_ref().unwrap().selections.is_empty());
    }
    fs::write(&tail, b"new tail").unwrap();
    generations.insert(key(&tail), capture_file_generation(&tail).unwrap());
    assert!(cache.volume(&generations, false, &input).is_none());
    fs::remove_dir(output).unwrap();
    for file in [head, tail, other] { fs::remove_file(file).unwrap(); }
}

#[test]
fn completed_family_reuses_renamed_members_but_rejects_new_objects() {
    let head = crate::test_support::temp_file("renamed_family_head", b"head");
    let tail = head.with_extension("downloading");
    let arrived = head.with_extension("arrived");
    let old = head.with_extension("old");
    let output = head.with_extension("output");
    fs::write(&tail, b"tail").unwrap();
    fs::create_dir(&output).unwrap();
    let capture = |tail: &Path| -> SourceGenerations {
        [&*head, tail].into_iter().map(|path|
            (key(path), crate::io::reader::capture_file_generation(path).unwrap())).collect()
    };
    let cache = CompletedFamilies::default();
    cache.remember(capture(&tail), false, 1, &[], None);
    let mut mapped = completion_archive(tail.to_str().unwrap(), 1, Some(FailureKind::MissingVolume));
    let view = crate::io::archive_state::ViewReport { method: crate::io::view::ViewMethod::Apate, depth: 1 };
    mapped.scan_layout.get_or_insert_default().head_view = Some(view);
    cache.remember(capture(&tail), false, 2, std::slice::from_ref(&mapped), None);
    fs::rename(&tail, &arrived).unwrap();
    let current = watch_candidate_for_path(&arrived, None).unwrap().unwrap();
    cache.rename(&SourceMoves::from([(key(&tail), (key(&arrived), current))]));
    let renamed = capture(&arrived);
    assert!(cache.contains(&renamed, false, 1));
    assert!(cache.covers(&arrived, false, None));
    assert!(cache.covers(&head, false, None));
    assert!(!cache.covers(&tail, false, None));
    assert!(cache.contains(&renamed, false, 2));
    mapped.path.clone_from(&arrived);
    assert!(cache.covers(&arrived, false, Some(&mapped)));
    assert!(!cache.contains(&renamed, true, 1));
    // A newly created object at the same name is not a completed member,
    // even if it has the same bytes and size. Keep the old object alive.
    fs::rename(&arrived, &old).unwrap();
    fs::write(&arrived, b"tail").unwrap();
    assert!(!cache.contains(&capture(&arrived), false, 1));
    assert!(!cache.covers(&arrived, false, Some(&mapped)));
    fs::remove_file(head).unwrap();
    fs::remove_file(arrived).unwrap();
    fs::remove_file(old).unwrap();
    fs::remove_dir(output).unwrap();
}

#[test]
fn scope_reset_releases_completed_families() {
    let head = crate::test_support::temp_file("idle_family_head", b"head");
    let tail = crate::test_support::temp_file("idle_family_tail", b"tail");
    let output = head.with_extension("output");
    fs::create_dir(&output).unwrap();
    let generations: SourceGenerations = [&head, &tail].into_iter().map(|path|
        (key(path), crate::io::reader::capture_file_generation(path).unwrap())).collect();
    let hub = Hub::new();
    hub.completed_families.remember(generations.clone(), false, 1, &[], None);
    assert!(hub.completed_families.contains(&generations, false, 1));
    hub.clear_completed_families();
    let cache = &hub.completed_families;
    assert!(!cache.contains(&generations, false, 1));
    let stored = cache.0.lock().unwrap();
    assert!(stored.is_empty());
    fs::remove_dir(output).unwrap();
    fs::remove_file(head).unwrap();
    fs::remove_file(tail).unwrap();
}

#[test]
fn completed_families_live_until_their_own_sources_depart() {
    let source = crate::test_support::temp_file("completed_family", b"member");
    let generation = crate::io::reader::capture_file_generation(&source).unwrap();
    let cache = CompletedFamilies::default();
    let first = HashMap::from([(key(&source), generation.clone())]);
    cache.remember(first.clone(), false, 1, &[], None);
    let root = key(&source.with_extension("groups"));
    for group in 0..4100 {
        let sources = ["001", "002"].map(|ext| (format!(r"{root}\{group}.{ext}"), generation.clone()));
        cache.remember(sources.into(), false, 1, &[], None);
    }
    assert!(cache.contains(&first, false, 1));
    cache.invalidate(&root, true);
    assert!(cache.contains(&first, false, 1));
    cache.invalidate(&key(&source), false);
    assert!(cache.0.lock().unwrap().is_empty());
    fs::remove_file(source).unwrap();
}

#[test]
fn recovery_scan_streams_nonempty_files_and_reports_local_errors_and_cancellation() {
    let marker = crate::test_support::temp_file("recovery_scan_errors", b"archive");
    let directory = marker.with_extension("state");
    let journal = journal::Journal::open(&directory, 7).unwrap();
    let output = marker.with_extension("output");
    let scope = NativeDiscoveryScope::new(output.to_str().unwrap().into(), None, Vec::new());
    let mut paths = Vec::new();
    recovery_scan_paths(&journal, "owner.zip", &scope, |path| paths.push(path)).unwrap();
    fs::create_dir_all(output.join("sub")).unwrap();
    let nested = output.join("sub").join("nested.bin");
    fs::write(&nested, b"nested").unwrap();
    fs::write(output.join("empty"), b"").unwrap();
    recovery_scan_paths(&journal, "owner.zip", &scope, |path| paths.push(path)).unwrap();
    assert_eq!(paths, [nested.to_str().unwrap()]);
    let cancel = Cancellation::new();
    cancel.cancel();
    let failure = cancel.run(|| recovery_scan_paths(&journal, "owner.zip", &scope, |_| unreachable!())).unwrap_err();
    assert!(crate::io::cancellation::is_cancellation(&failure));
    journal.flush().unwrap();
    let manifest: crate::io::display_store::Manifest = serde_json::from_slice(
        &fs::read(directory.join("events.json")).unwrap(),
    ).unwrap();
    assert_eq!(manifest.runs.iter().map(|run| run.count - run.head).sum::<u64>(), 2);
    drop(journal);
    fs::remove_dir_all(output).unwrap();
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn configuration_subscriptions_share_directory_and_preserve_live_intersections() {
    let marker = crate::test_support::temp_file("shared_config_observer", b"");
    let directory = marker.with_extension("directory");
    fs::create_dir(&directory).unwrap();
    let config = directory.join("config.json");
    let passwords = directory.join("passwords.json");
    let first = observe_files(&[config.clone()], &passwords, |_, _| {}).unwrap();
    let second = observe_files(&[config.clone(), directory.join("roots.txt")], &passwords, |_, _| {}).unwrap();
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
    assert!(Arc::ptr_eq(&first[0].directory, &second[0].directory));
    assert!(observes_files(&[config.clone()], &passwords, &first));
    assert!(!observes_files(&[config.clone()], &passwords, &second));
    let weak = Arc::downgrade(&first[0].directory);
    let directory_key = key(&first[0].directory.path);
    assert_eq!(first[0].directory.listeners.lock().unwrap().len(), 2);
    drop(first);
    assert!(second[0].alive());
    assert_eq!(second[0].directory.listeners.lock().unwrap().len(), 1);
    // Re-arming a changed file set adds a listener, not a native observer.
    let third = observe_files(&[config], &passwords, |_, _| {}).unwrap();
    assert!(Arc::ptr_eq(&second[0].directory, &third[0].directory));
    drop(second);
    drop(third);
    assert!(weak.upgrade().is_none());
    assert!(!CONFIG_DIRECTORIES.get().unwrap().lock().unwrap().contains_key(&directory_key));

    let child = directory.join("new");
    let paths = [child.join("config.json")];
    let ancestor = observe_files(&paths, &passwords, |_, _| {}).unwrap();
    assert!(observes_files(&paths, &passwords, &ancestor));
    fs::create_dir(&child).unwrap();
    assert!(!observes_files(&paths, &passwords, &ancestor));
    let moved = observe_files(&paths, &passwords, |_, _| {}).unwrap();
    assert_eq!(moved.len(), 2);
    assert!(moved.iter().any(|subscription| Arc::ptr_eq(&ancestor[0].directory, &subscription.directory)));
    drop(ancestor);
    assert!(observes_files(&paths, &passwords, &moved));
    drop(moved);
    fs::remove_dir(child).unwrap();
    fs::remove_dir(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn coalescing_keeps_the_first_native_event_and_its_rename_source() {
    let path = Path::new("destination.zip");
    let mut source = None;
    for (action, expected) in [(1, "created"), (3, "modified")] {
        let event = CandidateEvent::native(action, path, &mut source).unwrap();
        assert_eq!(event.kind(), expected);
        assert!(event.source().is_empty());
    }
    assert_eq!(CandidateEvent::native(4, Path::new("source.zip"), &mut source), None);
    let moved = CandidateEvent::native(5, path, &mut source).unwrap();
    assert_eq!(CandidateEvent::native(5, path, &mut source), None);
    // Coalescing retains the first actual ordinary event, as main's
    // diagnostic throttle would, until this Signals burst is consumed.
    let mut signals = Signals::default();
    signals.changes.root_changed("root", [(path.to_owned(), PathChange {
        event: Some(moved), ..PathChange::default()
    })]);
    signals.changes.root_changed("root", [(path.to_owned(), PathChange {
        state: PathState::ModifiedOnly, event: Some(CandidateEvent::Modified), observation: None,
    })]);
    assert_eq!(signals.changes.changed_roots["root"][path].event.as_ref().unwrap().kind(), "moved");
    assert!(signals.changes.changed_roots["root"][path].state == PathState::Named);
    let captured = std::mem::take(&mut signals);
    assert!(signals.changes.changed_roots.is_empty());
    assert_eq!(captured.changes.changed_roots["root"][path].event.as_ref().unwrap().source(), "source.zip");
}

#[test]
fn candidate_wait_history_survives_pending_retirement_and_expires_with_a_bound() {
    let marker = crate::test_support::temp_file("candidate_diagnostics", b"");
    let directory = marker.with_extension("state");
    let journal = journal::Journal::open(&directory, 7).unwrap();
    let now = Instant::now();
    let mut history = CandidateDiagnostics::default();
    let error = io::Error::new(io::ErrorKind::PermissionDenied, "locked");
    // No Pending owner is retained: a same-path re-entry shares history.
    for seconds in [0, 1, 29, 30, 31] {
        let at = now + std::time::Duration::from_secs(seconds);
        history.log_wait(&journal, at, "path", "path", None);
        history.log_wait(&journal, at, "path", "path", Some(&error));
    }
    journal.flush().unwrap();
    let manifest: crate::io::display_store::Manifest = serde_json::from_slice(
        &fs::read(directory.join("events.json")).unwrap(),
    ).unwrap();
    assert_eq!(manifest.runs.iter().map(|run| run.count - run.head).sum::<u64>(), 4);
    // Observation and readiness errors have independent main intervals.
    // A long-lived observation entry must not hide a later 30s expiry.
    let observation_at = now + std::time::Duration::from_secs(31);
    history.log_observation(&journal, observation_at, "observe", "observe", &error, None);
    history.log_wait(&journal, observation_at, "later", "later", Some(&error));
    history.clear_expired(now + std::time::Duration::from_secs(61));
    assert_eq!(history.len(), 1);
    assert!(history.paths.contains_key("observe"));
    assert!(!history.paths.contains_key("later"));
    history.log_observation(&journal, now + std::time::Duration::from_secs(330), "observe", "observe", &error, None);
    assert_eq!(history.len(), 1);
    let at = now + std::time::Duration::from_secs(331);
    history.log_observation(&journal, at, "observe", "observe", &error, None);
    assert_eq!(history.deadline(), Some(at + std::time::Duration::from_secs(300)));
    for index in 0..2048 {
        let path = index.to_string();
        assert!(history.admit(at, &path, 0));
    }
    assert_eq!(history.len(), 2048);
    assert_eq!(history.paths.len(), 2048);
    assert!(!history.paths.contains_key("observe"));
    let survivor_at = at + std::time::Duration::from_secs(1);
    assert!(history.admit(survivor_at, "survivor", 0));
    history.clear_expired(at + std::time::Duration::from_secs(30));
    assert_eq!(history.len(), 1);
    assert!(history.paths.capacity() <= 256);
    assert_eq!(history.queues[0].len(), 1);
    assert!(!history.admit(at + std::time::Duration::from_secs(30), "survivor", 0));
    history.clear_expired(survivor_at + std::time::Duration::from_secs(30));
    assert!(history.paths.is_empty());
    assert!(history.deadline().is_none());
    let at = survivor_at + std::time::Duration::from_secs(30);
    let child = r"C:\retired\pending.zip";
    let sibling = r"C:\retired-other\pending.zip";
    for path in [child, sibling] {
        history.log_wait(&journal, at, path, path, None);
        history.log_observation(&journal, at, path, path, &error, None);
    }
    history.retire_path(r"C:\retired", true);
    assert!(!history.paths.contains_key(child));
    assert_eq!(history.len(), 2);
    assert!(history.paths.contains_key(sibling));
    history.retire_path(sibling, false);
    assert_eq!(history.paths.capacity(), 0);
    assert!(history.deadline().is_none());
    drop(journal);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn root_policy_normalizes_only_equivalent_nonrecursive_output_layouts() {
    let path = PathBuf::from(r"C:\downloads");
    let mut implicit = Root { enabled: true, path: path.clone(), output: None, recursive: false,
        deep: true, scanned: false };
    let mut explicit = implicit.clone();
    explicit.output = Some(path);
    explicit.scanned = true;
    assert!(implicit.same_policy(&explicit));
    assert!(explicit.same_policy(&implicit));
    implicit.recursive = true;
    explicit.recursive = true;
    assert!(!implicit.same_policy(&explicit));
    explicit.output = None;
    assert!(implicit.same_policy(&explicit));
    explicit.deep = false;
    assert!(!implicit.same_policy(&explicit));
}

#[test]
fn root_scopes_route_nested_descendants_and_keep_prefix_siblings() {
    let mut roots: Vec<_> = [r"C:\", r"C:\watch", r"C:\watch\sub", r"C:\watch\sub\deep", r"C:\watch\sub-old", r"\\?\D:\"]
        .into_iter().map(|path| Root { enabled: true,
            path: PathBuf::from(path), output: None, recursive: true, deep: false, scanned: false,
        }).collect();
    let scopes = root_scopes(&roots, &[]);
    assert!(scopes.iter().all(|(id, (_, scope))| id == scope.key()));
    assert_eq!(scopes["c:"].0.path, Path::new(r"C:\"));
    let root = &scopes[r"c:\watch"].1;
    let child = &scopes[r"c:\watch\sub"].1;
    let grandchild = &scopes[r"c:\watch\sub\deep"].1;
    assert!(root.contains(r"C:\watch\sub-backup\a.zip"));
    assert!(!root.contains(r"C:\watch\sub-old\a.zip"));
    assert!(child.contains(r"C:\watch\sub\a.zip"));
    let nested_archive = r"C:\watch\sub\deep\a.zip";
    assert!(!root.contains(nested_archive));
    assert!(!child.contains(nested_archive));
    assert!(grandchild.contains(nested_archive));
    assert_eq!(root.excluded.as_ref().unwrap().len(), 2);
    for (path, expected) in [
        (nested_archive, r"c:\watch\sub\deep"),
        (r"C:\watch\sub-backup\a.zip", r"c:\watch"),
        (r"C:\watch\sub-old\a.zip", r"c:\watch\sub-old"),
        (r"C:\outside\a.zip", "c:"),
        (r"\\?\D:\outside\a.zip", r"\\?\d:"),
    ] {
        let path_key = crate::path_keys::path_key(path);
        assert_eq!(containing_root(&scopes, &path_key).unwrap().0, expected);
    }
    let blocked = crate::path_keys::path_key(r"C:\watch\sub\a.zip");
    roots[2].enabled = false;
    let disabled = root_scopes(&roots, &[]);
    assert!(root_policy_changed(&scopes, &disabled));
    assert_eq!(root.excluded, disabled[r"c:\watch"].1.excluded);
    assert!(!disabled.contains_key(r"c:\watch\sub"));
    assert!(containing_root(&disabled, &blocked).is_none());
    let nested = crate::path_keys::path_key(nested_archive);
    assert_eq!(containing_root(&disabled, &nested).unwrap().0, r"c:\watch\sub\deep");

    roots.remove(2);
    let removed = root_scopes(&roots, &[]);
    assert!(root_policy_changed(&disabled, &removed));
    assert_eq!(containing_root(&removed, &blocked).unwrap().0, r"c:\watch");
}

#[test]
fn partial_catalog_refresh_preserves_arrivals_before_fallback() {
    let mut paths = vec!["previous.zip".to_owned()];
    let errors = vec![("metadata".into(), "locked.zip".into(), "access denied".into())];
    assert!(collect_catalog_arrivals(Ok((errors, vec!["new.zip".into()])), &mut paths).is_err());
    // The catalog already contains new.zip; a successful full retry can
    // legitimately report no arrivals. It must still reach admission.
    collect_catalog_arrivals(Ok((Vec::new(), Vec::new())), &mut paths).unwrap();
    assert_eq!(paths, ["previous.zip", "new.zip"]);
    assert!(collect_catalog_arrivals(Err(io::ErrorKind::PermissionDenied.into()), &mut paths).is_err());
    assert_eq!(paths.len(), 2);
}

#[test]
fn flatten_recovery_keeps_intent_after_local_probe_failure() {
    let source = crate::test_support::temp_file("flatten_probe_failure", b"owner");
    let directory = source.with_extension("state");
    let root = directory.join("missing");
    let work = directory.join("work");
    let journal = journal::Journal::open(&directory, 7).unwrap();
    let record_key = format!("flatten|{}", key(&root));
    journal.commit(true, |_| {
        let mut operations = crate::watch_store::NativeWatchOperations::empty();
        operations.set_runtime(record_key.clone(), Some(RuntimeRecord::Flatten(Arc::new(FlattenRecord {
            owner: "owner".into(), root: root.to_string_lossy().into_owned(),
            work_paths: vec![work.to_string_lossy().into_owned()],
            leaf: root.join("leaf").to_string_lossy().into_owned(), destination: root.to_string_lossy().into_owned(),
            old_identity: (1, [1; 16]), new_identity: (1, [2; 16]), continuation: None, cleanup_batch: None,
            outputs_rebased: false,
        }))));
        Ok(operations)
    }).unwrap();
    assert!(finish_flatten(&journal, root.to_str().unwrap()).is_err());
    recover_finish_flatten(&journal, root.to_str().unwrap()).unwrap();
    assert!(journal.state().runtime_record(&record_key).is_some());
    drop(journal);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(source).unwrap();
}

#[test]
fn modified_directories_wait_for_merged_maintenance_but_topology_recovers() {
    let directory = std::env::temp_dir().join(format!("sunpack-event-action-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("input.zip");
    std::fs::write(&file, b"archive").unwrap();
    let missing = directory.join("departed.zip");
    let mut signals = Signals::default();
    signals.changes.root_changed("root", [directory.clone(), file.clone(), missing.clone()]
        .map(|path| (path, PathChange { state: PathState::ModifiedOnly, ..PathChange::default() })));
    assert!(!signals.changes.needs_checkpoint(|_, _| false));
    assert!(!signals.changes.changed_roots["root"].contains_key(&directory));
    assert!(signals.changes.changed_roots["root"].contains_key(&file));
    for path in [directory.clone(), missing] {
        let mut signals = Signals::default();
        signals.changes.root_changed("root", [(path, PathChange::default())]);
        assert!(signals.changes.needs_checkpoint(|_, _| false));
    }
    let mut signals = Signals::default();
    signals.changes.topology_changed("root".into());
    assert!(signals.changes.needs_checkpoint(|_, _| false));
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(directory).unwrap();
}

#[test]
fn completion_opens_physical_container_with_one_or_many_retained_segments() {
    let container = Path::new(r"C:\output\carrier");
    let a = Path::new(r"C:\output\carrier\zip");
    let b = Path::new(r"C:\output\carrier\7z");
    let containers = HashMap::from([(a, container), (b, container)]);
    assert_eq!(completion_output([a], &containers), Some(container.to_path_buf()));
    assert_eq!(completion_output([b, a], &containers), Some(container.to_path_buf()));
    assert_eq!(completion_output([a], &HashMap::new()), Some(a.to_path_buf()));
    assert!(completion_output([], &containers).is_none());
}

#[test]
fn volume_notifications_select_only_matching_roots_and_preserve_arrivals() {
    let c = Path::new(r"C:\downloads");
    let d = Path::new(r"D:\downloads");
    let unc = Path::new(r"\\server\share");
    let mut changes = VolumeChanges::default();
    assert!(changes.is_empty());
    changes.add(1 << 2, false);
    assert!(changes.affects(c, true));
    assert!(!changes.arrives(c, true));
    assert!(!changes.affects(d, false));
    assert!(!changes.affects(unc, false));
    changes.add(1 << 3, true);
    changes.add(1 << 3, false);
    assert!(changes.affects(c, true));
    assert!(changes.arrives(d, true));
    let mut initial = VolumeChanges::default();
    initial.add(0, true);
    for root in [c, d, unc] {
        assert!(!initial.affects(root, true));
        assert!(initial.affects(root, false));
        assert!(initial.arrives(root, false));
    }
}

#[test]
fn password_notifications_do_not_reload_unrelated_configuration() {
    let files = HashMap::from([
        ("builtin_passwords.json".into(), (false, true)),
        ("sunpack_config.json".into(), (true, false)),
        // Both sources can live below a missing directory watched through
        // its ancestor: its appearance must rearm all affected sources.
        ("new-directory".into(), (true, true)),
    ]);
    let names = |name: &str| [DirectoryChange { name: name.to_owned(), action: 1 }];
    assert_eq!(configuration_changes(&files, Some(&names("BUILTIN_PASSWORDS.JSON"))), (false, true));
    assert_eq!(configuration_changes(&files, Some(&names("sunpack_config.json"))), (true, false));
    assert_eq!(configuration_changes(&files, Some(&names("unrelated.tmp"))), (false, false));
    assert_eq!(configuration_changes(&files, Some(&names("new-directory"))), (true, true));
    assert_eq!(configuration_changes(&files, None), (true, true));
}

#[test]
fn native_burst_updates_activity_before_scheduler_drains_its_coalesced_signal() {
    use std::io::Write;
    use std::time::Duration;
    let marker = crate::test_support::temp_file("watch_capture", b"");
    let directory = marker.with_extension("work");
    let watched = directory.join("watched");
    fs::create_dir_all(&watched).unwrap();
    let root = Root { enabled: true, path: watched.clone(), output: None, recursive: true, deep: false, scanned: true };
    let state = directory.join("state");
    let journal = Arc::new(journal::Journal::open(&state, 7).unwrap());
    let catalog = Arc::new(NativeWatchCatalog::new(journal.state(), None));
    let hub = Arc::new(Hub::new());
    let source = watched.join("growing.zip");
    let activity = hub.activities.bind(&key(&source), || None);
    let observer = RootObserver::start(&watched, &root, root.scope(vec![state.to_string_lossy().into_owned()]),
        &watched.join("builtin_passwords.json"), &hub, &journal, &catalog, false).unwrap();
    let mut file = fs::File::create(&source).unwrap();
    // Wait for each size to reach the shared activity without draining the
    // scheduler's signals. Cadence confirmation is tested with a controlled clock.
    for size in 1..=4 {
        file.write_all(b"x").unwrap();
        file.flush().unwrap();
        file.sync_data().unwrap();
        let signals = hub.signals.lock().unwrap();
        let (_signals, wait) = hub.wake.wait_timeout_while(signals, Duration::from_secs(5), |signals| {
            !signals.changes.changed_roots.get(&key(&watched)).and_then(|paths| paths.get(&source))
                .and_then(|change| change.observation.as_deref())
                .is_some_and(|(_, value)| value.candidate.baseline.size == size)
                || activity.observed_size() != Some(size)
        }).unwrap();
        assert!(!wait.timed_out(), "observer did not publish size {size}");
    }
    let deadline = activity.deadline().unwrap();
    // No scheduler tick has run, so all wakes still occupy one path slot.
    let signals = std::mem::take(&mut *hub.signals.lock().unwrap());
    assert_eq!(signals.changes.changed_roots[&key(&watched)].len(), 1);
    let (candidate, _, _) = activity.probe(&source, None).unwrap();
    assert_eq!(activity.content_deadline(&candidate.unwrap(),
        Instant::now() + Duration::from_secs(60), windows::monotonic_seconds() + 60.0,
        false, false, None).0, deadline);
    drop(file);
    drop(observer);
    drop(signals);
    drop(catalog);
    drop(journal);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn business_root_routes_password_file_notification_only_to_password_reload() {
    let marker = crate::test_support::temp_file("watch_password_event", b"");
    let directory = marker.with_extension("work");
    let watched = directory.join("watched");
    fs::create_dir_all(&watched).unwrap();
    let root = Root { enabled: true, path: watched.clone(), output: None, recursive: true, deep: false, scanned: true };
    let state = directory.join("state");
    let journal = Arc::new(journal::Journal::open(&state, 7).unwrap());
    let hub = Arc::new(Hub::new());
    let passwords = watched.join("builtin_passwords.json");
    let observer = RootObserver::start(
        &watched, &root, root.scope(vec![state.to_string_lossy().into_owned()]), &passwords, &hub, &journal, &Arc::new(NativeWatchCatalog::new(journal.state(), None)), false,
    ).unwrap();
    fs::write(&passwords, b"{}").unwrap();
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let signals = hub.wait(Some(deadline));
    assert!(signals.password_changed);
    assert!(signals.changes.changed_roots.is_empty());
    drop(observer);
    drop(journal);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

// Covers configuration identity, missing descendants, and junction spelling in
// one filesystem fixture; ordinary admission tests bypass this boundary.
#[test]
fn configured_roots_expand_dos_aliases_without_resolving_junctions() {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
    let marker = crate::test_support::temp_file("watch_root_alias", b"");
    let base = marker.with_extension("directory");
    let real = base.join("physical directory");
    let alias = base.join("literal~junction");
    fs::create_dir_all(&real).unwrap();
    let junction = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"]).arg(&alias).arg(&real).output().unwrap();
    assert!(junction.status.success(), "{}", String::from_utf8_lossy(&junction.stderr));
    // The tilde forces the expansion path, but is part of this literal name.
    assert_eq!(configured_path(&alias).as_ref(), alias);
    assert_eq!(configured_path(&alias.join("offline/child")).as_ref(), alias.join("offline/child"));
    assert_eq!(nearest_directory(&alias.join("offline/child")), Some(alias.as_path()));

    let input: Vec<_> = real.as_os_str().encode_wide().chain(Some(0)).collect();
    let length = unsafe { GetShortPathNameW(input.as_ptr(), std::ptr::null_mut(), 0) };
    assert_ne!(length, 0);
    let mut short = vec![0; length as usize];
    let written = unsafe { GetShortPathNameW(input.as_ptr(), short.as_mut_ptr(), length) };
    assert!(written > 0 && written < length);
    short.truncate(written as usize);
    let short = PathBuf::from(std::ffi::OsString::from_wide(&short));
    // Volumes with 8.3 creation disabled can return the original long name.
    assert_eq!(configured_path(&short).as_ref(), real);
    assert_eq!(root_key(&configured_path(&short)), root_key(&real));
    let output = short.join("not-created/child");
    fs::write(&marker, format!("{} | {} | false | true | true | true\n",
        short.display(), output.display())).unwrap();
    let roots = read_root_records(&marker).unwrap();
    assert_eq!(roots[0].path, real);
    assert_eq!(roots[0].output, Some(real.join("not-created/child")));
    write_roots(&marker, &roots).unwrap();
    assert_eq!(read_root_records(&marker).unwrap()[0].path, real);
    fs::remove_dir(&real).unwrap();
    // A disconnected mount must not be classified using the host volume.
    assert_eq!(nearest_directory(&alias.join("offline/child")), None);
    fs::remove_dir(&alias).unwrap();
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn watch_removes_only_rules_with_confirmed_unsupported_inputs_or_outputs() {
    use filesystem::WatchMount::{Supported, Unsupported};
    let fixture = crate::test_support::Directory::new("watch_unsupported_volume");
    let path = fixture.0.join("roots.txt");
    let [valid, bad_input, bad_output, denied, unknown] =
        ["valid", "exfat", "without_ea", "denied", "unknown"].map(|name| {
            let dir = fixture.0.join(name);
            fs::create_dir(&dir).unwrap();
            dir
        });
    let target = bad_output.join("not_created");
    let mut mounts = HashMap::from([
        (valid.clone(), Ok(Supported(Vec::new()))),
        (bad_input.clone(), Ok(Unsupported("exFAT".into()))),
        (bad_output.clone(), Ok(Unsupported("ReFS".into()))),
        (denied.clone(), Err(io::ErrorKind::PermissionDenied.into())),
        (unknown.clone(), Err(io::ErrorKind::Unsupported.into())),
    ]);
    let rule = |path, output, enabled| Root {
        path, output, enabled, deep: true, recursive: false, scanned: true,
    };
    let mut entries = vec![
        rule(bad_input.clone(), None, true),
        rule(valid.join("a"), Some(target.clone()), true),
        rule(valid.join("b"), Some(target.clone()), true),
        rule(valid.join("c"), None, true),
        rule(denied, Some(unknown), true),
        rule(valid.join("paused"), Some(bad_output), false),
    ];
    write_roots(&path, &entries).unwrap();
    let kept = entries[3..].to_vec();
    let removed = remove_unsupported_roots(&path, &mut entries, &mut mounts).unwrap();
    assert_eq!(removed.len(), 3);
    assert_eq!(removed[0].0, bad_input);
    assert!(removed[0].1.contains("exFAT"));
    assert!(removed[1].1.contains(&format!("→ {} (ReFS)", target.display())));
    assert_eq!(entries, kept);
    assert_eq!(read_root_records(&path).unwrap(), kept);
}

#[test]
fn relative_roots_use_process_directory_not_roots_file_directory() {
    let marker = crate::test_support::temp_file("relative_watch_roots", b"");
    fs::write(&marker, "relative-input | child-output | false | true | false | true\noffline | | false | false | false | false\n").unwrap();
    let roots = read_roots(&marker).unwrap();
    let input = std::env::current_dir().unwrap().join("relative-input");
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].path, input);
    assert_eq!(roots[0].output.as_ref().unwrap(), &input.join("child-output"));
    fs::remove_file(marker).unwrap();
}

#[test]
fn open_error_dialog_does_not_retain_watch_state_across_restart() {
    let marker = crate::test_support::temp_file("watch_dialog_restart", b"");
    let directory = marker.with_extension("state");
    let journal = Arc::new(journal::Journal::open(&directory, 7).unwrap());
    let (opened_tx, opened_rx) = mpsc::channel();
    let (dismiss_tx, dismiss_rx) = mpsc::channel();
    let dialog = spawn_error_dialog(&journal, move || {
        opened_tx.send(()).unwrap();
        dismiss_rx.recv().unwrap();
        Err(io::Error::other("dialog unavailable"))
    }).unwrap();
    opened_rx.recv().unwrap();
    let old = Arc::downgrade(&journal);
    drop(journal); // scheduler has stopped, but the modal dialog is still open
    let released = old.upgrade().is_none();
    let restarted = journal::Journal::open(&directory, 7);
    // Release the simulated dialog even if reopening failed.
    dismiss_tx.send(()).unwrap();
    dialog.join().unwrap();
    assert!(released);
    drop(restarted.expect("an undismissed notice must not block watch start"));
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn published_policy_keeps_full_scan_obligation_across_retirement_and_scan_failures() {
    let mut progress = RootPolicyProgress::default();
    // An already-scanned root changes deep=false to deep=true. Retirement
    // fails after its new policy is published; the next compare is equal.
    assert!(progress.observe(true, false));
    assert!(progress.observe(false, false));
    progress.retirement = false; // the retry successfully retires old scope
    assert!(progress.checkpoint); // still must scan all roots, not pending only
    progress.checkpoint_finished(&Err(io::Error::other("checkpoint failed")));
    assert!(!progress.observe(false, false));
    assert!(progress.checkpoint);
    progress.checkpoint_finished(&Ok(()));
    assert!(!progress.checkpoint);
    assert!(progress.recovery); // a scan does not acknowledge pending/blocker recovery
    progress.recovery = false;
    assert!(!progress.observe(false, false));
    assert!(!progress.recovery);
}

#[test]
fn reload_scheduler_policy_skips_live_settings() {
    let previous = Config::parse(&json!({})).unwrap();
    let mut next = previous.clone();
    next.runtime.process_mode = if previous.runtime.process_mode == config::ProcessMode::Normal {
        config::ProcessMode::Background
    } else {
        config::ProcessMode::Normal
    };
    assert!(previous != next);
    assert!(!scheduler_configuration_changed(&previous, &next));
    next.watch.tray_enabled = !previous.watch.tray_enabled;
    assert!(!scheduler_configuration_changed(&previous, &next));
    next.extraction.content_requirement = config::ContentRequirement::AllowPartial;
    assert!(!scheduler_configuration_changed(&previous, &next));
    next.watch.event_log_retention_days += 1;
    next.watch.toast_report_retention_days += 1;
    assert!(!scheduler_configuration_changed(&previous, &next));
    next.watch.toast_enabled = !previous.watch.toast_enabled;
    assert!(scheduler_configuration_changed(&previous, &next));
    next = previous.clone();
    next.cli.language = crate::core::i18n::Language::Ko;
    assert!(scheduler_configuration_changed(&previous, &next));
}

#[test]
fn content_batches_do_not_invalidate_topology_but_overflow_does() {
    let mut signals = Signals::default();
    for _ in 0..100 {
        signals.changes.root_changed("root-a", [(PathBuf::from("root-a/archive.zip"), PathChange::default())]);
    }
    assert!(signals.changes.topology_roots.is_empty());
    assert_eq!(signals.changes.changed_roots.len(), 1);
    // A content event batched after an overflow must not erase the rearm.
    signals.changes.topology_changed("root-a".into());
    signals.changes.root_changed("root-a", [(PathBuf::from("root-a/archive.zip"), PathChange::default())]);
    assert_eq!(signals.changes.topology_roots, HashSet::from(["root-a".to_owned()]));
    assert_eq!(signals.changes.changed_roots["root-a"].len(), 1);
    let path = PathBuf::from("root-a/archive.zip");
    signals.changes.root_changed("root-b", [(path.clone(), PathChange { state: PathState::ModifiedOnly, ..PathChange::default() })]);
    assert!(signals.changes.changed_roots["root-a"][&path].state == PathState::Named);
    assert!(signals.changes.changed_roots["root-b"][&path].state == PathState::ModifiedOnly);
}

#[test]
fn parent_subscription_is_shared_and_routes_only_affected_roots() {
    let temp = std::env::temp_dir().join(format!("sunpack-parent-sharing-{}", std::process::id()));
    std::fs::create_dir_all(&temp).unwrap();
    let roots = ["one", "two", "missing/child"].map(|name| Root { enabled: true,
        path: temp.join(name), output: None, recursive: false, deep: false, scanned: false,
    });
    let groups = parent_memberships(roots.iter());
    assert_eq!(groups.len(), 1); // one sentinel, not one per sibling root
    let (directory, members) = groups.values().next().unwrap();
    assert_eq!(members.len(), 3);
    assert_eq!(affected_parent_roots(members, Some(&[key(&directory.join("one"))])), vec![key(&roots[0].path)]);
    assert_eq!(affected_parent_roots(members, Some(&[key(&directory.join("missing"))])), vec![key(&roots[2].path)]);
    assert_eq!(affected_parent_roots(members, Some(&[key(&directory.join("missing")), key(&directory.join("missing/child"))])),
        vec![key(&roots[2].path)]);
    assert!(affected_parent_roots(members, Some(&[key(&directory.join("miss"))])).is_empty());
    assert!(affected_parent_roots(members, Some(&[key(&directory.join("unrelated"))])).is_empty());
    assert_eq!(affected_parent_roots(members, None).len(), 3);
    assert!(parent_memberships(std::iter::empty::<&Root>()).is_empty());
    std::fs::remove_dir(&temp).unwrap();
}

#[test]
fn completion_blockers_follow_reloaded_roots_without_losing_recovery_routes() {
    let root = Root { enabled: true, path: r"C:\watch".into(), output: None,
        recursive: true, deep: false, scanned: false };
    let id = key(&root.path);
    let recursive = NativeDiscoveryScope::new(r"C:\watch".into(), None, Vec::new());
    let shallow = NativeDiscoveryScope::new(r"C:\watch".into(), Some(0), Vec::new());
    let candidate = WatchCandidateRow {
        path: r"C:\watch\sub\archive.part1.rar".into(), baseline: FileBaseline { size: 42, mtime: 1.0, ..Default::default() },
        change_reasons: None,
    };
    let mut entry = observed_entry(&candidate, EntryStatus::FailedPassword);
    let roots = BTreeMap::from([(id.clone(), (root.clone(), recursive))]);
    assert!(route_blocker(&entry, &roots).is_some());
    assert!(route_blocker(&entry, &BTreeMap::new()).is_none());
    let roots = BTreeMap::from([(id.clone(), (root.clone(), shallow.clone()))]);
    assert!(route_blocker(&entry, &roots).is_none());
    // A different current root may legitimately own the old input.
    let sub = Root { path: r"C:\watch\sub".into(), ..root.clone() };
    let roots = BTreeMap::from([(key(&sub.path), (sub,
        NativeDiscoveryScope::new(r"C:\watch\sub".into(), None, Vec::new())))]);
    assert!(route_blocker(&entry, &roots).is_some());

    // Promoted recovery is intentionally allowed outside the ordinary
    // scan scope, but only while its original input root still exists.
    entry.path = r"D:\output\inner.zip".into();
    entry.payload_mut().source_input_root = Some(root.path.as_path().into());
    entry.payload_mut().discovery_scope = Some(Arc::new(scope_record(
        &NativeDiscoveryScope::new(r"D:\output".into(), Some(0), Vec::new()))));
    entry.payload_mut().password_scope_dir = Path::new(r"C:\watch").into();
    let roots = BTreeMap::from([(id, (root, shallow))]);
    assert!(route_blocker(&entry, &roots).unwrap().1.is_some());
    assert!(route_blocker(&entry, &BTreeMap::new()).is_none());
}

#[test]
fn retained_regroup_handoff_persists_the_new_current_root() {
    let marker = crate::test_support::temp_file("watch_rerouted_recovery", b"");
    let directory = marker.with_extension("state");
    let root = Root { enabled: true, path: r"C:\watch".into(), output: None,
        recursive: true, deep: false, scanned: false };
    let root_id = key(&root.path);
    let roots = BTreeMap::from([(root_id.clone(), (root.clone(),
        NativeDiscoveryScope::new(r"C:\watch".into(), None, Vec::new())))]);
    let candidate = WatchCandidateRow {
        path: r"C:\watch\old\inner.part1.rar".into(), baseline: FileBaseline { size: 42, mtime: 1.0,
            file_id: crate::filesystem::FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 9 },
        change_reasons: None,
    };
    let recovery = Recovery {
        max_depth: None,
        scope: NativeDiscoveryScope::new(r"C:\watch\old".into(), Some(0), Vec::new()),
        password_scope: r"C:\passwords".into(),
        parent: None,
    };
    let mut entry = Arc::new(observed_entry(&candidate, EntryStatus::SuspendedMissingVolume));
    let payload = Arc::make_mut(&mut entry).payload_mut();
    payload.discovery_scope = Some(Arc::new(recovery.record()));
    payload.password_scope_dir = recovery.password_scope.as_path().into();
    let mut pending = Pending {
        busy_retry: BusyRetry::default(),
        root: key(r"C:\watch\old"), candidate,
        quiet: quiet::Activity::default(), due: Instant::now(), force: true, recovery: None,
    };
    let due = pending.due;
    // Old A was removed; current B covers the retained file. This is the
    // exact fallback route that completion must hand to an existing queue.
    let (route, _) = route_blocker(&entry, &roots).unwrap();
    handoff_nested_blocker(&mut entry, &route, &roots[&route].0,
        recovery, Some(&mut pending));
    assert_eq!(pending.root, root_id);
    assert_eq!(pending.due, due);
    assert_eq!(pending.candidate.baseline.change_usn, 9);
    let (current, _) = &roots[&pending.root];
    let recovery = pending.recovery.as_ref().unwrap();
    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        journal.commit(true, |_| {
            let candidate = &pending.candidate;
            let mut operations = crate::watch_store::NativeWatchOperations::pending_fixture([(
                candidate.path.clone(), candidate.baseline,
                current.path.to_string_lossy().into_owned(), Some(Arc::new(recovery.record())),
            )], pending.force, &recovery.password_scope.to_string_lossy(), true);
            operations.put_entry(Arc::clone(&entry));
            Ok(operations)
        }).unwrap();
    }
    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        let record = journal.state().pending(&pending.candidate.path).unwrap();
        assert_eq!(key(record.source_input_root()), root_id);
        assert_eq!(record.baseline.change_usn, 9);
        assert_eq!(record.password_scope_dir(), r"C:\passwords");
        let entry = journal.state().entry(&pending.candidate.path).unwrap();
        let (route, recovery) = route_blocker(&entry, &roots).unwrap();
        assert_eq!(route, root_id);
        assert!(recovery.unwrap().scope.contains(&pending.candidate.path));
    }
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn scan_diagnostics_do_not_override_watch_completion() {
    use crate::pipeline::{InputError, InputErrorKind};
    let root = Path::new(r"C:\watch\outer.zip");
    let nested = Path::new(r"C:\watch\outer\unreadable");
    let outputs = BTreeMap::from([
        (key(Path::new(r"C:\watch\outer")), root.to_string_lossy().into_owned()),
    ]);
    let mut errors = vec![InputError {
        path: nested.into(), message: "scan denied".into(),
        kind: InputErrorKind::FilesystemScan,
        failure: None,
        scan_operation: Some("read_dir".into()),
    }];
    // Scan diagnostics cannot override an archive result even when they
    // resolve to the same owner.
    assert!(completion_input_errors(&errors, &outputs, &HashMap::new(), &HashMap::new()).is_empty());
    errors.push(InputError {
        path: nested.into(),
        message: "embedded read failed".into(),
        kind: InputErrorKind::EmbeddedDiscovery,
        failure: Some(Box::new(crate::pipeline::Failure::new(FailureKind::FilesystemError, "embedded read failed"))),
        scan_operation: None,
    });
    let paths = completion_input_errors(&errors, &outputs, &HashMap::new(), &HashMap::new());
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[key(root).as_str()].failure.as_ref().unwrap().kind, FailureKind::FilesystemError);
    assert_eq!(paths[key(nested).as_str()].message, "embedded read failed");
    // The projection borrows; CLI and diagnostics retain the original data.
    assert_eq!(errors.len(), 2);
    assert_eq!(errors[0].message, "scan denied");

    let inputs = [r"C:\watch\first\series.001", r"C:\watch\second\series.001"]
        .map(|path| WatchCandidateRow {
            path: path.into(), baseline: FileBaseline::default(),
            change_reasons: None,
        });
    // A residual peer arriving first cannot replace an exact source error
    // or hide it by using the same catalog stem in another directory.
    let errors = [
        InputError {
            path: r"C:\watch\series.002".into(), message: "residual peer".into(),
            kind: InputErrorKind::EmbeddedDiscovery, failure: None,
            scan_operation: None,
        },
        InputError {
            path: inputs[0].path.as_str().into(), message: "admitted source".into(),
            kind: InputErrorKind::EmbeddedDiscovery, failure: None,
            scan_operation: None,
        },
    ];
    let paths = completion_input_errors(&errors, &BTreeMap::new(), &HashMap::new(), &admitted_inputs(inputs.clone()));
    assert_eq!(paths[&key(&inputs[0].path)].message, "admitted source");
    assert_eq!(paths[&key(&inputs[1].path)].message, "residual peer");
}

pub(super) fn watch_batch(id: &str, root: &Path) -> WatchBatch {
    WatchBatch {
        id: id.into(), max_depth: usize::MAX, deep: false, root: key(root),
        recovery: None, password_scope: root.to_owned(), password_signature: String::new(),
        groups: Mutex::default(), claimed: Mutex::default(), toast: None,
    }
}

pub(super) fn admitted_inputs(rows: impl IntoIterator<Item = WatchCandidateRow>) -> HashMap<String, AdmittedInput> {
    rows.into_iter().map(|candidate| (key(&candidate.path), AdmittedInput {
        candidate, quiet: quiet::Activity::default(),
    })).collect()
}

pub(super) fn completion_archive(path: &str, depth: usize, kind: Option<FailureKind>) -> ArchiveResult {
    ArchiveResult {
        path: path.into(), format: "zip".into(), output: None,
        failure: kind.map(|kind| crate::pipeline::Failure::new(kind, format!("{kind:?}"))),
        files: 0, bytes: 0, encrypted: None, depth, offset: 0, end_offset: None,
        volume_completeness: None, volume_attempts: None, source_paths: vec![path.into()],
        password: None, discovery_source: crate::pipeline::DiscoverySource::Embedded,
        partial: false, retained: false, recovered_complete_files: 0,
          scan_layout: Default::default(),
    }
}

#[test]
fn completion_routes_nested_terminal_failures_to_the_canonical_top_level_group() {
    let head = Path::new(r"C:\watch\outer.part1.zip");
    let alias = Path::new(r"C:\watch\outer.part2.zip");
    let other = Path::new(r"C:\watch\other.zip");
    let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![head.to_string_lossy().into(), alias.to_string_lossy().into()],
    });
    let groups = HashMap::from([(key(head), Arc::clone(&group)), (key(alias), group)]);
    let outputs = BTreeMap::from([
        (key(Path::new(r"C:\watch\outer")), alias.to_string_lossy().into_owned()),
        (key(Path::new(r"C:\watch\other")), other.to_string_lossy().into_owned()),
    ]);
    let mut outer = completion_archive(head.to_str().unwrap(), 1, None);
    outer.source_paths.push(alias.into());
    // Repeated views of one physical volume must not create extra segments.
    outer.source_paths.push(r"C:\WATCH\OUTER.PART2.ZIP".into());
    let mut outcome = Outcome::default();
    outcome.archives = vec![outer, completion_archive(other.to_str().unwrap(), 1, None),
        completion_archive(r"C:\watch\outer\inner.zip", 2, Some(FailureKind::Damaged))];
    let failures = outcome.input_failures();
    let (projected, _) = completion_archives(&outcome, &outputs, &groups, &failures);
    assert_eq!(projected[&key(head)].as_slice().len(), 2);
    assert_eq!(projected[&key(alias)].as_slice().len(), 1);
    assert_eq!(completion_failed_archive(projected[&key(head)].as_slice(), &failures).unwrap().failure.as_ref().unwrap().kind, FailureKind::Damaged);
    assert!(completion_failed_archive(projected[&key(other)].as_slice(), &failures).is_none());
    assert!(output_owner(&outputs, &key(Path::new(r"C:\watch\outer-other\inner.zip"))).is_none());
    // Error projection uses this same durable owner even after its nested
    // source disappears. No new filesystem observation is involved.
    assert_eq!(output_owner(&outputs, &key(Path::new(r"C:\watch\outer\gone.zip"))), alias.to_str());
}

#[test]
fn admitted_password_scope_survives_family_head_retry_and_retained_recovery() {
    use crate::watch_store::{NativeWatchState, NativeWatchOperations};
    let state = NativeWatchState::new();
    let scope = |path: &str, recovery: Option<&Recovery>| candidate_password_scope(&state, &key(path), path, recovery);
    let a = Path::new(r"C:\watch\A");
    let b = Path::new(r"C:\watch\B");
    // The admitted path, not the eventual family head, fixes all Watch
    // input forms. Different directories cannot share the dispatch key.
    for filename in ["single.zip", "family.part2.rar", "family.7z.002", "family.z01", "wrapped.enc"] {
        let tail = b.join(filename);
        let head = a.join(filename);
        assert_eq!(scope(tail.to_str().unwrap(), None), b);
        assert_eq!(scope(head.to_str().unwrap(), None), a);
    }
    let path = r"C:\watch\A\family.part1.rar";
    let candidate = WatchCandidateRow {
        path: path.into(), baseline: FileBaseline { size: 42, mtime: 1.0, ..Default::default() },
        change_reasons: None,
    };
    let passwords = crate::core::passwords::PasswordSnapshot::default();
    let password_signature = passwords.scope_signature(b);
    for kind in [FailureKind::WrongPassword, FailureKind::MissingVolume] {
        let mut outcome = Outcome::default();
        outcome.archives.push(completion_archive(path, 1, Some(kind)));
        let failures = outcome.input_failures();
        let failure = &failures[&crate::path_keys::path_key(path)];
        let entry = make_blocker(&candidate, "blocked", failure,
            &password_signature, None, None, b);
        assert_eq!(entry.failure_payload.as_ref().unwrap().password_scope_dir, b);
        if failure.password.is_some() {
            assert_eq!(entry.password_signature(), Some(password_signature.as_str()));
        }
        let mut operations = NativeWatchOperations::empty();
        operations.put_entry(entry);
        state.apply(&operations);
        // A directory-password update must compare B's signature, and
        // the subsequent retry must retain B even though its path is A.
        assert_eq!(scope(path, None), b);
    }
    let retained = Recovery {
        max_depth: None,
        scope: NativeDiscoveryScope::new(r"C:\output\nested".into(), Some(0), Vec::new()),
        password_scope: b.to_owned(),
        parent: None,
    };
    assert_eq!(scope(r"C:\output\nested\inner.zip", Some(&retained)), b);
    let pending_path = r"C:\watch\A\pending.zip";
    let operations = crate::watch_store::NativeWatchOperations::pending_fixture([(
        pending_path.into(), FileBaseline { size: 42, mtime: 1.0, ..Default::default() },
        r"C:\watch".into(), None,
    )], false, b.to_str().unwrap(), false);
    state.apply(&operations);
    assert_eq!(scope(pending_path, None), b);
    // An existing retry entry takes precedence over pending, as in main.
    let mut entry = observed_entry(&candidate, EntryStatus::FailedPassword);
    entry.path = pending_path.into();
    entry.payload_mut().password_scope_dir = a.into();
    let mut operations = NativeWatchOperations::empty();
    operations.put_entry(Arc::new(entry));
    state.apply(&operations);
    assert_eq!(scope(pending_path, None), a);
}

#[test]
fn retained_carrier_segments_share_blockers_without_hiding_independent_terminal_children() {
    let owner = Path::new(r"C:\Watch\outer.zip");
    let retained_path = r"C:\Watch\carrier.bin";
    let mut partial = completion_archive(retained_path, 2, Some(FailureKind::MissingVolume));
    partial.partial = true;
    let terminal = completion_archive(retained_path, 2, Some(FailureKind::Damaged));
    let mut blocked = completion_archive(retained_path, 2, Some(FailureKind::WrongPassword));
    blocked.scan_layout.get_or_insert_default().head_view = Some(crate::io::archive_state::ViewReport {
        method: crate::io::view::ViewMethod::Apate, depth: 1,
    });
    let mut outcome = Outcome::default();
    outcome.archives = vec![completion_archive(owner.to_str().unwrap(), 1, None), partial, terminal, blocked];
    let outputs = BTreeMap::from([
        (key(Path::new(retained_path)), owner.to_string_lossy().into_owned()),
        (key(Path::new(r"C:\Watch\outer")), owner.to_string_lossy().into_owned()),
    ]);
    let failures = outcome.input_failures();
    let successful_sibling = completion_archive(retained_path, 2, None);
    let blocked = outcome.archives.last().unwrap();
    assert!(!nested_retry(&successful_sibling, &failures));
    assert!(is_only_blocked_layout(blocked, &[blocked, &successful_sibling, blocked]));
    assert!(!is_only_blocked_layout(blocked, &outcome.archives.iter().collect::<Vec<_>>()));
    let carrier = &failures[&crate::path_keys::path_key(retained_path)];
    assert!(carrier.retryable());
    assert!(carrier.password.is_some() && carrier.missing.is_some());
    assert_eq!(carrier.failure().unwrap().kind, FailureKind::MissingVolume);
    let candidate = WatchCandidateRow {
        path: retained_path.into(), baseline: FileBaseline { size: 42, mtime: 1.0, ..Default::default() },
        change_reasons: None,
    };
    let passwords = crate::core::passwords::PasswordSnapshot::default();
    let directory = Path::new(retained_path).parent().unwrap();
    let password_signature = passwords.scope_signature(directory);
    let entry = make_blocker(&candidate, "carrier blocked", carrier,
        &password_signature, None, None, directory);
    assert!(entry.is_missing_volume());
    assert_eq!(entry.password_signature(), Some(password_signature.as_str()));
    let retry_paths = outcome.archives.iter().filter(|archive| nested_retry(archive, &failures))
        .map(|archive| key(&archive.path)).collect::<HashSet<_>>();
    assert_eq!(retry_paths.len(), 1, "one physical retry retains all logical receipts");
    let (projected, _) = completion_archives(&outcome, &outputs, &HashMap::new(), &failures);
    assert!(completion_failed_archive(projected[&key(owner)].as_slice(), &failures).is_none());
    // A terminal failure in another physical child still fails the owner.
    outcome.archives.push(completion_archive(r"C:\Watch\outer\broken.zip", 2, Some(FailureKind::Unsupported)));
    let failures = outcome.input_failures();
    let (projected, _) = completion_archives(&outcome, &outputs, &HashMap::new(), &failures);
    assert_eq!(completion_failed_archive(projected[&key(owner)].as_slice(), &failures).unwrap().failure.as_ref().unwrap().kind, FailureKind::Unsupported);
    outcome.archives.pop();
    // All-accepted partial evidence is successful, not a new blocker.
    outcome.archives.truncate(2);
    let failures = outcome.input_failures();
    let (projected, _) = completion_archives(&outcome, &outputs, &HashMap::new(), &failures);
    assert!(completion_failed_archive(projected[&key(owner)].as_slice(), &failures).is_none());
    assert!(!failures[&crate::path_keys::path_key(retained_path)].retryable());
}

#[test]
fn nested_retry_handoff_keeps_descendant_checkpoints_after_owner_retirement() {
    // The carrier receipt alone cannot prevent a nested accepted partial
    // from being extracted again. Exercise durable handoff and reopen,
    // while ensuring an unrelated output is not kept under this blocker.
    let owner = crate::test_support::temp_file("watch_recovery_handoff", b"outer archive");
    let root = owner.with_extension("state");
    let segment = root.join("retained");
    let child_output = segment.join("nested");
    let unrelated = root.join("retained-sibling");
    fs::create_dir_all(&child_output).unwrap();
    fs::create_dir_all(&unrelated).unwrap();
    let carrier = root.join("carrier.bin");
    let nested = segment.join("nested.zip");
    let deep = child_output.join("deep.zip");
    let sibling = unrelated.join("nested.zip");
    fs::write(&carrier, b"carrier archive").unwrap();
    fs::write(&nested, b"nested archive").unwrap();
    fs::write(&deep, b"deeper archive").unwrap();
    fs::write(&sibling, b"unrelated nested archive").unwrap();
    let receipt = |source: &Path, output: &Path, partial: bool| {
        let input = crate::io::archive_state::ArchiveInput::file(
            source.to_string_lossy().into_owned(), "zip".into(), "nested".into(),
        );
        serde_json::from_value::<crate::pipeline::InputCheckpoint>(json!({
            "carrier":source,
            "input":input,
            "sources":[{"path":source,"generation":capture_file_generation(source).unwrap()}],
            "output":output,
            "container":null,"files":1,"bytes":4,"encrypted":false,"discovery_source":"embedded",
            "failure":partial.then(|| json!({
                "partial":true,"password_signature":null,
                "failure":{"kind":"damaged","message":"accepted recovery"},
                "complete_files":1})),
        })).unwrap()
    };
    let checkpoints = vec![receipt(&nested, &child_output, true), receipt(&sibling, &unrelated, false),
        receipt(&carrier, &segment, false), receipt(&carrier, &child_output, false),
        receipt(&deep, &child_output.join("deep"), false)];
    let owner_text = owner.to_str().unwrap();
    let carrier_text = carrier.to_str().unwrap();
    {
        let journal = journal::Journal::open(&root, 7).unwrap();
        journal.commit(true, |_| {
            Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                [(owner_text.into(), FileBaseline { size: 13, mtime: 1.0, ..Default::default() }, String::new(), None)],
                false, "", false,
            ))
        }).unwrap();
        let mut blocker = crate::watch_store::EntryRecord {
            path: carrier_text.into(), baseline: FileBaseline { size: 15, mtime: 1.0, ..Default::default() }, status: EntryStatus::FailedPassword,
            failure_payload: Some(Box::new(crate::watch_store::FailurePayload {
                last_error: "blocked".into(), failure_kind: Some(FailureKind::WrongPassword), last_attempt_at: 1.0,
                password_signature: Some("stale".into()), ..Default::default()
            })),
            input_checkpoints: Default::default(),
        };
        store_checkpoints(&mut blocker, &RecoveryReceipts::new(&checkpoints).select([carrier.as_path()]));
        journal.commit(true, |_| {
            let mut operations = NativeWatchOperations::empty();
            operations.put_entry(Arc::new(blocker));
            operations.finish_pending(owner_text, None);
            Ok(operations)
        }).unwrap();
        journal.flush().unwrap();
    }
    {
        let journal = journal::Journal::open(&root, 7).unwrap();
        assert!(journal.state().entry(owner_text).is_none());
        let entry = journal.state().entry(carrier_text).unwrap();
        let retained = entry.input_checkpoints.recovery();
        // The deeper receipt is covered by both output roots and is handed
        // off once, in original checkpoint order.
        assert_eq!(retained.iter().map(|checkpoint| checkpoint.carrier()).collect::<Vec<_>>(),
            [&nested, &carrier, &carrier, &deep]);
        let nested_receipt = serde_json::to_value(&retained[0]).unwrap();
        assert_eq!(nested_receipt["failure"]["failure"]["kind"], "damaged");
        assert_eq!(nested_receipt["failure"]["partial"], true);
        assert_eq!(nested_receipt["failure"]["complete_files"], 1);
        assert!(!retained.iter().any(|checkpoint| checkpoint.output() == unrelated));
    }
    fs::remove_dir_all(root).unwrap();
    fs::remove_file(owner).unwrap();
}

#[test]
fn admission_round_is_bounded_ordered_and_leaves_backlog_untouched() {
    let now = Instant::now();
    let old = now - std::time::Duration::from_secs(1);
    let mut due = (0..8).map(|index| (old, format!("input-{index}").into()))
        .collect::<AdmissionDeadlines>();
    due.insert((now + std::time::Duration::from_secs(1), "future".into()));
    let original = due.clone();
    let selected = due_admissions(&due, now, 2, |path| path != "input-0" && path != "input-2");
    assert_eq!(selected.iter().map(|(_, path)| path.as_ref()).collect::<Vec<_>>(),
        ["input-1", "input-3"]);
    assert_eq!(due, original, "selection must not remove durable backlog or change its order");
    assert!(due_admissions(&due, now, 0, |_| panic!("full window probed an input")).is_empty());
    for entry in selected { due.remove(&entry); }
    assert_eq!(due_admissions(&due, now, 2, |path| path != "input-0" && path != "input-2")
        .iter().map(|(_, path)| path.as_ref()).collect::<Vec<_>>(), ["input-4", "input-5"]);
    assert_eq!(due_admissions(&due, now, usize::MAX, |_| true).len(), 6);
}

#[test]
fn drain_wakes_after_stop_and_panicking_batch_completion() {
    let hub = Arc::new(Hub::new());
    hub.stop();
    let worker_hub = Arc::clone(&hub);
    let waiter = thread::spawn(move || {
        let completed = worker_hub.wait_drain();
        assert_eq!(completed.completed, [Arc::<str>::from("panicking-batch")]);
    });
    // Exercise the actual owned-request boundary, not an OS-thread mock:
    // a blocked final report must not block another request, and unwinding
    // its callback must still wake Watch drain after stop.
    struct Silent;
    impl Observer for Silent { fn notify(&self, _: Event) {} }
    let engine = Engine::new(PathBuf::from("unused-worker"));
    let cancelled_request = || {
        let mut request = Request::new(Vec::new(), Mode::Extract);
        request.origin = Origin::Watch;
        request.cancel.cancel();
        request
    };
    let (entered, entering) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let failed = engine.submit(cancelled_request(), Arc::new(Silent), move |result| {
        assert!(crate::io::cancellation::is_cancellation(&result.unwrap_err()));
        entered.send(()).unwrap();
        released.recv().unwrap();
        panic!("a batch failed before returning its result");
    });
    failed.on_ready(move || hub.batch_completed("panicking-batch".into()));
    entering.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    assert!(!failed.is_finished());
    let (progress, progressed) = mpsc::channel();
    let independent = engine.submit(cancelled_request(), Arc::new(Silent), move |_| {
        progress.send(()).unwrap();
    });
    let responsive = progressed.recv_timeout(std::time::Duration::from_secs(5));
    release.send(()).unwrap();
    assert!(failed.join().is_err());
    independent.join().unwrap();
    responsive.expect("a blocked completion report held the shared request driver");
    waiter.join().unwrap();
}

#[test]
fn synchronous_watch_stage_panic_returns_an_error_after_unwinding() {
    let engine = Engine::new(PathBuf::from("unused-worker"));
    let (settled, cleanup) = mpsc::channel();
    struct NotifyOnDrop(mpsc::Sender<()>);
    impl Drop for NotifyOnDrop {
        fn drop(&mut self) { let _ = self.0.send(()); }
    }
    let error = engine.run_watch_stage("watch_complete_state", || -> () {
        let _notify = NotifyOnDrop(settled);
        panic!("Watch completion failed");
    }).unwrap_err();
    assert!(error.to_string().contains("watch_complete_state"));
    cleanup.try_recv().unwrap();
    assert_eq!(engine.run_watch_stage("watch_close", || 42).unwrap(), 42);
}

#[test]
fn empty_watch_defers_rules_until_first_root_activation() {
    let mut raw = json!({"filesystem":{
        "scan_filters_enabled":true,
        "scan_filters":[{
            "name":"blacklist","enabled":true,
            "full_names":[{"value":"[","regex":true}]
        }]
    }});
    let config = Config::parse(&raw).unwrap();
    assert!(watch_scan_options(&config, false).unwrap().is_none());
    // Root activation compiles the same ordinary rules for normal and
    // all-deep configurations; removing the last root disables compilation.
    assert!(watch_scan_options(&config, true).is_err());
    assert!(watch_scan_options(&config, false).unwrap().is_none());
    raw["filesystem"]["scan_filters"][0]["full_names"][0]["value"] = json!("valid");
    assert!(watch_scan_options(&Config::parse(&raw).unwrap(), true).unwrap().is_some());
}

#[test]
fn policy_drain_preserves_next_generation_notifications_without_applying_passwords() {
    use std::future::Future;

    let hub = Hub::new();
    let (reload, reload_result) = command_reply();
    hub.queue_reload(Some(reload));
    hub.update(|signals| {
        signals.changes.root_changed("old-root", [(PathBuf::from("archive.zip"), PathChange::default())]);
        signals.password_changed = true;
    });
    hub.batch_completed("old-request".into());
    let drained = hub.wait_drain();
    assert_eq!(drained.completed, [Arc::<str>::from("old-request")]);
    assert!(!drained.password_changed);
    assert!(!hub.stopped.load(Ordering::Acquire));
    let pending = hub.wait(None);
    assert!(pending.reload);
    assert!(pending.password_changed);
    assert!(pending.changes.changed_roots.contains_key("old-root"));
    let mut context = std::task::Context::from_waker(Waker::noop());
    let mut reload_result = std::pin::pin!(reload_result.wait());
    assert!(reload_result.as_mut().poll(&mut context).is_pending());
    pending.reload_waiters.into_iter().next().unwrap().send(Ok(true));
    assert!(block_on(reload_result).unwrap());
}

#[test]
fn concurrent_stop_keeps_the_draining_generation_visible_to_start() {
    use std::future::Future;
    use std::task::Context;
    let watch = Watch::new(Arc::new(|| {}));
    let hub = Arc::new(Hub::new());
    let finished = FinishRun(Arc::clone(&hub));
    let worker_hub = Arc::clone(&hub);
    let (release, released) = mpsc::channel();
    let (completion_sent, completion_seen) = mpsc::channel();
    let (finish_epilogue, epilogue_finished) = mpsc::channel();
    let worker = thread::spawn(move || {
        worker_hub.wait(None);
        released.recv().unwrap();
        finished.complete(&Ok(()));
        completion_sent.send(()).unwrap();
        epilogue_finished.recv().unwrap();
        Ok(())
    });
    watch.generation.store(4, Ordering::Relaxed);
    *watch.running.lock().unwrap() = Some(Running { hub: Arc::clone(&hub), thread: worker });
    let mut first = Box::pin(watch.stop_async());
    let mut second = Box::pin(watch.stop_async());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(first.as_mut().poll(&mut cx).is_pending());
    assert!(second.as_mut().poll(&mut cx).is_pending());
    let mut cancelled = Box::pin(watch.stop_async());
    assert!(cancelled.as_mut().poll(&mut cx).is_pending());
    assert_eq!(hub.completion.waiters.wakers.lock().unwrap().len(), 3);
    drop(cancelled);
    assert_eq!(hub.completion.waiters.wakers.lock().unwrap().len(), 2);
    // A missing worker path also proves start never tries to spawn/handshake.
    let start = block_on(watch.start_async(Path::new("."),
        Arc::new(Engine::new(PathBuf::from("unused-worker"))), false)).unwrap();
    assert_eq!(start, (false, 4));
    release.send(()).unwrap();
    completion_seen.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!watch.is_running());
    finish_epilogue.send(()).unwrap();
    block_on(first).unwrap();
    block_on(second).unwrap();
    assert_eq!(watch.generation(), 4);
    assert!(!watch.is_running());
}

#[test]
fn watch_thread_panic_releases_pending_replies_and_wakes_host() {
    let (wake, woke) = mpsc::channel();
    let watch = Watch::new(Arc::new(move || wake.send(()).unwrap()));
    let mut hub = Hub::new();
    hub.status = Arc::clone(&watch.status);
    hub.wake_host = Some(Arc::clone(&watch.wake_host));
    let hub = Arc::new(hub);
    let (reply, result) = command_reply();
    hub.queue_reload(Some(reply));
    let revision = watch.status_revision();
    let finished = FinishRun(Arc::clone(&hub));
    let worker = thread::spawn(move || {
        let _finished = finished;
        panic!("Watch service failed before handling its queued command")
    });
    *watch.running.lock().unwrap() = Some(Running { hub, thread: worker });

    woke.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_ne!(watch.status_revision(), revision);
    assert!(!watch.is_running());
    assert_eq!(block_on(result.wait()).unwrap_err().kind(), io::ErrorKind::Interrupted);
    watch.stop().unwrap();
    assert!(!watch.is_running());
    assert!(watch.running.lock().unwrap().is_none());
}

#[test]
fn asynchronous_reload_and_stop_release_the_shared_control_driver() {
    let watch = Arc::new(Watch::new(Arc::new(|| {})));
    let hub = Arc::new(Hub::new());
    let finished = FinishRun(Arc::clone(&hub));
    let worker_hub = Arc::clone(&hub);
    let (entered, entering) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let worker = thread::spawn(move || {
        let pending = worker_hub.wait(None);
        entered.send(()).unwrap();
        released.recv().unwrap();
        // A disappearing service must wake an async reply even without send.
        drop(pending);
        worker_hub.wait(None);
        finished.complete(&Ok(()));
        Ok(())
    });
    *watch.running.lock().unwrap() = Some(Running { hub, thread: worker });
    let engine = Engine::new(PathBuf::from("unused-worker"));
    let caller = Arc::clone(&watch);
    let reload = engine.spawn_control(Origin::Foreground, &Cancellation::new(), async move { caller.reload_async().await }).unwrap();
    entering.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
    let caller = Arc::clone(&watch);
    let stop = engine.spawn_control(Origin::Foreground, &Cancellation::new(), async move { caller.stop_async().await }).unwrap();
    let (progress, progressed) = mpsc::channel();
    let independent = engine.spawn_control(Origin::Foreground, &Cancellation::new(), async move { progress.send(()).unwrap(); }).unwrap();
    let responsive = progressed.recv_timeout(std::time::Duration::from_secs(5));
    release.send(()).unwrap();
    independent.join().unwrap();
    assert!(!reload.join().unwrap().reloaded);
    stop.join().unwrap().unwrap();
    assert!(!watch.is_running());
    responsive.expect("Watch lifecycle wait blocked another control request");
}

#[test]
fn root_apply_ack_accepts_observer_first_noop_but_not_apply_failure() {
    let watch = Watch::new(Arc::new(|| {}));
    let hub = Arc::new(Hub::new());
    let worker_hub = Arc::clone(&hub);
    let finished = FinishRun(Arc::clone(&hub));
    let worker = thread::spawn(move || {
        let finished = finished;
        for result in [Ok(false), Ok(false), Err(io::Error::other("apply failed")), Err(io::Error::other("apply failed"))] {
            let signals = worker_hub.wait(None);
            assert_eq!(signals.reload_waiters.len(), 1);
            signals.reload_waiters.into_iter().next().unwrap().send(result);
        }
        worker_hub.wait(None);
        finished.complete(&Ok(()));
        Ok(())
    });
    *watch.running.lock().unwrap() = Some(Running { hub, thread: worker });
    // FileObserver already applied the write: explicit reload is a
    // successful no-op, but the changed root command was still applied.
    assert!(matches!(block_on(watch.root_change_status(true, true)).unwrap(),
        Some(Applied { applied: true, generation: 0 })));
    assert!(!block_on(watch.reload_async()).reloaded);
    assert_eq!(block_on(watch.root_change_status(true, true)).err().unwrap().to_string(), "apply failed");
    assert!(!block_on(watch.reload_async()).reloaded);
    assert!(matches!(block_on(watch.root_change_status(true, false)).unwrap(),
        Some(Applied { applied: false, generation: 0 })));
    watch.stop().unwrap();
}

#[test]
fn stopping_watch_allows_worker_foreground_callbacks() {
    let watch = Arc::new(Watch::new(Arc::new(|| {})));
    let hub = Arc::new(Hub::new());
    let worker_hub = Arc::clone(&hub);
    let worker_watch = Arc::clone(&watch);
    let finished = FinishRun(Arc::clone(&hub));
    let worker = thread::spawn(move || {
        let finished = finished;
        worker_hub.wait(None);
        worker_watch.foreground_finished(|| {});
        finished.complete(&Ok(()));
        Ok(())
    });
    *watch.running.lock().unwrap() = Some(Running { hub, thread: worker });
    let (send, receive) = mpsc::channel();
    let stop = thread::spawn(move || {
        let _ = send.send(watch.stop());
    });
    receive.recv_timeout(std::time::Duration::from_secs(5)).unwrap().unwrap();
    stop.join().unwrap();
}

#[test]
fn physical_completion_consumes_claimed_siblings_before_release_reobservation() {
    let group = Arc::new(TaskGroup { multipart: true, path: "split.001".into(),
        members: vec!["split.001".into(), "split.002".into(), "split.003".into(), "split.002.alt".into()] });
    let groups: HashMap<_, _> = group.members.iter()
        .map(|path| (key(path), Arc::clone(&group))).collect();
    let now = Instant::now();
    let mut pending = HashMap::new();
    let mut due = AdmissionDeadlines::new();
    let activities = Arc::new(quiet::Activities::default());
    let mut unpublished = HashSet::new();
    for (index, path) in group.members.iter().enumerate().skip(1) {
        let id = key(path);
        let deadline = now + std::time::Duration::from_secs(index as u64);
        pending.insert(id.clone(), Pending { busy_retry: BusyRetry::default(), root: "root".into(),
            candidate: WatchCandidateRow { path: path.clone(), baseline: FileBaseline { size: 42, mtime: 1.0,
                    file_id: Default::default(), change_usn: index as i64 },
                change_reasons: None },
            quiet: activities.bind(&id, || None), due: deadline, force: false, recovery: None,
        });
        due.insert(pending[&id].deadline());
        unpublished.insert(pending[&id].quiet.key());
    }
    for pending in pending.values_mut() {
        for at in [0.0, 5.0, 10.0, 15.0, 20.0] {
            pending.quiet.observe(at, false, false, true);
        }
        pending.quiet.end_phase();
    }
    let changed = key("split.003");
    let claims = groups.keys().map(|path| (path.clone(), SmallOrderedSet::One(Arc::<str>::from("owner")))).collect();
    park_claimed_deadlines(&pending, &mut due, &claims, groups.keys().cloned().collect());
    assert!(due.is_empty());
    assert_eq!(pending.len(), 3); // observations survive until generation-safe completion
    // A probe may publish just before the worker claims its captured
    // generation. Completion must not consume that newer pending value.
    let captured: HashMap<_, _> = pending.iter()
        .map(|(id, pending)| (id.clone(), Some(pending.candidate.clone()))).collect();
    pending.get_mut(&changed).unwrap().candidate.baseline.change_usn += 1;
    pending.get_mut(&changed).unwrap().candidate.baseline.size += 1;
    let mut inputs = HashMap::new();
    let claimed = Mutex::new(ClaimedSources { candidates: captured, ..Default::default() });
    // The losing alternative retains its own admission even at the exact
    // generation captured by the same successful lease.
    let unused = key("split.002.alt");
    consume_claimed_pending(&mut pending, &mut due, &mut unpublished,
        groups.iter().map(|(id, group)| (id, Some(group.as_ref()))),
        |id| (id != unused).then_some(Path::new(&group.path)),
        &claimed, &mut inputs, &CompletedFamilies::default(),
        |_, _| panic!("a newer or unobservable sibling must remain pending"));
    let mut captured = claimed.into_inner().unwrap().candidates;
    let input = inputs.remove(&key("split.002")).unwrap();
    let tracker = input.quiet;
    let learned = tracker.summary().seconds;
    assert_eq!(tracker.sample_count(), 4);
    assert_eq!(tracker.summary().cadence, 5.0);
    tracker.observe(23.5, false, false, true);
    tracker.observe(24.5, false, false, true);
    assert_eq!(tracker.sample_count(), 5);
    assert_eq!(tracker.summary().cadence, 1.0);
    assert!(tracker.summary().seconds < learned);
    assert!(inputs.is_empty());
    assert_eq!(input.candidate.path, "split.002");
    assert_eq!(pending.len(), 2);
    assert!(pending.contains_key(&unused));
    assert_eq!(unpublished, HashSet::from([Arc::from(changed.as_str()), Arc::from(unused.as_str())]));
    assert!(due.is_empty());
    let queued = pending.get(&changed).unwrap();
    // The same sealed observation is also the baseline for dirty siblings
    // with no catalog/pending history. Same generation is not new work.
    let sealed = captured.remove(&changed).unwrap().unwrap();
    assert!(!sealed.baseline.content_changed(&sealed));
    assert!(sealed.baseline.content_changed(&queued.candidate));
    due.insert(queued.deadline());
    // A late claim wake cannot remove the now-released new generation.
    park_claimed_deadlines(&pending, &mut due, &HashMap::new(), HashSet::from([changed.clone()]));
    assert_eq!(due.len(), 1);
    assert_eq!(due.first().unwrap().1.as_ref(), changed);
}

#[test]
fn admission_counts_unfinished_candidates_not_batches_or_claimed_members() {
    let marker = crate::test_support::temp_file("watch_candidate_budget", b"");
    let base = marker.with_extension("dir");
    fs::create_dir_all(&base).unwrap();
    let mut scheduler = admission_tests::isolated_scheduler(&base, &base, None);
    let limit = scheduler.admission_available();
    let driver = crate::pipeline::Scheduler::new();
    let batch = |id, name: &str, names: Vec<String>, failed: bool| {
        let cancel = Cancellation::new();
        let request = driver.submit(id, Origin::Watch, &cancel, move |_| Box::pin(async move {
            Completed { cancelled: !failed,
                result: Err(io::Error::other("test request settled")),
                 outputs: BTreeMap::new() }
        }));
        Active {
            batch: Arc::new(WatchBatch {
                root: String::new(),
                groups: Mutex::new(SourceGroups {
                    owners: names.iter().map(|path| (key(path).into(), path.as_str().into())).collect(),
                    ..SourceGroups::default()
                }),
                ..watch_batch(name, &base)
            }),
            inputs: names.into_iter().map(|path| (key(&path), AdmittedInput {
                candidate: WatchCandidateRow {
                    path, baseline: FileBaseline { size: 1, mtime: 1.0, ..Default::default() },
                    change_reasons: None,
                },
                quiet: quiet::Activity::default(),
            })).collect(),
            dirty: HashMap::new(), cancel, request,
        }
    };
    let names = (0..limit).map(|index| base.join(format!("{index}.zip")).to_string_lossy().into_owned()).collect::<Vec<_>>();
    let reserved: Vec<_> = names[..3].iter().map(PathBuf::from).collect();
    for path in &reserved { fs::write(path, b"archive").unwrap(); }
    let cancel = Cancellation::new();
    let reservation = block_on(scheduler.engine.reserve_watch_inputs_for_test(1, &reserved, &cancel)).unwrap();
    let blocked = |engine: &Engine, path: &Path| {
        block_on(engine.reserve_foreground_async(&[path.to_owned()], &cancel))
            .is_err_and(|error| error.kind() == io::ErrorKind::WouldBlock)
    };
    assert!(blocked(&scheduler.engine, &reserved[0]));
    scheduler.active_paths.extend(names.iter().map(|path| (key(path).into(), Arc::from("first"))));
    scheduler.active.insert("first".into(), batch(1, "first", names.clone(), false));
    assert_eq!(scheduler.admission_available(), 0, "one full batch occupies the whole candidate window");
    assert!(scheduler.next_admission().is_none());
    // A completed head owns two admitted aliases; a third discovered
    // member never consumed an admission slot. Remaining siblings stay live.
    let head = Path::new(&names[0]);
    let discovered = base.join("not-admitted.002");
    scheduler.hub.claims.lock().unwrap().insert(key(&discovered), SmallOrderedSet::One(Arc::from("first")));
    assert_eq!(scheduler.admission_available(), 0, "discovered physical claims do not consume candidate slots");
    let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![names[0].clone(), names[1].clone(), discovered.to_string_lossy().into_owned()] });
    {
        let mut claimed = scheduler.active["first"].batch.claimed.lock().unwrap();
        claimed.capture(&group.path, &group.members, Vec::new()).unwrap();
        claimed.capture(&names[2], &names[2..3], Vec::new()).unwrap();
        claimed.finished.extend(group.members.iter().map(|member| key(member)));
    }
    let root = || RootCompleted {
        request: 1,
        reply: Arc::default(), batch: "first".into(), root_key: key(head),
        groups: group.members.iter().map(|member| (key(member), Arc::clone(&group))).collect(),
        completed: Completed { cancelled: false, result: Ok(Outcome::default()),
             outputs: BTreeMap::new() },
    };
    scheduler.complete_root(root()).unwrap();
    assert_eq!(scheduler.admission_available(), 2);
    assert_eq!(scheduler.active["first"].inputs.len(), limit - 2);
    assert_eq!(scheduler.active["first"].batch.groups.lock().unwrap().owners.len(), limit - 2);
    {
        let claimed = scheduler.active["first"].batch.claimed.lock().unwrap();
        assert_eq!(claimed.candidates.len(), 1);
        assert!(claimed.candidates.contains_key(&key(&names[2])));
        assert!(claimed.finished.is_empty());
    }
    drop(block_on(scheduler.engine.reserve_foreground_async(&reserved[..2], &cancel))
        .expect("the completed root and its final alias must be immediately available to the foreground"));
    assert!(blocked(&scheduler.engine, &reserved[2]), "the other root is still active");
    scheduler.complete_root(root()).unwrap();
    assert_eq!(scheduler.admission_available(), 2, "repeated root notification cannot refund twice");
    scheduler.active_paths.extend(names[..2].iter().map(|path| (key(path).into(), Arc::from("second"))));
    scheduler.active.insert("second".into(), batch(2, "second", vec![names[0].clone(), names[1].clone()], true));
    assert_eq!(scheduler.admission_available(), 0, "second batch consumes only the freed candidate slots");
    scheduler.complete_requests(vec!["first".into()]).unwrap();
    assert_eq!(scheduler.admission_available(), limit - 2, "cancellation returns only unfinished siblings");
    scheduler.complete_requests(vec!["second".into()]).unwrap();
    assert_eq!(scheduler.admission_available(), limit, "failed batch returns all remaining owners");
    scheduler.complete_requests(vec!["second".into()]).unwrap();
    assert_eq!(scheduler.admission_available(), limit);
    // A persistence error in the first completion must not abandon the
    // following cancellation projection (which releases its physical claims).
    scheduler.active_paths.insert(key(&names[0]).into(), Arc::from("faulted"));
    scheduler.active_paths.insert(key(&names[1]).into(), Arc::from("cancelled"));
    scheduler.active.insert("faulted".into(), batch(3, "faulted", vec![names[0].clone()], true));
    scheduler.active.insert("cancelled".into(), batch(4, "cancelled", vec![names[1].clone()], false));
    scheduler.journal.fail_for_test();
    assert!(scheduler.complete_requests(vec!["faulted".into(), "cancelled".into()]).is_err());
    assert!(scheduler.active_paths.is_empty(), "failed sibling suppressed cancellation projection");
    scheduler.options = None;
    assert_eq!(scheduler.admission_available(), 0);
    drop(reservation);
    drop(scheduler);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn root_completion_wakes_watch_and_drain_before_batch_exit() {
    // A batch completion test cannot detect a root-only wake being ignored
    // while another native task is still running.
    fn root() -> RootCompleted {
        RootCompleted { request: 1, reply: Arc::default(), batch: "batch".into(), root_key: key("a.zip"), groups: HashMap::new(),
            completed: Completed { cancelled: false, result: Ok(Outcome::default()),
                 outputs: BTreeMap::new() } }
    }
    let hub = Arc::new(Hub::new());
    let waiting = Arc::clone(&hub);
    let (send, receive) = mpsc::channel();
    let thread = thread::spawn(move || { send.send(waiting.wait(None)).unwrap(); });
    hub.root_completed(root());
    let signals = receive.recv_timeout(std::time::Duration::from_secs(5)).expect("root did not wake Watch");
    assert_eq!(signals.roots.len(), 1);
    assert!(signals.completed.is_empty());
    thread.join().unwrap();
    hub.stop();
    hub.root_completed(root());
    hub.batch_completed("batch".into());
    let signals = hub.wait_drain();
    assert_eq!(signals.roots.len(), 1);
    assert_eq!(signals.completed, [Arc::<str>::from("batch")]);
}

impl SourceGroups {
    fn insert(&mut self, group: Arc<TaskGroup>) {
        let keys: Vec<_> = group.members.iter().map(|path| key(path)).collect();
        self.insert_claim(group, &keys);
    }
}

#[test]
fn shared_tail_completion_preserves_other_logical_and_not_yet_claimed_owners() {
    let a = Path::new(r"C:\watch\a.001");
    let b = Path::new(r"C:\watch\b.001");
    let tail = Path::new(r"C:\watch\shared.002");
    let group = |head: &Path| Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![head.to_string_lossy().into_owned(), tail.to_string_lossy().into_owned()] });
    let mut groups = SourceGroups::default();
    groups.insert(group(a));
    groups.plan(key(b), vec![key(b), key(tail)]);
    groups.plan(key(tail), vec![]);
    let completed = groups.take(&key(a));
    assert_eq!(completed.len(), 1);
    assert_eq!(Path::new(&completed[&key(a)].path), a);
    assert!(groups.planned.contains_key(&key(b)));
    assert_eq!(groups.members[&key(tail)], 1);

    groups.insert(group(b));
    // The independently admitted tail hasn't reached discovery yet. B
    // cannot retire its pending owner either, despite being last consumer.
    let completed = groups.take(&key(b));
    assert_eq!(completed.len(), 1);
    assert!(!completed.contains_key(&key(tail)));
    assert!(groups.members.is_empty());
    // An unadmitted physical sibling is transferred only by the final
    // consumer; it is never projected through the other head's group.
    assert!(groups.take(&key(tail)).is_empty());
    groups.insert(group(a)); groups.insert(group(b));
    assert!(!groups.take(&key(a)).contains_key(&key(tail)));
    assert_eq!(Path::new(&groups.take(&key(b))[&key(tail)].path), b);
    assert!(groups.roots.is_empty());
    assert!(groups.members.is_empty());
    // Discovery planned B alone. Its retry picked up A's admitted tail.
    // After A settles, B must still defer that owner's aggregate to the batch.
    groups.owners.insert(key(tail).into(), tail.to_str().unwrap().into());
    groups.plan(key(b), vec![key(b)]);
    groups.insert(group(a));
    groups.insert(group(b));
    groups.take(&key(a));
    assert!(!groups.can_finish_root(&key(b)));
    groups.insert(group(a)); groups.insert(group(b));
    let aliases = groups.into_aliases();
    assert!(!aliases.contains_key(&key(tail)));
    assert_eq!(Path::new(&aliases[&key(a)].path), a);
    assert_eq!(Path::new(&aliases[&key(b)].path), b);
    let claimed = ClaimedSources {
        candidates: [(key(a), None), (key(b), None), (key(tail), None)].into_iter().collect(),
        ..Default::default()
    };
    // The shared tail is absent from logical projection, but final
    // retirement must release its claim and rearm any parked generation.
    assert_eq!(completion_claims(&aliases, Some(&claimed)).count(), 3);
    assert!(completion_claims(&aliases, Some(&claimed)).any(|path| path == &key(tail)));
    assert!(!completion_claims(&aliases, None).any(|path| path == &key(tail)));
}

#[test]
fn root_handoff_preserves_alias_aggregates_and_live_shared_tail_owners() {
    use std::future::Future;
    use std::task::{Context, Poll, Wake, Waker};
    struct NoWake;
    impl Wake for NoWake { fn wake(self: Arc<Self>) {} }
    let marker = crate::test_support::temp_file("root_handoff", b"");
    let directory = marker.with_extension("journal");
    let head = Path::new(r"C:\watch\a.001");
    let alias = Path::new(r"C:\watch\a.002");
    let other = Path::new(r"C:\watch\b.zip");
    let output = Path::new(r"C:\watch\a");
    let other_output = Path::new(r"C:\watch\b");
    let retained = Path::new(r"C:\watch\nested.zip");
    let group = Arc::new(TaskGroup { multipart: true, path: head.to_string_lossy().into_owned(),
        members: vec![head.to_string_lossy().into_owned(), alias.to_string_lossy().into_owned()] });
    let hub = Arc::new(Hub::new());
    let observer = WatchObserver {
        dedup: None,
        catalog: Arc::new(NativeWatchCatalog::new(&crate::watch_store::NativeWatchState::new(), None)),
        journal: Arc::new(journal::Journal::open(&directory, 7).unwrap()),
        outputs: Mutex::new(ObservedOutputs::from(BTreeMap::from([(key(output), alias.to_string_lossy().into_owned()),
            (key(other_output), other.to_string_lossy().into_owned())]))),
        hub: Arc::clone(&hub),
        batch: Arc::new(WatchBatch {
            groups: Mutex::new({
                let owners = HashMap::from([(key(alias).into(), SourceOwner::from(alias.to_string_lossy().as_ref()))]);
                let mut groups = SourceGroups { owners, ..SourceGroups::default() };
                groups.insert(Arc::clone(&group));
                groups
            }),
            ..watch_batch("batch", &directory)
        }),
    };
    // Cancellation winning the mutex first must not turn an already
    // durable root into an interrupted root when its report comes back.
    observer.batch.claimed.lock().unwrap().cancelled = true;
    let mut outcome = Outcome::default();
    outcome.archives.push(completion_archive(head.to_str().unwrap(), 1, None));
    let child = completion_archive(retained.to_str().unwrap(), 2, Some(FailureKind::WrongPassword));
    outcome.archives.push(child);
    let allocation = outcome.archives.as_ptr();
    let waker = Waker::from(Arc::new(NoWake));
    // Register two heads using the same admitted tail. Finishing one
    // leaves the tail's WAL and output receipts available to aggregate.
    let other_group = Arc::new(TaskGroup { multipart: true, path: other.to_string_lossy().into_owned(),
        members: vec![other.to_string_lossy().into_owned(), alias.to_string_lossy().into_owned()],
    });
    observer.roots_planned([
        (head.to_str().unwrap(), group.members.as_slice()),
        (other.to_str().unwrap(), other_group.members.as_slice()),
    ].into_iter());
    {
        let mut groups = observer.batch.groups.lock().unwrap();
        groups.insert(Arc::clone(&group));
        groups.insert(Arc::clone(&other_group));
    }
    let mut deferred = Box::pin(observer.root_finished(1, head, outcome, 1));
    let Poll::Ready(Ok(outcome)) = deferred.as_mut().poll(&mut Context::from_waker(&waker)) else {
        panic!("alias-owned roots must return their aggregate without a handoff");
    };
    assert_eq!(outcome.archives.as_ptr(), allocation);
    drop(deferred);
    assert_eq!(observer.outputs.lock().unwrap().paths.len(), 2);
    assert!(observer.batch.claimed.lock().unwrap().finished.is_empty());
    // A directly admitted head can itself be a physical input of another root.
    observer.batch.groups.lock().unwrap().owners.insert(key(head).into(), head.to_str().unwrap().into());
    observer.roots_planned([("third", &[head.to_string_lossy().into_owned()][..])].into_iter());
    {
        let mut groups = observer.batch.groups.lock().unwrap();
        assert!(!groups.can_finish_root(&key(head)));
        groups.take(&key(head));
        assert!(!groups.can_finish_root(&key(other)));
    }

    // A single head can finish independently when only the tail was
    // admitted and the unrelated root remains active.
    let mut unique = SourceGroups::default();
    unique.insert(Arc::clone(&group));
    unique.owners.insert(key(alias).into(), alias.to_string_lossy().as_ref().into());
    *observer.batch.groups.lock().unwrap() = unique;
    let mut early = Box::pin(observer.root_finished(2, head, outcome, 1));
    assert!(early.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    let root = hub.wait(None).roots.into_iter().next().unwrap();
    assert_eq!(Path::new(&root.groups[&key(alias)].path), head);
    assert_eq!(root.completed.outputs.len(), 1);
    assert!(observer.batch.claimed.lock().unwrap().finished.contains(&key(alias)));
    let outcome = root.completed.result.unwrap();
    root.reply.complete(Ok(Outcome::default()));
    assert!(matches!(early.as_mut().poll(&mut Context::from_waker(&waker)), Poll::Ready(Ok(_))));
    drop(early);
    observer.batch.claimed.lock().unwrap().finished.clear();
    observer.batch.groups.lock().unwrap().insert(group);

    // Directly admitted roots still settle independently of their peers.
    observer.batch.groups.lock().unwrap().owners.extend([
        (key(head).into(), head.to_string_lossy().as_ref().into()),
        (key(other).into(), other.to_string_lossy().as_ref().into()),
    ]);
    observer.roots_planned([
        (head.to_str().unwrap(), &[][..]),
        (other.to_str().unwrap(), &[][..]),
    ].into_iter());
    observer.batch.groups.lock().unwrap().insert(other_group);
    *observer.outputs.lock().unwrap() = ObservedOutputs::from(BTreeMap::from([
        (key(output), head.to_string_lossy().into_owned()),
        (key(other_output), other.to_string_lossy().into_owned()),
    ]));
    let flattened = key(Path::new(r"C:\watch\renamed"));
    {
        let mut outputs = observer.outputs.lock().unwrap();
        outputs.insert(key(&output.join("nested")), head.to_string_lossy().into_owned());
        outputs.replace_tree(&key(output), flattened.clone(), head.to_string_lossy().into_owned());
    }
    let mut future = Box::pin(observer.root_finished(1, head, outcome, 1));
    assert!(future.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
    let signals = hub.wait(None);
    let root = signals.roots.into_iter().next().unwrap();
    assert_eq!(root.completed.result.as_ref().unwrap().archives.as_ptr(), allocation);
    assert_eq!(root.groups.len(), 1);
    assert_eq!(Path::new(&root.groups[&key(head)].path), head);
    assert_eq!(root.completed.outputs.len(), 1);
    assert_eq!(root.completed.outputs[&flattened], head.to_string_lossy());
    assert_eq!(Path::new(&observer.batch.groups.lock().unwrap().roots[&key(other)].path), other);
    assert_eq!(observer.outputs.lock().unwrap().paths.len(), 1);
    assert!(!observer.batch.claimed.lock().unwrap().finished.contains(&key(alias)));
    assert!(observer.batch.claimed.lock().unwrap().finished.contains(&key(head)));
    root.reply.complete(root.completed.result);
    let Poll::Ready(result) = future.as_mut().poll(&mut Context::from_waker(&waker)) else {
        panic!("disabled notifications must not enqueue a report wait");
    };
    assert!(result.unwrap().archives.is_empty());
    drop(future);
    drop(observer);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn cancelling_claimed_volumes_preserves_a_replaced_sibling_generation() {
    let head = crate::test_support::temp_file("cancel_head", b"first volume");
    let sibling = crate::test_support::temp_file("cancel_sibling", b"old volume");
    let late = sibling.with_extension("late");
    let unreadable = format!("{}\0", head.display());
    let members = vec![
        head.to_string_lossy().into_owned(),
        sibling.to_string_lossy().into_owned(),
        late.to_string_lossy().into_owned(),
        unreadable.clone(),
    ];
    let mut claimed = ClaimedSources::default();
    claimed.capture(&members[0], &members, Vec::new()).unwrap();
    fs::write(&sibling, b"a newer independently queued volume").unwrap();
    fs::write(&late, b"a volume arriving after the original claim").unwrap();
    // Repeated claims and cancellation must retain the generation the
    // request started with, rather than consuming the replacement.
    claimed.capture(&members[0], &members, Vec::new()).unwrap();
    let current = watch_candidate_for_path(&sibling, None).unwrap().unwrap();
    assert!(claimed.candidates[&key(&sibling)].as_ref().unwrap().baseline.content_changed(&current));
    assert!(claimed.candidates[&key(&late)].is_none());
    assert!(claimed.candidates[&key(&unreadable)].is_none());
    claimed.cancelled = true;
    assert!(crate::io::cancellation::is_cancellation(&claimed.capture(&members[0], &members, Vec::new()).unwrap_err()));
    fs::remove_file(head).unwrap();
    fs::remove_file(sibling).unwrap();
    fs::remove_file(late).unwrap();
}

#[test]
fn configuration_candidates_remain_subscribed_after_deletion() {
    let marker = crate::test_support::temp_file("config_recreation", b"");
    let directory = marker.with_extension("dir");
    fs::create_dir(&directory).unwrap();
    let config = directory.join("sunpack_advanced_config.json");
    fs::write(&config, b"{}").unwrap();
    let sources = config::ConfigSources::default();
    assert!(config::watch_paths(&directory, &sources).contains(&config));
    fs::remove_file(&config).unwrap();
    let paths = config::watch_paths(&directory, &sources);
    assert!(paths.contains(&config));
    // Arm before recreating: verifies actual notification delivery, with
    // a bounded receive only as a test failure guard, never idle polling.
    let (send, receive) = mpsc::channel();
    let observer = FileObserver::start(&directory, false, 0x01 | 0x02 | 0x08 | 0x10, 4096, move |names| {
        let _ = send.send(names);
    }).unwrap();
    fs::write(&config, b"{}").unwrap();
    let names = receive.recv_timeout(std::time::Duration::from_secs(5)).unwrap().unwrap();
    assert!(names.iter().any(|change| change.name.eq_ignore_ascii_case("sunpack_advanced_config.json")));
    drop(observer);
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn restored_checkpoint_routes_nested_outputs_to_the_durable_owner() {
    let source = crate::test_support::temp_file("watch_checkpoint_owner", b"outer archive");
    let directory = source.with_extension("state");
    let container = directory.join("output");
    let output = container.join("logical-input");
    fs::create_dir_all(&output).unwrap();
    let owner = source.to_str().unwrap();
    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        journal.commit(true, |_| {
            Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                [(owner.to_owned(), FileBaseline { size: 13, mtime: 1.0, ..Default::default() },
                    String::new(), None)],
                false, "", false,
            ))
        }).unwrap();
        journal.commit(true, |state| {
            Ok(state.output_operation(owner, owner.to_owned(),
                container.to_str().unwrap().to_owned(), OutputAction::Start { exclusive: false, unpublished: &mut None })?.unwrap())
        }).unwrap();
        journal.commit(true, |state| {
            let mut operations = state.output_operation(owner, owner.to_owned(),
                container.to_str().unwrap().to_owned(), OutputAction::Finish(true))?.unwrap();
            let candidate = watch_candidate_for_path(&source, None)?.unwrap();
            let mut blocker = observed_entry(&candidate, EntryStatus::FailedPassword);
            blocker.input_checkpoints = crate::pipeline::StoredCheckpoints::Recovery(serde_json::from_value(json!([{
                "carrier":source,
                "input":crate::io::archive_state::ArchiveInput::file(
                    source.to_string_lossy().into_owned(), "zip".into(), "logical-input".into(),
                ),
                "sources":[{"path":source,"generation":capture_file_generation(&source)?}],
                "output":output,
                "container":container,
                "files":1,"bytes":9,"encrypted":false,"discovery_source":"embedded",
            }])).unwrap());
            operations.put_entry(Arc::new(blocker));
            Ok(operations)
        }).unwrap();
        journal.flush().unwrap();
    }
    {
        let journal = Arc::new(journal::Journal::open(&directory, 7).unwrap());
        let mut outputs = BTreeMap::new();
        let candidate = watch_candidate_for_path(&source, None).unwrap().unwrap();
        let mut request = Request::new(Vec::new(), Mode::Extract);
        restore_checkpoints(journal.state(), &key(owner), &candidate, &mut outputs, &mut request);
        assert_eq!(request.checkpoints.len(), 1);
        let observer = WatchObserver {
            dedup: None,
            catalog: Arc::new(NativeWatchCatalog::new(journal.state(), None)),
            journal: Arc::clone(&journal),
            outputs: Mutex::new(outputs.into()),
            hub: Arc::new(Hub::new()),
            batch: Arc::new(WatchBatch {
                groups: Mutex::new(SourceGroups {
                    owners: HashMap::from([(key(&source).into(), owner.into())]),
                    ..SourceGroups::default()
                }),
                ..watch_batch("restored", &directory)
            }),
        };
        assert_eq!(observer.owner_for_path(&output.join("nested.zip")).as_deref(), Some(owner));
        // A carrier's enclosing output need not be a logical receipt's
        // output. Restoring it must not attempt an exclusive re-create.
        let nested = container.join("nested.zip");
        let nested_output = container.join("nested");
        fs::write(&nested, b"nested archive").unwrap();
        let archive = ArchiveResult {
            path: nested.clone(), format: "zip".into(), output: None, failure: None,
            files: 0, bytes: 0, encrypted: None, depth: 2, offset: 0,
            end_offset: None, volume_completeness: None, volume_attempts: None,
            source_paths: vec![nested.clone()], password: None,
            discovery_source: crate::pipeline::DiscoverySource::Embedded,             partial: false, retained: false, recovered_complete_files: 0,
              scan_layout: Default::default(),
        };
        crate::pipeline::block_on(observer.register_output(&archive, &nested_output, true)).unwrap();
        assert!(nested_output.is_dir());
        assert_eq!(observer.owner_for_path(&nested_output).as_deref(), Some(owner));
        assert!(journal.state().pending(owner).unwrap().outputs().paths[key(&nested_output).as_str()]
            .tasks.contains(nested.to_str().unwrap()));

        // main retains zero-verified-file payload on disk but retires its
        // Watch registration with keep=false. It is not a committed tree
        // for legacy crash recovery to recursively discover.
        let failed_output = directory.join("failed-output");
        let mut failed = completion_archive(owner, 1, Some(FailureKind::Damaged));
        crate::pipeline::block_on(observer.register_output(&failed, &failed_output, true)).unwrap();
        fs::write(failed_output.join("unverified.zip"), b"damaged bytes").unwrap();
        failed.output = Some(failed_output.clone());
        crate::pipeline::block_on(observer.after_outputs(std::iter::once((&failed, None)), None)).unwrap();
        assert!(failed_output.join("unverified.zip").is_file());
        let pending = journal.state().pending(owner).unwrap();
        assert!(!pending.outputs().paths.contains_key(key(&failed_output).as_str()));
    }
    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        let failed_output = directory.join("failed-output");
        let pending = journal.state().pending(owner).unwrap();
        assert!(!pending.outputs().paths.contains_key(key(&failed_output).as_str()));
        assert!(failed_output.join("unverified.zip").is_file());
    }
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(source).unwrap();
}

#[test]
fn flatten_recovery_rebases_durable_output_identities() {
    let owner_file = crate::test_support::temp_file("flatten_watch_owner", b"outer archive");
    let directory = owner_file.with_extension("state");
    let real = directory.join("real");
    let alias = directory.join("junction");
    fs::create_dir_all(&real).unwrap();
    let junction = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"]).arg(&alias).arg(&real).output().unwrap();
    assert!(junction.status.success(), "{}", String::from_utf8_lossy(&junction.stderr));
    let root = alias.join("output");
    let work = alias.join("work");
    let leaf = root.join("wrapper").join("inner");
    let owner = owner_file.to_str().unwrap();
    let root_text = root.to_str().unwrap();
    fs::create_dir_all(&leaf).unwrap();
    fs::write(leaf.join("nested.zip"), b"inner archive").unwrap();
    fs::create_dir(leaf.join("nested")).unwrap();
    fs::write(leaf.join("nested/payload"), b"extracted").unwrap();

    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        journal
            .commit(true, |_| {
                Ok(crate::watch_store::NativeWatchOperations::pending_fixture(
                    [(
                        owner.to_owned(), FileBaseline { size: 13, mtime: 1.0, ..Default::default() },
                        String::new(),
                        None,
                    )],
                    false,
                    "",
                    false,
                ))
            })
            .unwrap();
        journal
            .commit(true, |state| {
                Ok(state
                    .output_operation(
                        owner,
                        owner.to_owned(),
                        root_text.to_owned(),
                        OutputAction::Start { exclusive: false, unpublished: &mut None })?
                    .unwrap())
            })
            .unwrap();
        FlattenPlan::new(Flatten::new(&root, &leaf, &root, Some(&work))).unwrap().prepare(&journal, owner, None, None).unwrap();
        assert_eq!(journal.state().active_output_keys().len(), 4);
        fs::rename(&leaf, &work).unwrap();
        journal.flush().unwrap();
    }

    {
        let journal = journal::Journal::open(&directory, 7).unwrap();
        recover_flattens(&journal, journal.state().runtime_keys("flatten|"), |_| true, |_, _| {}).unwrap();
        assert_eq!(fs::read(root.join("nested/payload")).unwrap(), b"extracted");
        assert!(!work.exists());
        assert!(journal.state().runtime_keys("flatten|").is_empty());
        assert_eq!(journal.state().active_output_keys().len(), 2);
        let catalog = NativeWatchCatalog::new(journal.state(), None);
        for output in [&root, &real.join("output")] {
            assert!(catalog.is_owned(output.join("nested.zip").to_str().unwrap()));
        }
        for output in [&work, &real.join("work")] {
            assert!(!journal.state().owns_path(output.to_str().unwrap()));
        }
        let pending = journal.state().pending(owner).unwrap();
        assert_eq!(
            pending
                .outputs()
                .committed()
                .map(|(key, row)| row.path(key))
                .collect::<Vec<_>>(),
            [root_text]
        );
        assert!(recovery_output_matches(root_text, pending.outputs().paths[key(root_text).as_str()].identity).unwrap());
    }
    fs::remove_dir(alias).unwrap();
    fs::remove_dir_all(directory).unwrap();
    fs::remove_file(owner_file).unwrap();
}

#[test]
fn flatten_live_publication_rejects_a_replacement_on_a_stable_volume() {
    let marker = crate::test_support::temp_file("flatten_replaced_destination", b"");
    let base = marker.with_extension("outputs");
    let root = base.join("output");
    let leaf = root.join("inner");
    let destination = base.join("inner");
    let root_text = root.to_str().unwrap();
    fs::create_dir_all(&leaf).unwrap();
    let journal = journal::Journal::open(&base.join("state"), 7).unwrap();
    FlattenPlan::new(Flatten::new(&root, &leaf, &destination, None)).unwrap().prepare(&journal, "", None, None).unwrap();
    let flatten_key = format!("flatten|{}", key(&root));

    fs::rename(&leaf, &destination).unwrap();
    fs::remove_dir(&root).unwrap();
    fs::rename(&destination, base.join("delivered")).unwrap();
    fs::create_dir(&destination).unwrap();
    assert!(finish_flatten(&journal, root_text).is_err());
    assert!(journal.state().runtime_record(&flatten_key).is_some());
    drop(journal);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn flatten_keeps_physical_work_when_its_literal_junction_disappears() {
    let marker = crate::test_support::temp_file("flatten_detached_work", b"");
    let base = marker.with_extension("outputs");
    let real = base.join("real");
    let alias = base.join("junction");
    let root = alias.join("output");
    let leaf = root.join("leaf");
    let destination = real.join("leaf");
    let physical_work = real.join("output");
    fs::create_dir_all(physical_work.join("leaf")).unwrap();
    let junction = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"]).arg(&alias).arg(&real).output().unwrap();
    assert!(junction.status.success(), "{}", String::from_utf8_lossy(&junction.stderr));
    let journal = journal::Journal::open(&base.join("state"), 7).unwrap();
    FlattenPlan::new(Flatten::new(&root, &leaf, &destination, None)).unwrap().prepare(&journal, "", None, None).unwrap();
    fs::rename(&leaf, &destination).unwrap();
    fs::remove_dir(alias).unwrap();
    finish_flatten(&journal, root.to_str().unwrap()).unwrap();
    assert_eq!(journal.state().runtime_keys("flatten|").len(), 1);
    assert!(journal.state().owns_path(physical_work.to_str().unwrap()));
    fs::remove_dir(&physical_work).unwrap();
    finish_flatten(&journal, root.to_str().unwrap()).unwrap();
    assert!(journal.state().runtime_keys("flatten|").is_empty());
    assert_eq!(journal.state().active_output_keys().len(), 1);
    drop(journal);
    fs::remove_dir_all(base).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn dedup_completion_and_rebuild_wake_an_idle_watch_without_other_events() {
    // Completion is often the only event after a scope rebuild. Omitting it
    // from Hub's predicate strands both the rebuild and queued real arrivals.
    for completion in [true, false] {
        let hub = Arc::new(Hub::new());
        let waiter = Arc::clone(&hub);
        let (send, receive) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            let signals = waiter.wait(None);
            send.send((signals.dedup_completed.len(), signals.dedup_rebuild)).unwrap();
        });
        hub.update(|signals| {
            if completion { signals.dedup_completed.push((1, Ok(()))); }
            else { signals.dedup_rebuild = true; }
        });
        let received = receive.recv_timeout(std::time::Duration::from_secs(2));
        // Failure cleanup must not leave a stuck test thread behind.
        if received.is_err() {
            hub.stopped.store(true, Ordering::Release);
            hub.wake.notify_all();
        }
        thread.join().unwrap();
        assert_eq!(received.unwrap(), if completion { (1, false) } else { (0, true) });
    }
}
