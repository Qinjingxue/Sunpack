use super::*;

#[test]
fn short_gap_gets_more_weight_once_history_has_enough_samples() {
    let mut samples = Samples::default();
    for sample in [(0.56, 0.56), (0.56, 1.12), (0.14, 1.26)] {
        samples.push(sample);
    }
    assert_eq!(quantile(&samples, 1.26), 0.56);

    samples.push((0.14, 1.40));
    assert_eq!(quantile(&samples, 1.40), 0.14);

    for index in 0..WINDOW + 2 {
        samples.push((0.14, index as f64));
    }
    assert!(samples.iter().map(|&(_, at)| at as usize).eq(2..WINDOW + 2));
}

#[test]
fn shared_samples_survive_coalescing_and_retire_with_the_last_owner() {
    use std::sync::Arc;
    let registry = Arc::new(Activities::default());
    let mut owner = None;
    let signal = registry.bind("path", || {
        assert!(registry.0.try_lock().is_ok());
        owner = Some(registry.bind("path", Activity::default));
        Activity::default()
    });
    let owner = owner.unwrap();
    assert!(Arc::ptr_eq(&owner.0, &signal.0));
    let now = Instant::now();
    let mut candidate = WatchCandidateRow {
        path: "path".into(), baseline: FileBaseline { size: 100, mtime: 0.0,
            file_id: crate::filesystem::FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 1 },
        change_reasons: Some(sunpack_usn_core::ChangeReasons { all: 1, without_close: 1 }),
    };
    for index in 0..20 {
        candidate.baseline.size += 1;
        candidate.baseline.mtime = index as f64 * 0.2;
        candidate.baseline.change_usn += 1;
        signal.0.state.lock().unwrap().record(&candidate,
            after(now, candidate.baseline.mtime), candidate.baseline.mtime, false, None);
    }
    let before = owner.summary();
    assert!((before.seconds - 0.26572734408646687).abs() < 1e-9);
    assert_eq!(owner.sample_count(), WINDOW);
    let deadline = owner.deadline().unwrap();
    assert_eq!(owner.content_deadline(&candidate, after(now, 100.0), 100.0,
        false, false, None), (deadline, before.seconds));
    assert_eq!(owner.summary(), before); // scheduler drain does not relearn
    // An older scheduler probe cannot overwrite a newer callback sample.
    candidate.baseline.size -= 1;
    candidate.baseline.change_usn -= 1;
    owner.content_deadline(&candidate, now, 0.0, false, false, None);
    assert_eq!(owner.summary(), before);
    candidate.change_reasons.as_mut().unwrap().all = CLOSE;
    owner.metadata(&candidate, now);
    owner.boundary_observation(&candidate, now, 0.0, 0.5);
    assert_eq!(owner.summary(), before); // delayed CLOSE/probe cannot reset newer samples
    // Metadata-only CLOSE may shorten an existing content deadline, but
    // cannot erase a later write observed while the readiness probe ran.
    owner.metadata(&candidate, after(now, 101.0));
    owner.accelerate(after(now, 101.0), after(now, 101.0));
    assert_eq!(owner.deadline(), Some(after(now, 101.0)));
    candidate.baseline.size += 2;
    candidate.baseline.change_usn += 2;
    candidate.change_reasons.as_mut().unwrap().all = 1;
    owner.content_deadline(&candidate, after(now, 102.0), 102.0, false, false, None);
    let latest = owner.deadline();
    owner.accelerate(after(now, 101.0), after(now, 101.0));
    assert_eq!(owner.deadline(), latest);
    let cadence = owner.summary();
    assert_eq!(owner.content_deadline(&candidate, after(now, 103.0), 103.0,
        false, true, Some(true)), (after(now, 103.0), cadence.seconds));
    assert_eq!(owner.deadline(), Some(after(now, 103.0)));
    assert_eq!(owner.summary(), cadence);
    drop(signal);
    assert_eq!(registry.0.lock().unwrap().len(), 1);
    drop(owner);
    assert!(registry.0.lock().unwrap().is_empty());
}

#[test]
fn admission_boundary_preserves_zero_quiet_and_caps_learned_windows() {
    let mut quiet = Quiet::default();
    let now = Instant::now();
    // First activity and boundary-only/busy retries do not learn a delay.
    quiet.observe(1.0, false, false, true);
    assert_eq!(quiet.boundary_deadline(now, 0.5), now);
    quiet.observe(2.0, false, false, false);
    assert_eq!(quiet.boundary_deadline(now, 0.5), now);
    quiet.summary.seconds = 2.0;
    assert_eq!(quiet.boundary_deadline(now, 0.5), after(now, 0.5));
    quiet.summary.seconds = 0.2;
    assert_eq!(quiet.boundary_deadline(now, 0.5), after(now, 0.2));
    quiet.observe(3.0, true, true, false);
    assert_eq!(quiet.boundary_deadline(now, 0.5), now);
}

#[test]
fn folded_close_caps_only_new_content_and_never_overrides_newer_writes() {
    let now = Instant::now();
    let mut state = ActivityState::default();
    let mut row = WatchCandidateRow {
        path: "path".into(), baseline: FileBaseline { size: 0, mtime: 0.0,
            file_id: crate::filesystem::FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 0 },
        change_reasons: Some(sunpack_usn_core::ChangeReasons { all: 1, without_close: 1 }),
    };
    let advance = |row: &mut WatchCandidateRow, at: f64, flags: u32| {
        row.baseline.size += 1;
        row.baseline.mtime = at;
        row.baseline.change_usn += 1;
        row.change_reasons.as_mut().unwrap().all = flags;
    };
    for at in [0.0, 2.0, 4.0] {
        advance(&mut row, at, 1);
        state.record(&row, after(now, at), at, false, None);
    }
    let window = state.quiet.summary.seconds;
    assert!(window > CONTENT_CLOSE_QUIET_CAP_SECONDS);
    assert_eq!(state.due, Some(after(now, 4.0 + window)));

    advance(&mut row, 6.0, 1 | CLOSE);
    let before = after(now, 6.0);
    state.record(&row, before, 6.0, false, None);
    let close_due = Some(after(before, CONTENT_CLOSE_QUIET_CAP_SECONDS));
    assert_eq!(state.due, close_due);
    assert_eq!(state.quiet.summary.seconds, window);
    assert!(state.quiet.summary.last.is_none()); // CLOSE still ends cadence learning
    let close_row = row.clone();
    // The scheduler receives the callback's snapshot after capture; it must
    // neither apply the cap a second time nor move the existing deadline.
    state.record(&row, after(now, 6.1), 6.1, false, None);
    assert_eq!(state.due, close_due);

    // Rename without CLOSE is not a completion signal.
    advance(&mut row, 6.2, 1 | 0x2000);
    let resumed = after(now, 6.2);
    state.record(&row, resumed, 6.2, false, None);
    let resumed_due = Some(after(resumed, window));
    assert_eq!(state.due, resumed_due);
    // Out-of-order delivery of the old CLOSE must not shorten this wait.
    state.record(&close_row, before, 6.0, false, None);
    assert_eq!(state.due, resumed_due);

    state.quiet.summary.seconds = 0.1;
    advance(&mut row, 6.3, 1 | CLOSE);
    let short = after(now, 6.3);
    state.record(&row, short, 6.3, false, None);
    assert_eq!(state.due, Some(after(short, 0.1)));

    // A replacement observed with CLOSE must lose the old file's cadence.
    advance(&mut row, 6.4, 1 | CLOSE);
    row.baseline.file_id = crate::filesystem::FileId::from_bytes(&2u64.to_le_bytes());
    let replaced = after(now, 6.4);
    state.record(&row, replaced, 6.4, false, None);
    assert_eq!(state.due, Some(replaced));
    assert_eq!(state.quiet.summary.seconds, 0.0);
}
