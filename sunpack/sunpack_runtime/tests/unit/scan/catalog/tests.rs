use crate::filesystem::FileId;
use super::*;

#[test]
fn only_ready_peer_set_or_content_changes_advance_the_layout_revision() {
    let mut table = ScopeCatalog::default();
    let file = |name: &str| DirectoryEntryRecord { path: name.to_owned(), ..Default::default() };
    let head = r"C:\in\beta.part1.bin";
    let middle = r"C:\in\beta.part02.bin";
    table.insert_row(head.into(), file(head), CatalogInput::Scan);
    assert!(!table.admit_member(head, false, None));
    let started = current_revision();
    table.insert_row(middle.into(), file(middle), CatalogInput::Scan);
    assert!(table.buckets["beta"].ready_revision <= started);
    assert!(table.admit_member(middle, true, None));
    let ready = table.buckets["beta"].ready_revision;
    assert!(ready > started);

    // Refreshing inventory or replaying admission is not a new generation.
    let mut metadata = file(middle);
    metadata.mtime_ns = Some(100);
    table.insert_row(middle.into(), metadata, CatalogInput::Scan);
    assert!(!table.admit_member(middle, true, None));
    assert!(!table.admit_member(head, true, None));
    assert_eq!(table.buckets["beta"].ready_revision, ready);

    // A Watch content change does not wake peers until the member is ready.
    table.invalidate_member(middle, false);
    assert_eq!(table.buckets["beta"].ready_revision, ready);
    table.insert_row(middle.into(), file(middle), CatalogInput::Scan);
    assert!(table.admit_member(middle, true, None));
    let updated = table.buckets["beta"].ready_revision;
    assert!(updated > ready);
    assert!(!table.admit_member(middle, true, None));
    let baseline = FileBaseline { size: 42, mtime: 10.0, file_id: FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 7 };
    table.set_generated(middle, baseline);
    table.rows.get_mut(middle).unwrap().remember_observation(middle, baseline, true);
    table.insert_row(middle.into(), DirectoryEntryRecord { is_dir: true, ..file(middle) }, CatalogInput::Scan);
    assert!(table.buckets["beta"].ready_revision > updated);
    assert!(table.rows[middle].observation.is_none());
    assert!(!table.generated.contains_key(middle));
    table.remove(head);
    assert!(table.buckets.is_empty());
}

#[test]
fn unchanged_close_still_ends_saved_phase_without_relearning_cadence() {
    let baseline = FileBaseline { size: 42, mtime: 10.0, file_id: FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 7 };
    let mut observation = NativeWatchObservation { baseline, quiet: QuietSummary::default() };
    observation.quiet.seconds = 2.0;
    observation.quiet.cadence = 1.0;
    observation.quiet.tentative = 4.0;
    observation.quiet.last = Some(10.0);
    let mut row = CatalogRow {
        parent: Arc::from("C:\\watch"), spelling: None,
        size: 42, mtime_ns: 0, flags: HAS_SIZE | HAS_MTIME,
        cheap_anchor: None, observation: Some(Box::new(observation)),
    };
    // Main skips activity learning for unchanged forced retries, but its
    // ordinary observation publication still honors an explicit CLOSE.
    assert!(!row.remember_observation(r"c:\watch\input.zip", baseline, true));
    let saved = row.observation.as_ref().unwrap();
    assert_eq!((saved.quiet.seconds, saved.quiet.cadence), (2.0, 1.0));
    assert_eq!(saved.quiet.last, None);
    assert_eq!(saved.quiet.tentative, 0.0);
}
