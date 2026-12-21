use super::*;

#[test]
fn checkpoint_reopens_the_live_catalog_but_leaves_the_closed_catalog_recoverable() {
    let marker = crate::test_support::temp_file("catalog_checkpoint", b"");
    let folder = marker.with_extension("catalog");
    let mut catalogs = HashMap::new();
    let scope = r"C:\watched";
    let mut store = CatalogStore::open(&folder, &mut catalogs).unwrap();
    for (next_usn, reopen) in [(10, true), (20, false)] {
        let stamp = Stamp { identity: "root".into(), depth: None, excluded: None, cursor: ("volume".into(), 1, next_usn) };
        store.append(DeltaView { scope, removed: &[], rows: Vec::new(), stamp: Some(stamp) }).unwrap();
        store.checkpoint(&catalogs, reopen).unwrap();
        assert_eq!(store.handle.is_some(), reopen);
    }
    drop(store);

    let recovered = CatalogStore::open(&folder, &mut catalogs).unwrap();
    assert_eq!(recovered.stamps[scope].cursor.2, 20);
    drop(recovered);
    fs::remove_dir_all(folder).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn replay_replaces_observations_and_generated_baselines_in_full() {
    use crate::filesystem::FileId;

    let baseline = FileBaseline { size: 42, mtime: 10.0, file_id: FileId::from_bytes(&1u64.to_le_bytes()), change_usn: 7 };
    let earlier = FileBaseline { file_id: FileId::from_bytes(&((7u128 << 64) | 1).to_le_bytes()), change_usn: 6, ..baseline };
    let path = r"C:\Catalog\Output\Archive.Bin";
    let key = path_key(path);
    let mut catalog = ScopeCatalog::default();
    for (observed, generated) in [
        (None, Some(earlier)), (Some(baseline), Some(earlier)),
        (Some(baseline), Some(baseline)), (Some(baseline), None), (None, None),
    ] {
        let shared = observed.is_some() && observed == generated;
        let row = StoredRow {
            path: path.into(), is_dir: false, size: Some(42), mtime_ns: Some(10_000_000_000),
            observed, generated: if shared { None } else { generated }, shared,
        };
        let payload = rmp_serde::to_vec(&row).unwrap();
        wal::decode::<StoredRow>(&payload).unwrap().insert(&mut catalog);
        assert_eq!(catalog.rows[key.as_str()].observation.as_ref().map(|o| o.baseline), observed);
        assert_eq!(catalog.generated.get(key.as_str()).copied(), generated);
        assert_eq!(rmp_serde::to_vec(&catalog.row_view(&key).unwrap()).unwrap(), payload);
    }
}
