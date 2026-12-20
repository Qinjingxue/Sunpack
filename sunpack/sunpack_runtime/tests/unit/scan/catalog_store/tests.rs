use super::*;

#[test]
fn checkpoint_reopens_the_live_catalog_but_leaves_the_closed_catalog_recoverable() {
    let marker = crate::test_support::temp_file("catalog_checkpoint", b"");
    let folder = marker.with_extension("catalog");
    let mut catalogs = HashMap::new();
    let scope = r"C:\watched";
    let mut store = CatalogStore::open(&folder, &mut catalogs).unwrap();
    for (next_usn, reopen) in [(10, true), (20, false)] {
        let stamp = Stamp { cursor: Some(("volume".into(), 1, next_usn)), ..Stamp::default() };
        store.append(DeltaView { scope, removed: &[], rows: Vec::new(), stamp: Some(stamp) }).unwrap();
        store.checkpoint(&catalogs, reopen).unwrap();
        assert_eq!(store.handle.is_some(), reopen);
    }
    drop(store);

    let recovered = CatalogStore::open(&folder, &mut catalogs).unwrap();
    assert_eq!(recovered.stamps[scope].cursor.as_ref().unwrap().2, 20);
    drop(recovered);
    fs::remove_dir_all(folder).unwrap();
    fs::remove_file(marker).unwrap();
}

#[test]
fn replay_replaces_observations_and_generated_baselines_in_full() {
    use crate::filesystem::FileId;

    #[derive(Serialize)]
    struct SavedRow {
        path: &'static str,
        is_dir: bool,
        size: Option<u64>,
        mtime_ns: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        observed: Option<(u64, f64, FileId, i64)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        generated: Option<(u64, f64, FileId, i64)>,
    }

    let rows = [
        SavedRow {
            path: r"C:\Catalog\Output",
            is_dir: true,
            size: None,
            mtime_ns: None,
            observed: None,
            generated: None,
        },
        SavedRow {
            path: r"C:\Catalog\Output\Archive.Bin",
            is_dir: false,
            size: Some(42),
            mtime_ns: Some(10_000_000_000),
            observed: Some((42, 10.0, FileId::from_bytes(&1u64.to_le_bytes()), 7)),
            generated: Some((42, 10.0, FileId::from_bytes(&((7u128 << 64) | 1).to_le_bytes()), 6)),
        },
        SavedRow {
            path: r"C:\Catalog\Output\Archive.Bin",
            is_dir: false,
            size: Some(0),
            mtime_ns: Some(11_000_000_000),
            observed: None,
            generated: None,
        },
    ];
    let mut catalog = ScopeCatalog::default();
    for row in rows {
        let payload = rmp_serde::to_vec_named(&row).unwrap();
        let decoded: StoredRow = wal::decode(&payload).unwrap();
        let key = path_key(row.path);
        decoded.insert(&mut catalog);
        let encoded = rmp_serde::to_vec(&catalog.row_view(&key).unwrap()).unwrap();
        assert_eq!(encoded, payload);
    }
}
