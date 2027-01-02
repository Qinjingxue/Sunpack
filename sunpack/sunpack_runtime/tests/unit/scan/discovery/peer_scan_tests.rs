use super::*;
use crate::analysis_native::volume_anchor::VolumeAnchor;
use crate::scan::directory::DirectoryEntryRecord;

#[test]
fn one_physical_row_preserves_both_embedded_heads_through_group_selection() {
    use crate::analysis_native::volume_anchor::{FIRST, TERMINAL, RAR_VERSION_5, RAR_PART_NUMBERING};
    let paths = ["same.photo", "same.tail"];
    let (_, raw) = NativeDirectorySnapshot::from_views(vec![0, 1], paths.map(|path| DirectoryEntryRecord {
        path: path.into(), size: Some(100), relation_member_eligible: true, ..Default::default()
    }), Default::default(), Vec::new());
    let anchors = [(0, 40), (0, 10), (1, 20)].map(|(disk, offset)| Arc::new(VolumeAnchor {
        path: paths[disk].into(), size: 100, format: "rar", strong: true, multivolume: true,
        structure_offset: Some(offset), payload_end: Some(offset + 15),
        internal_volume_number: Some(disk as u32 + 1), relation_has_next: Some(disk == 0),
        flags: RAR_VERSION_5 | RAR_PART_NUMBERING | if disk == 0 { FIRST } else { TERMINAL },
        ..Default::default()
    }));
    let groups = resolve_embedded_volumes(&[raw], anchors.into(), &HashSet::new(), RelationCache::default());
    let mut heads: Vec<_> = groups.iter().map(|group| {
        assert!(group.relation_confirmed() && group.part_paths().any(|path| path == paths[1]));
        group.entry_anchor().unwrap().structure_offset.unwrap()
    }).collect();
    heads.sort_unstable();
    assert_eq!(heads, [10, 40]);
}

#[test]
fn encrypted_peers_follow_only_the_original_heads_views() {
    let paths = ["same.head", "same.peer", "same.other", "same.overridden"];
    let anchors = paths.map(|path| Arc::new(VolumeAnchor {
        path: path.into(), needs_password: true, multivolume: true, ..Default::default()
    }));
    let (_, raw) = NativeDirectorySnapshot::from_views(vec![], anchors.iter().map(|anchor| DirectoryEntryRecord {
        path: anchor.path.clone(), relation_member_eligible: true,
        relation_anchor: Some(CheapAnchor::Full(Arc::clone(anchor))), ..Default::default()
    }), Default::default(), Vec::new());
    let table = NativeCandidateTable {
        relation_sources: vec![raw.view(vec![0, 1, 3]), raw.view(vec![1, 2])], ..Default::default()
    };
    let mut batch = NativeEmbeddedBatch::default();
    batch.pending_volumes.push(PendingEmbeddedVolume { index: 0, anchor: anchors[0].clone(), scan: None });
    batch.relation_cache.anchors.insert(path_key(paths[3]), Arc::new(VolumeAnchor::default()));
    let mut requested = Vec::new();
    batch.volume_paths(&table, |path| { requested.push(path.to_owned()); Arc::default() });
    assert_eq!(requested, paths[..2]);
    assert!(Arc::ptr_eq(&batch.relation_cache.anchors[paths[1]], &anchors[1]));
}

#[test]
fn targeted_zip_carrier_reuses_the_scan_and_preserves_the_peer_archive() {
    use crate::analysis_native::volume_anchor::probe_volume_anchor_path_cheap;
    use std::io::Write;

    // A truncated stored ZIP starts at byte zero, followed by an independent
    // gzip archive. A negative ZIP tail proves no terminal, not an empty carrier.
    let mut bytes = vec![0; 31];
    bytes[..4].copy_from_slice(b"PK\x03\x04");
    bytes[4] = 20;
    bytes[18..22].copy_from_slice(&(2u32 * 1024 * 1024).to_le_bytes());
    bytes[22..26].copy_from_slice(&(2u32 * 1024 * 1024).to_le_bytes());
    bytes[26] = 1;
    bytes[30] = b'x';
    bytes.resize(768 * 1024, 0);
    let gzip_start = bytes.len() as u64;
    let mut gzip = flate2::write::GzEncoder::new(bytes, flate2::Compression::fast());
    gzip.write_all(b"independent archive").unwrap();
    let path = crate::test_support::temp_file("truncated_zip_carrier", &gzip.finish().unwrap());
    let path_str = path.to_str().unwrap();
    let anchor = probe_volume_anchor_path_cheap(path_str);
    let entry = DirectoryEntryRecord {
        path: path_str.to_owned(),
        size: Some(anchor.size),
        relation_member_eligible: true,
        relation_anchor: Some(CheapAnchor::Full(Arc::new(anchor))),
        ..Default::default()
    };
    let (filtered, raw) = NativeDirectorySnapshot::from_views(
        vec![0], [entry], Default::default(), Vec::new(),
    );
    let targets = FileTargets::new(vec![(path_str.to_owned(), "archive".into())]);
    let selected = targets.selected_view(&filtered);
    let table = NativeCandidateTable::from_directory_with_shared_zip_scan(
        &raw, &filtered, Some((&targets, &selected)), false, true, false
    );
    let mut combined = NativeCandidateTable::default();
    combined.extend(table);
    let prepared = combined.prepared_zip_scans.get(path_str).expect("merged scope lost its scan");
    assert_eq!(prepared.absent_generation(), ManagedReader::open(&path).unwrap().physical_generation());
    assert!(prepared.absent_generation().is_some());
    let EmbeddedOutcome::Scan(scan) =
        scan_embedded_candidate(path_str, false, Some(PeState::None), Some(prepared), ScanRetention::Archives, None)
    else {
        panic!("the carrier should retain the independent archive");
    };
    assert!(Arc::ptr_eq(&scan, &prepared.reuse(&ManagedReader::open(&path).unwrap()).unwrap()));
    assert!(scan.candidates().iter().any(|candidate| {
        candidate.format == "gzip" && candidate.offset == gzip_start
    }));
    // Reusing a negative observation or its candidates after replacement
    // would hide a real archive. Keep length and last-write time unchanged.
    let replacement = path.with_extension("replacement");
    let original = std::fs::metadata(&path).unwrap();
    std::fs::copy(&path, &replacement).unwrap();
    std::fs::OpenOptions::new().write(true).open(&replacement).unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(original.modified().unwrap())).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::rename(replacement, &path).unwrap();
    assert!(prepared.reuse(&ManagedReader::open(&path).unwrap()).is_none());
    std::fs::remove_file(path).unwrap();
}

static SCANS: std::sync::LazyLock<std::sync::Mutex<HashMap<String, usize>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

pub(super) fn record_scan(path: &str) {
    if let Some(count) = SCANS.lock().unwrap().get_mut(path) { *count += 1; }
}

#[test]
fn targeted_volume_peer_scan_reuses_known_facts_and_ignores_other_stems() {
    let head = crate::test_support::temp_file("volume_peers", b"ordinary bytes");
    let peer = head.with_extension("peer");
    let peers: Vec<_> = std::iter::once(peer.clone())
        .chain((1..257).map(|index| head.with_extension(format!("peer-{index}")))).collect();
    for peer in &peers { std::fs::write(peer, b"ordinary peer bytes").unwrap(); }
    let paths: Vec<_> = [head.clone(), peer.clone(), head.with_extension("cheap"),
        head.with_extension("cached"), head.with_extension("excluded")]
        .into_iter().map(|path| path.to_string_lossy().into_owned()).collect();
    let anchor = VolumeAnchor { path: paths[0].clone(), multivolume: true, ..Default::default() };
    let mut records: Vec<_> = paths.iter().map(|path| DirectoryEntryRecord {
        path: path.clone(), relation_member_eligible: true, ..Default::default()
    }).collect();
    records[2].relation_anchor = Some(CheapAnchor::Full(Arc::new(VolumeAnchor {
        path: paths[2].clone(), multivolume: true, ..Default::default()
    })));
    records.extend(peers.iter().skip(1).map(|path| DirectoryEntryRecord {
        path: path.to_string_lossy().into_owned(), relation_member_eligible: true, ..Default::default()
    }));
    records.extend((0..10_000).map(|index| DirectoryEntryRecord {
        path: format!("unrelated-{index}.bin"), relation_member_eligible: true, ..Default::default()
    }));
    let (snapshot, raw) = NativeDirectorySnapshot::from_views(
        (0..records.len() - 1).collect(), records, Default::default(), Vec::new(),
    );
    let source = raw.table;
    let other_path = head.parent().unwrap().join("other-scope").join(head.file_name().unwrap()).to_string_lossy().into_owned();
    let (_, other) = NativeDirectorySnapshot::from_views(
        vec![0], [DirectoryEntryRecord {
            path: other_path.clone(), relation_member_eligible: true, ..Default::default()
        }], Default::default(), Vec::new(),
    );
    let mut table = NativeCandidateTable {
        rows: vec![Candidate::File(Arc::clone(&source), 0)],
        relation_sources: vec![snapshot, other], ..Default::default()
    };
    let mut batch = NativeEmbeddedBatch { primary_len: table.rows.len(), ..Default::default() };
    let anchor = Arc::new(anchor);
    batch.pending_volumes.push(PendingEmbeddedVolume { index: 0, anchor: anchor.clone(), scan: None });
    batch.relation_cache.anchors.insert(path_key(&paths[3]), anchor.clone());
    batch.excluded.insert(path_key(&paths[4]));
    {
        let mut scans = SCANS.lock().unwrap();
        scans.extend(source.paths.iter().cloned().map(|path| (path, 0)));
        scans.insert(other_path.clone(), 0);
    }
    batch.enqueue_volume_peers(&mut table, 0);
    assert_eq!(batch.len(), 257);
    // Only the unselected same-stem source remains indexed; 10,000 other
    // stems never allocate persistent buckets, and this scope cannot scan it.
    assert_eq!(batch.peer_rows.as_ref().unwrap().len(), 1);
    assert_eq!(table.rows[1].path(), paths[1]);
    // All admitted peers can be scanned without a page boundary or duplicate job.
    batch.scan_frontier(&mut table, |_| None, |_, _| Ok(())).unwrap();
    assert_eq!(table.rows.len(), 258);
    assert_eq!(batch.len(), 0);
    assert!(batch.peer_rows.is_none());
    assert_eq!(batch.seen_paths.capacity(), 0);
    assert_eq!(batch.ids.capacity(), 0);
    // Draining file jobs must not discard the pending relation evidence.
    assert_eq!(batch.pending_volumes.len(), 1);
    assert!(table.rows.iter().all(|row| matches!(row, Candidate::File(facts, _) if Arc::ptr_eq(facts, &source))));
    {
        let scans = SCANS.lock().unwrap();
        for peer in &peers { assert_eq!(scans.get(peer.to_string_lossy().as_ref()), Some(&1)); }
        assert_eq!(scans.get(&other_path), Some(&0));
        for path in [&paths[0], &paths[2], &paths[3], &paths[4]] {
            assert_eq!(scans.get(path), Some(&0));
        }
        assert!((0..10_000).all(|index| scans.get(&format!("unrelated-{index}.bin")) == Some(&0)));
    }
    // A directory pass has already scanned all these physical rows.
    table.rows = (0..source.paths.len()).map(|row| Candidate::File(Arc::clone(&source), row)).collect();
    batch.primary_len = table.rows.len();
    batch.enqueue_volume_peers(&mut table, 0);
    assert_eq!(batch.len(), 0);
    {
        let mut scans = SCANS.lock().unwrap();
        assert_eq!(scans.get(&paths[1]), Some(&1));
        for path in &source.paths { scans.remove(path); }
        scans.remove(&other_path);
    }
    std::fs::remove_file(head).unwrap();
    for peer in peers { std::fs::remove_file(peer).unwrap(); }
}

#[test]
fn padded_seven_zip_head_requires_external_header_evidence() {
    use crate::analysis_native::volume_anchor::probe_volume_anchor_path_cheap;
    // Padding fills the declared range. Changing only the last byte of the
    // other file must distinguish a real continuation from unrelated data.
    let next = [1u8, 0];
    let mut fields = 4u64.to_le_bytes().to_vec();
    fields.extend_from_slice(&2u64.to_le_bytes());
    fields.extend_from_slice(&crc32fast::hash(&next).to_le_bytes());
    let mut bytes = b"prefix7z\xbc\xaf\x27\x1c\0\x04".to_vec();
    bytes.extend_from_slice(&crc32fast::hash(&fields).to_le_bytes());
    bytes.extend_from_slice(&fields);
    bytes.extend_from_slice(b"data");
    let end = bytes.len() as u64;
    bytes.resize(128, 0);
    let head = crate::test_support::temp_file("padded_7z", &bytes);
    let tail = head.with_extension("tail");
    for valid in [false, true] {
        std::fs::write(&tail, [1, u8::from(!valid)]).unwrap();
        let records = [&head, &tail].map(|path| {
            let path = path.to_str().unwrap();
            let anchor = probe_volume_anchor_path_cheap(path);
            DirectoryEntryRecord {
                path: path.into(), size: Some(anchor.size), relation_member_eligible: true,
                relation_anchor: Some(CheapAnchor::Full(Arc::new(anchor))), ..Default::default()
            }
        });
        let (_, raw) = NativeDirectorySnapshot::from_views(vec![0, 1], records, Default::default(), Vec::new());
        let mut table = NativeCandidateTable {
            rows: (0..2).map(|i| Candidate::File(raw.table.clone(), i)).collect(),
            relation_sources: vec![raw], ..Default::default()
        };
        let mut batch = NativeEmbeddedBatch { ids: vec![0, 1], primary_len: 2, ..Default::default() };
        batch.scan_frontier(&mut table, |_| None, |_, _| Ok(())).unwrap();
        let outcomes = batch.resolve_volumes(&mut table, |_| Arc::default()).unwrap();
        let mut groups = outcomes.iter().filter_map(|o| match &table.rows[o.index()] {
            Candidate::Relation(group) => Some(group.entry_anchor().unwrap().payload_end),
            _ => None,
        });
        assert_eq!(groups.next(), valid.then_some(Some(end)));
        assert!(groups.next().is_none());
    }
    std::fs::remove_file(tail).unwrap();
    std::fs::remove_file(head).unwrap();
}
