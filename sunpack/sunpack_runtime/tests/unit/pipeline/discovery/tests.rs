use super::*;

const STORED_ZIP: &[u8] = b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00!\x00\x15j,B\x07\x00\x00\x00\x07\x00\x00\x00\x08\x00\x00\x00item.txtpayloadPK\x01\x02\x14\x03\x14\x00\x00\x00\x00\x00\x00\x00!\x00\x15j,B\x07\x00\x00\x00\x07\x00\x00\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80\x01\x00\x00\x00\x00item.txtPK\x05\x06\x00\x00\x00\x00\x01\x00\x01\x006\x00\x00\x00-\x00\x00\x00\x00\x00";

#[test]
fn deep_scan_keeps_independent_archives_after_a_complete_leading_zip() {
    let mut data = STORED_ZIP.to_vec();
    // Minimal complete 7z and RAR5 peers, each with its own CRC-protected headers.
    let seven = data.len() as u64;
    data.extend_from_slice(b"7z\xbc\xaf\x27\x1c\x00\x04");
    data.extend(crc32fast::hash(&[0; 20]).to_le_bytes());
    data.extend([0; 20]);
    let rar = data.len() as u64;
    data.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
    for block in [[3, 1, 0, 0], [3, 5, 0, 0]] {
        data.extend(crc32fast::hash(&block).to_le_bytes());
        data.extend(block);
    }
    let end = data.len() as u64;
    data.extend_from_slice(b"trailer");
    let path = crate::test_support::temp_file("serial_peers", &data);
    let mut request = Request::new(vec![path.clone()], super::super::Mode::Scan);
    request.deep = true;
    let options = scan_options(&request.config, true).unwrap();
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let result = discover(&request, &options, &candidates, false).unwrap();
    std::fs::remove_file(path).unwrap();
    assert!(result.errors.is_empty());
    let mut hits: Vec<_> = result.tasks.iter().flat_map(|task| &task.inputs).map(|item| {
        assert!(item.failure.is_none());
        let extent = &item.input.parts[0].extent;
        (item.input.format_hint.as_str(), extent.start, extent.end)
    }).collect();
    hits.sort_unstable_by_key(|hit| hit.1);
    assert_eq!(hits, [("zip", 0, Some(seven)), ("7z", seven, Some(rar)), ("rar", rar, Some(end))]);
}

#[test]
fn raw_zip_end_record_can_span_volumes() {
    let root = crate::test_support::temp_file("zip_cross_volume_end", &[]);
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let mut bytes = STORED_ZIP.to_vec();
    let end = bytes.len() - 22;
    bytes.truncate(bytes.len() - 2);
    bytes.extend_from_slice(&32u16.to_le_bytes());
    bytes.extend_from_slice(&[b'x'; 32]);
    // Split the signature itself. The final chunk is longer than a fixed EOCD.
    std::fs::write(root.join("set.red"), &bytes[..end + 2]).unwrap();
    std::fs::write(root.join("set.blue"), &bytes[end + 2..]).unwrap();
    let request = Request::new(vec![root.clone()], super::super::Mode::Extract);
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let result = discover(&request, &NativeDirectoryScanOptions::default(), &candidates, false).unwrap();
    assert!(result.errors.is_empty());
    let [task] = result.tasks.as_slice() else { panic!("expected one ZIP"); };
    let [item] = task.inputs.as_slice() else { panic!("expected one input"); };
    assert!(item.failure.is_none());
    assert_eq!(item.input.parts.len(), 2);
    assert_eq!(item.input.analysis.zip_eocd_offset, Some(end as u64));

    // Without name evidence a broken directory must not claim the other
    // file, even as a pending volume.
    bytes[45] = 0;
    std::fs::write(root.join("set.red"), &bytes[..end + 2]).unwrap();
    let broken = discover(&request, &NativeDirectoryScanOptions::default(), &candidates, false).unwrap();
    assert!(!broken.tasks.iter().flat_map(|task| &task.inputs)
        .any(|item| item.input.parts.len() > 1));

    // An empty directory cannot establish a link to the first local header.
    bytes[end + 8..end + 16].fill(0);
    bytes[end + 16..end + 20].copy_from_slice(&(end as u32).to_le_bytes());
    std::fs::write(root.join("set.blue"), &bytes[end + 2..]).unwrap();
    let empty = discover(&request, &NativeDirectoryScanOptions::default(), &candidates, false).unwrap();
    std::fs::remove_dir_all(&root).unwrap();
    assert!(!empty.tasks.iter().flat_map(|task| &task.inputs)
        .any(|item| item.input.parts.len() > 1));
}

#[test]
fn incomplete_peer_does_not_absorb_an_independent_volume_delivery() {
    let root = crate::test_support::temp_file("interleaved_heads", &[]);
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    // Both tails are visible, but only the smaller group has its middle disk.
    for (head, tail, size, header) in [
        ("set.qtw", "set.fzp", 50, &[1u8, 0][..]),
        ("set.jvd", "set.unx", 93, &[1, 5, 0, 0, 0][..]),
    ] {
        let mut first = vec![0; size];
        first[..8].copy_from_slice(b"7z\xbc\xaf\x27\x1c\x00\x04");
        first[12..20].copy_from_slice(&((3 * size - 32 - header.len()) as u64).to_le_bytes());
        first[20..28].copy_from_slice(&(header.len() as u64).to_le_bytes());
        first[28..32].copy_from_slice(&crc32fast::hash(header).to_le_bytes());
        let crc = crc32fast::hash(&first[12..32]);
        first[8..12].copy_from_slice(&crc.to_le_bytes());
        let mut last = vec![0; size];
        last[size - header.len()..].copy_from_slice(header);
        std::fs::write(root.join(head), first).unwrap();
        std::fs::write(root.join(tail), last).unwrap();
    }
    std::fs::write(root.join("set.mkb"), [0; 50]).unwrap();
    let mut request = Request::new(vec![root.clone()], super::super::Mode::Extract);
    request.origin = Origin::Watch;
    let options = scan_options(&request.config, false).unwrap();
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let mut result = discover(&request, &options, &candidates, false).unwrap();
    std::fs::remove_dir_all(&root).unwrap();
    // The second merge also runs when Watch combines prepared and fresh plans.
    merge_shared_inputs(&mut result.tasks, &mut result.blocked_paths);
    assert_eq!(result.tasks.len(), 2);
    let ready = result.tasks.iter().find(|t| t.inputs[0].failure.is_none()).unwrap();
    assert!(ready.ordinary_volumes() && ready.entry().entry_path.ends_with("set.qtw"));
    assert!(result.tasks.iter().any(|t| t.entry().entry_path.ends_with("set.jvd")
        && t.inputs[0].failure.as_ref().is_some_and(|f| f.kind == FailureKind::MissingVolume)));

    // A genuine second input on the incomplete head changes its discovery
    // source to Embedded. A subsequent merge must still ignore lease-only peers.
    let head = root.join("set.jvd").to_string_lossy().into_owned();
    result.tasks.push(Task::single(
        ArchiveInput::file(head.clone(), "zip".into(), "inside".into()),
        vec![head], DiscoverySource::Embedded, None,
    ));
    merge_shared_inputs(&mut result.tasks, &mut result.blocked_paths);
    assert!(result.tasks.iter().any(|t| t.inputs.len() == 2 && t.source == DiscoverySource::Embedded));
    merge_shared_inputs(&mut result.tasks, &mut result.blocked_paths);
    assert_eq!(result.tasks.len(), 2);
}

#[test]
fn raw_zip_disjoint_heads_keep_only_compatible_tails() {
    let root = crate::test_support::temp_file("zip_peer_tails", &[]);
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    for dir in ["one", "two"] { std::fs::create_dir(root.join(dir)).unwrap(); }
    for (head, tail, first) in [("one/set.red", "two/set.gray", b'r'), ("two/set.blue", "one/set.gold", b'b')] {
        let mut bytes = STORED_ZIP.to_vec();
        // Change the first member name in both records, keeping identical geometry.
        bytes[30] = first;
        bytes[45 + 46] = first;
        std::fs::write(root.join(head), &bytes[..40]).unwrap();
        std::fs::write(root.join(tail), &bytes[42..]).unwrap();
    }
    std::fs::write(root.join("set.opaque"), &STORED_ZIP[40..42]).unwrap();
    let mut request = Request::new(vec![root.clone()], super::super::Mode::Scan);
    request.recursive = true;
    let options = scan_options(&request.config, false).unwrap();
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let mut result = discover(&request, &options, &candidates, false).unwrap();
    // Watch combines a prepared plan with fresh discovery. Both may list
    // the same unconfirmed middle disk without sharing a carrier.
    merge_shared_inputs(&mut result.tasks, &mut result.blocked_paths);
    assert_eq!(result.tasks.len(), 2);
    let mut pairs: Vec<_> = result.tasks.iter().flat_map(|task| &task.inputs).map(|logical| {
        let plan = logical.input.volume_attempts.as_ref().unwrap();
        assert_eq!(plan.sources.len(), 3);
        let name = |i: usize| Path::new(&plan.sources[i].path).file_name().unwrap().to_str().unwrap();
        (name(0), name(if name(1) == "set.opaque" { 2 } else { 1 }))
    }).collect();
    pairs.sort_unstable();
    assert_eq!(pairs, [("set.blue", "set.gold"), ("set.red", "set.gray")]);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn zip_local_chain_distinguishes_an_orphan_from_a_cut_member_or_directory() {
    let mut bytes = b"prefix".to_vec();
    bytes.extend_from_slice(&STORED_ZIP[..STORED_ZIP.len() - 12]);
    bytes.extend_from_slice(b"gap");
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(STORED_ZIP);
    let mut cut = b"prefix".to_vec();
    // One full local record followed by a second cut inside its payload.
    cut.extend_from_slice(&STORED_ZIP[..45]);
    cut.extend_from_slice(&STORED_ZIP[..42]);
    // The same orphan at EOF is a pending sibling when its directory
    // reaches the cut, even though all local payloads are already present.
    let mut pending = b"prefix".to_vec();
    pending.extend_from_slice(STORED_ZIP);
    pending.extend_from_slice(b"gap");
    let pending_offset = pending.len() as u64;
    pending.extend_from_slice(&STORED_ZIP[..STORED_ZIP.len() - 1]);
    let root = crate::test_support::temp_file("zip_locals", &[]);
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let mut request = Request::new(vec![root.clone()], super::super::Mode::Scan);
    request.deep = true;
    for view in ["plain", "apate:1"] {
        Arc::make_mut(&mut request.config).filesystem.read_views =
            crate::io::view::ConfiguredViews::parse([Some(view)].into_iter()).unwrap();
        for (name, data) in [("mixed.001", &bytes), ("cut.001", &cut), ("pending.wrapped", &pending)] {
            let mut physical = data.clone();
            if view != "plain" {
                physical[..32].fill(b'X');
                physical.extend(data[..32].iter().rev());
                physical.extend(32u32.to_le_bytes());
            }
            std::fs::write(root.join(name), physical).unwrap();
        }
        let options = scan_options(&request.config, true).unwrap();
        let result = discover(&request, &options, &candidates, false).unwrap();
        assert!(result.errors.is_empty());
        let mut hits: Vec<_> = result.tasks.iter().flat_map(|task| &task.inputs)
            .map(|i| (i.input.parts[0].extent.start, i.failure.as_ref().map(|f| f.kind))).collect();
        hits.sort_by_key(|hit| (hit.0, hit.1.is_some()));
        assert_eq!(hits, [
            (6, None), (6, Some(FailureKind::MissingVolume)), (offset, None),
            (pending_offset, Some(FailureKind::Damaged)),
        ], "{view}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn settled_input_can_be_consumed_while_carrier_discovery_continues() {
    let root = std::env::temp_dir().join(format!("sunpack-settled-{}-{}", std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
    std::fs::create_dir(&root).unwrap();
    let bare = root.join("complete.data");
    let carrier = root.join("carrier.data");
    std::fs::write(&bare, STORED_ZIP).unwrap();
    std::fs::write(&carrier, [b"prefix".as_slice(), STORED_ZIP].concat()).unwrap();
    let request = Request::new(vec![root.clone()], super::super::Mode::Extract);
    let options = NativeDirectoryScanOptions::default();
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let mut delivered = false;
    let rest = discover_ready(&request, &options, &candidates, true, Some(&mut |tasks| {
        let [task] = tasks.as_slice() else { panic!("expected one settled source"); };
        assert_eq!(Path::new(&task.entry().entry_path), bare);
        assert!(task.context.is_some());
        std::fs::remove_file(&bare).unwrap();
        delivered = true;
    })).unwrap();
    assert!(delivered);
    assert!(rest.errors.is_empty());
    let [task] = rest.tasks.as_slice() else { panic!("expected one remaining source"); };
    assert_eq!(Path::new(&task.entry().entry_path), carrier);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn view_anchor_dedup_preserves_distinct_ends() {
    use crate::analysis_native::volume_anchor::VolumeAnchor;
    use crate::io::view::{ReadView, Span, ViewMethod};

    let view = Arc::new(ReadView {
        generation: None,
        method: ViewMethod::Apate,
        depth: 1,
        physical_size: 128,
        spans: vec![
            Span { start: 116, end: 124, reverse: true },
            Span { start: 8, end: 116, reverse: false },
        ],
    });
    let plain = VolumeAnchor {
        path: "carrier.dat".into(),
        format: "zip",
        size: 128,
        structure_offset: Some(16),
        carrier_limit: Some(72),
        ..Default::default()
    };
    let duplicate = VolumeAnchor {
        size: view.len(),
        view: Some(view),
        ..plain.clone()
    };
    let distinct = VolumeAnchor { carrier_limit: Some(96), ..duplicate.clone() };
    let mut anchors = vec![Arc::new(plain), Arc::new(duplicate), Arc::new(distinct)];
    read_views::retain_distinct_view_anchors(&mut anchors);
    assert_eq!(anchors.iter().map(|a| (a.view.is_some(), a.carrier_limit)).collect::<Vec<_>>(),
               [(false, Some(72)), (true, Some(96))]);
}

#[test]
fn zip_carrier_search_keeps_eocd_crossing_the_checked_suffix() {
    use crate::analysis_native::volume_anchor::{
        probe_volume_anchor_path_cheap, upgrade_relation_zip_carrier_tail,
        upgrade_relation_zip_tail, TERMINAL,
    };

    let eocd = STORED_ZIP.len() - 22;
    let mut carrier = STORED_ZIP.to_vec();
    // The bounded suffix begins halfway through the actual EOCD signature.
    carrier.resize(eocd + 2 + crate::formats::zip::EOCD_SEARCH_BYTES as usize, b'A');
    let path = crate::test_support::temp_file("zip_eocd_crossing_suffix", &carrier);
    let anchor = probe_volume_anchor_path_cheap(path.to_str().unwrap());
    let tail = upgrade_relation_zip_tail(&anchor);
    assert!(!tail.has_any(TERMINAL));
    let resolved = upgrade_relation_zip_carrier_tail(&tail, None);
    assert!(resolved.has_any(TERMINAL));
    assert_eq!(resolved.zip_eocd_offset, Some(eocd as u64));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn zip_retry_reuses_negative_tail_only_for_the_same_physical_generation() {
    use crate::analysis_native::volume_anchor::CheapAnchor;

    let root = crate::test_support::temp_file("zip_retry_generation", b"");
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let archive = root.join("item.bin");
    let replacement = root.join("replacement.bin");
    let mut incomplete = STORED_ZIP.to_vec();
    let eocd = incomplete.len() - 22;
    incomplete[eocd..].fill(0);
    std::fs::write(&archive, incomplete).unwrap();
    let scope = NativeDiscoveryScope::new(root.to_string_lossy().into_owned(), Some(0), Vec::new());
    let peer = root.join("item.blob");
    std::fs::write(&peer, b"bad footer").unwrap();
    let mut options = NativeDirectoryScanOptions::default();
    options.probe_views = crate::io::view::ConfiguredViews::parse([Some("apate:1")].into_iter()).unwrap().probes();
    let (filtered, raw) = options.scan_scope(&scope, None, true).unwrap();
    let rejects_peer = |snapshot: &NativeDirectorySnapshot| {
        let index = snapshot.rows().find(|&i| Path::new(&snapshot.table.paths[i]) == peer).unwrap();
        crate::io::view::ViewProbes::has_view_rejection(snapshot.table.relation_anchors[index].as_ref().unwrap().probe_evidence())
    };
    assert!(rejects_peer(&raw));
    let _ = NativeCandidateTable::from_directory(&raw, &filtered, None, false);
    let refresh = || {
        options.refresh_relation_bucket(&scope, archive.to_str().unwrap(), Some(&raw), None, false).unwrap()
    };
    let has_negative = |snapshot: &NativeDirectorySnapshot| {
        snapshot.rows().any(|row| {
            snapshot.table.relation_anchors[row].as_ref().and_then(CheapAnchor::anchor)
                .is_some_and(|anchor| anchor.zip_eocd_absent_generation().is_some())
        })
    };
    assert!(has_negative(&refresh().1));

    let previous_time = std::fs::metadata(&archive).unwrap().modified().unwrap();
    std::fs::write(&replacement, STORED_ZIP).unwrap();
    std::fs::OpenOptions::new().write(true).open(&replacement).unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(previous_time)).unwrap();
    std::fs::remove_file(&archive).unwrap();
    std::fs::rename(&replacement, &archive).unwrap();
    assert_eq!(std::fs::metadata(&archive).unwrap().modified().unwrap(), previous_time);
    let peer_time = std::fs::metadata(&peer).unwrap().modified().unwrap();
    std::fs::write(&peer, b"abcdef\x01\x00\x00\x00").unwrap();
    std::fs::OpenOptions::new().write(true).open(&peer).unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(peer_time)).unwrap();
    let (filtered, current) = refresh();
    assert!(!has_negative(&current));
    assert!(!rejects_peer(&current));
    let replacement = NativeCandidateTable::from_directory(&current, &filtered, None, false);
    assert_eq!(replacement.resolve(false).unwrap().resolved_relations().count(), 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn recursive_outputs_keep_their_retry_scope_and_empty_output() {
    let root = std::env::temp_dir().join(format!(
        "sunpack-pages-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut carrier = vec![0x41; 17];
    carrier.extend_from_slice(STORED_ZIP);
    let mut inputs = Vec::new();
    let mut expected = HashSet::new();
    // Empty and multi-frontier outputs keep their own parent and retry scope.
    for (scope, count) in [1, 0, 257].into_iter().enumerate() {
        let directory = root.join(scope.to_string());
        std::fs::create_dir_all(&directory).unwrap();
        for index in 0..count {
            let path = directory.join(format!("archive{index}.bin"));
            std::fs::write(&path, &carrier).unwrap();
            expected.insert(path_key(&path.to_string_lossy()));
        }
        inputs.push(directory);
    }
    let options =
        NativeDirectoryScanOptions::default();
    let candidates = CandidateSet::new(
        Arc::from([]),
        None,
        None,
    );
    let mut request = Request::new(inputs, super::super::Mode::Scan);
    request.deep = true;
    let config = Arc::make_mut(&mut request.config);
    config.recursive_authorization.enabled = false;
    config.embedded_scan.recursive_candidate_ratio = 0.0;
    let results = request.inputs.iter().map(|path| {
        let inventory = crate::scan::directory::scan_output_stats(&path.to_string_lossy(), true)
            .inventory.unwrap();
        let (output, errors) = inventory.into_snapshot(&options);
        assert!(errors.is_empty());
        output.discover(&candidates, &request).unwrap()
    }).collect::<Vec<_>>();
    assert_eq!(results.len(), request.inputs.len());
    for (result, scope) in results.into_iter().zip(request.inputs.iter()) {
        assert!(result.errors.is_empty());
        assert!(result.blocked_paths.is_empty());
        for task in result.tasks {
            assert_eq!(task.inputs.len(), 1);
            assert_eq!(task.owned_paths.len(), 1);
            assert!(expected.remove(&path_key(&task.entry().entry_path)));
            assert_eq!(Path::new(&task.entry().entry_path).parent(), Some(scope.as_path()));
            let Some(TaskContext::Retry(retry)) = &task.context else {
                panic!("expected a retained volume resolution context");
            };
            assert_eq!(retry.source.scope.key(), path_key(&scope.to_string_lossy()));
        }
    }
    assert!(expected.is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn covered_explicit_targets_keep_their_retry_boundary() {
    let root = std::env::temp_dir().join(format!(
        "sunpack-covered-scope-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let child = root.join("child");
    std::fs::create_dir_all(&child).unwrap();
    let archive = child.join("archive.zip");
    // A complete stored ZIP, so discovery needs no worker or passwords.
    std::fs::write(&archive, STORED_ZIP).unwrap();
    let options =
        NativeDirectoryScanOptions::default();
    let candidates = CandidateSet::new(
        Arc::from([]),
        None,
        None,
    );
    for target in [&child, &archive] {
        for ancestor_first in [false, true] {
            let inputs = if ancestor_first {
                vec![root.clone(), target.clone()]
            } else {
                vec![target.clone(), root.clone()]
            };
            let mut request = Request::new(inputs, super::super::Mode::Scan);
            request.recursive = true;
            let result = discover(&request, &options, &candidates, true).unwrap();
            assert!(result.errors.is_empty());
            assert_eq!(result.tasks.len(), 1);
            let task = &result.tasks[0];
            assert_eq!(task.inputs.len(), 1);
            assert_eq!(
                path_key(&task.entry().entry_path),
                path_key(&archive.to_string_lossy())
            );
            let Some(TaskContext::Retry(retry)) = &task.context else {
                panic!("expected a retained volume resolution context");
            };
            assert_eq!(retry.source.scope.key(), path_key(&child.to_string_lossy()));
        }
    }
    let mut request = Request::new(vec![root.clone(), archive.clone()], super::super::Mode::Scan);
    request.recursive = true;
    let result = discover(&request, &options, &candidates, false).unwrap();
    let [task] = result.tasks.as_slice() else { panic!("expected one discovered archive"); };
    assert_eq!(Path::new(&task.entry().entry_path), archive);
    assert!(task.context.is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn shared_walk_keeps_child_rows_and_retry_scope_local() {
    let root = std::env::temp_dir().join(format!(
        "sunpack-scope-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let child = root.join("child");
    let other = root.join("other");
    std::fs::create_dir_all(&child).unwrap();
    std::fs::create_dir_all(&other).unwrap();
    let head = child.join("split.7z.001");
    std::fs::write(&head, b"head").unwrap();
    std::fs::write(other.join("split.7z.002"), b"tail").unwrap();
    let outer =
        NativeDiscoveryScope::new(root.to_string_lossy().into_owned(), None, Vec::new());
    let inner =
        NativeDiscoveryScope::new(child.to_string_lossy().into_owned(), None, Vec::new());
    let roots = HashMap::from([
        (outer.key().to_owned(), outer.root.clone()),
        (inner.key().to_owned(), outer.root.clone()),
    ]);
    let options =
        NativeDirectoryScanOptions::default();
    let request = Request::new(vec![root.clone(), child.clone()], super::super::Mode::Scan);
    let candidates = CandidateSet::new(Arc::from([]), None, None);
    let completed = build_scope_group(vec![(0, outer.clone(), None), (1, inner.clone(), None)],
        &roots, &options, &request, &candidates, true).unwrap();
    let [(0, outer_scan), (1, inner_scan)] = completed.as_slice() else { panic!("scope order changed"); };
    let outer_raw = outer_scan.retry.as_ref().unwrap().source.snapshot.as_ref().unwrap().clone();
    let inner_raw = inner_scan.retry.as_ref().unwrap().source.snapshot.as_ref().unwrap();
    assert!(Arc::ptr_eq(&outer_raw.table, &inner_raw.table));
    let paths: Vec<_> = inner_raw
        .rows()
        .map(|row| &inner_raw.table.paths[row])
        .collect();
    assert!(paths
        .iter()
        .any(|path| path_key(path) == path_key(&head.to_string_lossy())));
    assert!(paths.iter().all(|path| inner.contains(path)));
    // Filtered and raw views share row numbers, including when a sibling
    // contributes a volume peer that the filter hid.
    let sibling = NativeDiscoveryScope::new(other.to_string_lossy().into_owned(), None, Vec::new());
    let selected = outer_raw.view(outer_raw.rows()
        .filter(|&row| inner.contains(&outer_raw.table.paths[row])).collect());
    let views = scope_views(&[(1, inner.clone(), None), (2, sibling, None), (3, inner.clone(), None)], outer.key(),
        (selected, outer_raw.clone()));
    assert!(views[0].0.same_view(&views[0].1));
    assert!(views[0].1.same_view(&views[2].1));
    assert_eq!(views[1].0.rows().len(), 0);
    assert!(views[1].1.records().any(|(path, _, _)| path.ends_with("split.7z.002")));
    // Both an explicit child directory and a covered child file's parent
    // remain logical boundaries when only the ancestor was discovered.
    let mut scopes = vec![Arc::new(RetryScope {
        source: RetrySource { scope: Arc::new(outer.clone()), snapshot: Some(outer_raw) },
        watch_peers: None,
        bucket: String::new(),
    })];
    retain_logical_retry_scopes([outer, inner.clone(), inner.clone()], &mut scopes);
    assert_eq!(scopes.len(), 2);
    assert!(Arc::ptr_eq(
        &scopes[0].source.snapshot.as_ref().unwrap().table,
        &scopes[1].source.snapshot.as_ref().unwrap().table
    ));
    let sub = child.join("incoming");
    std::fs::create_dir(&sub).unwrap();
    let peer = sub.join("split.7z.003");
    std::fs::write(&peer, b"late").unwrap();
    let (filtered, refreshed) = options.refresh_relation_bucket(
        &scopes[1].source.scope, &head.to_string_lossy(), scopes[1].source.snapshot.as_ref(), None, false,
    ).unwrap();
    assert!(refreshed.records().any(|(path, _, _)| path == head.to_string_lossy()));
    assert!(filtered.records().any(|(path, _, _)| path == peer.to_string_lossy()));
    assert!(refreshed.records().all(|(path, dir, _)| !dir && inner.contains(path)));
    let head = head.to_string_lossy().into_owned();
    let mut tasks = vec![Task::single(
        ArchiveInput::file(head.clone(), "7z".into(), "split".into()),
        vec![head],
        DiscoverySource::Relations,
        None,
    )];
    assign_retry_scopes(&mut tasks, &scopes);
    let (scope, retry) = tasks[0].take_context(true);
    assert_eq!(retry.unwrap().scope.key(), inner.key());
    assert_eq!(scope.unwrap().key(), inner.key());
    // Concurrent workers can still retry after both admissions, without
    // keeping the entire Watch generation index alive until extraction ends.
    let peers = Arc::new(crate::scan::directory::WatchMembers::new());
    let released = Arc::downgrade(&peers);
    let shared = Arc::new(RetryScope {
        source: RetrySource { scope: Arc::new(inner.clone()), snapshot: None },
        watch_peers: Some(peers),
        bucket: String::new(),
    });
    tasks[0].context = Some(TaskContext::Retry(Arc::clone(&shared)));
    let first = tasks[0].take_context(true);
    tasks[0].context = Some(TaskContext::Retry(shared));
    assert!(tasks[0].watch_peers().is_some());
    let second = tasks[0].take_context(true);
    assert!(released.upgrade().is_none());
    assert!(first.1.is_some() && second.1.is_some());
    // Scope is a discovery fact, not a split-retry capability. A TAR and a
    // multi-input carrier retain it without retaining the retry snapshot.
    tasks[0].inputs[0].input.format_hint = "tar".into();
    assign_retry_scopes(&mut tasks, &scopes);
    let (scope, retry) = tasks[0].take_context(true);
    assert!(retry.is_none());
    assert_eq!(scope.unwrap().key(), inner.key());
    let input = tasks[0].entry().clone();
    tasks[0].inputs.push(LogicalInput { input, password: None, failure: None });
    assign_retry_scopes(&mut tasks, &scopes);
    let (scope, retry) = tasks[0].take_context(true);
    assert!(retry.is_none());
    assert_eq!(scope.unwrap().key(), inner.key());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn shared_logical_order_does_not_replace_relation_primary() {
    // The continuation sorts before the RAR head and also owns a ZIP.
    // Input ordering must not rename the physical owner/container.
    for relation_first in [false, true] {
        let paths = vec!["sample.zzz".to_owned(), "sample.aaa.bin".to_owned()];
        let relation = Task::single(
            ArchiveInput::file(paths[0].clone(), "rar".into(), "sample".into()),
            paths.clone(),
            DiscoverySource::Relations,
            None,
        );
        let embedded = || Task::single(
            ArchiveInput::file(paths[1].clone(), "zip".into(), "sample.aaa".into()),
            vec![paths[1].clone()],
            DiscoverySource::Embedded,
            None,
        );
        let mut tasks = if relation_first {
            vec![relation, embedded(), embedded()]
        } else {
            vec![embedded(), embedded(), relation]
        };
        merge_shared_inputs(&mut tasks, &mut HashSet::new());
        assert_eq!(tasks.len(), 1);
        let task = &tasks[0];
        assert_eq!(task.entry().entry_path, paths[0]);
        assert_eq!(task.entry().logical_name, "sample");
        assert_eq!(task.inputs.len(), 2);
        assert_eq!(task.inputs[0].input.entry_path, paths[1]);
        assert_eq!(task.source, DiscoverySource::Embedded);
        assert_eq!(task.owned_paths.len(), 2);
    }

    // A transitive bridge makes the component root later than its first
    // member. The independent task between them keeps its root order.
    let task = |entry: &str, owned: &[&str]| Task::single(
        ArchiveInput::file(entry.into(), "zip".into(), entry.into()),
        owned.iter().map(|path| (*path).into()).collect(),
        DiscoverySource::Embedded,
        None,
    );
    let mut tasks = vec![
        task("first", &["first"]),
        task("independent", &["independent"]),
        task("last", &["last"]),
        task("bridge", &["first", "last"]),
    ];
    merge_shared_inputs(&mut tasks, &mut HashSet::new());
    let [independent, merged] = tasks.as_slice() else { panic!("two components") };
    assert_eq!(independent.entry().entry_path, "independent");
    assert_eq!(merged.entry().entry_path, "first");
    assert_eq!(merged.inputs.len(), 3);

    // A prepared range can recur after a distinct end at the same start.
    // Keep the first execution position and the usable password evidence.
    let mut tasks: Vec<_> = [40, 60, 40].into_iter().map(|end| Task::single(
        file_segment("carrier", "sample".into(), "zip", None, 10, Some(end), 100),
        vec!["carrier".into()], DiscoverySource::Embedded, None,
    )).collect();
    tasks[2].source = DiscoverySource::Relations;
    tasks[2].inputs[0].password = Some(Arc::from("known"));
    merge_shared_inputs(&mut tasks, &mut HashSet::new());
    let [first, second] = tasks[0].inputs.as_slice() else { panic!("expected two distinct ends") };
    assert_eq!(first.input.parts[0].extent.end, Some(40));
    assert_eq!(first.password.as_deref(), Some("known"));
    assert!(std::ptr::eq(tasks[0].entry(), &first.input));
    assert_eq!(second.input.parts[0].extent.end, Some(60));
}

#[test]
fn prepared_continuation_requires_one_plan_to_cover_all_members() {
    let part = |path: &str, number, start| {
        let mut part = InputPart::range(InputExtent { unconfirmed_volume: false,
            path: path.into(), view: None, start, end: Some(start + 20),
        });
        part.volume_number = Some(number);
        part
    };
    let plan = |path: &str, tail: [InputPart; 2], completeness| {
        let mut input = ArchiveInput::file(path.into(), "zip".into(), "set".into());
        input.mode = OpenMode::NativeVolumes;
        input.analysis.volume_completeness = Some(completeness);
        input.parts = if completeness == VolumeCompleteness::Complete {
            let [left, right] = tail;
            Box::new([part(path, 1, 0), left, right])
        } else {
            Box::new(tail)
        };
        Task::single(input, vec![], DiscoverySource::Relations,
            (completeness == VolumeCompleteness::Missing).then(||
                discovery_failure("missing_volume", DiscoverySource::Relations, path).unwrap()))
    };

    let mut prepared = vec![
        plan("first.head", [part("second.bin", 2, 0), part("third.bin", 3, 40)], VolumeCompleteness::Complete),
        plan("other.head", [part("second.bin", 2, 40), part("third.bin", 3, 0)], VolumeCompleteness::Complete),
    ];
    let mut missing = vec![plan("second.bin", [part("second.bin", 2, 0), part("third.bin", 3, 0)],
        VolumeCompleteness::Missing)];
    suppress_prepared_continuations(&prepared, &mut missing);
    assert_eq!(missing.len(), 1);

    prepared.push(plan("covering.head", [part("second.bin", 2, 0), part("third.bin", 3, 0)],
        VolumeCompleteness::Complete));
    suppress_prepared_continuations(&prepared, &mut missing);
    assert!(missing.is_empty());
}

#[test]
fn watch_changed_embedded_peer_is_retryable() {
    let root = crate::test_support::temp_file("changed_peer", &[]);
    std::fs::remove_file(&root).unwrap();
    std::fs::create_dir(&root).unwrap();
    let peer = root.join("set.mkb");
    std::fs::write(&peer, b"part").unwrap();
    let request = Request::new(vec![root.join("set.qtw")], super::super::Mode::Extract);
    let scope = NativeDiscoveryScope::new(root.to_string_lossy().into_owned(), Some(0), Vec::new());
    let (filtered, raw) = scan_options(&request.config, false).unwrap().scan_scope(&scope, None, true).unwrap();
    let table = configured_table(&scope.root, &raw, &filtered, None, &request, false);
    let project = |error, watch| {
        let row = EmbeddedPageRow { index: 0, result: Err(error) };
        let candidates = CandidateSet::new(Arc::from([]), None, None);
        let Some(ProjectedRow::Error(err, _)) =
            Discovered::project_row(&table, row, &candidates, &VerifiedPasswords::new(), watch).unwrap()
            else { panic!("expected a physical scan error") };
        err
    };
    // Grow the real file after the read, before IOCP validates its generation.
    let error = crate::io::iocp::scan_file(&ManagedReader::open(&peer).unwrap(), 0..4,
        vec![0; 4], 1, 0, |_, _| false, |_, _, _| crate::io::ScanBatch::<()>::default(),
        |_, _| std::fs::write(&peer, b"part grew")).err().unwrap();
    let error = Arc::new(error);
    let retry = project(Arc::clone(&error), true);
    assert!(retry.failure.is_none());
    assert!(matches!(retry.kind, InputErrorKind::WatchInputChanged(change)
        if change.entry == peer && change.members == [peer.as_path()]));
    assert_eq!(project(Arc::new(io::Error::other(error.to_string())), true).kind, InputErrorKind::EmbeddedDiscovery);
    assert_eq!(project(error, false).kind, InputErrorKind::EmbeddedDiscovery);
    std::fs::remove_dir_all(root).unwrap();
}
