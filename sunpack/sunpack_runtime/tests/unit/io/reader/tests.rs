use super::*;
use crate::test_support::temp_file;

#[test]
fn input_recovery_ignores_metadata_only_changes_but_receipts_do_not() {
    let path = temp_file("input_generation", b"archive");
    let original = capture_file_generation(&path).unwrap();
    let saved = &original;
    let mut changed = original.clone();
    changed.created = changed.created.wrapping_add(1);
    changed.change_time = changed.change_time.wrapping_add(1);
    assert!(changed.matches_input(saved));
    assert_ne!(&changed, saved);
    changed.len += 1;
    assert!(!changed.matches_input(saved));
    changed = original.clone();
    changed.write_time = changed.write_time.wrapping_add(1);
    assert!(!changed.matches_input(saved));
    changed = original.clone();
    changed.file_id[0] ^= 1;
    assert!(!changed.matches_input(saved));
    changed = original.clone();
    changed.volume = changed.volume.wrapping_add(1);
    assert!(!changed.matches_input(saved));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn short_and_exact_reads_preserve_eof_semantics() {
    let path = temp_file("managed_reader_eof", b"abcdef");
    let reader = ManagedReader::open(&path).unwrap();
    assert_eq!(reader.read_at(4, 8).unwrap(), b"ef");
    let mut cursor = reader.cursor();
    cursor.seek(SeekFrom::Start(4)).unwrap();
    assert_eq!(
        cursor.read_exact(&mut [0; 8]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(reader.stats().read_bytes, 4);
    let _ = std::fs::remove_file(path);
}

#[test]
fn independent_probe_reads_enter_the_source_concurrently() {
    // Block each source read until every reader can enter. Existing
    // block-cache tests do not cover serializing the ManagedReader itself.
    struct ConcurrentSource {
        entered: std::sync::mpsc::Sender<u64>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }
    impl ByteSource for ConcurrentSource {
        fn len(&self) -> u64 {
            4
        }
        fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            self.entered.send(offset).unwrap();
            let (lock, ready) = &*self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = ready.wait(released).unwrap();
            }
            Ok(vec![offset as u8; len])
        }
    }
    let (entered, arrivals) = std::sync::mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let reader = ManagedReader::new(Arc::new(ConcurrentSource {
        entered,
        release: release.clone(),
    }))
    .windowed_probe_reader();
    std::thread::scope(|scope| {
        let workers = (0..4)
            .map(|offset| {
                let reader = reader.clone();
                scope.spawn(move || (offset, reader.read_at(offset, 1).unwrap()))
            })
            .collect::<Vec<_>>();
        // Bound a failed overlap assertion so a reintroduced reader
        // lock reports a failure instead of deadlocking the suite.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut observed = Vec::new();
        for _ in 0..4 {
            match arrivals
                .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            {
                Ok(offset) => observed.push(offset),
                Err(_) => break,
            }
        }
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        for worker in workers {
            let (offset, bytes) = worker.join().unwrap();
            assert_eq!(bytes, [offset as u8]);
        }
        observed.sort_unstable();
        assert_eq!(observed, [0, 1, 2, 3]);
    });
    assert_eq!(reader.stats().read_bytes, 4);
}

fn cached_source_has_blocks(source_id: u64) -> bool {
    manager().cache_shards.iter().any(|shard| {
        shard.lock().unwrap().by_source.contains_key(&source_id)
    })
}

#[test]
fn directory_walk_releases_its_windows_without_populating_shared_blocks() {
    // Small relation fixtures cannot expose retaining a whole directory
    // after its walk. Check the real retained blocks, without RSS timing.
    use crate::formats::zip::{visit_relation_directory, RelationDirectory};
    let mut record = [0u8; 47];
    record[..4].copy_from_slice(b"PK\x01\x02");
    record[28..30].copy_from_slice(&1u16.to_le_bytes());
    record[46] = b'x';
    let mut bytes = record.repeat(4096);
    // A record wider than the window and a trailing directory signature
    // exercise both the slow path and consumption of the preloaded suffix.
    record[32..34].copy_from_slice(&u16::MAX.to_le_bytes());
    bytes.extend(record);
    bytes.resize(bytes.len() + u16::MAX as usize, 0);
    bytes.extend(b"PK\x05\x05\x03\0end");
    let path = crate::test_support::temp_file("zip_relation_directory_cache", &bytes);
    let directory = RelationDirectory {
        disk: 1,
        cd_disk: 1,
        offset: 0,
        size: bytes.len() as u64,
        entries: 4097,
        disk_entries: 4097,
        end: bytes.len() as u64,
    };
    let mut count = 0;
    let reader = ManagedReader::open(&path).unwrap();
    let before = THREAD_PHYSICAL_READS.with(std::cell::Cell::get);
    assert!(visit_relation_directory(&reader, directory, |_, _| count += 1).unwrap());
    let reads = THREAD_PHYSICAL_READS.with(std::cell::Cell::get) - before;
    assert_eq!(count, 4097);
    assert!(reads < 32, "directory walk issued {reads} physical reads");
    let identity = reader.file_identity().unwrap();
    assert!(!cached_source_has_blocks(identity.source_id));
    // A private window must stop yielding records on either cancellation
    // or a promotion that closed its backing file during the first callback.
    let roots = ResourceRoots::new([identity.path.to_path_buf()]);
    for cancel in [true, false] {
        let token = Cancellation::new();
        let mut visits = 0;
        let result = token.run(|| visit_relation_directory(&reader, directory, |_, _| {
            visits += 1;
            assert_eq!(visits, 1);
            if cancel { token.cancel(); } else { manager().release_resources_under_roots(&roots).unwrap(); }
        }));
        assert_eq!(visits, 1);
        assert_eq!(crate::io::cancellation::is_cancellation(&result.unwrap_err()), cancel);
    }
    drop(reader);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn rar_header_walk_releases_windows_without_retaining_shared_blocks() {
    // ZIP's directory walk does not exercise RAR's ENDARC traversal.
    // Check both Relations' cached reader and Embedded's direct reader;
    // dense headers must not become retained blocks or one I/O per field.
    use crate::analysis_native::volume_anchor::{
        upgrade_relation_rar_end_reader, VolumeAnchor,
    };
    for rar5 in [false, true] {
        let mut record = vec![0u8; 32];
        let mut terminal;
        if rar5 {
            record[4..8].copy_from_slice(&[27, 2, 2, 0]);
            let crc = crc32fast::hash(&record[4..]);
            record[..4].copy_from_slice(&crc.to_le_bytes());
            terminal = vec![3, 5, 0, 0];
            let crc = crc32fast::hash(&terminal);
            terminal.splice(..0, crc.to_le_bytes());
        } else {
            record[2] = 0x74;
            record[3..5].copy_from_slice(&0x8000u16.to_le_bytes());
            record[5..7].copy_from_slice(&32u16.to_le_bytes());
            let crc = crc32fast::hash(&record[2..]) as u16;
            record[..2].copy_from_slice(&crc.to_le_bytes());
            terminal = vec![0, 0, 0x7b, 8, 0, 9, 0, 2, 0];
            let crc = crc32fast::hash(&terminal[2..]) as u16;
            terminal[..2].copy_from_slice(&crc.to_le_bytes());
        }
        let mut bytes = vec![0x77; 37];
        bytes.extend(record.repeat(4096));
        bytes.extend(&terminal);
        let end = bytes.len() as u64;
        bytes.extend(b"carrier trailing bytes");
        for direct in [false, true] {
            let path = temp_file("rar_header_walk_cache", &bytes);
            let reader = ManagedReader::open(&path).unwrap();
            let reader = if direct {
                reader.probe_reader()
            } else {
                reader
            };
            let anchor = VolumeAnchor {
                path: path.to_string_lossy().into_owned(),
                size: bytes.len() as u64,
                format: "rar",
                structure_offset: Some(37),
                rar_next_header_offset: Some(37),
                flags: if rar5 { crate::analysis_native::volume_anchor::RAR_VERSION_5 } else { 0 },
                ..Default::default()
            };
            let before = THREAD_PHYSICAL_READS.with(std::cell::Cell::get);
            let resolved = upgrade_relation_rar_end_reader(&anchor, &reader).unwrap();
            let reads = THREAD_PHYSICAL_READS.with(std::cell::Cell::get) - before;
            assert_eq!(resolved.expected_logical_size, Some(end));
            assert_eq!(resolved.relation_has_next, Some(false));
            assert!(!resolved.probe_failed());
            let identity = reader.file_identity().unwrap();
            assert!(!cached_source_has_blocks(identity.source_id), "rar5={rar5}, direct={direct}");
            manager()
                .release_resources_under_roots(&ResourceRoots::new([identity.path.to_path_buf()]))
                .unwrap();
            std::fs::remove_file(path).unwrap();
            assert!(reads < 32, "RAR header walk issued {reads} physical reads");
        }
    }
}

#[test]
fn probe_reads_keep_ranges_and_generation_without_retaining_shared_blocks() {
    let data = vec![0x5au8; BLOCK_SIZE * 2 + 3];
    let path = temp_file("managed_reader_probe_scope", &data);
    let reader = ManagedReader::open(&path).unwrap();
    let probe = reader.probe_reader();
    assert!(Arc::ptr_eq(&reader.source, &probe.source));
    assert_eq!(
        reader.file_identity().unwrap(),
        probe.file_identity().unwrap()
    );
    assert_eq!(probe.read_at(BLOCK_SIZE as u64 - 2, 8).unwrap(), [0x5a; 8]);
    assert_eq!(
        &*probe.read_cached_at(BLOCK_SIZE as u64, 4).unwrap(),
        &[0x5a; 4]
    );
    assert_eq!(probe.read_at(data.len() as u64 - 2, 8).unwrap(), [0x5a; 2]);
    let mut cursor = probe.cursor();
    cursor.seek(SeekFrom::Start(3)).unwrap();
    let mut bytes = [0; 4];
    cursor.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [0x5a; 4]);
    let identity = reader.file_identity().unwrap();
    assert!(!cached_source_has_blocks(identity.source_id));
    manager()
        .release_resources_under_roots(&ResourceRoots::new([identity.path.to_path_buf()]))
        .unwrap();
    let error = probe.read_at(2, 4).unwrap_err();
    let fault = error.get_ref().unwrap().downcast_ref::<ReadFault>().unwrap();
    assert_eq!(fault.code, "io_error");
    assert_eq!(fault.operation, "read_at");
    assert_eq!(fault.offset, 2);
    assert_eq!(fault.requested, 4);
    assert_eq!(fault.actual, 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn scan_probe_windows_preserve_borrowed_ranges_and_generation() {
    // Exercise slicing, eviction lifetime and closed-generation behavior
    // together, using three small blocks.
    let bytes = (0..BLOCK_SIZE * 3 + 17)
        .map(|n| (n % 251) as u8)
        .collect::<Vec<_>>();
    let path = temp_file("scan_probe_windows", &bytes);
    let reader = ManagedReader::open(&path).unwrap();
    let probe = reader.windowed_probe_reader();
    assert_eq!(
        reader.file_identity().unwrap().path,
        probe.file_identity().unwrap().path
    );
    probe.hint_probe_window(20);
    assert_eq!(&*probe.read_cached_at(20, 30).unwrap(), &bytes[20..50]);
    probe.hint_probe_window(80);
    let retained = probe.read_cached_at(80, 30).unwrap();
    assert_eq!(&*retained, &bytes[80..110]);
    assert_eq!(probe.read_at(90, 30).unwrap(), bytes[90..120]);
    for offset in [
        BLOCK_SIZE - 7,
        BLOCK_SIZE + 10,
        BLOCK_SIZE + 80,
        BLOCK_SIZE * 2 + 10,
        BLOCK_SIZE * 2 + 80,
        bytes.len() - 7,
    ] {
        let end = (offset + 30).min(bytes.len());
        probe.hint_probe_window(offset as u64);
        let mut buffer = [0; 30];
        let n = probe.read_into_at(offset as u64, &mut buffer).unwrap();
        assert_eq!(&buffer[..n], &bytes[offset..end]);
    }
    assert_eq!(&*retained, &bytes[80..110]);
    // Actual parser reads also populate the window; replacing it must
    // preserve outstanding bytes just like speculative block windows.
    probe.hint_probe_window(BLOCK_SIZE as u64 + 150);
    let bulk = probe.read_cached_at(BLOCK_SIZE as u64 + 150, 4096).unwrap();
    probe.hint_probe_window(BLOCK_SIZE as u64 * 2 + 200);
    probe
        .read_cached_at(BLOCK_SIZE as u64 * 2 + 200, 4096)
        .unwrap();
    assert_eq!(&*bulk, &bytes[BLOCK_SIZE + 150..BLOCK_SIZE + 150 + 4096]);
    let mut cursor = probe.cursor();
    cursor.seek(SeekFrom::End(-3)).unwrap();
    assert_eq!(
        cursor.read_exact(&mut [0; 8]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    let root = reader.file_identity().unwrap().path.to_path_buf();
    manager().release_resources_under_roots(&ResourceRoots::new([root])).unwrap();
    assert!(probe
        .read_cached_at(BLOCK_SIZE as u64 * 2 + 200, 30)
        .is_err());
    assert_eq!(&*retained, &bytes[80..110]);
    let _ = std::fs::remove_file(path);
}

#[test]
fn scan_probe_read_ahead_cannot_turn_neighbour_faults_into_requested_eof() {
    // Only speculative windows read before the requested range. A truncated
    // first volume must not hide readable bytes in the next volume.
    struct TruncatedPart;
    impl ByteSource for TruncatedPart {
        fn len(&self) -> u64 {
            8
        }
        fn read_at(&self, offset: u64, len: usize) -> io::Result<Vec<u8>> {
            let bytes = match offset {
                0..2 => &b"ab"[offset as usize..],
                4..8 => &b"efgh"[(offset - 4) as usize..],
                _ => &[],
            };
            Ok(bytes[..len.min(bytes.len())].to_vec())
        }
    }
    let reader = ManagedReader::new(Arc::new(TruncatedPart)).windowed_probe_reader();
    reader.hint_probe_window(4);
    assert_eq!(reader.read_at(4, 2).unwrap(), b"ef");
    reader.hint_probe_window(6);
    assert_eq!(reader.read_at(6, 4).unwrap(), b"gh");
    let mut cursor = reader.cursor();
    cursor.seek(SeekFrom::Start(1)).unwrap();
    assert_eq!(
        cursor.read_exact(&mut [0; 6]).unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    // Distinct fields of sparse hits must remain exact reads, rather than
    // manufacturing a whole-block read for each tiny rejected header.
    let sparse_source =
        ManagedReader::from_bytes(vec![0x5a; BLOCK_SIZE * 3]);
    let sparse = sparse_source.windowed_probe_reader();
    for offset in [0, BLOCK_SIZE as u64 * 2] {
        sparse.hint_probe_window(offset);
        assert_eq!(sparse.read_at(offset, 16).unwrap(), [0x5a; 16]);
        assert_eq!(sparse.read_at(offset + 16, 8).unwrap(), [0x5a; 8]);
    }
    assert_eq!(sparse_source.stats().read_bytes, 48);
}

#[test]
fn final_reader_releases_source_and_blocks_without_a_cleanup_event() {
    let path = temp_file("managed_reader_final_borrow", b"payload");
    let first = ManagedReader::open(&path).unwrap();
    let second = ManagedReader::open(&path).unwrap();
    assert!(Arc::ptr_eq(&first.source, &second.source));
    let identity = first.file_identity().unwrap();
    let data = first.read_cached_at(0, 7).unwrap();

    drop(first);
    assert!(cached_source_has_blocks(identity.source_id));
    let reads = THREAD_PHYSICAL_READS.with(std::cell::Cell::get);
    assert_eq!(second.read_at(1, 3).unwrap(), b"ayl");
    assert_eq!(THREAD_PHYSICAL_READS.with(std::cell::Cell::get), reads);
    drop(second);

    assert!(!manager().handles.lock().unwrap().current.contains_key(&identity.path));
    assert!(!cached_source_has_blocks(identity.source_id));
    assert_eq!(&*data, b"payload");
    let reopened = ManagedReader::open(&path).unwrap();
    assert_ne!(identity, reopened.file_identity().unwrap());
    drop(reopened);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn small_blocks_charge_metadata_and_reserved_capacity() {
    // A cached short read can own more memory than it returned. Exercise
    // that and empty block metadata against each tier's budget.
    let mut short = Vec::with_capacity(8);
    short.push(b'x');
    let capacity = short.capacity();
    let short = Arc::new(short);
    let budget = 2 * CACHE_BLOCK_METADATA_BYTES + capacity;
    let mut shard = CacheShard::new(budget, budget);
    for (start, tier) in [(0, CacheTier::Hot), (3, CacheTier::General)] {
        let key = |index| BlockKey { source_id: 1, index };
        let first = key(start);
        let second = key(start + 1);
        let third = key(start + 2);
        shard.insert(first, Arc::new(Vec::new()), tier);
        shard.insert(second, Arc::clone(&short), tier);
        assert!(shard.entries.contains_key(&first));
        assert!(shard.entries.contains_key(&second));
        shard.insert(third, Arc::new(Vec::new()), tier);
        assert!(!shard.entries.contains_key(&first));
        assert!(shard.entries.contains_key(&second));
        assert!(shard.entries.contains_key(&third));
        assert_eq!(shard.queue(tier).bytes, capacity);
    }
}

#[test]
fn targeted_cache_cleanup_drops_peak_allocations_and_keeps_live_borrows() {
    // Existing release tests check bytes and ownership, but cannot see a
    // sparse shard's retained allocations. Keep this local so parallel
    // readers cannot mask the peak-to-idle transition.
    let payload = Arc::new(b"payload".to_vec());
    let mut shard = CacheShard::new(usize::MAX, usize::MAX);
    let mut keys = Vec::new();
    for generation in 1..=1024 {
        let key = BlockKey {
            source_id: generation,
            index: 0,
        };
        let tier = if generation % 2 == 0 {
            CacheTier::Hot
        } else {
            CacheTier::General
        };
        shard.insert(key, Arc::clone(&payload), tier);
        keys.push(key);
    }
    let live = keys.pop().unwrap();
    // A small invalidation against a densely populated shard should free
    // its payloads without visiting the entire queue under the reader lock.
    for key in keys.drain(..2 * CACHE_ORDER_COMPACT_STALE_MIN) {
        assert!(shard.remove_source(key.source_id));
    }
    shard.compact_stale_orders(false);
    assert_eq!(shard.hot.stale, CACHE_ORDER_COMPACT_STALE_MIN);
    assert_eq!(shard.general.stale, CACHE_ORDER_COMPACT_STALE_MIN);
    for key in keys {
        assert!(shard.remove_source(key.source_id));
    }
    shard.compact_stale_orders(false);
    assert_eq!(shard.entries.len(), 1);
    assert!(shard.entries.capacity() <= 256 && shard.by_source.capacity() <= 256);
    assert!(shard.hot.order.capacity() <= 256 && shard.general.order.capacity() <= 256);
    assert!(Arc::ptr_eq(&shard.entries[&live].data, &payload));
    assert!(shard.remove_source(live.source_id));
    shard.compact_stale_orders(false);
    assert_eq!(shard.hot.bytes + shard.general.bytes, 0);
    assert!(shard.entries.is_empty() && shard.by_source.is_empty());
    assert!(shard.hot.order.is_empty() && shard.general.order.is_empty());
    assert!(shard.entries.capacity() <= 16 && shard.by_source.capacity() <= 16);
    shard.compact_stale_orders(true);
    assert_eq!(
        shard.entries.capacity()
            + shard.by_source.capacity()
            + shard.hot.order.capacity()
            + shard.general.order.capacity(),
        0
    );
    assert_eq!(&*payload, b"payload");
}

#[test]
fn batched_release_removes_only_indexed_file_identities() {
    let first_path = temp_file("managed_reader_release_first", b"abcdefgh");
    let second_path = temp_file("managed_reader_release_second", b"ijklmnop");
    let other_path = temp_file("managed_reader_release_other", b"qrstuvwx");

    let first = manager().open_file(&first_path).unwrap();
    let second = manager().open_file(&second_path).unwrap();
    let other = manager().open_file(&other_path).unwrap();
    let borrowed = first.read_cached_at(0, 8).unwrap();
    // A superseded borrower remains usable until explicit release. Promotion
    // cannot wait on an unclosed generation still held by the same batch.
    invalidate_reader_path(|| &first_path);
    let current = manager().open_file(&first_path).unwrap();
    assert_ne!(first.identity, current.identity);
    assert_eq!(first.read_at(0, 8).unwrap(), b"abcdefgh");
    assert_eq!(current.read_at(0, 8).unwrap(), b"abcdefgh");
    assert_eq!(second.read_at(0, 8).unwrap(), b"ijklmnop");
    assert_eq!(other.read_at(0, 8).unwrap(), b"qrstuvwx");

    let first_key = BlockKey::new(&first, 0);
    let second_key = BlockKey::new(&second, 0);
    let other_key = BlockKey::new(&other, 0);
    assert!(manager().cached_block(&first_key).unwrap().is_some());
    assert!(manager().cached_block(&second_key).unwrap().is_some());
    assert!(manager().cached_block(&other_key).unwrap().is_some());

    let roots = vec![
        std::fs::canonicalize(&first_path).unwrap_or_else(|_| first_path.clone()),
        std::fs::canonicalize(&second_path).unwrap_or_else(|_| second_path.clone()),
    ];
    manager().release_resources_under_roots(&ResourceRoots::new(roots)).unwrap();

    assert!(first.closed.load(Ordering::Acquire));
    assert!(current.closed.load(Ordering::Acquire));
    assert!(!cached_source_has_blocks(current.identity.source_id));
    assert!(second.closed.load(Ordering::Acquire));
    assert!(!manager().cached_block(&first_key).unwrap().is_some());
    assert!(!manager().cached_block(&second_key).unwrap().is_some());
    assert!(manager().cached_block(&other_key).unwrap().is_some());
    assert_eq!(other.read_at(0, 8).unwrap(), b"qrstuvwx");
    assert_eq!(&*borrowed, b"abcdefgh");

    let other_root = std::fs::canonicalize(&other_path).unwrap_or_else(|_| other_path.clone());
    manager()
        .release_resources_under_roots(&ResourceRoots::new([other_root]))
        .unwrap();
    let _ = std::fs::remove_file(first_path);
    let _ = std::fs::remove_file(second_path);
    let _ = std::fs::remove_file(other_path);
}

#[test]
fn cached_reads_borrow_one_block_and_join_cross_block_ranges() {
    let mut data = vec![0x5au8; BLOCK_SIZE + 4];
    data[BLOCK_SIZE..].copy_from_slice(b"tail");
    let path = temp_file("managed_reader_slices", &data);
    let reader = ManagedReader::open(&path).unwrap();
    let crossing = reader.read_cached_at(BLOCK_SIZE as u64 - 4, 16).unwrap();
    assert_eq!(&*crossing, b"ZZZZtail");
    let CachedBytes::Slice(cached) = reader.read_cached_at(4, 8).unwrap() else {
        panic!("a single-block read should borrow the cached block");
    };
    let key = BlockKey { source_id: reader.file_identity().unwrap().source_id, index: 0 };
    let shared = manager().cached_block(&key).unwrap().unwrap();
    assert!(Arc::ptr_eq(&cached.data, &shared));
    assert_eq!(&*cached, &[0x5a; 8]);
    let _ = std::fs::remove_file(path);
}

#[test]
fn read_block_shares_an_existing_load() {
    let data = vec![0x4du8; BLOCK_SIZE];
    let path = temp_file("managed_reader_read_overlap", &data);
    let source = manager().open_file(&path).unwrap();
    let key = BlockKey::new(&source, 0);
    let shard = &manager().cache_shards[cache_shard_index(&key)];

    for os_error in [None, Some(5)] {
        {
            let mut cache = shard.lock().unwrap();
            assert!(matches!(cache.claim_block_load(key), BlockLoadClaim::Owned));
            assert!(cache.loads[&key].is_none());
        }

        let worker_source = Arc::clone(&source);
        let handle = std::thread::spawn(move || {
            let before = THREAD_PHYSICAL_READS.with(std::cell::Cell::get);
            let result = manager().read_block(&worker_source, 0);
            let after = THREAD_PHYSICAL_READS.with(std::cell::Cell::get);
            (result, after - before)
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while shard.lock().unwrap().loads[&key].is_none() {
            assert!(
                std::time::Instant::now() < deadline,
                "reader did not join the existing block load"
            );
            std::thread::yield_now();
        }

        // A waiter can consume a completed load even after cache eviction.
        let expected = os_error.map_or_else(|| Ok(Arc::new(data.clone())), |code| Err(io::Error::from_raw_os_error(code)));
        let load = shard.lock().unwrap().retire_block_load(&key).unwrap();
        load.finish(&expected);

        let (result, worker_reads) = handle.join().unwrap();
        assert_eq!(worker_reads, 0);
        match expected {
            Ok(block) => assert!(Arc::ptr_eq(&result.unwrap(), &block)),
            Err(error) => assert_eq!(result.unwrap_err().raw_os_error(), error.raw_os_error()),
        }
        assert!(!shard.lock().unwrap().loads.contains_key(&key));
    }
    // The error is scoped to the in-flight read. A later reader can try again.
    assert_eq!(*manager().read_block(&source, 0).unwrap(), data);
    let _ = std::fs::remove_file(path);
}

#[test]
fn failed_read_releases_claimed_block() {
    let data = vec![0x31u8; BLOCK_SIZE * 2];
    let path = temp_file("managed_reader_block_error_cleanup", &data);
    let source = manager().open_file(&path).unwrap();
    manager().release_resources_under_roots(&ResourceRoots::new([source.identity.path.to_path_buf()])).unwrap();

    assert!(manager().read_block(&source, 0).is_err());
    let key = BlockKey::new(&source, 0);
    let shard = manager().cache_shards[cache_shard_index(&key)].lock().unwrap();
    assert!(!shard.loads.contains_key(&key));

    let _ = std::fs::remove_file(path);
}

fn restore_generation_test_times(file: &File, metadata: &std::fs::Metadata) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileTime(
            handle: *mut c_void,
            creation: *const u64,
            access: *const u64,
            write: *const u64,
        ) -> i32;
    }
    let created = metadata
        .created()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let ticks = (created.as_secs() + 11_644_473_600) * 10_000_000
        + u64::from(created.subsec_nanos() / 100);
    assert_ne!(
        unsafe {
            SetFileTime(
                file.as_raw_handle(),
                &ticks,
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    file.set_times(std::fs::FileTimes::new().set_modified(metadata.modified().unwrap()))
        .unwrap();
}

fn set_generation_test_change_time(file: &File, change_time: i64) {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    #[derive(Default)]
    struct FileBasicInfo {
        creation_time: i64,
        access_time: i64,
        write_time: i64,
        change_time: i64,
        attributes: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn SetFileInformationByHandle(
            handle: *mut c_void,
            class: i32,
            information: *const c_void,
            size: u32,
        ) -> i32;
    }
    let information = FileBasicInfo {
        change_time,
        ..Default::default()
    };
    assert_ne!(
        unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                0,
                (&information as *const FileBasicInfo).cast(),
                std::mem::size_of::<FileBasicInfo>() as u32,
            )
        },
        0
    );
}

#[test]
fn bug_regression_replacement_with_restored_timestamps_uses_new_file_id() {
    let path = temp_file("generation_replace", b"old!");
    let old_path = path.with_extension("old");
    let metadata = std::fs::metadata(&path).unwrap();
    let first = ManagedReader::open(&path).unwrap();
    assert_eq!(first.read_all().unwrap(), b"old!");
    std::fs::rename(&path, &old_path).unwrap();
    std::fs::write(&path, b"new!").unwrap();
    let replacement = TrackedFile::open_with(&path, |options| {
        options.write(true);
    })
    .unwrap();
    restore_generation_test_times(&replacement, &metadata);
    drop(replacement);
    let second = ManagedReader::open(&path).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        metadata.modified().unwrap()
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().created().unwrap(),
        metadata.created().unwrap()
    );
    assert_ne!(
        first.file_identity().unwrap(),
        second.file_identity().unwrap()
    );
    assert_eq!(second.read_all().unwrap(), b"new!");
    assert_eq!(first.read_all().unwrap(), b"old!");
    manager()
        .release_resources_under_roots(&ResourceRoots::new([std::fs::canonicalize(&path).unwrap()]))
        .unwrap();
    assert!(first.read_all().is_err());
    assert!(second.read_all().is_err());
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(old_path).unwrap();
}

#[test]
fn bug_regression_in_place_write_with_restored_mtime_invalidates_blocks() {
    let path = temp_file("generation_overwrite", b"old!");
    let metadata = std::fs::metadata(&path).unwrap();
    // Creation and overwrite can occur in the same Windows clock tick.
    // Start with a historical ChangeTime so the real write/metadata update
    // has a distinct generation without sleeps or altered production I/O.
    let initial = TrackedFile::open_with(&path, |options| {
        options.write(true);
    })
    .unwrap();
    let initial_generation = physical_file_generation(&initial).unwrap();
    set_generation_test_change_time(&initial, initial_generation.change_time - 10_000_000);
    drop(initial);
    let first = ManagedReader::open(&path).unwrap();
    assert_eq!(first.read_all().unwrap(), b"old!");
    std::fs::write(&path, b"new!").unwrap();
    let file = TrackedFile::open_with(&path, |options| {
        options.write(true);
    })
    .unwrap();
    restore_generation_test_times(&file, &metadata);
    drop(file);
    let second = ManagedReader::open(&path).unwrap();
    assert_ne!(
        first.file_identity().unwrap(),
        second.file_identity().unwrap()
    );
    assert_eq!(second.read_all().unwrap(), b"new!");
    let third = ManagedReader::open(&path).unwrap();
    assert_eq!(
        second.file_identity().unwrap(),
        third.file_identity().unwrap()
    );
    assert_eq!(third.read_all().unwrap(), b"new!");

    // The metadata-generation case above cannot expose an event-proven
    // write in the same clock tick, or a late old loader publishing after
    // invalidation. Reuse this tiny lifecycle to cover both boundaries.
    let old_source = manager().open_file(&path).unwrap();
    let metadata = std::fs::metadata(&path).unwrap();
    let old_key = BlockKey::new(&old_source, 0);
    assert!(manager().cache_shards[cache_shard_index(&old_key)]
        .lock()
        .unwrap()
        .remove_source(old_key.source_id));
    std::fs::write(&path, b"last").unwrap();
    let writer = TrackedFile::open_with(&path, |options| {
        options.write(true);
    })
    .unwrap();
    restore_generation_test_times(&writer, &metadata);
    set_generation_test_change_time(&writer, old_source.physical.change_time);
    drop(writer);
    invalidate_reader_path(|| &path);
    let current = manager().open_file(&path).unwrap();
    assert_eq!(old_source.physical, current.physical);
    manager()
        .insert_block(
            &old_source,
            old_key,
            Arc::new(b"new!".to_vec()),
            CacheTier::Hot,
        )
        .unwrap();
    assert_eq!(current.read_at(0, 4).unwrap(), b"last");
    assert_ne!(old_source.identity, current.identity);
    assert!(!old_source.closed.load(Ordering::Acquire));
    assert_eq!(third.read_all().unwrap(), b"new!");
    // The superseded source stays reusable only while an older reader
    // can still address its blocks. Retiring its final borrow must free
    // them without a cache-pressure event or releasing the current file.
    assert!(manager().cached_block(&old_key).unwrap().is_some());
    drop(old_source);
    drop(second);
    drop(third);
    assert!(manager().cached_block(&old_key).unwrap().is_none());
    assert!(!manager().handles.lock().unwrap().detached.contains_key(&old_key.source_id));
    assert_eq!(current.read_at(0, 4).unwrap(), b"last");
    std::fs::write(&path, b"new-data").unwrap();
    let grown = ManagedReader::open(&path).unwrap();
    assert_ne!(current.identity, grown.file_identity().unwrap());
    assert_eq!(grown.read_all().unwrap(), b"new-data");
    std::fs::remove_file(path).unwrap();
}
