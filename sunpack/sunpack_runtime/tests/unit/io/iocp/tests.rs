use super::*;

#[test]
fn panicking_callbacks_release_scan_resources_and_leave_pool_usable() {
    // Cancellation and successful scans cannot detect a lost worker wake
    // or pending reads freed during callback unwinding. Exercise both
    // callback sites, the inline path and a surviving scan in one lifecycle.
    let path =
        std::env::temp_dir().join(format!("sunpack_iocp_panic_{}.bin", std::process::id(),));
    let size = 32 * 64 * 1024;
    std::fs::write(&path, vec![0x5a; size]).unwrap();
    for (length, worker_panic) in [(size, true), (size, false), (1024, true)] {
        let result = std::panic::catch_unwind(|| {
            scan_file(
                &ManagedReader::open(&path).unwrap(),
                0..length as u64,
                vec![0; 64 * 1024 + 11],
                2,
                11,
                |_, _| false,
                |data, carry, base| {
                    if worker_panic && base == 0 {
                        panic!("scan callback failed");
                    }
                    ScanBatch {
                        results: data.len() - carry,
                        discarded_results: 0,
                    }
                },
                |_, _| {
                    if !worker_panic {
                        panic!("collect callback failed");
                    }
                    Ok(())
                },
            )
        });
        let panic = match result {
            Err(panic) => panic,
            Ok(_) => panic!("callback panic was swallowed"),
        };
        assert_eq!(
            panic.downcast_ref::<&str>().copied(),
            Some(if worker_panic {
                "scan callback failed"
            } else {
                "collect callback failed"
            }),
        );
        // A leaked scan handle would deny this exclusive open.
        use std::os::windows::fs::OpenOptionsExt;
        drop(
            std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path)
                .unwrap(),
        );
    }
    let mut matched = 0;
    scan_file(
        &ManagedReader::open(&path).unwrap(),
        0..size as u64,
        vec![0; 64 * 1024 + 11],
        2,
        11,
        |_, _| false,
        |data, carry, _| ScanBatch {
            results: data.len() - carry,
            discarded_results: 0,
        },
        |count, _| {
            matched += count;
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(matched, size);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn overlapped_offset_supports_files_above_four_gibabytes() {
    let mut slot = IocpSlot::new(16).unwrap();
    configure_slot(&mut slot, (4u64 << 30) + 123, (4u64 << 30) + 1024, 512, 7).unwrap();
    assert_eq!(slot.overlapped.offset, 116);
    assert_eq!(slot.overlapped.offset_high, 1);
    assert_eq!(slot.read_start, (4u64 << 30) + 116);
}

#[test]
fn keeps_io_slots_independent_of_slow_scan_workers() {
    let chunk_bytes = 64 * 1024usize;
    let data = vec![0x5a; chunk_bytes * 8 + 17];
    let path = std::env::temp_dir().join(format!(
        "sunpack_iocp_slow_worker_{}_{}.bin",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::write(&path, &data).unwrap();

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(1)
        .build()
        .unwrap();
    let mut actual = Vec::new();
    let output = pool
        .install(|| {
            scan_file(
                &ManagedReader::open(&path).unwrap(),
                0..data.len() as u64,
                vec![0; chunk_bytes],
                2,
                0,
                |_, _| false,
                |_, _, base_offset| {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    ScanBatch {
                        results: vec![base_offset],
                        discarded_results: 0,
                    }
                },
                |batch, _| {
                    actual.extend(batch);
                    Ok(())
                },
            )
        })
        .unwrap();

    let expected = (0..data.len())
        .step_by(chunk_bytes)
        .map(|offset| offset as u64)
        .collect::<Vec<_>>();
    actual.sort_unstable();
    assert_eq!(actual, expected);
    assert_eq!(output.read_operations, expected.len() as u64);
    let _ = std::fs::remove_file(path);
}

#[test]
fn short_job_sets_drain_with_overlap_and_no_spare_tail_buffers() {
    // Cover the inline read, fewer chunks than slots, and multiple waves
    // with a partial last chunk.
    let chunk = 64 * 1024;
    for chunks in [1, 3, 9] {
        let data = (0..chunk * chunks - 17)
            .map(|i| (i % 251) as u8)
            .collect::<Vec<_>>();
        let path = std::env::temp_dir().join(format!(
            "sunpack_iocp_short_{}_{}.bin",
            std::process::id(),
            chunks
        ));
        std::fs::write(&path, &data).unwrap();
        let mut pieces = Vec::new();
        let result = scan_file(
            &ManagedReader::open(&path).unwrap(),
            0..data.len() as u64,
            vec![0; chunk + 11],
            4,
            11,
            |_, _| false,
            |sample, carry, base| {
                let start = base as usize;
                assert_eq!(sample, &data[start..start + sample.len()]);
                ScanBatch {
                    results: (start + carry, sample[carry..].to_vec()),
                    discarded_results: 0,
                }
            },
            |piece, _| {
                pieces.push(piece);
                Ok(())
            },
        )
        .unwrap();
        pieces.sort_by_key(|(offset, _)| *offset);
        assert_eq!(
            pieces
                .into_iter()
                .flat_map(|(_, data)| data)
                .collect::<Vec<_>>(),
            data
        );
        assert_eq!(result.read_operations, chunks as u64);
        let _ = std::fs::remove_file(path);
    }
}

#[test]
fn promoted_view_keeps_logical_overlap_across_reversed_and_skipped_chunks() {
    use crate::io::view::{ReadView, Span, ViewMethod};
    let chunk = 64 * 1024;
    let bytes: Vec<u8> = (0..12 * chunk + 173).map(|i| ((i * 23 + i / 997) % 251) as u8).collect();
    let path = crate::test_support::temp_file("promoted_view", &bytes);
    let physical = ManagedReader::open(&path).unwrap();
    let n = bytes.len();
    let seam = 5 * chunk + 27;
    let view = Arc::new(ReadView {
        method: ViewMethod::Apate, depth: 1, generation: None, physical_size: n as u64,
        spans: vec![
            Span { start: (n - seam) as u64, end: n as u64, reverse: true },
            Span { start: 0, end: (n - seam) as u64, reverse: false },
        ],
    });
    let mapped = view.bind(&physical).unwrap();
    let expected: Vec<_> = bytes[n - seam..].iter().rev().chain(&bytes[..n - seam]).copied().collect();
    let mut starts = Vec::new();
    let result = scan_file(
        &mapped, (2 * chunk) as u64..n as u64, vec![0x33; chunk + 11], 4, 11,
        |start, _| start == (7 * chunk) as u64,
        |data, carry, base| {
            let base = base as usize;
            assert_eq!(carry, 11);
            assert_eq!(data, &expected[base..base + data.len()]);
            ScanBatch { results: base + carry, discarded_results: 0 }
        },
        |at, _| { starts.push(at); Ok(()) },
    ).unwrap();
    starts.sort_unstable();
    assert_eq!(starts, (2..13).filter(|&i| i != 7).map(|i| i * chunk).collect::<Vec<_>>());
    assert_eq!(result.read_operations, starts.len() as u64);
    drop((mapped, physical));
    std::fs::remove_file(path).unwrap();
}

#[test]
fn reversed_completions_are_hashed_in_range_order_without_unbounded_reordering() {
    use xxhash_rust::xxh3::{xxh3_128, Xxh3};
    let bytes: Vec<u8> = (0..600_037).map(|i| (i * 19 + i / 61) as u8).collect();
    let start = (4u64 << 30) + 37;
    let mut ordered = OrderedReads::new(start, false);
    let mut hash = Xxh3::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let mut slots = Vec::new();
        for _ in 0..2 {
            if offset == bytes.len() { break; }
            let end = (offset + 131_071).min(bytes.len());
            let mut slot = Box::new(IocpSlot::new(end - offset).unwrap());
            slot.buffer.copy_from_slice(&bytes[offset..end]);
            slot.read_start = start + offset as u64;
            slot.bytes_read = end - offset;
            slots.push(slot);
            offset = end;
        }
        if slots.len() == 2 {
            ordered.completed(slots.pop().unwrap());
            assert!(ordered.next().is_none(), "later completion must not reach hash first");
        }
        ordered.completed(slots.pop().unwrap());
        while let Some(slot) = ordered.next() {
            hash.update(&slot.buffer[..slot.bytes_read]);
        }
    }
    assert_eq!(ordered.next_offset, start + bytes.len() as u64);
    assert!(ordered.ready.iter().all(Option::is_none));
    assert_eq!(hash.digest128(), xxh3_128(&bytes));
}

#[test]
fn cancelling_pending_read_leaves_another_handle_on_shared_port_live() {
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_OUTBOUND;
    use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS};

    // An empty pipe deterministically leaves ReadFile pending, including on a
    // warm machine. Regular files alone cannot guarantee this interleaving.
    fn server(which: &str) -> (std::path::PathBuf, [File; 2]) {
        let path = std::path::PathBuf::from(format!(r"\\.\pipe\sunpack-iocp-{}-{which}", std::process::id()));
        let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        // NativeResourceGuard canonicalizes the path before the scan opens it.
        // Leave a second instance available for the actual overlapped handle.
        let writers = std::array::from_fn(|_| {
            let handle = unsafe {
                CreateNamedPipeW(name.as_ptr(), PIPE_ACCESS_OUTBOUND, PIPE_REJECT_REMOTE_CLIENTS,
                    2, 1024, 1024, 0, null())
            };
            assert_ne!(handle, INVALID_HANDLE_VALUE, "{}", io::Error::last_os_error());
            unsafe { File::from_raw_handle(handle) }
        });
        (path, writers)
    }
    let (first, _first_writer) = server("cancel");
    let (second, mut second_writer) = server("finish");
    let cancel = Cancellation::new();
    let mut aborted = cancel.run(|| FileReads::open(&first, SHARE_ALL, true, true, |_| ())).unwrap();
    let mut survivor = FileReads::open(&second, SHARE_ALL, true, true, |slot| slot.buffer[0]).unwrap();
    aborted.submit(Box::new(IocpSlot::new(1).unwrap())).unwrap();
    survivor.submit(Box::new(IocpSlot::new(1).unwrap())).unwrap();
    assert!(aborted.immediate.is_empty() && survivor.immediate.is_empty());
    cancel.cancel();
    let Err(error) = aborted.next() else { panic!("cancelled read completed"); };
    assert!(super::super::cancellation::is_cancellation(&error));
    drop(aborted);
    assert!(second_writer.iter_mut().any(|writer| writer.write_all(&[0x79]).is_ok()));
    assert_eq!(survivor.next().unwrap().1, 0x79);
}
