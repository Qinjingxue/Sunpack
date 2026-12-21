use super::*;

// New physical-format failures are independent of orchestration tests.
// Removing this loses header/length/CRC and byte-level tear coverage;
// all fixtures stay in memory and cost no fsync or process startup.
#[test]
fn frames_reject_corruption_and_recover_only_incomplete_tails() {
    let mut bytes = file_header(Kind::TaskWal).to_vec();
    let mut previous_header = file_header(Kind::TaskWal);
    previous_header[4..6].copy_from_slice(&3u16.to_le_bytes());
    assert!(Reader::new(Cursor::new(previous_header), Kind::TaskWal).is_err());
    append_frame(&mut bytes, &mut Vec::new(), 7, |out| {
        rmp_serde::encode::write(out, &vec!["雪", "payload"]).map_err(invalid)
    })
    .unwrap();
    let mut reader = Reader::new(Cursor::new(&bytes), Kind::TaskWal).unwrap();
    let transaction = reader.next(None).unwrap().unwrap();
    assert_eq!(transaction.seq, 7);
    assert_eq!(
        decode::<Vec<String>>(transaction.payload).unwrap(),
        ["雪", "payload"]
    );
    assert!(reader.next(None).unwrap().is_none());
    assert!(!reader.torn);
    for offset in [0, 4, 6, 8, 20, 28, bytes.len() - 1] {
        let mut damaged = bytes.clone();
        damaged[offset] ^= 1;
        let result =
            Reader::new(Cursor::new(damaged), Kind::TaskWal).and_then(|mut r| r.next(None).map(drop));
        assert!(result.is_err(), "undetected corruption at {offset}");
    }
    assert!(Reader::new(Cursor::new(&bytes), Kind::CatalogWal).is_err());
    for end in 0..bytes.len() {
        let mut reader = Reader::new(Cursor::new(&bytes[..end]), Kind::TaskWal).unwrap();
        assert!(reader.next(None).unwrap().is_none());
        assert!(reader.torn || end == 16);
        assert_eq!(reader.valid_end, if end < 16 { 0 } else { 16 });
    }
    let mut oversized = bytes.clone();
    oversized[16..20].copy_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(Reader::new(Cursor::new(oversized), Kind::TaskWal)
        .unwrap()
        .next(None)
        .is_err());
}

// Existing envelope tests use single-frame transactions. This covers
// spilled, fragmented replay followed by small records, plus transaction
// atomicity and payload release on EOF, a torn tail or corruption.
#[test]
fn fragmented_replay_releases_consumed_payload_and_commits_only_complete_transactions() {
    let mut bytes = file_header(Kind::TaskWal).to_vec();
    let mut buffer = Vec::new();
    append_frame(&mut bytes, &mut buffer, 1, |out| out.write_all(b"first")).unwrap();
    let first_end = bytes.len();
    let large = vec![0x5a; crate::io::scratch::MEMORY_BYTES + 17];
    append_frame(&mut bytes, &mut buffer, 2, |out| out.write_all(&large)).unwrap();
    let large_end = bytes.len();
    assert_eq!(framed_payload_bytes(large.len()), (large_end - first_end) as u64);
    append_frame(&mut bytes, &mut buffer, 3, |out| out.write_all(b"last")).unwrap();

    // A fragment that fills up after a preceding short record must retain its
    // own CRC and length, independent of how the payload was fed to the sink.
    let mut batched = Vec::new();
    let mut writer = FrameWriter::new(&mut batched, &mut buffer);
    writer.append(1, |out| out.write_all(b"first")).unwrap();
    writer.append(2, |out| large.chunks(3071).try_for_each(|part| out.write_all(part))).unwrap();
    writer.append(3, |out| out.write_all(b"last")).unwrap();
    assert_eq!(writer.finish().unwrap(), bytes.len() as u64 - FILE_HEADER_BYTES);
    assert!(batched == bytes[FILE_HEADER_BYTES as usize..]);
    drop(batched);

    let mut reader = Reader::new(Cursor::new(&bytes), Kind::TaskWal).unwrap();
    let first = reader.next(None).unwrap().unwrap();
    assert_eq!((first.seq, first.payload), (1, b"first".as_slice()));
    let second = reader.next(None).unwrap().unwrap();
    assert_eq!(second.seq, 2);
    assert_eq!(second.bytes, (large_end - first_end) as u64);
    assert_eq!(second.payload, large.as_slice());
    let last = reader.next(None).unwrap().unwrap();
    assert_eq!((last.seq, last.payload), (3, b"last".as_slice()));
    assert!(reader.next(None).unwrap().is_none());
    assert!(matches!(reader.payload, super::Payload::Buffered(0)));
    assert!(!reader.torn);
    assert_eq!(reader.valid_end, bytes.len() as u64);

    let mut checkpointed = Reader::new(Cursor::new(&bytes), Kind::TaskWal).unwrap();
    let last = checkpointed.next(Some(2)).unwrap().unwrap();
    assert_eq!((last.seq, last.payload), (3, b"last".as_slice()));
    assert_eq!(last.bytes, (bytes.len() - large_end) as u64);

    let mut torn = Reader::new(Cursor::new(&bytes[..large_end - 1]), Kind::TaskWal).unwrap();
    assert_eq!(torn.next(None).unwrap().unwrap().seq, 1);
    assert!(torn.next(None).unwrap().is_none());
    assert!(torn.torn);
    assert!(matches!(torn.payload, super::Payload::Buffered(0)));
    assert_eq!(torn.valid_end, first_end as u64);

    bytes[large_end - 1] ^= 1;
    let mut corrupt = Reader::new(Cursor::new(&bytes), Kind::TaskWal).unwrap();
    assert_eq!(corrupt.next(None).unwrap().unwrap().seq, 1);
    assert!(corrupt.next(Some(2)).is_err());
    assert!(matches!(corrupt.payload, super::Payload::Buffered(0)));
    assert_eq!(corrupt.valid_end, first_end as u64);
}

// No existing test checks checksum coverage of snapshot sequence metadata,
// trailing bytes and wrong file type together. Removing it loses that
// independent binary envelope coverage at negligible in-memory cost.
#[test]
fn snapshots_stream_and_validate_the_entire_envelope() {
    type Payload = (Vec<String>, (bool, Option<u8>, f64));
    let value: Payload = (vec!["雪".repeat(BUFFER_BYTES)], (true, None, 3.25));
    let mut file = Cursor::new(Vec::new());
    let len = write_snapshot(&mut file, Kind::TaskSnapshot, 19, |out| {
        rmp_serde::encode::write(out, &value).map_err(invalid)
    }).unwrap();
    assert_eq!(len, file.get_ref().len() as u64);
    let (seq, restored): (_, Payload) =
        read_snapshot(file.clone(), Kind::TaskSnapshot).unwrap();
    assert_eq!(seq, 19);
    assert_eq!(restored, value);
    assert!(read_snapshot::<_, Payload>(file.clone(), Kind::CatalogSnapshot).is_err());
    for offset in [0, 4, 6, 8, 16, 24, 32, 36, 40, len as usize - 1] {
        let mut damaged = file.clone();
        damaged.get_mut()[offset] ^= 1;
        assert!(read_snapshot::<_, Payload>(damaged, Kind::TaskSnapshot).is_err());
    }
    for end in [0, 15, 39, len as usize - 1] {
        let mut damaged = file.clone();
        damaged.get_mut().truncate(end);
        assert!(read_snapshot::<_, Payload>(damaged, Kind::TaskSnapshot).is_err());
    }
    file.get_mut().push(0);
    assert!(read_snapshot::<_, Payload>(file, Kind::TaskSnapshot).is_err());
}
