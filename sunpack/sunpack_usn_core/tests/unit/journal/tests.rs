use super::*;
use std::collections::HashSet;

fn directory_parents(ids: impl IntoIterator<Item = (u128, u16)>) -> DirectoryParents {
    let mut parents = DirectoryParents::default();
    for (id, index) in ids {
        parents.insert(id.to_le_bytes(), index);
    }
    parents
}

fn record(major: u16, file_id: u128, usn: i64, reason: u32) -> Vec<u8> {
    let (length, file_id_end, usn_offset, reason_offset) = match major {
        2 => (60usize, 16usize, 24usize, 40usize),
        3 => (80usize, 24usize, 40usize, 56usize),
        _ => unreachable!(),
    };
    let mut record = vec![0u8; length];
    record[0..4].copy_from_slice(&(length as u32).to_le_bytes());
    record[4..6].copy_from_slice(&major.to_le_bytes());
    record[8..file_id_end].copy_from_slice(&file_id.to_le_bytes()[..file_id_end - 8]);
    record[usn_offset..usn_offset + 8].copy_from_slice(&usn.to_le_bytes());
    record[reason_offset..reason_offset + 4].copy_from_slice(&reason.to_le_bytes());
    record
}

#[test]
fn sparse_directory_fragments_keep_last_index_without_dense_reservation() {
    let mut other = [0; FILE_ID_BYTES];
    other[FILE_ID_BYTES - 1] = 1;
    for period in [0, 2, 3] {
        let mut ids = [[0; FILE_ID_BYTES]; 1024];
        let mut parents = DirectoryParents::default();
        if period != 0 {
            for group in ids.rchunks_exact_mut(period) {
                group[0] = other;
                if period == 3 { group[1][0] = 1; }
            }
        } else {
            ids[1023] = other;
        }
        let total = usize::from(u16::MAX) + 1;
        for start in (0..total).step_by(ids.len()) {
            parents.insert_fragment(&ids, start, total);
            if period == 0 { ids[1023] = [0; FILE_ID_BYTES]; }
        }
        assert_eq!(parents.len(), period.max(2));
        assert!(parents.short.capacity() + parents.wide.capacity() <= 4 * parents.len());
        assert_eq!(parents.get(&[0; FILE_ID_BYTES]), Some(u16::MAX));
        let last_other = if period == 0 { 1023 } else { (total - period) as u16 };
        assert_eq!(parents.get(&other), Some(last_other));
    }
}

#[test]
fn probe_creates_journal_only_for_not_active_error() {
    use std::cell::Cell;
    let queries = Cell::new(0);
    let creates = Cell::new(0);
    let result = query_or_create_journal(
        || {
            queries.set(queries.get() + 1);
            if queries.get() <= 2 {
                Err(io::Error::from_raw_os_error(ERROR_JOURNAL_NOT_ACTIVE))
            } else {
                Ok((42, 100))
            }
        },
        || {
            creates.set(creates.get() + 1);
            Ok(())
        },
    );
    assert_eq!(result.unwrap(), (42, 100));
    assert_eq!((queries.get(), creates.get()), (3, 1));

    assert_eq!(
        query_or_create_journal(|| Ok((7, 50)), || panic!("journal already exists")).unwrap(),
        (7, 50)
    );
    let mut queries = [Err(io::Error::from_raw_os_error(ERROR_JOURNAL_NOT_ACTIVE)), Ok((7, 50))].into_iter();
    assert_eq!(
        query_or_create_journal(|| queries.next().unwrap(), || panic!("another probe created the journal")).unwrap(),
        (7, 50)
    );
    let error = query_or_create_journal(
        || Err(io::Error::from_raw_os_error(5)),
        || panic!("unrelated errors must not create journals"),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(5));
}

#[test]
fn probe_propagates_create_or_requery_failures() {
    let error = query_or_create_journal(
        || Err(io::Error::from_raw_os_error(ERROR_JOURNAL_NOT_ACTIVE)),
        || Err(io::Error::from_raw_os_error(5)),
    )
    .unwrap_err();
    assert_eq!(error.raw_os_error(), Some(5));

    let queries = std::cell::Cell::new(0);
    let error = query_or_create_journal(
        || {
            queries.set(queries.get() + 1);
            Err(io::Error::from_raw_os_error(ERROR_JOURNAL_NOT_ACTIVE))
        },
        || Ok(()),
    )
    .unwrap_err();
    assert_eq!(queries.get(), 3);
    assert_eq!(error.raw_os_error(), Some(ERROR_JOURNAL_NOT_ACTIVE));
}

#[test]
fn validates_only_volume_guid_device_paths() {
    assert!(validate_volume_guid(r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}").is_ok());
    assert!(validate_volume_guid(r"\\.\PhysicalDrive0").is_err());
    assert!(validate_volume_guid(r"C:").is_err());
}

#[test]
fn scans_v2_and_v3_reasons_between_usn_bounds() {
    for major in [2u16, 3] {
        let expected = if major == 2 { 0x0807060504030201 } else { (7u128 << 64) | 0x1234 };
        let mut page = 104i64.to_le_bytes().to_vec();
        page.extend(record(major, expected, 100, 0x01));
        page.extend(record(major, expected ^ 1, 101, 0x08));
        page.extend(record(major, expected, 101, 0x02));
        page.extend(record(major, expected, 102, USN_REASON_CLOSE | 0x10));
        page.extend(record(major, expected, 103, 0x04));
        // The rest of a kernel page belongs to later changes.
        page.push(0);
        // FILE_ID_INFO presents the 64-bit NTFS ID zero-extended even for a V2 record.
        let reasons = scan_change_reasons(file_id_value(&expected.to_le_bytes()), 100, 102, |start, output| {
            assert_eq!(start, 100);
            assert_eq!(output.len(), SMALL_JOURNAL_BYTES);
            output[..page.len()].copy_from_slice(&page);
            Ok(page.len())
        }).unwrap();
        assert_eq!(reasons.all, USN_REASON_CLOSE | 0x12);
        assert_eq!(reasons.without_close, 0x02);
        let mut incomplete = 103i64.to_le_bytes().to_vec();
        incomplete.extend(record(major, expected, 101, 0x02));
        incomplete.extend(record(major, expected ^ 1, 102, 0x04));
        let error = scan_change_reasons(expected, 100, 102, |_, output| {
            if output.len() < JOURNAL_BUFFER_BYTES {
                return Err(io::Error::from_raw_os_error(ERROR_MORE_DATA as i32));
            }
            output[..incomplete.len()].copy_from_slice(&incomplete);
            Ok(incomplete.len())
        }).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}

#[test]
fn directory_recovery_dispatches_ids_and_requires_reliable_names() {
    // Reason parsing tests never exercise parent dispatch, both rename names,
    // or nameless/unknown records. This one in-memory case covers that gap.
    let mut scratch = Default::default();
    for (major, high) in [(2, 0), (3, 0), (3, 7u128 << 64)] {
        let other_width = if high == 0 { 7u128 << 64 } else { 0 };
        let parents = directory_parents([(high | 11, 0), (high | 22, 1), (other_width | 11, 2)]);
        let width = if major == 2 { 8 } else { 16 };
        let mut single = DirectoryParents::default();
        single.insert_fragment(&[(high | 11).to_le_bytes()], 0, 1);
        assert_eq!(single.get(&(high | 11).to_le_bytes()[..width]), Some(0));
        assert_eq!(single.get(&(other_width | 11).to_le_bytes()), None);
        let base = if major == 2 { 60 } else { 76 };
        let length_offset = if major == 2 { 56 } else { 72 };
        for name in ["Old.opaque", "New.001", "新🔐.002"] {
            let mut row = record(major, high | 22, 100, 0x1000);
            row.resize(base, 0);
            row[8 + width..8 + 2 * width].copy_from_slice(&(high | 11).to_le_bytes()[..width]);
            let encoded: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            row[length_offset..length_offset + 2]
                .copy_from_slice(&(encoded.len() as u16).to_le_bytes());
            row[length_offset + 2..length_offset + 4]
                .copy_from_slice(&(base as u16).to_le_bytes());
            row.extend_from_slice(&encoded);
            let size = row.len() as u32;
            row[..4].copy_from_slice(&size.to_le_bytes());
            let changes = record_directory_changes(&mut row.as_slice(), &parents, 100, 101, &mut scratch)
                .unwrap().changes;
            assert_eq!(changes, [Some((1, "")), Some((0, name))]);
            let changes = record_directory_changes(&mut row.as_slice(), &parents, 99, 100, &mut scratch)
                .unwrap().changes;
            assert_eq!(changes, [None; 2]);
            row[base..base + 2].copy_from_slice(&0xdc00u16.to_le_bytes());
            assert!(record_directory_changes(
                &mut row.as_slice(),
                &parents,
                100,
                101,
                &mut scratch,
            )
            .is_err());
            row[length_offset..length_offset + 2].copy_from_slice(&1u16.to_le_bytes());
            assert!(record_directory_changes(
                &mut row.as_slice(),
                &parents,
                100,
                101,
                &mut scratch,
            )
            .is_err());
        }
    }
    let parents = directory_parents([(11, 0)]);
    let mut unsupported = record(3, 33, 100, 1);
    unsupported[4..6].copy_from_slice(&4u16.to_le_bytes());
    assert!(matches!(
        record_directory_changes(&mut unsupported.as_slice(), &parents, 100, 101, &mut scratch),
        Err(error) if error.kind() == io::ErrorKind::Unsupported
    ));
}

#[test]
fn directory_recovery_pages_preserve_names_and_resume_whole_records() {
    // Record-only tests cannot catch lost entries when a reused buffer is
    // drained across journal reads or a response page ends mid-buffer.
    let mut records = Vec::new();
    let mut expected = HashSet::new();
    let mut parents = directory_parents([(11, 0)]);
    // Revisit the first entry out of order so the page break also exercises
    // rollback while the ordering links are live.
    for index in (0..2u16).chain([0]).chain(2..600) {
        let id = u128::from(index) + 22;
        parents.insert(id.to_le_bytes(), index + 1);
        expected.insert((u32::from(index) + 1, String::new()));
        let name = format!("{index:04}-{}-新🔐.001", "x".repeat(120));
        expected.insert((0, name.clone()));
        for _ in 0..2 {
            let mut row = record(2, id, records.len() as i64, 0x1000);
            row[16..24].copy_from_slice(&11u64.to_le_bytes());
            let encoded: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
            row[56..58].copy_from_slice(&(encoded.len() as u16).to_le_bytes());
            row[58..60].copy_from_slice(&60u16.to_le_bytes());
            row.extend_from_slice(&encoded);
            let length = row.len() as u32;
            row[..4].copy_from_slice(&length.to_le_bytes());
            records.push(row);
        }
    }
    let end_usn = records.len() as i64;
    records.push(record(2, 22, end_usn, 0x1000));
    records.push(vec![0]);
    let mut cursor = 0;
    let mut actual = HashSet::new();
    let mut pages = 0;
    while cursor < end_usn {
        let page = scan_directories_page(
            &parents,
            cursor,
            end_usn,
            |start, output| {
                let mut index = start as usize;
                let mut used = 8;
                while let Some(row) = records.get(index) {
                    if used + row.len() > output.len() {
                        break;
                    }
                    output[used..used + row.len()].copy_from_slice(row);
                    used += row.len();
                    index += 1;
                }
                output[..8].copy_from_slice(&(index as i64).to_le_bytes());
                Ok(used)
            },
        )
        .unwrap();
        assert!(page.next_usn > cursor && page.next_usn <= end_usn);
        assert!(page.payload.len() <= MAX_DIRECTORY_RESPONSE_BYTES);
        let mut distinct = HashSet::new();
        let mut input = page.payload.as_slice();
        for _ in 0..page.count {
            let index = u32::from_le_bytes(input[..4].try_into().unwrap());
            let length = u32::from_le_bytes(input[4..8].try_into().unwrap()) as usize;
            let name = std::str::from_utf8(&input[8..8 + length]).unwrap();
            assert!(distinct.insert((index, name.to_owned())));
            input = &input[8 + length..];
        }
        assert!(input.is_empty());
        // Each directory and name occur together.
        // A full page must defer both even if the directory alone would fit.
        assert_eq!(distinct.len() % 2, 0);
        assert!(actual.is_disjoint(&distinct));
        actual.extend(distinct);
        cursor = page.next_usn;
        pages += 1;
    }
    assert!(pages > 1);
    assert_eq!(actual, expected);
}

#[test]
fn directory_page_keeps_distinct_names_with_the_same_hash() {
    let mut page = DirectoryPageBuilder::default();
    let first = (2, "same-length.7z");
    let second = (2, "same-length.01");
    let other_parent = (3, second.1);
    for change in [first, second, other_parent, second, first, first] {
        // Two colliding names and a third whose initial slot is already
        // occupied by the second. Exercise wraparound without a hash seed.
        let hash = if change == other_parent { 0 } else { u64::MAX };
        assert!(page.try_append(hash, change));
    }
    let page = page.finish(2);
    assert_eq!(page.count, 3);
    let mut payload = page.payload.as_slice();
    for (parent, name) in [other_parent, second, first] {
        assert_eq!(payload[..4], parent.to_le_bytes());
        assert_eq!(&payload[8..8 + name.len()], name.as_bytes());
        payload = &payload[8 + name.len()..];
    }
    assert!(payload.is_empty());

    // Watch folds these spellings into one key and filters the last one.
    let mut renamed = DirectoryPageBuilder::default();
    for name in ["A.zip", "a.zip", "A.zip"] {
        assert!(renamed.try_append(0, (2, name)));
    }
    let renamed = renamed.finish(3);
    assert_eq!(renamed.count, 2);
    assert!(renamed.payload.ends_with(b"A.zip"));
}

#[test]
fn journal_request_preserves_record_aligned_start_usn() {
    let request = read_usn_journal_request(8_192, 42);
    assert_eq!(request.start_usn, 8_192);
    assert_eq!(request.usn_journal_id, 42);
    // Verify the Windows ABI, including the V1 extension beyond the V0 prefix.
    assert_eq!(std::mem::size_of_val(&request), 48);
    assert_eq!(std::mem::offset_of!(ReadUsnJournalData, min_major_version), 40);
    assert_eq!((request.min_major_version, request.max_major_version), (2, 3));
    assert_eq!((request.timeout, request.bytes_to_wait_for), (0, 0));
}
