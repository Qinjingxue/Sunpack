use aes::cipher::{block_padding::NoPadding, KeyIvInit};
use super::*;
use crate::analysis_native::volume_anchor::{
    probe_volume_anchor_reader_at_offset, resolve_encrypted_relation_anchor,
};
use crate::io::archive_state::{VolumeAttemptPlan, VolumeDomain, VolumeLayout, VolumeSlot};
use aes::cipher::BlockModeEncrypt;

fn vint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}
fn rar5_block(body: &[u8]) -> Vec<u8> {
    let mut bytes = vint(body.len() as u64);
    bytes.extend(body);
    let mut full = crc32(&bytes).to_le_bytes().to_vec();
    full.extend(bytes);
    full
}
fn rar4_block(kind: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut header = vec![0, 0, kind];
    header.extend(flags.to_le_bytes());
    header.extend(((7 + body.len()) as u16).to_le_bytes());
    header.extend(body);
    let crc = crc32(&header[2..]) as u16;
    header[..2].copy_from_slice(&crc.to_le_bytes());
    header
}

// Existing encrypted fixtures have small headers and no RAR4 ENDARC ID.
// This single lifecycle case covers both missing facts without extraction
// or payload-sized I/O, including a carrier and incomplete ciphertext.
#[test]
fn encrypted_relation_headers_keep_volume_identity_at_declared_extents() {
    let salt = [0x73u8; 8];
    let (key, iv) = derive_rar3_key_iv("secret", Some(&salt)).unwrap();
    let mut end = rar4_block(0x7b, 8, &2u16.to_le_bytes());
    end.resize(16, 0);
    let ciphertext = cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
        .encrypt_padded::<NoPadding>(&mut end, 16)
        .unwrap();
    let mut data = vec![0x77; 37];
    data.extend(RAR4_SIGNATURE);
    data.extend(rar4_block(0x73, 0x91, &[0; 6]));
    data.extend(salt);
    data.extend(ciphertext);
    let passwords = [Arc::from("secret")];
    let reader = ManagedReader::from_bytes(data.clone(), Default::default());
    let anchor = probe_volume_anchor_reader_at_offset(&reader, "", 37, "rar").unwrap();
    let (anchor, matched) = resolve_encrypted_relation_anchor(&anchor, &reader, &passwords, true, None).unwrap();
    assert_eq!(matched, Some(0));
    assert_eq!(anchor.internal_volume_number, Some(3));
    assert_eq!(anchor.relation_has_next, Some(false));

    // The shared search retains ordered candidate semantics in its parallel
    // path, and its first-block proof transfers through the existing plan API.
    let parallel: Vec<Arc<str>> = ["wrong-a", "wrong-b", "secret", "secret", "wrong-c"]
        .into_iter().map(Arc::from).collect();
    assert!(matches!(probe_header_passwords(&reader, 37, &parallel, true, None).unwrap(),
        HeaderPassword::Matched(2, _)));
    assert!(matches!(probe_header_passwords(&reader, 37, &parallel[..2], true, None).unwrap(),
        HeaderPassword::Inconclusive));
    assert!(matches!(probe_header_passwords(&reader, 37, &[], true, None).unwrap(),
        HeaderPassword::Inconclusive));
    let offset = prepare_rar4_encrypted_headers(&reader, 37).unwrap().unwrap();
    let path = crate::test_support::temp_file("rar4_hp_carrier", &data);
    let range = InputExtent { unconfirmed_volume: false,
        view: None,
        path: path.to_string_lossy().into_owned(), start: 37, end: Some(data.len() as u64),
    };
    let ranges = parse_ranges(std::iter::once(&range), &[]).unwrap();
    let context = prepare_rar_ranges(&ranges).unwrap_or_else(|_| panic!("encrypted RAR4 carrier"));
    let mut proof = None;
    assert_eq!(context.verify(&passwords, Some(&mut proof)).unwrap().matched_index, Some(0));
    assert!(matches!(proof, Some(RarProvenKey::Rar4 { .. })));
    let mut carrier = data.clone();
    carrier.resize(96 * 1024, 0x77);
    let carrier = ManagedReader::from_bytes(carrier, Default::default());
    assert!(matches!(probe_header_passwords(&carrier, 37, &passwords, true, proof.as_ref()).unwrap(),
        HeaderPassword::Matched(0, RarTerminalProof { terminal: Some(_), .. })));
    assert!(carrier.stats().read_bytes < 128, "verified key should read only the header");
    drop(context);
    drop(ranges);
    std::fs::remove_file(path).unwrap();

    // A second genuine header has a separate salt and can confirm a weak
    // initial hit. A single ENDARC or corrupted successor stays weak.
    let next_salt = [0xb8; 8];
    let (key2, iv2) = derive_rar3_key_iv("secret", Some(&next_salt)).unwrap();
    let seal = |mut header: Vec<u8>, key: [u8; 16], iv: [u8; 16]| {
        let size = header.len().next_multiple_of(16);
        header.resize(size, 0);
        cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
            .encrypt_padded::<NoPadding>(&mut header, size).unwrap();
        header
    };
    let mut two_headers = data[37..offset as usize].to_vec();
    two_headers.extend(salt);
    two_headers.extend(seal(rar4_block(0x75, 0, &[]), key, iv));
    two_headers.extend(next_salt);
    two_headers.extend(seal(rar4_block(0x7b, 0, &[]), key2, iv2));
    let verify = |bytes: Vec<u8>| {
        let reader = ManagedReader::from_bytes(bytes, Default::default());
        prepare_rar_ranges(&[RangeSpec::entire(&reader)]).unwrap_or_else(|_| panic!("RAR4 header proof"))
            .verify(&passwords, None).unwrap()
    };
    assert_eq!(verify(two_headers.clone()).final_confirmation_required, Some(false));
    *two_headers.last_mut().unwrap() ^= 1;
    assert_eq!(verify(two_headers).final_confirmation_required, Some(true));

    let mut comment = rar4_block(0x75, 0, &[0, 0, 0, 0, 0, 0]);
    let mut fields = vec![0; 25];
    fields[19..21].copy_from_slice(&1u16.to_le_bytes());
    fields.extend([b'x', 0, 0x90, 0x15]); // Name and one extended mtime digit.
    let mut file_header = rar4_block(0x74, 0x9000 | RAR4_FILE_COMMENT, &fields);
    let header_size = (file_header.len() + comment.len()) as u16;
    file_header[5..7].copy_from_slice(&header_size.to_le_bytes());
    let header_crc = crc32(&file_header[2..]) as u16;
    file_header[..2].copy_from_slice(&header_crc.to_le_bytes());
    file_header.append(&mut comment);
    let mut commented = data[37..offset as usize].to_vec();
    commented.extend(salt);
    commented.extend(seal(file_header, key, iv));
    commented.extend(next_salt);
    commented.extend(seal(rar4_block(0x7b, 0, &[]), key2, iv2));
    let result = verify(commented);
    assert_eq!((result.matched_index, result.final_confirmation_required), (Some(0), Some(false)));

    // A short encrypted header at the end of the first byte-split part is
    // useful even when every undecided tail is unavailable.
    let split_head = [RAR4_SIGNATURE, &rar4_block(0x73, RAR4_MAIN_HEADER_PASSWORD, &[0; 6]), &data[offset as usize..]].concat();
    let head = crate::test_support::temp_file("rar4_split_short_header", &split_head);
    let mut sources = vec![InputExtent { unconfirmed_volume: false,
        view: None,
        path: head.to_string_lossy().into_owned(), start: 0, end: Some(split_head.len() as u64),
    }];
    for length in [17, 71] {
        sources.push(InputExtent { unconfirmed_volume: false,
            view: None,
            path: head.with_extension(format!("missing-{length}")).to_string_lossy().into_owned(),
            start: 0, end: Some(length),
        });
    }
    let slot = |number, domain| VolumeSlot { number, canonical_name: format!("part.{number}"), domain };
    let plan = Arc::new(VolumeAttemptPlan {
        sources: sources.into_boxed_slice(),
        layouts: vec![VolumeLayout { minimum_slots: 0, slots: vec![slot(1, 0), slot(2, 1)].into_boxed_slice() }].into_boxed_slice(),
        domains: [vec![0], vec![1, 2]].into_iter().map(|choices| VolumeDomain { choices: Arc::new(choices) }).collect(),
        head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
    });
    let result = rar_fast_verify_passwords_from_attempts(&mut Preparation::default(), &plan.sources[0],
        &plan, &parallel, &[], false).unwrap();
    assert_eq!((result.matched_indices.as_slice(), result.final_confirmation_required), (&[2, 3][..], Some(true)), "{}", result.message);
    std::fs::remove_file(head).unwrap();

    let unrelated = RarProvenKey::Rar4 { salt: [0; 8], key: [0; 16], iv: [0; 16] };
    assert!(matches!(probe_header_passwords(&reader, 37, &passwords, true, Some(&unrelated)).unwrap(),
        HeaderPassword::Matched(0, _)));
    let encrypted_fixture = |mut header: Vec<u8>| {
        let size = (header.len() + 15) & !15;
        header.resize(size, 0);
        cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
            .encrypt_padded::<NoPadding>(&mut header, size).unwrap();
        let mut bytes = data[..offset as usize + 8].to_vec();
        bytes.extend(header);
        ManagedReader::from_bytes(bytes, Default::default())
    };
    let missing_tail = encrypted_fixture(rar4_block(0x75, 0, &[]));
    assert!(matches!(probe_header_passwords(&missing_tail, 37, &passwords, true, None).unwrap(),
        HeaderPassword::Matched(0, RarTerminalProof { password_matched: true, terminal: None, .. })));
    let large = encrypted_fixture(rar4_block(0x7b, 0, &vec![0; 65528]));
    assert!(matches!(probe_header_passwords(&large, 37, &passwords, true, None).unwrap(),
        HeaderPassword::Matched(0, RarTerminalProof { terminal: Some(_), .. })));

    // A CRC-valid first header is password evidence even when its data layout
    // is incomplete. Boundary discovery must not turn that into a rejection.
    let mut broken = rar4_block(0x74, 0, &[]);
    broken.resize(16, 0);
    cbc::Encryptor::<Aes128>::new(&key.into(), &iv.into())
        .encrypt_padded::<NoPadding>(&mut broken, 16).unwrap();
    data.truncate(offset as usize + 8);
    data.extend(broken);
    let incomplete = ManagedReader::from_bytes(data.clone(), Default::default());
    assert!(matches!(probe_header_passwords(&incomplete, 37, &passwords, true, None).unwrap(),
        HeaderPassword::Matched(0, RarTerminalProof { password_matched: true, terminal: None, .. })));
    data.truncate(data.len() - 1);
    let short = ManagedReader::from_bytes(data, Default::default());
    assert!(matches!(probe_header_passwords(&short, 37, &passwords, true, None).unwrap(),
        HeaderPassword::Inconclusive));

    let mut extra_body = vec![2, 1];
    extra_body.extend(vint(600));
    extra_body.extend(vec![b'a'; 600]);
    let mut extra = vint(extra_body.len() as u64);
    extra.extend(extra_body);
    let mut main = vec![1, 1];
    main.extend(vint(extra.len() as u64));
    main.extend([3, 2]);
    main.extend(extra);
    let mut plaintext = rar5_block(&main);
    let len = (plaintext.len() + 15) & !15;
    plaintext.resize(len, 0);
    let salt = [0x65u8; 16];
    let iv = [0x76u8; 16];
    let mut key = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"secret", &salt, 16, &mut key);
    let ciphertext = cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
        .encrypt_padded::<NoPadding>(&mut plaintext, len)
        .unwrap();
    let mut encryption = vec![4, 0, 0, 0, 4];
    encryption.extend(salt);
    let mut data = RAR5_SIGNATURE.to_vec();
    data.extend(rar5_block(&encryption));
    data.extend(iv);
    data.extend(ciphertext);
    let reader = ManagedReader::from_bytes(data.clone(), Default::default());
    let anchor = probe_volume_anchor_reader_at_offset(&reader, "", 0, "rar").unwrap();
    let (anchor, matched) = resolve_encrypted_relation_anchor(&anchor, &reader, &passwords, true, None).unwrap();
    assert_eq!(matched, Some(0));
    assert_eq!(anchor.internal_volume_number, Some(3), "{}", anchor.error);

    // A large unrelated member after this encrypted header must not enter
    // preparation or be retained for the password batch.
    let mut large = data.clone();
    large.resize(4 * 1024 * 1024, 0x65);
    let bounded = ManagedReader::from_bytes(large, Default::default());
    let context = prepare_rar_ranges(&[RangeSpec::entire(&bounded)]).unwrap_or_else(|_| panic!("no-check header proof"));
    let match_result = context.verify(&parallel, None).unwrap();
    assert_eq!(match_result.matched_index, Some(2));
    assert_eq!(match_result.final_confirmation_required, Some(false));
    assert_eq!(match_result.match_evidence, Some("rar5_header_crc32"));
    assert!(bounded.stats().read_bytes < 4096, "{}", bounded.stats().read_bytes);

    // An uncertain raw split must not project the next disk merely to
    // prepare an encrypted header. Its first block can complete a short CRC.
    let start = data.len() - len;
    let projected = |archive: &[u8]| {
        prepare_rar(|offset, size, _| {
            let start = offset as usize;
            assert!(start + size <= archive.len());
            Ok(archive[start..start + size].to_vec())
        }).unwrap_or_else(|_| panic!("encrypted header prefix"))
            .verify(&parallel, None).unwrap()
    };
    let long = projected(&data[..start + 16]);
    assert_eq!((long.matched_index, long.final_confirmation_required), (Some(2), Some(true)));
    let mut short = rar5_block(&[1, 0, 0]);
    short.resize(16, 0);
    cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
        .encrypt_padded::<NoPadding>(&mut short, 16).unwrap();
    let mut first_disk = data[..start].to_vec();
    first_disk.extend(short);
    let short = projected(&first_disk);
    assert_eq!((short.matched_index, short.final_confirmation_required), (Some(2), Some(false)));

    // The normal attempt dispatcher resolves a first cipher block split
    // between two disks, while both unrelated tail choices are absent.
    let split = first_disk.len() - 5;
    let paths = [crate::test_support::temp_file("rar5_split_head", &first_disk[..split]),
        crate::test_support::temp_file("rar5_split_ciphertext", &first_disk[split..])];
    let mut sources: Vec<_> = paths.iter().map(|path| InputExtent { unconfirmed_volume: false,
        view: None,
        path: path.to_string_lossy().into_owned(), start: 0, end: Some(path.metadata().unwrap().len()),
    }).collect();
    for len in [17, 431] {
        sources.push(InputExtent { unconfirmed_volume: false, view: None, path: paths[0].with_extension(format!("missing-{len}")).to_string_lossy().into_owned(),
            start: 0, end: Some(len) });
    }
    let plan = Arc::new(VolumeAttemptPlan {
        sources: sources.into_boxed_slice(),
        layouts: vec![VolumeLayout { minimum_slots: 0, slots: (0..3).map(|i| VolumeSlot {
            number: 1 + i as u32, canonical_name: format!("part.{i}"), domain: i,
        }).collect() }].into_boxed_slice(),
        domains: [vec![0], vec![1], vec![2, 3]].into_iter().map(|choices| VolumeDomain { choices: Arc::new(choices) }).collect(),
        head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
    });
    let result = rar_fast_verify_passwords_from_attempts(&mut Preparation::default(), &plan.sources[0],
        &plan, &parallel, &[], false).unwrap();
    assert_eq!((result.matched_index, result.final_confirmation_required), (Some(2), Some(false)), "{}", result.message);
    for path in paths { std::fs::remove_file(path).unwrap(); }

    // The two encrypted header CRCs split the active projection. Keep equal
    // bodies with different padding and remove candidates that contradict
    // either header, even though the first AES block selected no source.
    let tail_iv = [0x35u8; 16];
    let terminal = |corrupt| {
        let mut bytes = rar5_block(&[5, 0, 0]);
        if corrupt { bytes[0] ^= 0x01; }
        bytes.resize(16, 0);
        cbc::Encryptor::<Aes256>::new(&key.into(), &tail_iv.into())
            .encrypt_padded::<NoPadding>(&mut bytes, 16).unwrap();
        bytes
    };
    let body = [&data[start + 16..], &tail_iv[..], &terminal(false)].concat();
    let mut broken = body.clone();
    broken[0] ^= 0x80;
    let bad_successor = [&data[start + 16..], &tail_iv[..], &terminal(true)].concat();
    let paths = [
        crate::test_support::temp_file("rar5_active_prefix", &data[..start + 16]),
        crate::test_support::temp_file("rar5_active_bad_body", &broken),
        crate::test_support::temp_file("rar5_active_body_a", &[body.as_slice(), &[0x5a]].concat()),
        crate::test_support::temp_file("rar5_active_bad_successor", &bad_successor),
        crate::test_support::temp_file("rar5_active_body_b", &[body.as_slice(), &[0xa5]].concat()),
    ];
    let sources: Vec<_> = paths.iter().map(|path| InputExtent { unconfirmed_volume: false, view: None, path: path.to_string_lossy().into_owned(),
        start: 0, end: Some(path.metadata().unwrap().len()) }).collect();
    let cut = Arc::new(VolumeAttemptPlan {
        sources: sources.into_boxed_slice(),
        layouts: vec![VolumeLayout { minimum_slots: 0, slots: (0..2).map(|i| VolumeSlot {
            number: i as u32 + 1, canonical_name: format!("part.{}", i + 1), domain: i,
        }).collect() }].into_boxed_slice(),
        domains: [vec![0], vec![1, 2, 3, 4]].into_iter().map(|choices| VolumeDomain { choices: Arc::new(choices) }).collect(),
        head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
    });
    let result = rar_fast_verify_passwords_from_attempts(&mut Preparation::default(), &cut.sources[0],
        &cut, &parallel, &[], false).unwrap();
    assert_eq!((result.matched_index, result.final_confirmation_required), (Some(2), Some(false)), "{}", result.message);
    let remaining = result.volume_attempts.expect("CRC rejected the bad volume candidate");
    let domains = remaining.layouts.iter().flat_map(|layout| {
        remaining.domains[layout.slots[1].domain].choices.iter()
            .map(|&index| remaining.sources[index].path.as_str())
    }).collect::<Vec<_>>();
    assert_eq!(domains, [cut.sources[2].path.as_str(), cut.sources[4].path.as_str()]);
    for path in paths { std::fs::remove_file(path).unwrap(); }

    data.truncate(300);
    let reader = ManagedReader::from_bytes(data, Default::default());
    let anchor = probe_volume_anchor_reader_at_offset(&reader, "", 0, "rar").unwrap();
    let (anchor, matched) = resolve_encrypted_relation_anchor(&anchor, &reader, &passwords, true, None).unwrap();
    assert!(matched.is_none() && anchor.needs_password);
    assert!(!anchor.wrong_password);
}

// Real fixtures normally carry the optional quick check. This exercises the
// no-check compressed stream path and the boundaries that prohibit using it.
#[test]
fn rar5_no_check_stream_prefix_is_weak_and_requires_a_real_start() {
    let salt = [0x41; 16];
    let iv = [0x62; 16];
    let mut key = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"secret", &salt, 16, &mut key);
    let encrypt = |block: &mut [u8]| {
        let size = block.len();
        cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
            .encrypt_padded::<NoPadding>(block, size).unwrap();
    };
    let mut block = [0u8; 16];
    block[0] = 0x40;
    block[1] = 0x1a; // Legal empty final block, reusing solid tables.
    encrypt(&mut block);
    let make = |split: u8, method: u64, version: u64, block: &[u8]| {
        let mut encryption = vec![1, 0, 0, 4]; // extra type, version, flags, KDF log
        encryption.extend(salt); encryption.extend(iv);
        let mut extra = vint(encryption.len() as u64); extra.extend(encryption);
        let mut file = vec![2, 3 | split];
        file.extend(vint(extra.len() as u64)); file.extend(vint(block.len() as u64));
        file.extend([0, 0, 0]); // file flags, unpack size, attributes
        file.extend(vint(method << 7 | 0x40 | version)); // solid
        file.extend([0, 1, b'x']); file.extend(extra);
        let mut bytes = RAR5_SIGNATURE.to_vec();
        let next = u8::from(split & 16 != 0);
        bytes.extend(rar5_block(&[1, 0, next])); bytes.extend(rar5_block(&file));
        bytes.extend(block); bytes.extend(rar5_block(&[5, 0, next])); bytes
    };
    let prepare = |bytes: Vec<u8>| {
        let reader = ManagedReader::from_bytes(bytes, Default::default());
        prepare_rar(|offset, size, _| Ok(reader.read_at(offset, size).unwrap()))
    };
    let context = prepare(make(0, 1, 0, &block)).unwrap_or_else(|_| panic!("compressed first block"));
    let candidates = [Arc::from("wrong"), Arc::from("secret"), Arc::from("secret")];
    let result = context.verify(&candidates, None).unwrap();
    assert_eq!(result.matched_indices, [1, 2]);
    assert_eq!(result.final_confirmation_required, Some(true));
    assert_eq!(result.match_evidence, Some("rar5_compressed_block"));
    // A missing middle disk and a stored first member do not make a
    // later independent RAR7-compatible compressed member unreadable.
    let volumes = VolumeSet::new([make(0, 0, 0, &block), make(0, 1, 1, &block)].into_iter().enumerate().map(|(i, data)|
        crate::password::input::VolumeSpec { reader: ManagedReader::from_bytes(data, Default::default()),
            number: 1 + (2 * i) as u32, start: 0, end: None }).collect());
    let later = native_volumes::prepare_fixed(&volumes, &[], &[]).unwrap_or_else(|_| panic!("independent later member"));
    assert_eq!(later.verify(&candidates, None).unwrap().matched_indices, [1, 2]);
    // The first two disks provide only 10 bytes of the first AES block.
    // Disk 3 is missing, but disk 4 has an independent readable member.
    let continuation = [RAR5_SIGNATURE, &rar5_block(&[1, 0, 3, 1]),
        &rar5_block(&[2, 26, 2, 0, 0, 0, 0xc0, 1, 0, 1, b'x']), &block[8..10],
        &rar5_block(&[5, 0, 1])].concat();
    let tail = make(0, 1, 1, &block);
    let parts: Vec<_> = [make(16, 1, 0, &block[..8]), continuation, tail].into_iter().zip([1, 2, 4])
        .map(|(data, number)| {
            let path = crate::test_support::temp_file("rar5_missing_native_cipher_block", &data);
            let mut part = InputPart::range(InputExtent { unconfirmed_volume: false,
                view: None,
                path: path.to_string_lossy().into_owned(), start: 0, end: Some(data.len() as u64),
            });
            part.volume_number = Some(number);
            part.canonical_name = format!("part{number}.rar");
            part
        }).collect();
    for count in [2, 3] {
        let parts = &parts[..count];
        let plan = Arc::new(VolumeAttemptPlan {
            sources: parts.iter().map(|part| part.extent.clone()).collect(),
            layouts: Box::new([VolumeLayout {
                minimum_slots: 0,
                slots: parts.iter().enumerate().map(|(domain, part)| VolumeSlot {
                    number: part.volume_number.unwrap(), canonical_name: part.canonical_name.clone(), domain,
                }).collect(),
            }]),
            domains: (0..count).map(|source| VolumeDomain { choices: Arc::new(vec![source]) }).collect(),
            head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
        });
        let mut preparation = Preparation::default();
        let result = rar_fast_verify_passwords_from_attempts(&mut preparation, &plan.sources[0], &plan,
            &candidates, &[], true).unwrap();
        if count == 2 {
            assert_eq!(result.status, "unknown_needs_final_verifier");
            assert_eq!(result.attempts, 0);
        } else {
            assert_eq!(result.matched_indices, [1, 2]);
            let fixed = VolumeSet::new(parse_volumes(parts, &[]).unwrap());
            let context = native_volumes::prepare_fixed(&fixed, parts, &[])
                .unwrap_or_else(|_| panic!("fixed native continuation fallback"));
            assert_eq!(context.verify(&candidates, None).unwrap().matched_indices, [1, 2]);
        }
    }
    for part in parts { std::fs::remove_file(part.extent.path).unwrap(); }
    let plain_first = [RAR5_SIGNATURE, &rar5_block(&[1, 0, 1]), &rar5_block(&[5, 0, 1])].concat();
    assert!(matches!(prepare(plain_first), Err(PreparedStatus::Status("unknown_needs_final_verifier", _))));
    for (split, method) in [(8, 1), (0, 0)] {
        assert!(matches!(prepare(make(split, method, 0, &block)), Err(PreparedStatus::Status("unknown_needs_final_verifier", _))));
    }

    let mut plaintext = [0u8; 64];
    plaintext[..3].copy_from_slice(&[0x07, 0x5a ^ 7 ^ 44, 44]);
    // The next header starts at byte 47, crossing two CBC blocks. It
    // requires the preceding ciphertext but no intervening decompression.
    plaintext[47..50].copy_from_slice(&[0x40, 0x1a, 0]);
    let mut valid = plaintext;
    encrypt(&mut valid);
    let reader = ManagedReader::from_bytes(make(0, 1, 0, &valid), Default::default());
    let context = prepare_rar_ranges(&[RangeSpec::entire(&reader)]).unwrap_or_else(|_| panic!("second block"));
    assert_eq!(context.verify(&candidates, None).unwrap().matched_indices, [1, 2]);

    // A later independent member has its own password. Prefer its stronger
    // check without reading the earlier compressed block.
    let later_salt = [0x93; 16];
    let mut check = [0; 8];
    let mut digest = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"later", &later_salt, 16 + 32, &mut digest);
    for (index, byte) in digest.into_iter().enumerate() { check[index % 8] ^= byte; }
    let mut encryption = vec![1, 0, 1, 4];
    encryption.extend(later_salt);
    encryption.extend(iv);
    encryption.extend(check);
    encryption.extend(&Sha256::digest(check)[..4]);
    let mut extra = vint(encryption.len() as u64);
    extra.extend(encryption);
    let mut file = vec![2, 3];
    file.extend(vint(extra.len() as u64));
    file.extend([0, 0, 0, 0, 0, 0, 1, b'y']);
    file.extend(extra);
    let mut mixed = make(0, 1, 0, &valid);
    let end = rar5_block(&[5, 0, 0]);
    mixed.truncate(mixed.len() - end.len());
    mixed.extend(rar5_block(&file));
    mixed.extend_from_slice(&end);
    let unavailable_offset = mixed.windows(valid.len()).position(|window| window == valid).unwrap() as u64;
    let context = prepare_rar(|offset, size, field| {
        assert_ne!((offset, field), (unavailable_offset, "rar5.compressed_block"));
        let start = (offset as usize).min(mixed.len());
        Ok(mixed[start..(start + size).min(mixed.len())].to_vec())
    }).unwrap_or_else(|_| panic!("available explicit check after an unreadable block"));
    assert_eq!(context.verify(&[Arc::from("secret"), Arc::from("later")], None).unwrap().matched_index, Some(1));
    let context = prepare(mixed).unwrap_or_else(|_| panic!("later independent member"));
    let result = context.verify(&[Arc::from("secret"), Arc::from("later")], None).unwrap();
    assert_eq!(result.matched_index, Some(1));
    assert_eq!(result.match_evidence, Some("rar5_password_check"));

    let mut weak_members = make(0, 1, 0, &block);
    let first_block = weak_members.len() - end.len() - block.len();
    let second_member = RAR5_SIGNATURE.len() + rar5_block(&[1, 0, 0]).len();
    let next = weak_members[second_member..].to_vec();
    weak_members.truncate(first_block + block.len());
    weak_members.extend(next);
    let mut inspected = Vec::new();
    let context = prepare_rar(|offset, size, field| {
        if field == "rar5.compressed_block" {
            inspected.push(offset);
            if offset == first_block as u64 {
                return Err(ReadFault::from_io(io::Error::new(io::ErrorKind::PermissionDenied, "fixture"),
                    "read", offset, size, 0, weak_members.len() as u64));
            }
        }
        let start = (offset as usize).min(weak_members.len());
        Ok(weak_members[start..(start + size).min(weak_members.len())].to_vec())
    }).unwrap_or_else(|_| panic!("available weak member after an unreadable one"));
    let second_block = weak_members.len() - end.len() - block.len();
    assert_eq!(inspected, [first_block as u64, second_block as u64]);
    assert_eq!(context.verify(&candidates, None).unwrap().matched_indices, [1, 2]);

    plaintext[48] ^= 1;
    encrypt(&mut plaintext);
    let archive = make(0, 1, 0, &plaintext);
    let reader = ManagedReader::from_bytes(archive.clone(), Default::default());
    let context = prepare_rar_ranges(&[RangeSpec::entire(&reader)]).unwrap_or_else(|_| panic!("invalid second block"));
    assert_eq!(context.verify(&candidates, None).unwrap().status, "no_match");
    // Missing optional follow-up evidence preserves the first-block survivors.
    assert_eq!(prepare(archive).unwrap_or_else(|_| panic!("available first block"))
        .verify(&candidates, None).unwrap().matched_indices, [1, 2]);
}

#[test]
fn rar5_successor_blocks_and_first_level_table_filter_different_sources() {
    let salt = [0x32; 16];
    let iv = [0x43; 16];
    let mut key = [0; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(b"secret", &salt, 16, &mut key);
    let mut compressed = [0u8; 112];
    let mut header = |offset: usize, flags: u8, length: u8| {
        compressed[offset..offset + 3].copy_from_slice(&[flags, 0x5a ^ flags ^ length, length]);
    };
    header(0, 0x87, 29);
    header(32, 0x07, 29);
    header(64, 0x87, 29);
    header(96, 0x47, 0);
    compressed[3] = 0x11; // Complete code-length tree with two codes of length 1.
    compressed[67] = 0x11;
    let encrypt = |mut bytes: [u8; 112]| {
        let size = bytes.len();
        cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
            .encrypt_padded::<NoPadding>(&mut bytes, size).unwrap();
        bytes
    };
    let good = encrypt(compressed);
    let mut bad_table = compressed;
    bad_table[3] = 0; // Every length is zero despite the valid block checksum.
    let bad_table = encrypt(bad_table);
    let mut bad_successor_table = compressed;
    bad_successor_table[67] = 0; // The successor header and its length remain valid.
    let bad_successor_table = encrypt(bad_successor_table);
    let mut wrong_last = good;
    wrong_last[81] ^= 1; // CBC change to the fourth header's checked byte.
    let mut extra = vec![36, 1, 0, 0, 4];
    extra.extend(salt);
    extra.extend(iv);
    let mut file = vec![2, 3];
    file.extend(vint(extra.len() as u64));
    file.extend(vint(good.len() as u64));
    file.extend([0, 10, 0]);
    file.extend(vint(1 << 7));
    file.extend([0, 1, b'x']);
    file.extend(extra);
    let prefix = [RAR5_SIGNATURE, &rar5_block(&[1, 0, 0]), &rar5_block(&file)].concat();
    let end = rar5_block(&[5, 0, 0]);
    let bad_archive = [&prefix[..], &bad_table[..], &end[..]].concat();
    let reader = ManagedReader::from_bytes(bad_archive, Default::default());
    let context = prepare_rar_ranges(&[RangeSpec::entire(&reader)]).unwrap_or_else(|_| panic!("visible block"));
    let password = [Arc::from("secret")];
    assert_eq!(context.verify(&password, None).unwrap().status, "no_match");

    for native_split in [None, Some(48usize), Some(8), Some(80)] {
        let archives = if let Some(split) = native_split {
            file[1] |= 16;
            file[3] = split as u8;
            let head = [RAR5_SIGNATURE, &rar5_block(&[1, 0, 1]), &rar5_block(&file), &good[..split],
                &rar5_block(&[5, 0, 1])].concat();
            let tail = |bytes: &[u8]| [RAR5_SIGNATURE, &rar5_block(&[1, 0, 3, 1]),
                &rar5_block(&[2, 10, bytes.len() as u8, 0, 10, 0, 0x80, 1, 0, 1, b'x']), bytes, &end].concat();
            [head, tail(&wrong_last[split..]), tail(&good[split..])]
        } else {
            [[&prefix[..], &good[..48]].concat(), [&bad_successor_table[48..], &end[..]].concat(),
                [&good[48..], &end[..]].concat()]
        };
        let paths: Vec<_> = archives.iter().enumerate().map(|(i, data)|
            crate::test_support::temp_file(&format!("rar5_successor_block_{i}"), data)).collect();
        let plan = Arc::new(VolumeAttemptPlan {
            sources: paths.iter().map(|path| InputExtent { unconfirmed_volume: false,
                view: None,
                path: path.to_string_lossy().into_owned(), start: 0, end: Some(path.metadata().unwrap().len()),
            }).collect(),
            layouts: vec![VolumeLayout { minimum_slots: 0, slots: (0..2).map(|i| VolumeSlot {
                number: i as u32 + 1, canonical_name: format!("part.{}", i + 1), domain: i,
            }).collect() }].into_boxed_slice(),
            domains: [vec![0], vec![1, 2]].into_iter().map(|choices| VolumeDomain { choices: Arc::new(choices) }).collect(),
            head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
        });
        let mut preparation = Preparation::default();
        preparation.fix_password();
        let result = rar_fast_verify_passwords_from_attempts(&mut preparation, &plan.sources[0],
            &plan, &password, &[], native_split.is_some()).unwrap();
        let remaining = result.volume_attempts.expect("a successor block prunes one tail");
        assert!(!remaining.sources.contains(&plan.sources[1]));
        assert!(remaining.sources.contains(&plan.sources[2]));
        if native_split == Some(48) {
            let parts: Vec<_> = [0, 2].into_iter().enumerate().map(|(index, source)| {
                let mut part = InputPart::range(plan.sources[source].clone());
                part.volume_number = Some(index as u32 + 1);
                part.canonical_name = format!("part.{}", index + 1);
                part
            }).collect();
            let sessions: Vec<_> = parts.iter().map(|part|
                NativeArchiveSession::new(part.extent.path.clone()).unwrap()).collect();
            let volumes = VolumeSet::new(parse_volumes(&parts, &sessions).unwrap());
            let head = sessions[0].reader();
            let before = head.stats().direct_read_bytes;
            let context = native_volumes::prepare_fixed(&volumes, &parts, &sessions)
                .unwrap_or_else(|_| panic!("fixed native split block context"));
            // The first disk's cached header walk supplies the continuation
            // metadata; binding the split must not stream its headers again.
            assert_eq!(head.stats().direct_read_bytes, before);
            assert_eq!(context.verify(&password, None).unwrap().matched_index, Some(0));
        }
        for path in paths { std::fs::remove_file(path).unwrap(); }
    }
}

pub(crate) fn empty_mac_fixture(blake: bool) -> Vec<u8> {
    // 7-Zip verifies both fixtures with "secret" and rejects "wrong".
    let blake_mac = [
        0xb7, 0x11, 0x99, 0x69, 0x28, 0xbd, 0xdd, 0xd8, 0xc4, 0xcd, 0x3e, 0x38, 0x35, 0xb3, 0xad, 0x53,
        0x4f, 0xee, 0x3a, 0x22, 0x3c, 0x92, 0x13, 0x47, 0x6c, 0xad, 0xbf, 0x37, 0x14, 0xd2, 0x70, 0x7a,
    ];
    let mut extra = vec![36, 1, 0, 2, 4];
    extra.extend([0x73; 16]);
    extra.extend([0x64; 16]);
    if blake {
        extra.extend([34, 2, 0]);
        extra.extend(blake_mac);
    }
    let mut file = vec![2, 1, extra.len() as u8, if blake { 0 } else { 4 }, 0, 0];
    if !blake { file.extend(0x0a5b01e3u32.to_le_bytes()); }
    file.extend([0, 0, 1, b'x']);
    file.extend(&extra);
    [RAR5_SIGNATURE, &rar5_block(&[1, 0, 0]), &rar5_block(&file), &rar5_block(&[5, 0, 0])].concat()
}

#[test]
fn rar5_empty_stored_member_can_prove_its_keyed_digest_without_payload() {
    for blake in [false, true] {
        let archive = empty_mac_fixture(blake);
        let reader = ManagedReader::from_bytes(archive, Default::default());
        let context = prepare_rar_ranges(&[RangeSpec::entire(&reader)]).unwrap_or_else(|_| panic!("keyed empty digest"));
        let result = context.verify(&[Arc::from("wrong"), Arc::from("secret")], None).unwrap();
        assert_eq!(result.match_evidence, Some("rar5_empty_member_mac"));
        assert_eq!(result.matched_indices, [1]);
        assert_eq!(result.final_confirmation_required, Some(false));
    }
}

#[test]
fn rar5_packed_blake2sp_prunes_only_complete_nonfinal_fragments() {
    // BLAKE2sp tree digest for this payload, independently generated with
    // eight BLAKE2s leaves and one root. The payload spans two read buffers.
    let mut packed: Vec<_> = (0..66000).map(|i| ((i ^ (i >> 8)) * 17) as u8).collect();
    let hash = [
        0xa3, 0xc4, 0x37, 0xe2, 0x7e, 0xc1, 0x59, 0x36, 0x99, 0x8c, 0x98, 0xf8, 0x6f, 0xe3, 0x43, 0x83,
        0x1e, 0x29, 0xa2, 0x40, 0x01, 0xe1, 0x5f, 0x16, 0x92, 0xb3, 0xf7, 0x36, 0x2d, 0xfe, 0x94, 0xa6,
    ];
    let volume = |number: u8, split: u8, bytes: &[u8]| {
        let mut extra = vec![34, 2, 0];
        extra.extend(hash);
        let mut member = vec![2, 3 | split];
        member.extend(vint(extra.len() as u64));
        member.extend(vint(66000));
        member.extend([0, 0, 0, 0, 0, 1, b'x']);
        member.extend(extra);
        let main = if number == 0 { rar5_block(&[1, 0, 1]) } else { rar5_block(&[1, 0, 3, number]) };
        [RAR5_SIGNATURE, &main, &rar5_block(&member), bytes,
            &rar5_block(&[5, 0, u8::from(split & 16 != 0)])].concat()
    };
    let good = volume(1, 24, &packed);
    packed[65999] ^= 1;
    let damaged = volume(1, 24, &packed);
    let tail = volume(2, 8, &packed);
    let head = volume(0, 16, &packed);
    let paths: Vec<_> = [head, damaged, good, tail].into_iter().enumerate().map(|(i, bytes)|
        crate::test_support::temp_file(&format!("rar5_blake_{i}"), &bytes)).collect();
    let plan = Arc::new(VolumeAttemptPlan {
        sources: paths.iter().map(|path| InputExtent { unconfirmed_volume: false, view: None, path: path.to_string_lossy().into_owned(),
            start: 0, end: Some(path.metadata().unwrap().len()) }).collect(),
        layouts: vec![VolumeLayout { minimum_slots: 0, slots: (0..3).map(|i| VolumeSlot {
            number: i as u32 + 1, canonical_name: format!("part.{}", i + 1), domain: i,
        }).collect() }].into_boxed_slice(),
        domains: [vec![0], vec![1, 2], vec![3]].into_iter().map(|choices| VolumeDomain { choices: Arc::new(choices) }).collect(),
        head_size_from_total: None, minimum_size: None, tail_totals: Box::default(),
    });
    let sessions: Vec<_> = plan.sources[..3].iter()
        .map(|source| NativeArchiveSession::new(source.path.clone()).unwrap()).collect();
    let result = rar_fast_verify_passwords_from_attempts(&mut Preparation::default(), &plan.sources[0],
        &plan, &[Arc::from("secret")], &sessions, true).unwrap();
    drop(sessions);
    let remaining = result.volume_attempts.unwrap();
    assert!(remaining.sources.contains(&plan.sources[2]));
    assert!(remaining.sources.contains(&plan.sources[3]));
    assert!(!remaining.sources.contains(&plan.sources[1]));
    for path in paths { std::fs::remove_file(path).unwrap(); }
}
