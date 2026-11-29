use crate::io::archive_state::{ArchiveInput, InputExtent};
use crate::password::input::{parse_ranges, VirtualRangeReader};
use encoding_rs::{DecoderResult, BIG5, EUC_KR, GBK, SHIFT_JIS};
use std::io;
use std::sync::OnceLock;

#[cfg(test)]
const ZIP_EOCD_SIGNATURE: &[u8] = b"PK\x05\x06";
#[cfg(test)]
const ZIP_CENTRAL_DIRECTORY_SIGNATURE: &[u8] = b"PK\x01\x02";
const ZIP_UTF8_FLAG: u16 = 0x800;
const ZIP_UNICODE_PATH_EXTRA_FIELD: u16 = 0x7075;
const ZIP64_MARKER: u32 = 0xFFFF_FFFF;
const ZIP_EOCD_LENGTH: usize = 22;
#[cfg(test)]
const ZIP_CENTRAL_HEADER_LENGTH: usize = 46;
const MAX_ZIP_COMMENT_BYTES: u64 = 65_535;

// Derived from CharacterEncodingDetectorTables.h (Copyright 2013 The Android
// Open Source Project, Apache-2.0) by scripts/generate_zip_filename_frequencies.py.
const HAN_FREQUENCY_BYTES: usize = 0x5200;
const HANGUL_FREQUENCY_BYTES: usize = (0xd7a4 - 0xac00) / 4;
static CHARACTER_FREQUENCIES: &[u8; HAN_FREQUENCY_BYTES + HANGUL_FREQUENCY_BYTES] =
    include_bytes!("filename_frequencies.bin");
const HAN_RANK_BONUS: [i32; 4] = [0, 3, 4, 5];
const HANGUL_RANK_SCORE: [i32; 4] = [-1, 7, 8, 9];
const CP437_HIGH: &str =
    "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ";
static CP437_TABLE: OnceLock<[char; 128]> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum EncodingKind {
    Cp437,
    Utf8,
    Cp932,
    Cp936,
    Cp950,
    Cp949,
}

impl EncodingKind {
    fn codepage(self) -> &'static str {
        match self {
            Self::Cp437 => "437",
            Self::Utf8 => "65001",
            Self::Cp936 => "936",
            Self::Cp950 => "950",
            Self::Cp932 => "932",
            Self::Cp949 => "949",
        }
    }

    fn han_score(self, ch: char) -> i32 {
        match self {
            Self::Cp437 | Self::Cp949 => 0,
            Self::Utf8 => 4,
            Self::Cp932 | Self::Cp936 | Self::Cp950 => {
                let ranks = CHARACTER_FREQUENCIES[ch as usize - 0x4e00];
                let shift = 2 * (self as u8 - Self::Cp932 as u8);
                2 + HAN_RANK_BONUS[((ranks >> shift) & 3) as usize]
            }
        }
    }
}

pub(crate) fn analyze_zip_filename_encoding(
    archive_input: &ArchiveInput,
) -> io::Result<Option<&'static str>> {
    if let Some(plan) = &archive_input.volume_attempts {
        // A complete directory commonly occupies the last disk. Its position
        // relative to the EOCD is invariant across all preceding disk choices.
        let mut visited = std::collections::HashSet::new();
        let mut domains = std::collections::HashSet::new();
        let mut encoding = None;
        let mut spanning = std::collections::HashMap::new();
        for layout in &plan.layouts {
            let Some(slot) = layout.slots.last() else { continue };
            if !domains.insert(slot.domain) { continue; }
            for &source in plan.domains[slot.domain].choices.iter() {
                if !visited.insert(source) { continue; }
                let Ok(ranges) = parse_ranges(std::iter::once(&plan.sources[source]), &[]) else { continue };
                let mut reader = VirtualRangeReader::new(&ranges);
                let mut prefix = None;
                if let Ok(Some(codepage)) = scan_zip_names(&mut reader, None, &mut prefix) {
                    if encoding.is_some_and(|old| old != codepage) { return Ok(None); }
                    encoding = Some(codepage);
                }
                if let Some(prefix) = prefix { spanning.insert(source, prefix); }
            }
        }
        if !spanning.is_empty() {
            use crate::password::input::attempts::{prepare_attempt_evidence_partial, AttemptGeometry};
            let Some(head) = archive_input.parts.first() else { return Ok(encoding); };
            let result = prepare_attempt_evidence_partial(&head.extent, plan, &[], AttemptGeometry::DiskRelative, |reader| {
                scan_spanning_directory(reader, &spanning)
                    .map_err(|e| crate::password::context::PreparedStatus::new("unreadable_directory", e.to_string()))
            });
            if let Ok(evidence) = result {
                for codepage in evidence.values() {
                    if encoding.is_some_and(|old| old != codepage) { return Ok(None); }
                    encoding = Some(codepage);
                }
            }
        }
        return Ok(encoding);
    }
    let mut extents = archive_input.physical_extents().peekable();
    let fallback = extents.peek().is_none().then(|| InputExtent { unconfirmed_volume: false,
        view: None,
        path: archive_input.entry_path.clone(),
        start: 0,
        end: None,
    });
    let ranges = parse_ranges(extents.chain(fallback.as_ref()), &[])?;
    let mut reader = VirtualRangeReader::new(&ranges);
    let disk_starts = archive_input
        .analysis
        .zip_spanned
        .then(|| reader.disk_starts());
    scan_zip_names(&mut reader, disk_starts.as_deref(), &mut None)
}

// Locate only disks containing the directory. Opaque payload disks before
// it never contribute offsets or branch the character-encoding probe.
fn scan_spanning_directory(
    reader: &mut crate::password::input::attempts::AttemptReader<'_>,
    spanning: &std::collections::HashMap<usize, (u64, u64, u64)>,
) -> io::Result<Option<&'static str>> {
    let Some(mut disk) = reader.last_disk()? else { return Ok(None); };
    let Some(source) = reader.native_proof(disk, |i| spanning.contains_key(&i).then_some(i))? else {
        return Ok(None);
    };
    let (mut preceding, size, entries) = spanning[&source];
    let start = loop {
        if disk == 0 { return Ok(None); }
        disk -= 1;
        let Some(len) = reader.volume_len(disk)? else { return Ok(None); };
        if preceding <= len { break len - preceding; }
        preceding -= len;
    };
    let mut position = (disk, start);
    let mut cursor = 0;
    score_directory(0, size, entries, 0, Vec::new(), |offset, length, buf| {
        let Some(next) = reader.advance_disk_offset(position.0, position.1, offset - cursor)? else {
            buf.clear(); return Ok(());
        };
        position = next;
        cursor = offset;
        *buf = reader.read_disk_spanning(next.0, next.1, length)?;
        Ok(())
    })
}

fn scan_zip_names(
    reader: &mut VirtualRangeReader<'_>,
    disk_starts: Option<&[u64]>,
    spanning: &mut Option<(u64, u64, u64)>,
) -> io::Result<Option<&'static str>> {
    let file_size = reader.len();
    if file_size < ZIP_EOCD_LENGTH as u64 {
        return Ok(None);
    }

    let search_size = file_size.min(MAX_ZIP_COMMENT_BYTES + ZIP_EOCD_LENGTH as u64);
    let tail_start = file_size - search_size;
    let tail = reader.read_at(tail_start, search_size as usize)?;
    let Some(eocd) = super::find_eocd_record(&tail, false) else {
        return Ok(None);
    };

    let mut central_disk = super::u16_le(&tail, eocd.offset + 6) as usize;
    let mut total_entries = eocd.total_entries as u64;
    let mut central_size_u64 = eocd.cd_size as u64;
    let mut central_offset = eocd.cd_offset as u64;
    let eocd_logical_offset = tail_start + eocd.offset as u64;
    let mut directory_end = eocd_logical_offset;
    match super::zip64::locate_end_record(eocd_logical_offset, disk_starts, |at, size| {
        reader.read_at(at, size)
    }) {
        Ok(Some(found)) => {
            central_disk = found.record.cd_disk as usize;
            total_entries = found.record.total_entries;
            central_size_u64 = found.record.cd_size;
            central_offset = found.record.cd_offset;
            directory_end = found.offset;
        }
        Ok(None) => {
            if eocd.cd_offset == ZIP64_MARKER || eocd.cd_size == ZIP64_MARKER {
                return Ok(None);
            }
        }
        Err(_) => return Ok(None),
    }
    if central_size_u64 == 0 && total_entries == 0 {
        return Ok(None);
    }
    let physical_candidate = directory_end.checked_sub(central_size_u64);
    if physical_candidate.is_none() {
        *spanning = Some((central_size_u64 - directory_end, central_size_u64, total_entries));
    }
    let declared_candidate = match disk_starts {
        Some(starts) => starts
            .get(central_disk)
            .and_then(|start| start.checked_add(central_offset)),
        None if central_disk == 0 => Some(central_offset),
        None => None,
    };
    let mut central_logical_offset = None;
    for candidate in [physical_candidate, declared_candidate]
        .into_iter()
        .flatten()
    {
        if candidate
            .checked_add(central_size_u64)
            .is_none_or(|end| end > file_size)
        {
            continue;
        }
        let has_signature = if candidate >= tail_start {
            tail.get((candidate - tail_start) as usize..)
                .is_some_and(|bytes| bytes.starts_with(super::CD_SIG))
        } else {
            reader.read_at(candidate, super::CD_SIG.len())?.as_slice() == super::CD_SIG
        };
        if has_signature {
            central_logical_offset = Some(candidate);
            break;
        }
    }
    let Some(central_logical_offset) = central_logical_offset else {
        return Ok(None);
    };

    let end = central_logical_offset
        .checked_add(central_size_u64)
        .ok_or_else(|| io::Error::other("ZIP central range overflow"))?;
    score_directory(central_logical_offset, end, total_entries, tail_start, tail,
        |offset, length, buf| reader.read_at_into(offset, length, buf))
}

fn score_directory(
    mut cursor: u64, end: u64, total_entries: u64, mut window_start: u64, mut window: Vec<u8>,
    mut read: impl FnMut(u64, usize, &mut Vec<u8>) -> io::Result<()>,
) -> io::Result<Option<&'static str>> {
    let mut scoring = None;
    window.truncate(end.saturating_sub(window_start) as usize);
    let mut checked = 0u64;
    while checked < total_entries {
        if cursor < window_start || cursor + 46 > window_start + window.len() as u64 {
            window_start = cursor;
            read(cursor, (end - cursor).min(64 * 1024) as usize, &mut window)?;
        }
        let offset = (cursor - window_start) as usize;
        let Some(fixed) = window.get(offset..offset + 46) else {
            return Ok(None);
        };
        let Some(length) = super::central_directory_record_len(fixed) else { return Ok(None); };
        if cursor + length as u64 > end {
            return Ok(None);
        }
        if offset + length > window.len() {
            window_start = cursor;
            read(
                cursor,
                (end - cursor).min((64 * 1024).max(length) as u64) as usize,
                &mut window,
            )?;
        }
        let offset = (cursor - window_start) as usize;
        let Some(record) = super::parse_central_directory_record(&window[offset..]) else {
            return Ok(None);
        };
        // The worker honors the UTF-8 flag even for a malformed name. A legacy
        // code page cannot change those entries, so they supply no evidence.
        if record.flags & ZIP_UTF8_FLAG == 0
            && !record.name.is_ascii()
            && !valid_unicode_path_name(record.name, record.extra)
        {
            scoring
                .get_or_insert_with(FilenameScoring::new)
                .observe(record.name);
        }
        checked += 1;
        cursor += length as u64;
    }
    let Some(scoring) = scoring else {
        return Ok(None);
    };
    if !super::central_directory_complete(cursor, end, |offset, length| {
        read(offset, length, &mut window).map(|()| std::mem::take(&mut window))
    })? {
        return Ok(None);
    }
    Ok(scoring.finish())
}

struct FilenameScoring {
    candidates: [EncodingCandidate; 6],
    evidence: CharacterEvidence,
    decoded: String,
    previous_name: [u8; 64],
    previous_name_len: usize,
}

impl FilenameScoring {
    fn new() -> Self {
        Self {
            candidates: [
                EncodingKind::Cp437,
                EncodingKind::Utf8,
                EncodingKind::Cp936,
                EncodingKind::Cp950,
                EncodingKind::Cp932,
                EncodingKind::Cp949,
            ]
            .map(EncodingCandidate::new),
            evidence: CharacterEvidence::new(),
            decoded: String::new(),
            previous_name: [0; 64],
            previous_name_len: 0,
        }
    }

    fn observe(&mut self, raw: &[u8]) {
        // Plain ASCII adds no score. Retain its first byte after the last
        // non-ASCII byte because it may complete a multibyte character.
        // Other ASCII (including Windows filename penalties) stays in the key.
        let last = raw.iter().rposition(|&byte| {
            !matches!(byte, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b' ' | b'.' | b'_' | b'-' | b'/' | b'\\')
        });
        let name = last.map_or(raw, |index| &raw[..(index + 2).min(raw.len())]);
        if let Some(previous) = self.previous_name.get_mut(..name.len()) {
            if self.previous_name_len == name.len() && previous == name {
                return;
            }
            previous.copy_from_slice(name);
            self.previous_name_len = name.len();
        }
        for candidate in &mut self.candidates {
            if candidate.valid {
                candidate.observe(name, &mut self.evidence, &mut self.decoded);
            }
        }
    }

    fn finish(self) -> Option<&'static str> {
        let mut scores = self
            .candidates
            .map(|candidate| (candidate.score(), candidate.kind));
        scores.sort_by(|left, right| right.0.cmp(&left.0));
        let (score, kind) = scores[0];
        (kind == EncodingKind::Cp437 || (score >= 12 && score.saturating_sub(scores[1].0) >= 6))
            .then(|| kind.codepage())
    }
}

// One vote per distinct scored character and candidate across the ZIP. An ASCII
// suffix, another directory level, or repetitions of a short name cannot make
// its characters stronger evidence. Allocate Unicode pages only as needed.
struct CharacterEvidence {
    page_numbers: [u16; 256],
    pages: Vec<[u8; 256]>,
}

impl CharacterEvidence {
    fn new() -> Self {
        Self {
            page_numbers: [0; 256],
            pages: Vec::new(),
        }
    }

    fn insert(&mut self, kind: EncodingKind, ch: char) -> bool {
        // All characters carrying score are in the BMP.
        let code = ch as usize;
        let page_number = &mut self.page_numbers[code >> 8];
        if *page_number == 0 {
            self.pages.push([0; 256]);
            *page_number = self.pages.len() as u16;
        }
        let seen = &mut self.pages[*page_number as usize - 1][code & 0xff];
        let mask = 1 << kind as u8;
        let first = *seen & mask == 0;
        *seen |= mask;
        first
    }
}

struct EncodingCandidate {
    kind: EncodingKind,
    score: i32,
    halfwidth_kana: i32,
    valid: bool,
}

impl EncodingCandidate {
    fn new(kind: EncodingKind) -> Self {
        Self {
            kind,
            score: 4,
            halfwidth_kana: 0,
            valid: true,
        }
    }

    fn score(&self) -> i32 {
        // GBK in particular can decode as rare Hangul under CP949. Require
        // evidence from at least two distinct ranked syllables before ranking it.
        if !self.valid || (self.kind == EncodingKind::Cp949 && self.score < 18) {
            return i32::MIN;
        }
        // A sequence of halfwidth kana can also be two-byte Chinese text.
        // Let it support Japanese without overwhelming other evidence.
        self.score + (self.halfwidth_kana * 3).min(9)
    }

    fn observe(&mut self, raw: &[u8], evidence: &mut CharacterEvidence, decoded: &mut String) {
        let encoding = match self.kind {
            EncodingKind::Cp437 => {
                let table = CP437_TABLE.get_or_init(|| {
                    let mut chars = CP437_HIGH.chars();
                    std::array::from_fn(|_| chars.next().unwrap())
                });
                self.observe_chars(
                    raw.iter().map(|&byte| {
                        if byte.is_ascii() {
                            char::from(byte)
                        } else {
                            table[(byte - 0x80) as usize]
                        }
                    }),
                    evidence,
                );
                return;
            }
            EncodingKind::Utf8 => {
                match std::str::from_utf8(raw) {
                    Ok(name) => self.observe_chars(name.chars(), evidence),
                    Err(_) => self.valid = false,
                }
                return;
            }
            EncodingKind::Cp932 => SHIFT_JIS,
            EncodingKind::Cp936 => GBK,
            EncodingKind::Cp950 => BIG5,
            EncodingKind::Cp949 => EUC_KR,
        };
        let mut decoder = encoding.new_decoder_without_bom_handling();
        decoded.clear();
        // ZIP name length is u16, so the decoder's worst-case size fits usize.
        decoded.reserve(
            decoder
                .max_utf8_buffer_length_without_replacement(raw.len())
                .unwrap(),
        );
        let (result, _) = decoder.decode_to_string_without_replacement(raw, decoded, true);
        if result == DecoderResult::InputEmpty {
            self.observe_chars(decoded.chars(), evidence);
        } else {
            // The worker applies one legacy code page to the whole archive.
            // A candidate that fails strict decoding cannot be used globally.
            self.valid = false;
        }
    }

    fn observe_chars(
        &mut self,
        chars: impl Iterator<Item = char>,
        evidence: &mut CharacterEvidence,
    ) {
        for ch in chars {
            let score = match ch {
                '\u{4e00}'..='\u{9fff}' => self.kind.han_score(ch),
                '\u{ac00}'..='\u{d7a3}' => {
                    let offset = ch as usize - 0xac00;
                    let ranks = CHARACTER_FREQUENCIES[HAN_FREQUENCY_BYTES + offset / 4];
                    let rank = ((ranks >> (2 * (offset % 4))) & 3) as usize;
                    match self.kind {
                        EncodingKind::Cp949 => HANGUL_RANK_SCORE[rank],
                        EncodingKind::Utf8 => 4 + HAN_RANK_BONUS[rank],
                        _ => 0,
                    }
                }
                '\u{3040}'..='\u{30ff}' => match self.kind {
                    EncodingKind::Cp437 => 0,
                    EncodingKind::Utf8 => 4,
                    EncodingKind::Cp932 => 6,
                    EncodingKind::Cp936 | EncodingKind::Cp950 | EncodingKind::Cp949 => -2,
                },
                '\u{ff66}'..='\u{ff9f}' => match self.kind {
                    EncodingKind::Cp932 => {
                        if evidence.insert(self.kind, ch) {
                            self.halfwidth_kana += 1;
                        }
                        continue;
                    }
                    EncodingKind::Cp936 | EncodingKind::Cp950 | EncodingKind::Cp949 => -2,
                    _ => 0,
                },
                '\u{e000}'..='\u{f8ff}' => -8,
                '\u{00a0}'..='\u{00ff}' | '\u{2500}'..='\u{259f}' => {
                    if self.kind == EncodingKind::Cp437 {
                        -3
                    } else {
                        -1
                    }
                }
                '<' | '>' | ':' | '"' | '|' | '?' | '*' => -10,
                '\0'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' => -20,
                _ => 0,
            };
            if score != 0 && evidence.insert(self.kind, ch) {
                self.score += score;
            }
        }
    }
}

#[cfg(test)]
fn select_codepage(raw_names: &[&[u8]]) -> Option<&'static str> {
    let mut scoring = FilenameScoring::new();
    for name in raw_names.iter().filter(|name| !name.is_ascii()) {
        scoring.observe(name);
    }
    scoring.finish()
}

/// Info-ZIP Unicode Path Extra Field (0x7075): version 1, CRC32 of the
/// central-directory raw name, followed by the authoritative UTF-8 name.
fn valid_unicode_path_name(raw_name: &[u8], extra: &[u8]) -> bool {
    let mut offset = 0usize;
    while offset + 4 <= extra.len() {
        let field_id = read_u16_le(extra, offset);
        let field_len = read_u16_le(extra, offset + 2) as usize;
        let data_start = offset + 4;
        let Some(data_end) = data_start.checked_add(field_len) else {
            return false;
        };
        if data_end > extra.len() {
            return false;
        }
        if field_id == ZIP_UNICODE_PATH_EXTRA_FIELD {
            let data = &extra[data_start..data_end];
            if data.len() >= 6
                && data[0] == 1
                && read_u32_le(data, 1) == crc32fast::hash(raw_name)
                && !data[5..].is_empty()
            {
                if std::str::from_utf8(&data[5..]).is_ok() {
                    return true;
                }
            }
        }
        offset = data_end;
    }
    false
}

fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

#[cfg(test)]
#[path = "../../../tests/unit/formats/zip/filename_encoding/tests.rs"]
mod tests;
