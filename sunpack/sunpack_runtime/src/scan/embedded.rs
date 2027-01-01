use crate::formats::StreamFormat;
use crate::formats::signatures::{validate_archive_candidate, Signature, StreamValidation, SIGNATURE_IDS};
use crate::analysis_native::volume_anchor::{
    probe_volume_anchor_reader_at_offset, upgrade_relation_rar_end_reader, VolumeAnchor,
    ZipEocdSearch, FIRST,
    SEVEN_ZIP_CARRIER_INTERRUPTED, ZIP_CARRIER_CHECKED, ZIP_LOCAL_HEADER, ZIP_LOCAL_INTERIOR, ZIP_SPLIT_START,
    ZIP_TAIL_CHECKED,
};
use crate::formats::zip::{read_zip_local_member, zip_local_fixed_plausible, zip64, CD_SIG};
use crate::io::iocp;
use crate::io::reader::{
    capture_file_generation, CachedBytes, InputChanged, ManagedReader, PhysicalFileGeneration,
};
use crate::io::ScanBatch;
use crate::scan::compression_stream::{
    bzip2_header_block_limit, bzip2_prefix_valid, gzip_fixed_header_flags, parse_xz_footer,
    resolve_xz_stream_start, validate_indexed_members,
    validate_xz_header, ValidationError, ValidationResult,
};
use aho_corasick::{packed, AhoCorasick};
use crc32fast::hash as crc32;
use memchr::memmem;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use rayon::prelude::*;

#[path = "hit_storage.rs"]
mod hit_storage;
use hit_storage::{Builder as HitBuilder, HitBuffer, HitView};

use crate::formats::signatures::{PATTERNS, SEVEN_ZIP, TAR_USTAR, XZ, ZIP_EOCD, ZIP_LOCAL};
#[cfg(test)]
use crate::formats::signatures::{GZIP, ZSTD};
const XZ_FOOTER_MAGIC: &[u8] = b"YZ";

#[cfg(target_arch = "x86_64")]
const SIMD_PREFIX_TABLES: [[u8; 32]; 6] = simd_prefix_tables();

#[cfg(target_arch = "x86_64")]
const fn simd_prefix_tables() -> [[u8; 32]; 6] {
    let mut tables = [[0u8; 32]; 6];
    let mut buckets = [0u8; PATTERNS.len()];
    let mut next_bucket = 0;
    let mut index = 0;
    while index < PATTERNS.len() {
        let magic = PATTERNS[index].0;
        if magic.len() < 3 { return [[0; 32]; 6]; }
        let mut bucket = next_bucket;
        let mut prior = 0;
        while prior < index {
            let earlier = PATTERNS[prior].0;
            if earlier[0] == magic[0] && earlier[1] == magic[1] {
                bucket = buckets[prior] as usize;
                break;
            }
            prior += 1;
        }
        if prior == index {
            next_bucket += 1;
            // Fold extra buckets into the same SIMD pass; full magic checks remove false hits.
            bucket %= 8;
        }
        buckets[index] = bucket as u8;
        let bit = 1u8 << bucket;
        let (first, second, third) = (magic[0], magic[1], magic[2]);
        tables[0][(first & 15) as usize] |= bit;
        tables[1][(first >> 4) as usize] |= bit;
        tables[2][(second & 15) as usize] |= bit;
        tables[3][(second >> 4) as usize] |= bit;
        tables[4][(third & 15) as usize] |= bit;
        tables[5][(third >> 4) as usize] |= bit;
        index += 1;
    }
    let mut table = 0;
    while table < 6 {
        let mut nibble = 0;
        while nibble < 16 {
            tables[table][nibble + 16] = tables[table][nibble];
            nibble += 1;
        }
        table += 1;
    }
    tables
}

static EMBEDDED_MATCHER: OnceLock<AhoCorasick> = OnceLock::new();
static EMBEDDED_PACKED_MATCHER: OnceLock<Option<packed::Searcher>> = OnceLock::new();

const MAX_DISCOVERY_IOCP_CHUNK_SIZE: usize = 512 * 1024;
const PARALLEL_REMAINING: u64 = 8 << 20;
const BORROW_INTERVAL: u64 = 4 << 20;
#[cfg(test)]
const TEST_IOCP_CHUNK_SIZE: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateKind {
    Archive,
    Anchor,
    InteriorZipLocal,
    SplitZipLocal,
    ZipAwaitingTail,
    EncryptedRar,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct EmbeddedCandidate {
    pub(crate) format: &'static str,
    pub(crate) offset: u64,
    pub(crate) end_offset: Option<u64>,
    pub(crate) zip_eocd_offset: Option<u64>,
    pub(crate) volume_anchor: Option<Box<VolumeAnchor>>,
    kind: CandidateKind,
}

impl EmbeddedCandidate {
    /// Recover only a proven prefix. The current reader resolves its continuation.
    pub(crate) fn delivered(input: &crate::io::archive_state::ArchiveInput, view: Option<&crate::io::view::ReadView>) -> Option<Self> {
        let format = match input.format_hint.as_str() {
            "zip" => "zip",
            "7z" => "7z",
            "rar" => "rar",
            name => StreamFormat::from_name(name)?.name(),
        };
        let (start, end) = input.closed_segment()?.project_into(view)?;
        let mut item = Self::bounded_archive(format, start, end);
        if format == "zip" {
            item.zip_eocd_offset = Some(start.checked_add(input.analysis.zip_eocd_offset?)?);
        }
        if input.analysis.password_required { item.kind = CandidateKind::EncryptedRar; }
        Some(item)
    }

    pub(crate) fn bounded_archive(format: &'static str, offset: u64, end: u64) -> Self {
        candidate(format, offset, Some(end), CandidateKind::Archive)
    }

    pub(crate) fn is_logical_archive(&self) -> bool {
        matches!(
            self.kind,
            CandidateKind::Archive | CandidateKind::EncryptedRar | CandidateKind::ZipAwaitingTail
        )
    }

    pub(crate) fn awaits_zip_tail(&self) -> bool {
        self.kind == CandidateKind::ZipAwaitingTail
    }

    pub(crate) fn password_required(&self) -> bool {
        self.kind == CandidateKind::EncryptedRar
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[repr(C)]
struct RawHit {
    // Decoded hits use absolute offsets. Transient scan batches use four-byte
    // records before immutable block encoding.
    location: [u8; 8],
    pattern: u8,
}

const HIT_OFFSET_BITS: u32 = 28;
const HIT_OFFSET_MASK: u64 = (1 << HIT_OFFSET_BITS) - 1;
// TAR's root may precede its ustar marker by 257 bytes. Keep that lookbehind
// and the scan overlap representable without narrowing absolute u64 offsets.
const HIT_LOOKBEHIND: u64 = 257;
// The dense hit spool uses four-bit tags. Reserve the footer and, only once the
// catalog outgrows its direct tags, a shared tag for additional root signatures.
// Recover the exact format from the probe reader only for those hits.
const PACKED_PATTERNS: &[crate::formats::signatures::PatternSpec] =
    PATTERNS.split_at(if PATTERNS.len() > 15 { 15 } else { PATTERNS.len() }).0;
const FOOTER_TAG: u8 = PACKED_PATTERNS.len() as u8;
const EXTENDED_TAG: usize = 14;
const HAS_EXTENDED: bool = PATTERNS.len() > 15;


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
struct PackedHit([u8; 4]);

impl PackedHit {
    fn new(relative: u32, pattern: u8) -> Self {
        debug_assert!(relative as u64 <= HIT_OFFSET_MASK && pattern < 16);
        Self(((relative << 4) | pattern as u32).to_ne_bytes())
    }

    fn unpack(self, base: u64) -> RawHit {
        let value = u32::from_ne_bytes(self.0);
        RawHit::new(base + (value >> 4) as u64, (value & 15) as u8)
    }

    fn key(self) -> (u32, &'static str) {
        let value = u32::from_ne_bytes(self.0);
        (value >> 4, self.unpack(0).hit_name())
    }
}

impl RawHit {
    fn new(offset: u64, pattern: u8) -> Self {
        Self {
            location: offset.to_ne_bytes(),
            pattern,
        }
    }

    fn offset(&self) -> u64 {
        u64::from_ne_bytes(self.location)
    }

    fn hit_name(&self) -> &'static str {
        PACKED_PATTERNS
            .get(self.pattern as usize)
            .map_or("xz_footer", |pattern| pattern.1)
    }

    fn kind(&self) -> &'static str {
        PACKED_PATTERNS
            .get(self.pattern as usize)
            .map_or("xz_footer", |pattern| pattern.2)
    }
}

#[derive(Default)]
pub(crate) struct NativeScanResult {
    file_size: u64,
    candidates: Vec<EmbeddedCandidate>,
    #[cfg(test)]
    raw_hit_count: usize,
    pub(crate) empty_middle: Option<(PhysicalFileGeneration, std::ops::Range<u64>)>,
    pub(crate) seven_zip_view_evidence: Option<Arc<SevenZipViewEvidence>>,
    zip_eocd_absent: bool,
    unique_zip_eocd: Option<Arc<ZipEocdSearch>>,
}

pub(crate) struct SevenZipViewEvidence {
    pub(crate) generation: PhysicalFileGeneration,
    pub(crate) interrupted: Vec<VolumeAnchor>,
}

pub(crate) struct RarInputResolution {
    pub end_offset: Option<u64>,
    pub password: Option<std::sync::Arc<str>>,
    pub failure_reason: Option<&'static str>,
}

impl RarInputResolution {
    pub(crate) fn from_anchor(anchor: &VolumeAnchor, password: Option<Arc<str>>) -> Self {
        let end_offset = anchor.expected_logical_size;
        let failure_reason = end_offset.is_none().then(|| {
            if password.is_some() || anchor.has_any(crate::analysis_native::volume_anchor::RAR_PASSWORD_MATCHED_INCOMPLETE) {
                "embedded_truncated"
            } else if anchor.wrong_password {
                "embedded_wrong_password"
            } else {
                "embedded_password_required"
            }
        });
        Self { end_offset, password, failure_reason }
    }
}

pub(crate) struct ResolvedEmbeddedScan {
    pub(crate) scan: std::sync::Arc<NativeScanResult>,
    pub(crate) resolutions: HashMap<u64, RarInputResolution>,
}

impl NativeScanResult {
    /// Apply evidence only to an anchor from the same logical stream and full size.
    pub(crate) fn apply_zip_eocd_evidence(&self, anchor: &mut VolumeAnchor) {
        if anchor.size != self.file_size || !(anchor.format.is_empty() || anchor.format == "zip") {
            return;
        }
        // Signature evidence includes split EOCDs rejected by standalone validation.
        if self.zip_eocd_absent {
            anchor.flags |= ZIP_TAIL_CHECKED | ZIP_CARRIER_CHECKED;
        } else if let Some(search) = &self.unique_zip_eocd {
            anchor.zip_eocd_search = Some(Arc::clone(search));
        }
    }

    /// A physical source may contain several independent volume inputs. ZIP
    /// local records without a volume proof still nominate only one hypothesis.
    pub(crate) fn relation_anchors(&self, path: &str, view: Option<&Arc<crate::io::view::ReadView>>) -> Vec<VolumeAnchor> {
        let mut zip_hypothesis = false;
        // Candidates are in physical order. Advance one shared boundary cursor
        // instead of rescanning every candidate for each logical volume head.
        let mut boundaries = self
            .candidates
            .iter()
            .filter(|c| c.end_offset.is_some() || c.volume_anchor.is_some())
            .peekable();
        self.candidates
            .iter()
            .filter_map(|first| {
                let split = first.kind == CandidateKind::SplitZipLocal;
                if first.volume_anchor.is_none() {
                    if first.format != "zip"
                        || first.end_offset.is_some()
                        || (zip_hypothesis && !split)
                    {
                        return None;
                    }
                    zip_hypothesis = true;
                } else if first.format == "zip" {
                    zip_hypothesis = true;
                }
                let mut anchor =
                    first
                        .volume_anchor
                        .as_deref()
                        .cloned()
                        .unwrap_or_else(|| VolumeAnchor {
                            size: self.file_size,
                            format: "zip",
                            strong: split,
                            multivolume: split,
                            continuation_to_next: split,
                            internal_volume_number: split.then_some(1),
                            structure_offset: Some(first.offset),
                            flags: ZIP_LOCAL_HEADER | match first.kind {
                                CandidateKind::SplitZipLocal => FIRST | ZIP_SPLIT_START,
                                // A pending directory blocks delivery, but does not
                                // by itself nominate another disk.
                                CandidateKind::InteriorZipLocal | CandidateKind::ZipAwaitingTail => ZIP_LOCAL_INTERIOR,
                                _ => 0,
                            },
                            ..VolumeAnchor::default()
                        });
                while boundaries.peek().is_some_and(|c| c.offset <= first.offset) {
                    boundaries.next();
                }
                anchor.carrier_limit = boundaries.peek().map(|c| c.offset);
                self.apply_zip_eocd_evidence(&mut anchor);
                anchor.path = path.to_owned();
                anchor.view = view.cloned();
                Some(anchor)
            })
            .collect()
    }

    pub(crate) fn has_candidates(&self) -> bool {
        !self.candidates.is_empty()
    }

    pub(crate) fn has_independent_archive(&self) -> bool {
        self.candidates
            .iter()
            .any(|c| c.volume_anchor.is_none() && (c.end_offset.is_some() || c.format == "enc"))
    }

    pub(crate) fn candidates(&self) -> &[EmbeddedCandidate] {
        &self.candidates
    }

    pub(crate) fn file_size(&self) -> u64 {
        self.file_size
    }
}

/// Scan one physical byte stream and validate each supported archive signature.
pub(crate) fn scan_embedded_path(path: &str) -> io::Result<NativeScanResult> {
    scan_embedded_path_with_generation(path, None)
}

pub(crate) struct CompletedRanges {
    pub generation: PhysicalFileGeneration,
    pub segments: Vec<EmbeddedCandidate>,
}

/// The last range starting at or before the probe owns it, if it still
/// covers the probe. Both volume claims and delivered segments are ordered.
pub(super) fn covering_end<T>(ranges: &[T], offset: u64, bounds: impl Fn(&T) -> (u64, u64)) -> u64 {
    let n = ranges.partition_point(|item| bounds(item).0 <= offset);
    if n == 0 { 0 } else { bounds(&ranges[n - 1]).1 }
}

fn delivered_end(ranges: &[EmbeddedCandidate], offset: u64) -> u64 {
    covering_end(ranges, offset, |item| (item.offset, item.end_offset.unwrap_or_default()))
}

/// Pin both skipped ranges and view evidence to the file we actually opened.
pub(super) fn scan_physical(path: &str, delivered: Option<CompletedRanges>) -> io::Result<NativeScanResult> {
    let reader = ManagedReader::open(path)?;
    scan_embedded_view(&reader, reader.physical_generation(), None, delivered)
}

/// Scope-local carrier evidence, usable only while this path names the scanned file.
pub(crate) struct PreparedZipScan {
    path: String,
    generation: PhysicalFileGeneration,
    scan: Arc<NativeScanResult>,
}

impl PreparedZipScan {
    pub(crate) fn scan(path: &str, generation: PhysicalFileGeneration) -> io::Result<Self> {
        let scan = scan_embedded_path_with_generation(path, Some(&generation))?;
        if capture_file_generation(Path::new(path))? != generation {
            return Err(io::Error::other(InputChanged("file changed after embedded scan")));
        }
        Ok(Self { path: path.to_owned(), generation, scan: Arc::new(scan) })
    }

    pub(crate) fn zip_eocd_absent(&self) -> bool {
        self.scan.zip_eocd_absent
    }

    pub(crate) fn unique_zip_eocd(&self, path: &str) -> Option<(u64, &PhysicalFileGeneration)> {
        self.scan.unique_zip_eocd
            .as_ref()
            .filter(|_| self.path == path)
            .and_then(|search| search.unique_offset)
            .map(|offset| (offset, &self.generation))
    }

    pub(crate) fn reuse(&self, path: &str) -> Option<Arc<NativeScanResult>> {
        (path == self.path
            && capture_file_generation(Path::new(path)).is_ok_and(|current| current == self.generation))
            .then(|| Arc::clone(&self.scan))
    }
}

fn scan_embedded_path_with_generation(
    path: &str,
    generation: Option<&PhysicalFileGeneration>,
) -> io::Result<NativeScanResult> {
    let reader = ManagedReader::open(path)?;
    if generation.is_some() && reader.physical_generation() != generation {
        return Err(io::Error::other(InputChanged("file changed before embedded scan")));
    }
    scan_embedded_view(&reader, generation, None, None)
}

pub(crate) fn scan_view_root(reader: &ManagedReader, head: &[u8], relation: Option<&mut VolumeAnchor>) -> io::Result<NativeScanResult> {
    let size = reader.len();
    let item = if head.starts_with(ZIP_LOCAL) || head.starts_with(ZIP_EOCD) {
        validate_root_zip(reader, relation)?
    } else {
        let kind = PATTERNS.iter()
            .find(|(magic, _, kind)| !matches!(*kind, "tar" | "lz4_skippable") && head.starts_with(magic))
            .map(|(_, _, kind)| *kind)
            .or_else(|| crate::formats::lz4::leading(head).then_some("lz4"));
        match kind {
            Some(kind) => bounded_candidate(reader, kind, 0, size)?,
            None if head.get(257..262) == Some(TAR_USTAR) || crate::formats::tar::possible_legacy_header(head, size) =>
                bounded_candidate(reader, "tar", 0, size)?,
            None => None,
        }
    };
    Ok(NativeScanResult { file_size: size, candidates: item.into_iter().collect(), ..Default::default() })
}

// A known input boundary also admits footer-indexed formats without a full signature scan.
pub(crate) fn bounded_candidate(
    reader: &ManagedReader, kind: &str, offset: u64, end: u64,
) -> io::Result<Option<EmbeddedCandidate>> {
    let mut suffix = FailedSuffixEvidence::default();
    validate_candidate(reader, end, kind, offset, &mut suffix)
}

pub(crate) fn scan_embedded_view(
    reader: &ManagedReader,
    generation: Option<&PhysicalFileGeneration>, shared_empty: Option<&mut std::ops::Range<u64>>,
    delivered: Option<CompletedRanges>,
) -> io::Result<NativeScanResult> {
    let segments = delivered.filter(|ranges| reader.physical_generation() == Some(&ranges.generation))
        .map(|ranges| ranges.segments).unwrap_or_default();
    scan_embedded_chunks(reader, MAX_DISCOVERY_IOCP_CHUNK_SIZE, generation, shared_empty, segments)
}

fn embedded_matcher() -> &'static AhoCorasick {
    EMBEDDED_MATCHER.get_or_init(|| {
        AhoCorasick::new(PATTERNS.iter().map(|(magic, _, _)| *magic))
            .expect("embedded archive signatures are valid")
    })
}

fn embedded_packed_matcher() -> Option<&'static packed::Searcher> {
    EMBEDDED_PACKED_MATCHER
        .get_or_init(|| {
            // Non-overlapping packed matches can recover crossing signatures. A
            // contained signature also needs its own hit; Aho supplies both.
            if PATTERNS.iter().enumerate().any(|(i, a)| PATTERNS.iter().enumerate()
                .any(|(j, b)| i != j && memmem::find(a.0, b.0).is_some())) {
                return None;
            }
            packed::Searcher::new(PATTERNS.iter().map(|(magic, _, _)| *magic))
        })
        .as_ref()
}

fn scan_embedded_chunks(
    reader: &ManagedReader,
    chunk_bytes: usize,
    generation: Option<&PhysicalFileGeneration>,
    shared_empty: Option<&mut std::ops::Range<u64>>,
    mut delivered: Vec<EmbeddedCandidate>,
) -> io::Result<NativeScanResult> {
    let cancellation = crate::io::cancellation::Cancellation::current();
    cancellation.check_io()?;
    let _producer = super::dispatch::Producer::caller();
    let file_size = reader.len();
    let view = reader.read_view();
    // Resolve suffixes before hiding any hit or chunk. An invalid continuation
    // can invalidate the whole stream and expose previously nested signatures.
    let single_chunk = file_size <= chunk_bytes as u64;
    let mut suffixes = Default::default();
    if !single_chunk {
        resume_streams(reader, &mut delivered, &mut suffixes)?;
    }
    let generation = generation.or_else(|| view.and(reader.physical_generation()));
    debug_assert!((64 * 1024..=(HIT_OFFSET_MASK - HIT_LOOKBEHIND) as usize - embedded_overlap()).contains(&chunk_bytes));
    #[cfg(test)]
    let capture = benchmark_capture::Capture::open(file_size, chunk_bytes)?;
    #[cfg(test)]
    let mut matching_window = 1;
    let mut builder = HitBuilder::new(file_size, chunk_bytes)?;
    #[cfg(test)]
    let mut raw_hit_count = 0;
    let mut collect = |batch: Option<hit_storage::Prepared>, resident: usize| -> io::Result<()> {
        let Some(batch) = batch else {
            return Ok(());
        };
        #[cfg(test)]
        {
            raw_hit_count += batch.raw_count;
        }
        builder.push(batch, resident)
    };
    // Zero is absent. A definite single signature stores its offset plus one.
    // Multiple or untracked signatures keep the legacy relation tail search.
    // Skipped bytes cannot supply absence/uniqueness proofs for other views.
    let physical_zip_eocd = AtomicU64::new(if delivered.is_empty() { 0 } else { u64::MAX });
    // Out-of-order completions can shrink the empty interval around the
    // midpoint independently. A changed view range is never shared.
    let clean_start = AtomicU64::new(0);
    let clean_end = AtomicU64::new(file_size);
    let leading_legacy_tar = AtomicBool::new(false);
    let path = reader.iocp_path();
    let physical_evidence = delivered.is_empty() && generation.is_some() && view.is_none() && path.is_some();
    let share = delivered.is_empty() && shared_empty.is_some() && view.is_some();
    let previous = shared_empty.as_deref().cloned().unwrap_or(0..0);
    let overlap = embedded_overlap();
    // A rejected signature may depend on the surrounding 512-byte TAR header.
    let unchanged = |base: u64, stop: u64| {
        let end = stop.saturating_add(512);
        end <= file_size && view.is_some_and(|v| v.unchanged(base.saturating_sub(512), end))
    };
    let skip = |offset: u64, stop: u64| {
        let base = offset.saturating_sub(overlap as u64);
        // Both serial and IOCP scans reload overlap after a skipped chunk.
        (offset != 0 && stop <= previous.end && previous.start <= base && unchanged(base, stop))
            || stop <= delivered_end(&delivered, base)
    };
    let scan = |sample: &[u8], carry: usize, base: u64| {
        if base == 0 && crate::formats::tar::possible_legacy_header(sample, file_size) {
            leading_legacy_tar.store(true, Ordering::Relaxed);
        }
        let batch = scan_sample_batch(sample, carry, base);
        #[cfg(test)]
        if let Some(capture) = &capture {
            capture.record(&batch.results, base + carry as u64);
        }
        let first = batch.results.first_zip_eocd;
        if delivered.is_empty() && file_size.saturating_sub(first) >= 22 {
            if generation.is_some() || file_size <= chunk_bytes as u64 {
                let after_first = (first - base) as usize + ZIP_EOCD.len();
                // A signature can start only where the full fixed EOCD fits.
                // At a chunk edge the next chunk owns a crossing signature.
                let end = (file_size - base - (22 - ZIP_EOCD.len()) as u64)
                    .min(sample.len() as u64) as usize;
                let multiple = sample.get(after_first..end)
                    .is_some_and(|tail| memmem::find(tail, ZIP_EOCD).is_some());
                let _ = physical_zip_eocd.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    Some(if old == 0 && !multiple { first + 1 } else { u64::MAX })
                });
            } else {
                physical_zip_eocd.store(u64::MAX, Ordering::Relaxed);
            }
        }
        let no_signatures = batch.results.is_empty() && first == u64::MAX;
        let stop = base + sample.len() as u64;
        if (physical_evidence && !no_signatures) || (share && (!no_signatures || !unchanged(base, stop))) {
            if base <= file_size / 2 { clean_start.fetch_max(stop, Ordering::Relaxed); }
            if stop >= file_size / 2 { clean_end.fetch_min(base, Ordering::Relaxed); }
        }
        ScanBatch {
            results: (!batch.results.is_empty()).then(|| {
                hit_storage::prepare(batch.results, base + sample.len() as u64 == file_size)
            }),
            #[cfg(test)]
            discarded_results: batch.discarded_results,
        }
    };
    #[cfg(test)]
    let mut discarded_results = 0;
    // A single read cannot overlap other reads. Use the open reader
    // and skip the second file handle, completion port and job queue.
    let full_buffer = if single_chunk {
        let data = reader.read_direct_at(0, file_size as usize)?;
        let complete = data.len() as u64 == file_size;
        if generation.is_some() && !complete {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short embedded scan read"));
        }
        let hits = scan(&data, 0, 0);
        if !complete {
            physical_zip_eocd.store(u64::MAX, Ordering::Relaxed);
        }
        let reuse = complete
            && (generation.is_some()
                || (hits.results.is_none() && !leading_legacy_tar.load(Ordering::Relaxed))
                || path.zip(reader.physical_generation()).is_some_and(|(path, expected)| {
                    capture_file_generation(path).is_ok_and(|current| &current == expected)
                }));
        collect(hits.results, 1)?;
        #[cfg(test)]
        { discarded_results = hits.discarded_results; }
        reuse.then_some(data)
    } else {
        let mut buffer = crate::io::resource_error::zeroed_bytes(chunk_bytes + overlap)?;
        let mut offset = 0;
        let mut reload_carry = false;
        while offset < file_size {
            cancellation.check_io()?;
            if file_size - offset >= PARALLEL_REMAINING && offset % BORROW_INTERVAL == 0 && path.is_some() {
                if let Some(lease) = super::dispatch::Lease::for_chunks() {
                    // The original reader and the overlapped handle must
                    // describe the same source. Keep the prefix's hit index.
                    #[cfg(test)]
                    { matching_window = lease.window(); }
                    let _suffix = iocp::scan_file(
                        reader, offset..file_size, buffer, lease.window(), overlap, skip,
                        |sample, carry, base| {
                            let batch = scan(sample, carry, base);
                            ScanBatch {
                                results: batch.results.map(Box::new),
                                #[cfg(test)] discarded_results: batch.discarded_results,
                            }
                        },
                        |batch, resident| collect(batch.map(|batch| *batch), resident),
                    )?;
                    #[cfg(test)]
                    { discarded_results += _suffix.discarded_results; }
                    break;
                }
            }
            let len = (file_size - offset).min(chunk_bytes as u64) as usize;
            let stop = offset + len as u64;
            if skip(offset, stop) {
                reload_carry = true;
            } else {
                let carry = if offset == 0 { 0 } else { overlap };
                let base = offset - carry as u64;
                let end = carry + len;
                let (at, from) = if reload_carry { (base, 0) } else { (offset, carry) };
                if reader.read_direct_into_at(at, &mut buffer[from..end])? != end - from {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                let batch = scan(&buffer[..end], carry, base);
                #[cfg(test)]
                { discarded_results += batch.discarded_results; }
                collect(batch.results, 1)?;
                buffer.copy_within(end - overlap..end, 0);
                reload_carry = false;
            }
            offset = stop;
        }
        if let Some((path, expected)) = path.zip(generation).filter(|_| view.is_none()) {
            expected.check_scan(&capture_file_generation(path)?)?;
        }
        None
    };
    #[cfg(test)]
    if let Some(capture) = capture {
        capture.finish(matching_window)?;
    }
    let clean = clean_start.into_inner()..clean_end.into_inner();
    if let Some(saved) = shared_empty {
        if share && file_size > chunk_bytes as u64 && clean.end.saturating_sub(clean.start) > saved.end.saturating_sub(saved.start) {
            *saved = clean.clone();
        }
    }
    let storage = builder.finish()?;
    cancellation.check_io()?;
    let raw_hits = storage.view(0);
    let xz_footer_hits = storage.view(1);
    #[cfg(test)]
    {
        raw_hit_count += discarded_results;
    }

    // Validate against bytes from the same complete read when available.
    // Otherwise transient validation windows share the open file reader.
    let scan_generation = generation.or_else(|| {
        full_buffer.as_ref().and(reader.physical_generation())
    });
    let mut candidates = {
        let probe_reader = match full_buffer {
            Some(data) => ManagedReader::from_bytes(data),
            None => reader.probe_reader(),
        };
        // A one-chunk scan already holds all bytes, including the suffix.
        if single_chunk {
            resume_streams(&probe_reader, &mut delivered, &mut suffixes)?;
        }
        validate_raw_hits(
            &probe_reader, file_size, raw_hits, xz_footer_hits,
            leading_legacy_tar.into_inner(), delivered, &mut suffixes,
        )?
    };
    candidates.sort_by_key(|candidate| {
        (
            candidate.offset,
            candidate.format,
            std::cmp::Reverse(candidate_rank(candidate)),
            std::cmp::Reverse(candidate.zip_eocd_offset),
        )
    });
    candidates.dedup_by_key(|candidate| (candidate.offset, candidate.format));
    // A failed NextHeader alone cannot claim the carrier. Keep the parsed
    // head as evidence for external continuations or a bounded read view.
    let evidence_generation = generation.or_else(|| reader.physical_generation());
    let mut interrupted = Vec::new();
    if candidates.iter().any(|c| {
        c.format == "7z"
            && c.volume_anchor.is_some()
            && c.volume_anchor
                .as_ref()
                .and_then(|a| a.expected_logical_size)
                .is_some_and(|end| end <= file_size)
    }) {
        let exact: Vec<_> = candidates
            .iter()
            .filter(|c| c.end_offset.is_some() && c.volume_anchor.is_none())
            .map(|c| c.offset)
            .collect();
        candidates.retain_mut(|c| {
            let Some(anchor) = c.volume_anchor.as_ref().filter(|a| a.format == "7z") else {
                return true;
            };
            let Some(end) = anchor.expected_logical_size.filter(|end| *end <= file_size) else {
                return true;
            };
            let limit = exact.get(exact.partition_point(|start| *start <= c.offset)).copied();
            let retained = limit.is_some_and(|start| start < end);
            if evidence_generation.is_some() && !retained {
                let mut head = *c.volume_anchor.take().unwrap();
                head.carrier_limit = Some(limit.unwrap_or(file_size));
                interrupted.push(head);
            }
            retained
        });
    }
    resolve_logical_candidates(&mut candidates);
    cancellation.check_io()?;
    let physical_zip_eocd = physical_zip_eocd.load(Ordering::Relaxed);
    Ok(NativeScanResult {
        file_size,
        empty_middle: generation.filter(|_| physical_evidence && file_size > chunk_bytes as u64 && !clean.is_empty())
            .map(|g| (g.clone(), clean)),
        seven_zip_view_evidence: evidence_generation.filter(|_| !interrupted.is_empty())
            .map(|generation| Arc::new(SevenZipViewEvidence { generation: generation.clone(), interrupted })),
        candidates,
        #[cfg(test)]
        raw_hit_count,
        zip_eocd_absent: physical_zip_eocd == 0,
        unique_zip_eocd: scan_generation.zip(physical_zip_eocd.checked_sub(1))
            .filter(|_| physical_zip_eocd != u64::MAX)
            .map(|(generation, offset)| Arc::new(ZipEocdSearch::unique(generation.clone(), offset))),
    })
}

#[cfg(test)]
#[path = "../../../../benchmarks/native/hit_index/capture.rs"]
mod benchmark_capture;

fn embedded_overlap() -> usize {
    PATTERNS
        .iter()
        .map(|(magic, _, _)| magic.len())
        .max()
        .unwrap_or(1)
        .max(12) // XZ footer CRC/flags precede its two-byte marker.
        .saturating_sub(1)
}

fn validate_raw_hits(
    reader: &ManagedReader,
    file_size: u64,
    raw_hits: HitView<'_>,
    xz_footer_hits: HitView<'_>,
    leading_legacy_tar: bool,
    delivered: Vec<EmbeddedCandidate>,
    suffixes: &mut [FailedSuffixEvidence; StreamFormat::COUNT],
) -> io::Result<Vec<EmbeddedCandidate>> {
    let cancellation = crate::io::cancellation::Cancellation::current();
    // A V7 TAR can have no byte signature. A complete leading walk owns its
    // members, while hits after its validated end remain independent peers.
    let leading_tar = if leading_legacy_tar && !delivered.first().is_some_and(|c| c.offset == 0 && c.format == "tar") {
        validate_tar(reader, file_size, 0, &mut suffixes[StreamFormat::Tar as usize])?
    } else {
        None
    };
    let leading_end = leading_tar.as_ref().and_then(|tar| tar.end_offset).unwrap_or(0);
    let mut xz_footers = XzFooterEvidence {
        ends: xz_footer_hits,
        next_unchecked: 0,
        valid: BTreeMap::new(),
    };
    // ZIP64 records were found in the same full-stream pass. Index each once
    // by its declared physical end; fake locators never trigger reverse scans.
    let mut zip64_records = BTreeMap::new();
    let use_windows = raw_hits.len() + xz_footer_hits.len() >= 128;
    let mut windowed = None;
    let mut zip64_hits = raw_hits.iter_mask(1 << Signature::Zip64Eocd as u8);
    if leading_end != 0 {
        zip64_hits.seek_ge(leading_end);
    }
    // Edge chunks can still contain old directories. Only a directory
    // outside the delivered bytes can introduce a new ZIP end.
    let uncovered = |hit: &RawHit| hit.offset() >= delivered_end(&delivered, hit.offset());
    for hit in zip64_hits.filter(uncovered) {
        let reader: &ManagedReader = if use_windows {
            windowed.get_or_insert_with(|| reader.windowed_probe_reader())
        } else {
            reader
        };
        reader.hint_probe_window(hit.offset());
        let fixed = read_at(reader, hit.offset(), 56)?;
        if let Some(record) = zip64::parse_record(&fixed) {
            if let Some(end) = hit
                .offset()
                .checked_add(12 + record.record_size)
                .filter(|end| *end <= file_size)
            {
                zip64_records
                    .entry(end)
                    .or_insert_with(Vec::new)
                    .push((hit.offset(), record));
            }
        }
    }
    let mut eocds = raw_hits.iter_mask(1 << Signature::ZipEocd as u8);
    if leading_end != 0 {
        eocds.seek_ge(leading_end);
    }
    let mut eocds = eocds.filter(uncovered);
    let mut candidates = match (eocds.next(), eocds.next()) {
        (None, _) => Vec::new(),
        (Some(hit), None) => validate_zip_eocd(reader, file_size, hit.offset(), ZipEnd::Indexed(&zip64_records), None)?
            .into_iter()
            .collect(),
        _ => raw_hits
            .par_iter_mask(1 << Signature::ZipEocd as u8)
            .filter(|hit| hit.offset() >= leading_end && uncovered(hit))
            .map_init(Vec::new, |suffixes, hit| {
                cancellation.run(|| {
                    validate_zip_eocd(reader, file_size, hit.offset(), ZipEnd::Indexed(&zip64_records), Some(suffixes))
                })
            })
            .try_fold(Vec::new, |mut candidates, candidate| -> io::Result<_> {
                if let Some(candidate) = candidate? {
                    candidates.push(candidate);
                }
                Ok(candidates)
            })
            .try_reduce(Vec::new, |mut left, mut right| {
                left.append(&mut right);
                Ok(left)
            })?,
    };
    if !delivered.is_empty() {
        // Appends usually have many retained segments and few new directories.
        let mut retained = delivered;
        retained.append(&mut candidates);
        candidates = retained;
    }
    if leading_end != 0 {
        candidates.retain(|item| item.offset >= leading_end);
    }

    // ZIP EOCD geometry can prove a logical root before its local-header hit is
    // visited. Seed exact ownership with those ranges, then process every other
    // hit in physical order. Once a resolver proves [start,end), signatures
    // inside that interval cannot add a peer carrier boundary and are skipped
    // before invoking any potentially size-proportional parser.
    // Refer to the candidates in place. Recovered XZ streams join fresh
    // footer hits in scan order without storing a second copy of the bounds.
    let mut seeded_ranges: Vec<_> = (0..candidates.len())
        .filter(|&i| candidates[i].end_offset.is_some()).collect();
    seeded_ranges.sort_unstable_by_key(|&i| (candidates[i].offset, candidates[i].end_offset));
    // An exact older end is valid byte geometry, but not permission to publish
    // a prefix of an already-visible append. An independently verified ZIP
    // rooted at that end is a peer, not a continuation of this segment.
    for index in 0..candidates.len() {
        let item = &candidates[index];
        if item.format != "zip" { continue; }
        let Some(end) = item.end_offset else { continue };
        if file_size.saturating_sub(end) < 10
            || seeded_ranges.binary_search_by_key(&end, |&i| candidates[i].offset).is_ok()
        {
            continue;
        }
        let mut locals = raw_hits.iter_mask(1 << Signature::ZipLocal as u8);
        locals.seek_ge(end);
        if locals.next().is_none_or(|hit| hit.offset() != end) {
            continue;
        }
        let header = read_at(reader, end, 30)?;
        if crate::formats::zip::zip_continuation_prefix(&header) {
            candidates[index].kind = CandidateKind::ZipAwaitingTail;
        }
    }

    let mut seeds = seeded_ranges.iter().copied().peekable();
    let mut previous_xz = None;
    let mut covered_until = leading_end;
    candidates.extend(leading_tar);
    // Follow contiguous, sized locals outside proven ranges. Only the last
    // chain can reach EOF through its directory. Payload hits cannot reset it.
    let mut zip_chain: Option<(usize, u64, usize)> = None;
    let mut zip_bzip2_ends = BTreeMap::new();
    let mut cursor = raw_hits.iter_mask(!((1 << Signature::ZipEocd as u8) | (1 << Signature::Zip64Eocd as u8)));
    if covered_until != 0 {
        cursor.seek_ge(covered_until);
    }
    loop {
        cancellation.check_io()?;
        let hit = cursor.next();
        let at = hit.as_ref().map_or(file_size, |h| h.offset());
        while let Some(index) = seeds.next_if(|&i| candidates[i].offset <= at) {
            covered_until = covered_until.max(candidates[index].end_offset.unwrap());
            if candidates[index].format == "xz" {
                // The outer-range pass drops a seed absorbed by its predecessor.
                join_xz(reader, &mut candidates, &mut previous_xz, index)?;
            }
        }
        let Some(hit) = hit else { break; };
        if hit.offset() < covered_until {
            cursor.seek_ge(covered_until);
            continue;
        }

        // EOCD ownership already skipped ordinary ZIP interiors. Only actual
        // remaining probes pay for a scan-local window source; the common
        // reader/cursor layout and directory fast path stay unchanged.
        let reader: &ManagedReader = if use_windows {
            windowed.get_or_insert_with(|| reader.windowed_probe_reader())
        } else {
            reader
        };
        reader.hint_probe_window(hit.offset());
        let kind = hit.kind();
        if matches!(kind, "zip" | "bzip2") {
            while zip_bzip2_ends
                .first_key_value()
                .is_some_and(|(&start, _)| start < hit.offset())
            {
                zip_bzip2_ends.pop_first();
            }
        }
        let resolved = if HAS_EXTENDED && hit.pattern as usize == EXTENDED_TAG {
            validate_extended_candidate(reader, file_size, hit.offset(), &PATTERNS[EXTENDED_TAG..], suffixes)?
        } else if kind == "zip" {
            let Some((local, end)) = validate_zip(reader, file_size, hit.offset(), &mut zip_bzip2_ends)? else {
                continue;
            };
            if zip_chain.is_some_and(|(_, next, _)| local.offset > next) {
                zip_chain = None;
            }
            let (head, next, count) = zip_chain.get_or_insert((candidates.len(), local.offset, 0));
            if local.offset == *next {
                if local.kind == CandidateKind::InteriorZipLocal {
                    *next = end;
                    *count += 1;
                } else if *count != 0 && local.kind == CandidateKind::Anchor {
                    candidates[*head].kind = CandidateKind::Anchor;
                }
            }
            Some(local)
        } else if kind == "xz" {
            validate_xz(reader, file_size, hit.offset(), &mut xz_footers)?
        } else if matches!(kind, "gzip" | "bzip2") {
            let (stream, zip_end) = if kind == "bzip2" {
                (StreamFormat::Bzip2, zip_bzip2_ends.remove(&hit.offset()))
            } else {
                (StreamFormat::Gzip, None)
            };
            let mut following = None;
            let mut hints = |from| {
                let hits = following.get_or_insert_with(|| raw_hits.iter_mask(1 << hit.pattern));
                hits.seek_ge(from);
                hits.next().map(|hit| hit.offset())
            };
            let Some((end, zip_member)) = suffixes[stream as usize].validate(hit.offset(), true, |visit| {
                validate_indexed_members(reader, hit.offset(), file_size, stream, zip_end, visit, &mut hints)
            })?
            else {
                continue;
            };
            if zip_member {
                covered_until = end;
                continue;
            }
            Some(EmbeddedCandidate::bounded_archive(kind, hit.offset(), end))
        } else {
            if let Some(stream) = signature_stream(kind) {
                validate_stream_candidate(reader, file_size, stream, kind, hit.offset(), &mut suffixes[stream as usize])?
            } else {
                validate_archive_candidate(reader, file_size, kind, hit.offset())?
            }
        };
        let Some(candidate) = resolved else {
            continue;
        };
        if let Some(end) = candidate.end_offset {
            covered_until = covered_until.max(end);
        }
        let index = candidates.len();
        candidates.push(candidate);
        if candidates[index].format == "xz" && join_xz(reader, &mut candidates, &mut previous_xz, index)? {
            candidates.pop();
        }
    }
    if let Some((head, start, entries)) = zip_chain {
        let local = &candidates[head];
        if local.kind == CandidateKind::InteriorZipLocal
            && local.offset >= covered_until
            // A local directly after an EOCD already deferred that archive.
            && seeded_ranges.last().is_none_or(|&i| candidates[i].end_offset.unwrap() < local.offset)
            && zip_directory_cut(reader, local.offset, start, entries)?
        {
            candidates[head].kind = CandidateKind::ZipAwaitingTail;
        }
    }
    Ok(candidates)
}

fn join_xz(
    reader: &ManagedReader, candidates: &mut [EmbeddedCandidate], previous: &mut Option<usize>, index: usize,
) -> io::Result<bool> {
    if let Some(prior) = *previous {
        if xz_stream_padding(reader, candidates[prior].end_offset.unwrap(), candidates[index].offset)? {
            candidates[prior].end_offset = candidates[index].end_offset;
            return Ok(true);
        }
    }
    *previous = Some(index);
    Ok(false)
}

fn xz_stream_padding(reader: &ManagedReader, mut start: u64, end: u64) -> io::Result<bool> {
    if end < start || (end - start) % 4 != 0 {
        return Ok(false);
    }
    while start < end {
        let size = (end - start).min(64 * 1024) as usize;
        let padding = reader.read_cached_at(start, size)?;
        if padding.len() != size || padding.iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
        start += size as u64;
    }
    Ok(true)
}

fn candidate_rank(candidate: &EmbeddedCandidate) -> u8 {
    if candidate.awaits_zip_tail() {
        return 2;
    }
    match (candidate.is_logical_archive(), candidate.end_offset.is_some()) {
        (true, true) => 3,
        (true, false) => 2,
        _ => 1,
    }
}

fn resolve_logical_candidates(candidates: &mut Vec<EmbeddedCandidate>) {
    retain_outer_ranges(candidates, |item| {
        (
            item.offset,
            if item.is_logical_archive() {
                item.end_offset.unwrap_or(item.offset)
            } else {
                item.offset
            },
        )
    });
}

/// Reuse the canonical physical ownership rule for already analyzed ranges.
/// The caller orders by start; a proven outer archive owns inner signatures.
pub(crate) fn retain_outer_ranges<T>(items: &mut Vec<T>, range: impl Fn(&T) -> (u64, u64)) {
    let mut group_start = None;
    let mut covered_until = 0;
    let mut group_end = 0;
    items.retain(|item| {
        let (start, end) = range(item);
        if group_start != Some(start) {
            covered_until = covered_until.max(group_end);
            group_start = Some(start);
            group_end = 0;
        }
        // Suppressed ranges still contribute to coverage, as in the scanner.
        group_end = group_end.max(end);
        start >= covered_until
    });
}

#[cfg(test)]
fn scan_sample(sample: &[u8], carry_len: usize, base_offset: u64) -> Vec<RawHit> {
    scan_sample_batch(sample, carry_len, base_offset)
        .results
        .iter()
        .collect()
}

fn new_hit_batch(base_offset: u64, carry_len: usize, len: usize) -> ScanBatch<HitBuffer> {
    ScanBatch {
        results: HitBuffer::new(
            base_offset.saturating_sub(HIT_LOOKBEHIND),
            base_offset + carry_len as u64,
            base_offset + len as u64,
            embedded_overlap(),
        ),
        #[cfg(test)]
        discarded_results: 0,
    }
}

fn scan_sample_batch(sample: &[u8], carry_len: usize, base_offset: u64) -> ScanBatch<HitBuffer> {
    debug_assert!(sample.len() as u64 + HIT_LOOKBEHIND <= HIT_OFFSET_MASK);
    #[cfg(target_arch = "x86_64")]
    if SIMD_PREFIX_TABLES[0] != [0; 32] && is_x86_feature_detected!("avx2") {
        // SAFETY: the feature check guards every AVX2 instruction. The scanner
        // only loads vectors when all 34 accessed bytes belong to `sample`.
        return unsafe { scan_sample_avx2(sample, carry_len, base_offset) };
    }

    scan_sample_packed(sample, carry_len, base_offset)
}

fn signature_overlaps() -> &'static Vec<Vec<(usize, usize)>> {
    static OVERLAPS: OnceLock<Vec<Vec<(usize, usize)>>> = OnceLock::new();
    OVERLAPS.get_or_init(|| {
        PATTERNS
            .iter()
            .map(|(left, _, _)| {
                PATTERNS
                    .iter()
                    .enumerate()
                    .flat_map(|(index, (right, _, _))| {
                        (1..left.len().min(right.len())).filter_map(move |n| {
                            (left[left.len() - n..] == right[..n]).then_some((index, n))
                        })
                    })
                    .collect()
            })
            .collect()
    })
}

fn scan_sample_packed(sample: &[u8], carry_len: usize, base_offset: u64) -> ScanBatch<HitBuffer> {
    let mut hits = new_hit_batch(base_offset, carry_len, sample.len());
    if let Some(matcher) = embedded_packed_matcher() {
        for matched in matcher.find_iter(sample) {
            let pattern = matched.pattern().as_usize();
            record_raw_hit(
                &mut hits,
                sample,
                carry_len,
                base_offset,
                pattern,
                matched.start(),
                matched.end(),
            );

            // Recover only proper suffix/prefix overlaps. This table is computed
            // once for the signature set; no additional file pass is needed.
            for &(next, overlap) in &signature_overlaps()[pattern] {
                let begin = matched.end() - overlap;
                let magic = PATTERNS[next].0;
                if sample.get(begin..begin + magic.len()) == Some(magic) {
                    record_raw_hit(
                        &mut hits,
                        sample,
                        carry_len,
                        base_offset,
                        next,
                        begin,
                        begin + magic.len(),
                    );
                }
            }
        }
    } else {
        for matched in embedded_matcher().find_overlapping_iter(sample) {
            record_raw_hit(
                &mut hits,
                sample,
                carry_len,
                base_offset,
                matched.pattern().as_usize(),
                matched.start(),
                matched.end(),
            );
        }
    }
    for start in memmem::find_iter(sample, XZ_FOOTER_MAGIC) {
        record_xz_footer(&mut hits, sample, start, carry_len, base_offset);
    }
    hits
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn scan_sample_avx2(
    sample: &[u8],
    carry_len: usize,
    base_offset: u64,
) -> ScanBatch<HitBuffer> {
    use std::arch::x86_64::*;

    let tables = SIMD_PREFIX_TABLES;
    let mut hits = new_hit_batch(base_offset, carry_len, sample.len());
    let low_first = _mm256_loadu_si256(tables[0].as_ptr().cast());
    let high_first = _mm256_loadu_si256(tables[1].as_ptr().cast());
    let low_second = _mm256_loadu_si256(tables[2].as_ptr().cast());
    let high_second = _mm256_loadu_si256(tables[3].as_ptr().cast());
    let low_third = _mm256_loadu_si256(tables[4].as_ptr().cast());
    let high_third = _mm256_loadu_si256(tables[5].as_ptr().cast());
    let nibble_mask = _mm256_set1_epi8(15);
    let zero = _mm256_setzero_si256();
    let footer_first = _mm256_set1_epi8(XZ_FOOTER_MAGIC[0] as i8);
    let footer_second = _mm256_set1_epi8(XZ_FOOTER_MAGIC[1] as i8);
    let mut start = 0;
    while start + 34 <= sample.len() {
        let first = _mm256_loadu_si256(sample.as_ptr().add(start).cast());
        let second = _mm256_loadu_si256(sample.as_ptr().add(start + 1).cast());
        let first_bits = _mm256_and_si256(
            _mm256_shuffle_epi8(low_first, _mm256_and_si256(first, nibble_mask)),
            _mm256_shuffle_epi8(
                high_first,
                _mm256_and_si256(_mm256_srli_epi16(first, 4), nibble_mask),
            ),
        );
        let second_bits = _mm256_and_si256(
            _mm256_shuffle_epi8(low_second, _mm256_and_si256(second, nibble_mask)),
            _mm256_shuffle_epi8(
                high_second,
                _mm256_and_si256(_mm256_srli_epi16(second, 4), nibble_mask),
            ),
        );
        let prefix_matches = _mm256_and_si256(first_bits, second_bits);
        let footer_matches = _mm256_and_si256(
            _mm256_cmpeq_epi8(first, footer_first),
            _mm256_cmpeq_epi8(second, footer_second),
        );
        // Most blocks contain no two-byte prefix at all. Avoid the third
        // unaligned load and both table shuffles on that common path. Dense
        // rejected prefixes still use the same three-byte filter below.
        let possible = _mm256_or_si256(prefix_matches, footer_matches);
        if _mm256_testz_si256(possible, possible) != 0 {
            start += 32;
            continue;
        }
        let third = _mm256_loadu_si256(sample.as_ptr().add(start + 2).cast());
        let third_bits = _mm256_and_si256(
            _mm256_shuffle_epi8(low_third, _mm256_and_si256(third, nibble_mask)),
            _mm256_shuffle_epi8(
                high_third,
                _mm256_and_si256(_mm256_srli_epi16(third, 4), nibble_mask),
            ),
        );
        let header_matches = _mm256_and_si256(prefix_matches, third_bits);
        let matches = _mm256_or_si256(header_matches, footer_matches);
        let mut mask = !(_mm256_movemask_epi8(_mm256_cmpeq_epi8(matches, zero)) as u32);
        while mask != 0 {
            let candidate = start + mask.trailing_zeros() as usize;
            scan_sample_candidate(sample, carry_len, base_offset, candidate, &mut hits);
            mask &= mask - 1;
        }
        start += 32;
    }
    while start < sample.len() {
        scan_sample_candidate(sample, carry_len, base_offset, start, &mut hits);
        start += 1;
    }
    hits
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn scan_sample_candidate(
    sample: &[u8],
    carry_len: usize,
    base_offset: u64,
    start: usize,
    hits: &mut ScanBatch<HitBuffer>,
) {
    let first = sample[start];
    if first == XZ_FOOTER_MAGIC[0] {
        record_xz_footer(hits, sample, start, carry_len, base_offset);
    }
    crate::formats::signatures::visit_prefix(first, |index, magic| {
        if sample.get(start..start + magic.len()) == Some(magic) {
            record_raw_hit(hits, sample, carry_len, base_offset, index, start, start + magic.len());
        }
    });
}

fn record_xz_footer(
    hits: &mut ScanBatch<HitBuffer>,
    sample: &[u8],
    start: usize,
    carry_len: usize,
    base_offset: u64,
) {
    let end = start + XZ_FOOTER_MAGIC.len();
    if end <= carry_len || start < 10 {
        return;
    }
    let Some(footer) = sample.get(start - 10..end) else {
        return;
    };
    // Reuse the canonical footer parser against the bytes already in the IOCP
    // buffer. Invalid two-byte markers require neither storage nor later I/O.
    if parse_xz_footer(footer, base_offset + end as u64).is_ok() {
        hits.results.push(RawHit::new(
            base_offset + start as u64,
            FOOTER_TAG,
        ));
    }
}

fn record_raw_hit(
    hits: &mut ScanBatch<HitBuffer>,
    sample: &[u8],
    carry_len: usize,
    base_offset: u64,
    pattern: usize,
    start: usize,
    end: usize,
) {
    // A match contained entirely in carry was already owned by the preceding
    // chunk. Cross-boundary matches end in newly read bytes and are retained
    // exactly once.
    if end <= carry_len {
        return;
    }
    let absolute = base_offset + start as u64;
    // Standalone validation rejects multi-disk EOCDs below. Preserve any
    // signature whose fixed record could fit, including across chunks.
    if pattern == Signature::ZipEocd as usize {
        hits.results.first_zip_eocd = hits.results.first_zip_eocd.min(absolute);
    }
    let (_, _, kind) = PATTERNS[pattern];
    let candidate_offset = if kind == "lz4_skippable" {
        let Some(value) = absolute.checked_sub(1) else {
            return;
        };
        value
    } else if kind == "tar" {
        let Some(value) = absolute.checked_sub(257) else {
            return;
        };
        value
    } else {
        absolute
    };
    // Count rejected fixed headers without retaining an object per hit. A
    // header crossing a chunk boundary remains eligible for the normal walk.
    if fixed_header_invalid(pattern, &sample[start..]) {
        #[cfg(test)]
        {
            hits.discarded_results += 1;
        }
        return;
    }
    if kind == "tar" && start >= 257 {
        if sample
            .get(start - 257..start - 257 + 512)
            .is_some_and(|header| !crate::formats::tar::valid_header(header))
        {
            #[cfg(test)]
            {
                hits.discarded_results += 1;
            }
            return;
        }
    }
    hits.results
        .push(RawHit::new(candidate_offset, if HAS_EXTENDED { pattern.min(EXTENDED_TAG) } else { pattern } as u8));
}

fn fixed_header_invalid(pattern: usize, bytes: &[u8]) -> bool {
    // Reuse the structural parsers on bytes already in the scan buffer. An
    // incomplete header at a chunk edge must remain eligible for validation.
    match SIGNATURE_IDS[pattern] {
        Signature::ZipLocal => bytes
            .get(..30)
            .is_some_and(|header| !zip_local_fixed_plausible(header)),
        Signature::ZipEocd => bytes
            .get(..22)
            .is_some_and(|header| zip_eocd_fixed(header).is_none()),
        Signature::SevenZip => bytes
            .get(..32)
            .is_some_and(|header| !seven_zip_start_header_valid(header)),
        Signature::Gzip => bytes
            .get(..10)
            .is_some_and(|header| gzip_fixed_header_flags(header.try_into().unwrap()).is_err()),
        Signature::Bzip2 => bytes.get(..10).map_or_else(
            || {
                bytes.get(..4).is_some_and(|header| {
                    bzip2_header_block_limit(header.try_into().unwrap()).is_err()
                })
            },
            |prefix| !bzip2_prefix_valid(prefix.try_into().unwrap()),
        ),
        Signature::Xz => bytes
            .get(..12)
            .is_some_and(|header| validate_xz_header(header).is_err()),
        Signature::Lz4 => bytes
            .get(..19)
            .is_some_and(|header| crate::formats::lz4::parse_header(header).is_err()),
        _ => false,
    }
}

// A standalone disk number must be zero or be supplied by ZIP64. Retain
// partial fields only while proving a cut after a visible directory.
fn zip_eocd_disks(header: &[u8], allow_zip64: bool) -> bool {
    header.get(4..).unwrap_or_default().chunks(2).take(2).all(|field| {
        matches!(field, [0] | [0, 0]) || allow_zip64 && matches!(field, [0xff] | [0xff, 0xff])
    })
}

fn zip_eocd_fixed(header: &[u8]) -> Option<(u64, bool)> {
    if header.len() < 22 || !header.starts_with(ZIP_EOCD) || !zip_eocd_disks(header, true) {
        return None;
    }
    let entries_on_disk = u16::from_le_bytes([header[8], header[9]]);
    let entries_total = u16::from_le_bytes([header[10], header[11]]);
    let needs_zip64 = header[4..8] != [0; 4]
        || u32::from_le_bytes(header[12..16].try_into().unwrap()) == u32::MAX
        || u32::from_le_bytes(header[16..20].try_into().unwrap()) == u32::MAX
        || entries_on_disk == u16::MAX
        || entries_total == u16::MAX;
    (needs_zip64 || entries_on_disk == entries_total)
        .then(|| (22 + u16::from_le_bytes([header[20], header[21]]) as u64, needs_zip64))
}

fn validate_candidate(
    file: &ManagedReader,
    file_size: u64,
    kind: &str,
    offset: u64,
    suffixes: &mut FailedSuffixEvidence,
) -> std::io::Result<Option<EmbeddedCandidate>> {
    if let Some(stream) = signature_stream(kind) {
        validate_stream_candidate(file, file_size, stream, kind, offset, suffixes)
    } else {
        validate_archive_candidate(file, file_size, kind, offset)
    }
}

fn validate_extended_candidate(
    reader: &ManagedReader, size: u64, offset: u64, signatures: &[crate::formats::signatures::PatternSpec],
    suffixes: &mut [FailedSuffixEvidence; StreamFormat::COUNT],
) -> io::Result<Option<EmbeddedCandidate>> {
    let length = signatures.iter().map(|s| s.0.len()).max().unwrap_or(0);
    let head = reader.read_cached_at(offset, length)?;
    for &(magic, _, kind) in signatures {
        if head.starts_with(magic) {
            let candidate = if let Some(stream) = signature_stream(kind) {
                validate_stream_candidate(reader, size, stream, kind, offset, &mut suffixes[stream as usize])?
            } else {
                validate_archive_candidate(reader, size, kind, offset)?
            };
            if candidate.is_some() { return Ok(candidate); }
        }
    }
    Ok(None)
}

fn signature_stream(kind: &str) -> Option<StreamFormat> {
    if kind == "lz4_skippable" { Some(StreamFormat::Lz4) } else { StreamFormat::from_name(kind) }
}

fn validate_stream_candidate(
    file: &ManagedReader, file_size: u64, stream: StreamFormat, kind: &str, offset: u64,
    suffixes: &mut FailedSuffixEvidence,
) -> io::Result<Option<EmbeddedCandidate>> {
    if kind == "lz4_skippable" {
        let magic = read_at(file, offset, 4)?;
        if !magic.first_chunk().is_some_and(|&m| crate::formats::lz4::skippable(u32::from_le_bytes(m))) {
            return Ok(None);
        }
    }
    match stream.validation() {
        StreamValidation::Xz => Ok(super::compression_stream::xz_streams_fill(file, offset, file_size)?
            .then(|| EmbeddedCandidate::bounded_archive(stream.name(), offset, file_size))),
        StreamValidation::Enc => {
            let prefix = read_at(file, offset, 40)?;
            Ok(sunpack_enc::Header::parse(&prefix, file_size - offset)
                .ok()
                // ENC has no public length. Leave the end unknown so this
                // candidate cannot claim other hits; decryption uses EOF.
                .map(|_| candidate("enc", offset, None, CandidateKind::Archive)))
        }
        StreamValidation::Frames(walk) => Ok(suffixes.validate(offset, true, |visit| walk(file, offset..offset, file_size, visit))?
            .map(|end| EmbeddedCandidate::bounded_archive(stream.name(), offset, end))),
        StreamValidation::Tar => validate_tar(file, file_size, offset, suffixes),
    }
}

pub(crate) fn walk_lz4(
    file: &ManagedReader, prefix: std::ops::Range<u64>, limit: u64,
    visit: &mut dyn FnMut(u64) -> ValidationResult<()>,
) -> ValidationResult<u64> {
    let index = crate::formats::lz4::walk_observed(file, prefix, limit, &mut |node| {
        visit(node).map_err(|_| "known_failed_suffix")
    });
    if index.complete { Ok(index.end) } else { Err(ValidationError::Invalid(index.error)) }
}

fn resume_streams(
    reader: &ManagedReader, delivered: &mut Vec<EmbeddedCandidate>,
    suffixes: &mut [FailedSuffixEvidence; StreamFormat::COUNT],
) -> io::Result<()> {
    let size = reader.len();
    let mut covered = 0;
    let mut kept = 0;
    for index in 0..delivered.len() {
        let item = &mut delivered[index];
        if item.offset < covered { continue; }
        let Some(end) = item.end_offset else { continue; };
        let mut stop = end;
        if let Some(stream) = StreamFormat::from_name(item.format) {
            stop = match stream.validation() {
                StreamValidation::Frames(walk) if end < size => {
                    match walk(reader, item.offset..end, size, &mut |_| Ok(())) {
                        Ok(stop) => stop,
                        Err(ValidationError::Invalid(code)) => {
                            // Rediscover inner hits, but do not walk the failed
                            // prefix or its continuation a second time.
                            suffixes[stream as usize].record(code, [item.offset, end]);
                            continue;
                        }
                        Err(ValidationError::Io(error)) => return Err(error),
                    }
                }
                StreamValidation::Tar => tar_padding_end(reader, end, size)?,
                StreamValidation::Enc => continue,
                _ => end,
            };
        }
        covered = stop;
        item.end_offset = Some(stop);
        if index != kept { delivered.swap(index, kept); }
        kept += 1;
    }
    delivered.truncate(kept);
    Ok(())
}

#[derive(Clone, Copy)]
struct DirectorySuffix {
    start: u64,
    end: u64,
    entries: usize,
}

fn find_directory_suffix(suffixes: &[DirectorySuffix], start: u64) -> Option<DirectorySuffix> {
    suffixes
        .binary_search_by_key(&start, |item| item.start)
        .ok()
        .map(|index| suffixes[index])
}

fn walk_directory(
    file: &ManagedReader,
    start: u64,
    prefix: &[u8],
    entries: usize,
    mut suffixes: Option<&mut Vec<DirectorySuffix>>,
) -> io::Result<DirectorySuffix> {
    use crate::formats::zip::central_directory_record_len;

    // Only competing EOCDs can reuse directory evidence. Each Rayon task
    // indexes its own walks, so overlapping proposals do not require a lock.
    let first_new = suffixes.as_ref().map_or(0, |items| items.len());
    let mut cursor = start;
    let mut source: Option<BufReader<_>> = None;
    let mut skip = 0;
    let mut visited = 0;
    let (observed_end, mut observed_entries) = loop {
        if let Some(suffix) = suffixes
            .as_ref()
            .and_then(|items| find_directory_suffix(&items[..first_new], cursor))
        {
            break (suffix.end, suffix.entries);
        }
        if (suffixes.is_none() && visited == entries) || file.len().saturating_sub(cursor) < 46 {
            break (cursor, 0);
        }
        let mut fixed = [0; 46];
        let header = if let Some(bytes) = prefix.get((cursor - start) as usize..).filter(|b| b.len() >= 46) {
            bytes
        } else {
            if let Some(source) = &mut source {
                source.seek_relative(skip)?;
                source.read_exact(&mut fixed)?;
            } else {
                let capacity = (file.len() - cursor).min(64 * 1024) as usize;
                let mut stream = BufReader::with_capacity(capacity, file.stream_cursor());
                stream.seek(SeekFrom::Start(cursor))?;
                stream.read_exact(&mut fixed)?;
                source = Some(stream);
            }
            &fixed
        };
        let Some(next) = central_directory_record_len(header)
            .and_then(|n| cursor.checked_add(n as u64))
            .filter(|next| *next <= file.len())
        else {
            break (cursor, 0);
        };
        if let Some(items) = &mut suffixes {
            items.try_reserve(1)
                .map_err(|error| io::Error::new(io::ErrorKind::OutOfMemory, error))?;
            items.push(DirectorySuffix {
                start: cursor,
                end: 0,
                entries: 0,
            });
        }
        visited += 1;
        skip = (next - cursor - 46) as i64;
        cursor = next;
    };
    if let Some(items) = suffixes {
        // The newly appended records are ordered already; fill their suffix
        // facts in place, then merge their order with earlier walks if needed.
        for item in items[first_new..].iter_mut().rev() {
            observed_entries += 1;
            item.end = observed_end;
            item.entries = observed_entries;
        }
        if first_new != 0
            && items.get(first_new).is_some_and(|first| first.start < items[first_new - 1].start)
        {
            items.sort_unstable_by_key(|item| item.start);
        }
    } else {
        observed_entries += visited;
    }
    Ok(DirectorySuffix { start, end: observed_end, entries: observed_entries })
}

// A complete local payload followed by arbitrary bytes is not evidence of a
// second archive. Require the directory framing to reach the visible cut.
fn zip_directory_cut(file: &ManagedReader, base: u64, start: u64, entries: usize) -> io::Result<bool> {
    use crate::formats::zip;
    use std::borrow::Cow;
    // Coalesce small directory tails. Larger directories use the same
    // streaming walk as a complete ZIP, with no directory-sized allocation.
    let remaining = file.len() - start;
    let bytes = read_at(file, start, if remaining <= 4096 { remaining as usize } else { 46 })?;
    let read = |at: u64, len: usize| -> io::Result<Cow<'_, [u8]>> {
        let n = len.min((file.len() - at) as usize);
        let i = (at - start) as usize;
        match bytes.get(i..i + n) {
            Some(slice) => Ok(Cow::Borrowed(slice)),
            None => file.read_at(at, n).map(Cow::Owned),
        }
    };
    let prefix = |bytes: &[u8], sig: &[u8]| bytes.starts_with(sig) || sig.starts_with(bytes);
    if !prefix(&bytes, CD_SIG) {
        return Ok(false);
    }
    // A later disk can contain the last local followed by the FIRST
    // directory entry of the set. Require that entry to link to this chain.
    let Some(len) = zip::central_directory_record_len(&bytes) else { return Ok(true); };
    if len as u64 > remaining {
        return Ok(true);
    }
    let first = read(start, len)?;
    let Some(record) = zip::parse_central_directory_record(&first) else { return Ok(false); };
    let Some(values) = zip::zip64::central_entry_values(&first, record.extra) else { return Ok(false); };
    if values.disk != 0 || zip::relation_member_end(file, base, start, &record, &values)?
        .is_none_or(|end| end > start)
    {
        return Ok(false);
    }
    drop(first);
    let dir = walk_directory(file, start, &bytes, entries, None)?;
    if dir.end == file.len() {
        return Ok(true);
    }
    let mut at = dir.end;
    let mut tail = read(at, 22)?;
    if dir.entries < entries {
        return Ok(prefix(&tail, CD_SIG));
    }
    // ZIP64 inserts a variable-length end record and a 20-byte locator
    // between the directory and the classic EOCD. Skip only declared bytes.
    let has_zip64 = prefix(&tail, b"PK\x06\x06");
    if has_zip64 {
        if tail.len() < 12 {
            return Ok(true);
        }
        let Some(size) = zip::zip64::record_size(&tail) else {
            return Ok(false);
        };
        if size + 12 >= file.len() - at {
            return Ok(true);
        }
        at += size + 12;
        let locator = read(at, 20)?;
        if !prefix(&locator, b"PK\x06\x07") {
            return Ok(false);
        }
        if file.len() - at <= 20 {
            return Ok(true);
        }
        at += 20;
        tail = read(at, 22)?;
    }
    // Junk following a broken EOCD must not invent a long ZIP comment.
    if tail.len() < 22 {
        return Ok(prefix(&tail, ZIP_EOCD) && zip_eocd_disks(&tail, has_zip64));
    }
    Ok(zip_eocd_fixed(&tail).is_some_and(|(len, wide)| (!wide || has_zip64) && len > file.len() - at))
}

fn validate_root_zip(reader: &ManagedReader, relation: Option<&mut VolumeAnchor>) -> io::Result<Option<EmbeddedCandidate>> {
    let len = reader.len();
    let (tail, start) = crate::formats::zip::read_eocd_tail(0, len, &[], |offset, len| reader.read_at(offset, len))?;
    let root = root_zip_in_tail(reader, &tail, start, None)?;
    if let Some(anchor) = relation.filter(|_| root.as_ref().is_none_or(|item| item.awaits_zip_tail())) {
        crate::analysis_native::volume_anchor::apply_relation_zip_tail(anchor, reader, &tail, start, len);
    }
    Ok(root)
}

pub(crate) fn root_zip_in_tail(
    reader: &ManagedReader, tail: &[u8], start: u64, split_at: Option<u64>,
) -> io::Result<Option<EmbeddedCandidate>> {
    for record in crate::formats::zip::eocd_records(tail) {
        let offset = start + record.offset as u64;
        if split_at.is_some_and(|at| offset >= at || record.end != tail.len()) {
            continue;
        }
        let end = ZipEnd::Root { header: &tail[record.offset..], split: split_at.is_some() };
        if let Some(mut item) = validate_zip_eocd(reader, reader.len(), offset, end, None)? {
            if crate::formats::zip::zip_continuation_prefix(&tail[record.end..]) {
                item.kind = CandidateKind::ZipAwaitingTail;
            }
            return Ok(Some(item));
        }
    }
    Ok(None)
}

type Zip64Records = BTreeMap<u64, Vec<(u64, zip64::EndRecord)>>;

enum ZipEnd<'a> {
    Indexed(&'a Zip64Records),
    Root { header: &'a [u8], split: bool },
}

fn validate_zip_eocd(
    file: &ManagedReader,
    size: u64,
    eocd_offset: u64,
    source: ZipEnd<'_>,
    suffixes: Option<&mut Vec<DirectorySuffix>>,
) -> std::io::Result<Option<EmbeddedCandidate>> {
    let fixed;
    let (header, zip64_records) = match source {
        ZipEnd::Indexed(records) => {
            fixed = read_at(file, eocd_offset, 22)?;
            (fixed.as_slice(), Some(records))
        }
        ZipEnd::Root { header, .. } => (header, None),
    };
    let Some((len, needs_zip64)) = zip_eocd_fixed(header) else {
        return Ok(None);
    };
    let Some(end) = eocd_offset.checked_add(len).filter(|&end| end <= size) else {
        return Ok(None);
    };
    let records = parse_zip64_end_records(file, eocd_offset, zip64_records);
    let (directory_end, cd_size, recorded_cd_offset, entries_total) = match records {
        Ok(Some((offset, record))) => (offset, record.cd_size, record.cd_offset, record.total_entries),
        Ok(None) if needs_zip64 => return Ok(None),
        Ok(None) => (
            eocd_offset,
            u32::from_le_bytes(header[12..16].try_into().unwrap()) as u64,
            u32::from_le_bytes(header[16..20].try_into().unwrap()) as u64,
            u16::from_le_bytes(header[10..12].try_into().unwrap()) as u64,
        ),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => return Ok(None),
        Err(error) => return Err(error),
    };
    // Even an empty central-directory entry occupies 46 bytes.
    if entries_total > cd_size / 46 {
        return Ok(None);
    }
    if cd_size > directory_end {
        return Ok(None);
    }
    let actual_cd_start = directory_end - cd_size;
    let Some(archive_offset) = actual_cd_start.checked_sub(recorded_cd_offset) else {
        return Ok(None);
    };
    // An empty directory cannot link a split end to a local file header.
    if let ZipEnd::Root { split, .. } = source {
        if archive_offset != 0 || (split && entries_total == 0) {
            return Ok(None);
        }
    }
    if !validate_zip_boundary_evidence(
        file,
        actual_cd_start,
        directory_end,
        archive_offset,
        entries_total as usize,
        suffixes,
    )? {
        return Ok(None);
    }
    let mut resolved = candidate("zip", archive_offset, Some(end), CandidateKind::Archive);
    resolved.zip_eocd_offset = Some(eocd_offset);
    Ok(Some(resolved))
}

fn parse_zip64_end_records(
    file: &ManagedReader,
    eocd_offset: u64,
    records: Option<&Zip64Records>,
) -> io::Result<Option<(u64, zip64::EndRecord)>> {
    if eocd_offset < 20 {
        return Ok(None);
    }
    let locator = read_at(file, eocd_offset - 20, 20)?;
    if locator.len() != 20 || &locator[..4] != b"PK\x06\x07" {
        return Ok(None);
    }
    let locator_fields = zip64::parse_locator(&locator)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let recorded_record_offset = locator_fields.record_offset;
    let disk_count = locator_fields.total_disks;
    if locator_fields.record_disk != 0 || disk_count != 1 || eocd_offset < 32 {
        return Ok(None);
    }

    let locator_offset = eocd_offset - 20;
    let valid = |offset: u64, record: &zip64::EndRecord| {
        record.disk == 0
            && record.cd_disk == 0
            && record.disk_entries == record.total_entries
            && offset >= recorded_record_offset
            && record.cd_offset.checked_add(record.cd_size) == Some(recorded_record_offset)
    };
    let located = if let Some(records) = records {
        records.get(&locator_offset).and_then(|items| {
            items.iter().find(|(offset, record)| valid(*offset, record)).copied()
        })
    } else if recorded_record_offset.checked_add(56).is_some_and(|end| end <= locator_offset) {
        let fixed = read_at(file, recorded_record_offset, 56)?;
        zip64::parse_record(&fixed)
            .filter(|record| recorded_record_offset.checked_add(12 + record.record_size) == Some(locator_offset)
                && valid(recorded_record_offset, record))
            .map(|record| (recorded_record_offset, record))
    } else { None };
    Ok(located)
}

fn validate_zip_boundary_evidence(
    file: &ManagedReader,
    start: u64,
    end: u64,
    archive_offset: u64,
    entries: usize,
    suffixes: Option<&mut Vec<DirectorySuffix>>,
) -> io::Result<bool> {
    if entries == 0 {
        return Ok(start == end);
    }
    let fixed = read_at(file, start, 46)?;
    if fixed.len() != 46 || !fixed.starts_with(CD_SIG) {
        return Ok(false);
    }
    let name_len = u16::from_le_bytes(fixed[28..30].try_into().unwrap()) as u64;
    let extra_len = u16::from_le_bytes(fixed[30..32].try_into().unwrap()) as u64;

    let disk_start = u16::from_le_bytes(fixed[34..36].try_into().unwrap());
    if disk_start != 0 && disk_start != u16::MAX {
        return Ok(false);
    }
    let local_32 = u32::from_le_bytes(fixed[42..46].try_into().unwrap());
    let local_offset = if local_32 == u32::MAX {
        let extra = read_at(file, start + 46 + name_len, extra_len as usize)?;
        let Some(values) = crate::formats::zip::zip64::central_entry_values(&fixed, &extra) else {
            return Ok(false);
        };
        values.local_offset
    } else {
        u64::from(local_32)
    };
    let Some(absolute_local) = archive_offset.checked_add(local_offset) else {
        return Ok(false);
    };
    if absolute_local >= start || read_at(file, absolute_local, 4)?.as_slice() != ZIP_LOCAL {
        return Ok(false);
    }
    let dir = walk_directory(file, start, &fixed, entries, suffixes)?;
    if dir.entries != entries || dir.end > end {
        return Ok(false);
    }
    crate::formats::zip::central_directory_complete(dir.end, end, |offset, length| read_at(file, offset, length))
}

fn read_at(file: &ManagedReader, offset: u64, len: usize) -> std::io::Result<CachedBytes> {
    file.read_cached_at(offset, len)
}

fn validate_zip(
    file: &ManagedReader,
    size: u64,
    offset: u64,
    bzip2_ends: &mut BTreeMap<u64, u64>,
) -> std::io::Result<Option<(EmbeddedCandidate, u64)>> {
    let header = read_at(file, offset, 30)?;
    let Some(member) = read_zip_local_member(&header, offset, size, |start, len| {
        read_at(file, start, len)
    })? else {
        return Ok(None);
    };
    // Encryption, data descriptors and masked local fields leave an uncertain
    // payload boundary. Only trust an explicit Bzip2 method and in-file size.
    if member.method == 12
        && member.flags & 0x2049 == 0
        && member.data_end <= size
        && member.data_end - member.data_start >= 14
    {
        bzip2_ends.insert(member.data_start, member.data_end);
    }
    let split = offset >= 4 && read_at(file, offset - 4, 4)?.as_slice() == b"PK\x07\x08";
    let root = if split { offset - 4 } else { offset };
    let local = candidate(
        "zip",
        root,
        None,
        if split {
            CandidateKind::SplitZipLocal
        } else if member.flags & 0x2008 == 0 && member.data_end < size {
            CandidateKind::InteriorZipLocal
        } else {
            CandidateKind::Anchor
        },
    );
    Ok(Some((local, member.data_end)))
}

pub(crate) fn validate_seven_zip(
    file: &ManagedReader,
    size: u64,
    offset: u64,
) -> std::io::Result<Option<EmbeddedCandidate>> {
    let header = read_at(file, offset, 32)?;
    if !seven_zip_start_header_valid(&header) {
        return Ok(None);
    }
    let next_offset = u64::from_le_bytes(header[12..20].try_into().unwrap());
    let next_size = u64::from_le_bytes(header[20..28].try_into().unwrap());
    // An absent next header cannot authorize an intervening payload range.
    if next_size == 0 && next_offset != 0 {
        return Ok(None);
    }
    let Some(next_start) = offset
        .checked_add(32)
        .and_then(|value| value.checked_add(next_offset))
    else {
        return Ok(None);
    };
    let Some(end) = next_start.checked_add(next_size) else {
        return Ok(None);
    };
    if end <= size {
        if let Some(complete) = validate_seven_zip_next(file, offset, next_start, end, &header)? {
            return Ok(Some(complete));
        }
    }
    if next_size > 0 {
        let mut item = candidate("7z", offset, None, CandidateKind::Archive);
        let next = crate::formats::seven_zip::RelationNextHeader::parse(&header).unwrap();
        item.volume_anchor = Some(Box::new(VolumeAnchor {
            size,
            format: "7z",
            strong: true,
            multivolume: true,
            internal_volume_number: Some(1),
            structure_offset: Some(offset),
            expected_logical_size: Some(end),
            seven_zip_next_header: Some(std::sync::Arc::new(next)),
            continuation_to_next: true,
            flags: FIRST | if end <= size { SEVEN_ZIP_CARRIER_INTERRUPTED } else { 0 },
            ..VolumeAnchor::default()
        }));
        return Ok(Some(item));
    }
    Ok(None)
}

fn validate_seven_zip_next(
    file: &ManagedReader,
    offset: u64,
    next_start: u64,
    end: u64,
    header: &[u8],
) -> io::Result<Option<EmbeddedCandidate>> {
    // A CRC-valid start header proves only a proposed range. Never let an
    // unverified proposal hide independent archives in a carrier. Stream the
    // next header so a large metadata tree does not require a large allocation.
    let mut checksum = crc32fast::Hasher::new();
    let mut cursor = next_start;
    let mut first = None;
    while cursor < end {
        let bytes = read_at(file, cursor, (end - cursor).min(64 * 1024) as usize)?;
        if bytes.is_empty() {
            return Ok(None);
        }
        if first.is_none() {
            first = bytes.first().copied();
            if !matches!(first, Some(0x01 | 0x17)) {
                return Ok(None);
            }
        }
        checksum.update(&bytes);
        cursor += bytes.len() as u64;
    }
    if checksum.finalize() != u32::from_le_bytes(header[28..32].try_into().unwrap()) {
        return Ok(None);
    }
    Ok(Some(candidate(
        "7z",
        offset,
        Some(end),
        CandidateKind::Archive,
    )))
}

fn seven_zip_start_header_valid(header: &[u8]) -> bool {
    header.len() >= 32
        && header.starts_with(SEVEN_ZIP)
        && header[6] == 0
        && crc32(&header[12..32]) == u32::from_le_bytes(header[8..12].try_into().unwrap())
}

pub(crate) fn validate_rar(
    file: &ManagedReader,
    _size: u64,
    offset: u64,
) -> io::Result<Option<EmbeddedCandidate>> {
    let anchor = probe_volume_anchor_reader_at_offset(file, "", offset, "rar")?;
    if anchor.format != "rar" || anchor.probe_failed() {
        return Ok(None);
    }
    let anchor = upgrade_relation_rar_end_reader(&anchor, file)?;
    if anchor.probe_failed() {
        return Ok(None);
    }
    let kind = if anchor.needs_password {
        CandidateKind::EncryptedRar
    } else {
        CandidateKind::Archive
    };
    let end = anchor.expected_logical_size;
    if end.is_none() && !anchor.multivolume && !anchor.needs_password {
        return Ok(None);
    }
    let mut item = candidate("rar", offset, end, kind);
    if anchor.multivolume || (anchor.needs_password && !anchor.standalone) {
        item.volume_anchor = Some(Box::new(anchor));
    }
    Ok(Some(item))
}

// Owned only by this physical-order scan. Facts refer to exact parser-visited
// nodes, never the intervening payload (which may contain independent archives).
#[derive(Default)]
struct FailedSuffixEvidence {
    failed: BTreeSet<u64>,
}

impl FailedSuffixEvidence {
    fn record(&mut self, code: &str, nodes: impl IntoIterator<Item = u64>) {
        // Overflow depends on accumulation from the caller's root.
        // A shorter suffix may stay within its own limit.
        if !matches!(code, "decoded_size_overflow" | "lz4_size_overflow" | "os_error") {
            self.failed.extend(nodes);
        }
    }

    fn validate<T>(
        &mut self,
        offset: u64,
        join_suffix: bool,
        parse: impl FnOnce(&mut dyn FnMut(u64) -> ValidationResult<()>) -> ValidationResult<T>,
    ) -> io::Result<Option<T>> {
        while self.failed.first().is_some_and(|&node| node < offset) {
            self.failed.pop_first();
        }
        if self.failed.remove(&offset) {
            return Ok(None);
        }
        let mut visited = Vec::new();
        let result = parse(&mut |node| {
            if join_suffix && self.failed.contains(&node) {
                return Err(ValidationError::Invalid("known_failed_suffix"));
            }
            if node > offset {
                visited.push(node);
            }
            Ok(())
        });
        match result {
            Ok(value) => Ok(Some(value)),
            Err(ValidationError::Io(error)) => Err(error),
            Err(ValidationError::Invalid(code)) => {
                self.record(code, visited);
                Ok(None)
            }
        }
    }
}


// One physical-order analysis owns these facts. Invalid footers and indexes
// are discarded by advancing the cursor; only proven future roots are retained.
// Nothing survives this scan. Read lazily to preserve the existing I/O order.
struct XzFooterEvidence<'a> {
    ends: HitView<'a>,
    next_unchecked: usize,
    valid: BTreeMap<u64, u64>,
}

fn validate_xz(
    file: &ManagedReader,
    size: u64,
    offset: u64,
    footers: &mut XzFooterEvidence<'_>,
) -> std::io::Result<Option<EmbeddedCandidate>> {
    let header = read_at(file, offset, 12)?;
    if header.len() < 12
        || &header[..6] != XZ
        || header[6] != 0
        || header[7] & 0xf0 != 0
        || offset + 24 > size
    {
        return Ok(None);
    }
    let stored = u32::from_le_bytes(header[8..12].try_into().unwrap());
    if crc32(&header[6..8]) != stored {
        return Ok(None);
    }
    // Headers arrive in increasing physical order. No later header can need
    // an unchecked footer that precedes this minimum boundary.
    footers.next_unchecked = footers
        .next_unchecked
        .max(footers.ends.lower_bound(offset + 22));
    while footers
        .valid
        .first_key_value()
        .is_some_and(|(&start, _)| start < offset)
    {
        footers.valid.pop_first();
    }
    let mut matched_end = footers.valid.remove(&offset);
    loop {
        if let Some(end) = matched_end {
            return Ok(Some(candidate(
                "xz",
                offset,
                Some(end),
                CandidateKind::Archive,
            )));
        }
        let Some(hit) = footers.ends.get(footers.next_unchecked) else {
            return Ok(None);
        };
        let end = hit.offset() + 2;
        footers.next_unchecked += 1;
        if end > size {
            return Ok(None);
        }
        // Every YZ marker was collected by the scan. The earliest matching
        // footer proves the first stream, including in a concatenation; there
        // is no need to walk preceding streams for each unrelated header.
        match resolve_xz_stream_start(file, offset, end) {
            Ok(start) if start == offset => matched_end = Some(end),
            Ok(start) => {
                footers.valid.entry(start).or_insert(end);
            }
            Err(ValidationError::Invalid(_)) => {}
            Err(ValidationError::Io(error)) => return Err(error),
        }
    }
}


fn validate_tar(
    file: &ManagedReader,
    size: u64,
    offset: u64,
    suffixes: &mut FailedSuffixEvidence,
) -> std::io::Result<Option<EmbeddedCandidate>> {
    // PAX metadata can change the interpretation of later member sizes.
    suffixes.validate(offset, false, |visit| {
        walk_tar_candidate(file, size, offset, visit)
    })
}

fn walk_tar_candidate(
    file: &ManagedReader,
    size: u64,
    offset: u64,
    mut visit: impl FnMut(u64) -> ValidationResult<()>,
) -> ValidationResult<EmbeddedCandidate> {
    if offset + 512 > size {
        return Err(ValidationError::Invalid("tar_header_missing"));
    }
    let header = read_at(file, offset, 512)?;
    if header.len() < 512
        || (&header[257..262] != TAR_USTAR
            && (offset != 0
                || !crate::formats::tar::possible_legacy_header(&header, size)
                || !crate::formats::tar::header_identity_fields(&header)))
    {
        return Err(ValidationError::Invalid("tar_header_invalid"));
    }
    let mut first_header = Some(header);
    let mut cursor = offset;
    let mut state = crate::formats::tar::TarState::default();
    loop {
        let current = match first_header.take() {
            Some(header) => header,
            None => read_at(file, cursor, 512)?,
        };
        if current.len() != 512 {
            return Err(ValidationError::Invalid("tar_header_missing"));
        }
        // Cache only roots the scanner can revisit. An inherited PAX size
        // cannot disprove a TAR with its own metadata context.
        if &current[257..262] == TAR_USTAR && state.boundary_context_free() {
            visit(cursor)?;
        }
        if current.iter().all(|byte| *byte == 0) {
            let second = read_at(file, cursor + 512, 512)?;
            if second.len() != 512 || !second.iter().all(|byte| *byte == 0) {
                return Err(ValidationError::Invalid("tar_end_blocks_missing"));
            }
            return Ok(candidate(
                "tar",
                offset,
                Some(tar_padding_end(file, cursor + 1024, size)?),
                CandidateKind::Archive,
            ));
        }
        cursor = match state.advance(&current, cursor, size, &mut |start, size| {
            read_at(file, start, size)
        }) {
            Ok(next) => next,
            Err(error) => {
                return Err(match error.kind() {
                    io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
                        ValidationError::Invalid("tar_metadata_invalid")
                    }
                    _ => ValidationError::Io(error),
                })
            }
        };
    }
}

fn tar_padding_end(file: &ManagedReader, mut end: u64, size: u64) -> io::Result<u64> {
    while end < size {
        let padding = read_at(file, end, (size - end).min(64 * 1024) as usize)?;
        let zeros = padding
            .iter()
            .position(|byte| *byte != 0)
            .unwrap_or(padding.len());
        end += zeros as u64;
        if zeros < padding.len() || padding.is_empty() {
            break;
        }
    }
    Ok(end)
}

fn candidate(
    format: &'static str,
    offset: u64,
    end: Option<u64>,
    kind: CandidateKind,
) -> EmbeddedCandidate {
    EmbeddedCandidate {
        format,
        offset,
        end_offset: end,
        zip_eocd_offset: None,
        volume_anchor: None,
        kind,
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/embedded/tests.rs"]
mod tests;
