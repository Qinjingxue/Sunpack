// Data-only screening uses compressed-stream structure. Member CRC/MAC
// verification, including AES/Copy, belongs to the worker decoder.
use crate::password::evidence::VolumeProjection;
use crate::password::input::{
    attempts::{DeferredReadError, DeferredReads},
    RangeSpec, VirtualRangeReader,
};
use crate::formats::deflate_prefix;
use std::sync::Arc;

struct SevenZipPayloadProbe {
    offset: u64,
    properties: Vec<u8>,
    inner_aes: Box<[Vec<u8>]>,
    encrypted: [u8; 16],
    kind: SevenZipPayloadEvidence,
}

pub(crate) struct SevenZipPayloadPrefix {
    plaintext: [u8; 32],
    len: usize,
    inner_keys: Vec<SevenZipAesKey>,
    pub(crate) check: SevenZipPrefixCheck,
}

pub(crate) struct SevenZipPayloadFollowup<'a> {
    successors: Vec<SevenZipPayloadSuccessor<'a>>,
    fault: Option<String>,
}

impl SevenZipPayloadFollowup<'_> {
    pub(crate) fn prefix_result(self, check: SevenZipPrefixCheck) -> Result<SevenZipPrefixCheck, String> {
        self.fault.map_or(Ok(check), Err)
    }
}

struct SevenZipPayloadSuccessor<'a> {
    plan: &'a SevenZipPayloadPlan,
    encrypted: [u8; 16],
    prefix: SevenZipPayloadPrefix,
    key: SevenZipAesKey,
}

pub(crate) enum SevenZipPayloadSource {
    Fixed(Arc<[RangeSpec]>),
    Projected(DeferredReads),
}

pub(crate) struct SevenZipPayloadProbes {
    first: SevenZipPayloadProbe,
    /// Only the first usable prefix is materialized before trying passwords.
    rest: Vec<SevenZipPayloadPlan>,
    source: Option<SevenZipPayloadSource>,
}

type SevenZipRead<'a> = dyn FnMut(u64, &mut [u8]) -> Result<(), DeferredReadError> + 'a;

impl SevenZipPayloadSource {
    fn read_single<T>(&self, check: impl FnOnce(&mut SevenZipRead<'_>) -> T) -> T {
        match self {
            Self::Fixed(ranges) => {
                let mut reader = VirtualRangeReader::new(ranges);
                check(&mut |offset, bytes| {
                    reader.seek(std::io::SeekFrom::Start(offset)).map_err(DeferredReadError::Io)?;
                    reader.read_exact(bytes).map_err(DeferredReadError::Io)
                })
            }
            Self::Projected(ranges) => {
                ranges.read_single(|reader| check(&mut |offset, bytes| reader.read_into(offset, bytes)))
            }
        }
    }

    fn range_is_ambiguous(&self, offset: u64, size: u64) -> bool {
        matches!(self, Self::Projected(reads) if reads.range_is_ambiguous(offset, size))
    }

    fn validate(
        &self,
        mut check: impl FnMut(&mut SevenZipRead<'_>) -> Result<SevenZipPrefixCheck, String>,
        reject: &mut impl FnMut(Arc<VolumeProjection>),
    ) -> Result<SevenZipPrefixCheck, String> {
        use SevenZipPrefixCheck::{Reject, Weak};
        match self {
            Self::Fixed(_) => self.read_single(check),
            Self::Projected(ranges) => {
                let outcomes = ranges.evaluate(|reader| check(&mut |offset, bytes| reader.read_into(offset, bytes)))
                    .map_err(resource_error)?;
                if outcomes.iter().all(|(_, result)| matches!(result, Ok(Reject)))
                    && !outcomes.is_empty()
                {
                    return Ok(Reject);
                }
                let mut fault = None;
                for (projection, result) in outcomes {
                    match result {
                        Ok(Reject) => reject(projection),
                        Err(error) => { fault.get_or_insert(error); }
                        _ => {}
                    }
                }
                fault.map_or(Ok(Weak), Err)
            }
        }
    }
}

impl SevenZipPayloadProbes {
    pub(crate) fn key_properties(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.first.properties.as_slice())
            .chain(self.first.inner_aes.iter().map(Vec::as_slice))
            .chain(self.rest.iter().flat_map(|plan| {
                std::iter::once(plan.properties.as_slice()).chain(plan.inner_aes.iter().map(Vec::as_slice))
            }))
    }

    pub(crate) fn prescreen<'a>(
        &'a self, first_key: &SevenZipAesKey,
        key: impl FnMut(&'a [u8]) -> Result<SevenZipAesKey, String>,
    ) -> Result<SevenZipPayloadPrefix, String> {
        let inner_keys = self.first.inner_aes.iter().map(Vec::as_slice).map(key)
            .collect::<Result<Vec<_>, _>>()?;
        let (plaintext, len) = self.first.kind.decrypt_prefix_with_inner(&self.first.encrypted, first_key, &inner_keys)?;
        Ok(SevenZipPayloadPrefix {
            check: self.first.kind.check_prefix(&plaintext[..len]), plaintext, len, inner_keys,
        })
    }

    pub(crate) fn has_followup(&self) -> bool {
        self.source.is_some() && (!self.rest.is_empty() || self.first.kind.has_successor())
    }

    pub(crate) fn can_stage_followup(&self) -> bool {
        !self.rest.is_empty() && match &self.source {
            Some(SevenZipPayloadSource::Fixed(_)) => true,
            Some(SevenZipPayloadSource::Projected(reads)) => reads.has_single_path(),
            None => false,
        }
    }

    pub(crate) fn prepare_followup<'a>(
        &'a self,
        key: impl FnMut(&'a [u8]) -> Result<SevenZipAesKey, String>,
    ) -> Result<Option<SevenZipPayloadFollowup<'a>>, String> {
        self.source.as_ref().unwrap().read_single(|read| {
            self.check_other_prefixes(read, |_| Some(true), key)
        })
    }

    pub(crate) fn verify_prepared_followup(
        &self, first_key: &SevenZipAesKey, prefix: SevenZipPayloadPrefix,
        ready: SevenZipPayloadFollowup<'_>,
    ) -> Result<SevenZipPrefixCheck, String> {
        let first_successor = self.first.kind.has_successor();
        if !first_successor && ready.successors.is_empty() {
            return ready.prefix_result(prefix.check);
        }
        self.source.as_ref().unwrap().read_single(|read| {
            self.check_successors(first_key, &prefix, ready, first_successor, read, &|_, _| false)
        })
    }

    pub(crate) fn verify_followup<'a>(
        &'a self,
        first_key: &SevenZipAesKey,
        prefix: SevenZipPayloadPrefix,
        narrow_volumes_only: bool,
        shared_projection: bool,
        mut key: impl FnMut(&'a [u8]) -> Result<SevenZipAesKey, String>,
        mut reject: impl FnMut(Arc<VolumeProjection>),
    ) -> Result<SevenZipPrefixCheck, String> {
        let Some(source) = &self.source else { return Ok(prefix.check); };
        let active = match source {
            SevenZipPayloadSource::Projected(reads) if narrow_volumes_only && shared_projection =>
                Some(reads.active_range_filter()),
            _ => None,
        };
        // Use the prepared projection on every replay. Once a deferred read
        // branches, both choices still need their own checks.
        let ambiguous = |offset, size| match &active {
            Some(overlaps) => overlaps(offset, size),
            None => source.range_is_ambiguous(offset, size),
        };
        let span = self.first.kind.followup_span();
        // The first AES block is already shared inside a prepared projection;
        // across prepared alternatives its different bytes can still matter.
        let known = if shared_projection { 16 } else { 0 };
        let first_successor = span != 0 && (!narrow_volumes_only
            || (span > known && ambiguous(self.first.offset + known, span - known)));
        let useful_plan = |plan: &SevenZipPayloadPlan| !narrow_volumes_only
            || ambiguous(plan.offset, plan.kind.followup_span().max(16));
        if !first_successor && !self.rest.iter().any(useful_plan) {
            return Ok(prefix.check);
        }
        source.validate(|read| {
            // A sibling descriptor can interpret the same ciphertext using
            // different keys or sizes. Keep its short checks once we enter.
            let stage = |plan: &SevenZipPayloadPlan| {
                if shared_projection {
                    useful_plan(plan).then_some(true)
                } else {
                    Some(plan.kind.has_successor() && useful_plan(plan))
                }
            };
            let Some(ready) = self.check_other_prefixes(read, stage, &mut key)? else {
                return Ok(SevenZipPrefixCheck::Reject);
            };
            self.check_successors(first_key, &prefix, ready, first_successor, read, &ambiguous)
        }, &mut reject)
    }

    fn check_other_prefixes<'a>(
        &'a self, read: &mut SevenZipRead<'_>,
        stage: impl Fn(&SevenZipPayloadPlan) -> Option<bool>,
        mut key: impl FnMut(&'a [u8]) -> Result<SevenZipAesKey, String>,
    ) -> Result<Option<SevenZipPayloadFollowup<'a>>, String> {
        let mut fault = None;
        let mut successors = Vec::new();
        for (plan, follow) in self.rest.iter().filter_map(|plan| stage(plan).map(|follow| (plan, follow))) {
            check_password_cancellation()?;
            // Load before deriving a key for a stream that may cross a hole.
            let mut encrypted = [0u8; 16];
            match read(plan.offset, &mut encrypted) {
                Ok(()) => {}
                Err(DeferredReadError::Truncated) => return Ok(None),
                Err(error @ (DeferredReadError::Pending | DeferredReadError::Cancelled)) =>
                    return Err(seven_zip_deferred_error(error)),
                Err(error) => {
                    fault.get_or_insert_with(|| seven_zip_deferred_error(error));
                    continue;
                }
            }
            let key_outer = key(&plan.properties)?;
            let inner_keys = plan.inner_aes.iter().map(Vec::as_slice).map(&mut key)
                .collect::<Result<Vec<_>, _>>()?;
            let (plaintext, len) = plan.kind.decrypt_prefix_with_inner(&encrypted, &key_outer, &inner_keys)?;
            let check = plan.kind.check_prefix(&plaintext[..len]);
            if check == SevenZipPrefixCheck::Reject {
                return Ok(None);
            }
            if follow && plan.kind.has_successor() {
                successors.push(SevenZipPayloadSuccessor {
                    plan, encrypted, prefix: SevenZipPayloadPrefix { plaintext, len, inner_keys, check },
                    key: key_outer,
                });
            }
        }
        Ok(Some(SevenZipPayloadFollowup { successors, fault }))
    }

    fn check_successors(
        &self, first_key: &SevenZipAesKey, prefix: &SevenZipPayloadPrefix,
        ready: SevenZipPayloadFollowup<'_>, first_successor: bool,
        read: &mut SevenZipRead<'_>, ambiguous: &impl Fn(u64, u64) -> bool,
    ) -> Result<SevenZipPrefixCheck, String> {
        use SevenZipPrefixCheck::Reject;
        let SevenZipPayloadFollowup { successors, mut fault } = ready;
        let first = (&self.first.kind, self.first.offset, &self.first.encrypted, first_key, prefix);
        let rest = successors.iter().map(|item| {
            (&item.plan.kind, item.plan.offset, &item.encrypted, &item.key, &item.prefix)
        });
        for (kind, offset, encrypted, key, prefix) in first_successor.then_some(first).into_iter().chain(rest) {
            match kind.check_successor(offset, encrypted, &prefix.plaintext[..prefix.len], key, &prefix.inner_keys, read, ambiguous) {
                Ok(Reject) | Err(DeferredReadError::Truncated) => return Ok(Reject),
                Err(error @ (DeferredReadError::Pending | DeferredReadError::Cancelled)) =>
                    return Err(seven_zip_deferred_error(error)),
                Err(error) => { fault.get_or_insert_with(|| seven_zip_deferred_error(error)); }
                _ => {}
            }
        }
        fault.map_or(Ok(prefix.check), Err)
    }
}

fn seven_zip_deferred_error(error: DeferredReadError) -> String {
    let reason = match error {
        DeferredReadError::Missing => "missing_volume",
        DeferredReadError::Pending => "pending_volume_projection",
        DeferredReadError::Truncated => "short_volume_extent",
        DeferredReadError::Cancelled => "cancelled",
        DeferredReadError::Io(error) => return resource_error(error),
    };
    format!("7z structural evidence unavailable: {reason}")
}

struct SevenZipPayloadEvidence {
    packed_size: u64,
    unchanged_prefix: u64,
    verifier: SevenZipPayloadVerifier,
}

enum SevenZipPayloadVerifier {
    Header,
    Compressed { method: SevenZipMethod, unpack_size: u64 },
    Bcj2Range,
}

impl SevenZipPayloadEvidence {
    fn from_stream(folder: &SevenZipFolderAst, stream: &SevenZipAesStream, header: bool) -> Option<Self> {
        let verifier = match stream.consumer {
            Some(SevenZipAesConsumer::Compressed(index, unpack_size)) => {
                let method = folder.coders[index].method_id;
                // A truncated identity span needs at least a complete frame
                // magic before an LZ4/Zstd probe can reject any bytes.
                if stream.unchanged_prefix < 4 && matches!(method.as_slice(), [0x04, 0xf7, 0x11, 0x01 | 0x04]) {
                    return None;
                }
                SevenZipPayloadVerifier::Compressed { method, unpack_size }
            }
            Some(SevenZipAesConsumer::Bcj2Range) => SevenZipPayloadVerifier::Bcj2Range,
            None if header => SevenZipPayloadVerifier::Header,
            None => return None,
        };
        Some(Self { packed_size: stream.plaintext_size, unchanged_prefix: stream.unchanged_prefix, verifier })
    }

    fn readable_size(&self) -> u64 {
        self.packed_size.min(self.unchanged_prefix)
    }

    fn followup_plaintext_size(&self) -> u64 {
        let SevenZipPayloadVerifier::Compressed { method, .. } = &self.verifier else {
            return 0;
        };
        let readable = self.readable_size();
        match method.as_slice() {
            method if readable >= 5 && seven_zip_is_deflate(method) => readable,
            // Prescreening already walks all LZMA2 headers in the first AES block.
            [0x21] if readable > 16 => readable,
            // A skippable frame and the next magic can fit in the first AES block.
            [0x04, 0xf7, 0x11, 0x04 | 0x01] if readable >= 12 => readable,
            _ => 0,
        }
    }

    fn followup_span(&self) -> u64 {
        self.followup_plaintext_size().next_multiple_of(16)
    }

    fn plaintext_prefix_size(&self) -> usize {
        let cap = match self.verifier {
            SevenZipPayloadVerifier::Header => 16,
            SevenZipPayloadVerifier::Bcj2Range => 5,
            SevenZipPayloadVerifier::Compressed { .. } => 32,
        };
        self.readable_size().min(cap) as usize
    }

    #[cfg(test)]
    fn check_encrypted_prefix(
        &self,
        encrypted: &[u8],
        material: &SevenZipAesKey,
    ) -> Result<SevenZipPrefixCheck, String> {
        let (plaintext, len) = self.decrypt_prefix(encrypted, material)?;
        Ok(self.check_prefix(&plaintext[..len]))
    }

    fn decrypt_prefix(
        &self, encrypted: &[u8], material: &SevenZipAesKey,
    ) -> Result<([u8; 32], usize), String> {
        check_password_cancellation()?;
        let len = self.plaintext_prefix_size().min(encrypted.len());
        let mut buffer = [0u8; 32];
        if len == 0 {
            return Ok((buffer, 0));
        }
        let prefix = &mut buffer[..len.div_ceil(16) * 16];
        let encrypted = &encrypted[..prefix.len()];
        prefix.copy_from_slice(encrypted);
        Aes256CbcDec::new(&material.key.into(), &material.iv.into())
            .decrypt_padded::<NoPadding>(prefix)
            .map_err(|_| "encoded_header_payload_crc_bad:aes_block_size".to_string())?;
        Ok((buffer, len))
    }

    fn decrypt_prefix_with_inner(
        &self, encrypted: &[u8], first: &SevenZipAesKey, inner: &[SevenZipAesKey],
    ) -> Result<([u8; 32], usize), String> {
        let (mut bytes, len) = self.decrypt_prefix(encrypted, first)?;
        for material in inner {
            Aes256CbcDec::new(&material.key.into(), &material.iv.into())
                .decrypt_padded::<NoPadding>(&mut bytes[..len.next_multiple_of(16)])
                .expect("the nested CBC prefix covers complete blocks");
        }
        Ok((bytes, len))
    }

    fn check_prefix(&self, plaintext: &[u8]) -> SevenZipPrefixCheck {
        match &self.verifier {
            SevenZipPayloadVerifier::Header => seven_zip_plain_header_prefix(plaintext, self.packed_size),
            SevenZipPayloadVerifier::Bcj2Range => seven_zip_bcj2_range_prefix(plaintext, self.packed_size),
            SevenZipPayloadVerifier::Compressed { method, unpack_size } => {
                seven_zip_prefix_check(method.as_slice(), plaintext, self.packed_size, *unpack_size)
            }
        }
    }

    fn has_successor(&self) -> bool {
        self.followup_plaintext_size() != 0
    }

    fn check_successor(
        &self, offset: u64, first_encrypted: &[u8; 16], plaintext: &[u8],
        material: &SevenZipAesKey, inner: &[SevenZipAesKey],
        read: &mut SevenZipRead<'_>, range_is_ambiguous: &impl Fn(u64, u64) -> bool,
    ) -> Result<SevenZipPrefixCheck, DeferredReadError> {
        let SevenZipPayloadVerifier::Compressed { method, unpack_size } = &self.verifier else {
            return Ok(SevenZipPrefixCheck::Weak);
        };
        let packed_size = self.packed_size;
        let readable = self.followup_plaintext_size();
        if readable == 0 {
            return Ok(SevenZipPrefixCheck::Weak);
        }
        const WINDOW: usize = (deflate_prefix::MAX_DYNAMIC_HEADER_SIZE + 15).next_multiple_of(16)
            + 16 * SEVEN_Z_MAX_FOLDER_CODERS;
        let mut ciphertext = [0; WINDOW];
        let mut window_start = 0;
        let mut decrypted = 0..0;
        let read_plain = |at: u64, out: &mut [u8]| {
            debug_assert!(at + out.len() as u64 <= readable);
            if let Some(bytes) = usize::try_from(at).ok()
                .and_then(|at| at.checked_add(out.len()).and_then(|end| plaintext.get(at..end)))
            {
                out.copy_from_slice(bytes);
                return Ok(());
            }
            if at >= decrypted.start && at + out.len() as u64 <= decrypted.end {
                let start = (at - window_start) as usize;
                out.copy_from_slice(&ciphertext[start..start + out.len()]);
                return Ok(());
            }
            // Each CBC layer needs one preceding block, except at offset zero
            // where it uses the IV. Discard these blocks in place as each layer
            // advances the plaintext window toward the requested offset.
            let block_start = at & !15;
            let predecessors = 16 * (1 + inner.len()) as u64;
            let window = block_start.saturating_sub(predecessors);
            let start = (at - window) as usize;
            let end = (start + out.len()).next_multiple_of(16);
            let cached = if window == 0 {
                ciphertext[..16].copy_from_slice(first_encrypted);
                16
            } else {
                0
            };
            if end > cached {
                read(offset + window + cached as u64, &mut ciphertext[cached..end])?;
            }
            let mut from = 0;
            for (layer, material) in std::iter::once(material).chain(inner).enumerate() {
                let next = block_start.saturating_sub(16 * (inner.len() - layer.min(inner.len())) as u64);
                let iv = if next != 0 {
                    let previous = ciphertext[from..from + 16].try_into().unwrap();
                    from += 16;
                    previous
                } else {
                    material.iv
                };
                Aes256CbcDec::new(&material.key.into(), &iv.into())
                    .decrypt_padded::<NoPadding>(&mut ciphertext[from..end])
                    .expect("CBC window is block-aligned");
            }
            out.copy_from_slice(&ciphertext[start..start + out.len()]);
            window_start = window;
            decrypted = block_start..window + end as u64;
            Ok(())
        };
        let ciphertext_span = readable.next_multiple_of(16);
        let ambiguous = |next: u64| {
            if next >= readable {
                return false;
            }
            let window = (next & !15u64).saturating_sub(16 * (1 + inner.len()) as u64);
            range_is_ambiguous(offset + window, ciphertext_span - window)
        };
        if seven_zip_is_deflate(method.as_slice()) {
            let check = deflate_prefix::check_successors(
                plaintext, (packed_size, *unpack_size), readable, method.as_slice()[2] == 9, read_plain, ambiguous,
            )?;
            return Ok(if check == Some(false) { SevenZipPrefixCheck::Reject } else { SevenZipPrefixCheck::Weak });
        }
        seven_zip_successor_prefix(method.as_slice(), plaintext, packed_size, *unpack_size, readable, read_plain, ambiguous)
    }
}

fn seven_zip_is_deflate(method: &[u8]) -> bool {
    matches!(method, [0x04, 0x01, 0x08 | 0x09])
}

struct SevenZipPayloadPlan {
    offset: u64,
    properties: Vec<u8>,
    inner_aes: Box<[Vec<u8>]>,
    kind: SevenZipPayloadEvidence,
    cost: u64,
}

pub(crate) enum SevenZipPasswordContext {
    Header(SevenZipPasswordProbe),
    MemberOnly,
    UncheckedCopy,
    Prefix {
        probe: SevenZipPayloadProbes,
        header: bool,
    },
}

#[cfg(test)]
impl SevenZipPasswordContext {
    pub(crate) fn benchmark_method(&self) -> &'static str {
        let Self::Prefix { probe, .. } = self else {
            return match self {
                Self::Header(_) => "7z_encrypted_header",
                Self::MemberOnly | Self::UncheckedCopy => "7z_member_only",
                Self::Prefix { .. } => unreachable!(),
            };
        };
        match &probe.first.kind.verifier {
            SevenZipPayloadVerifier::Header => "7z_header_prefix",
            SevenZipPayloadVerifier::Bcj2Range => "7z_bcj2_range",
            SevenZipPayloadVerifier::Compressed { method, .. } => match method.as_slice() {
                [0x03, 0x01, 0x01] => "7z_lzma_prefix",
                [0x21] => "7z_lzma2_prefix",
                [0x03, 0x04, 0x01] => "7z_ppmd_prefix",
                [0x04, 0x02, 0x02] => "7z_bzip2_prefix",
                [0x04, 0x01, 0x08] => "7z_deflate_prefix",
                [0x04, 0x01, 0x09] => "7z_deflate64_prefix",
                [0x04, 0xf7, 0x11, 0x01] => "7z_zstd_prefix",
                [0x04, 0xf7, 0x11, 0x04] => "7z_lz4_prefix",
                _ => "7z_other_prefix",
            },
        }
    }
}

/// When a field is unavailable in one volume, later independent evidence
/// can still be usable. Resolved readers need no projection bookkeeping.
pub(crate) trait SevenZipEvidenceReads<R> {
    fn independent<T, E>(
        &self,
        reader: &mut R,
        read: impl FnOnce(&mut R) -> Result<T, E>,
    ) -> Result<T, E> {
        read(reader)
    }
    fn range_is_ambiguous(&self, _reader: &R, _start: u64, _size: u64) -> bool {
        false
    }
    fn payload_source(&self, _reader: &R) -> Option<SevenZipPayloadSource> {
        None
    }
    fn has_deferred_source(&self) -> bool {
        false
    }
    fn checks_public_packs(&self) -> bool {
        false
    }
    fn check_packed(
        &self,
        _reader: &mut R,
        _offset: u64,
        _size: u64,
        _expected: u32,
    ) -> Result<(), std::borrow::Cow<'static, str>> {
        Ok(())
    }
}
impl<R> SevenZipEvidenceReads<R> for () {}

fn check_public_packs<'a, R: Read + Seek>(
    reader: &mut R,
    before: u64,
    packs: impl IntoIterator<Item = &'a SevenZipPackInfoAst>,
    evidence: &impl SevenZipEvidenceReads<R>,
) -> Result<(), SevenZipMetadataError> {
    if !evidence.checks_public_packs() { return Ok(()); }
    let mut digests = Vec::new();
    for pack in packs {
        if pack.sizes.len() != pack.num_streams || pack.crcs.is_empty() {
            continue;
        }
        let start = (SEVEN_Z_HEADER_SIZE as u64).checked_add(pack.pack_pos);
        let end = pack.sizes.iter().try_fold(start.unwrap_or(u64::MAX), |offset, &size| {
            offset.checked_add(size)
        });
        let Some(mut offset) = start.filter(|_| end.is_some_and(|end| end <= before)) else { continue };
        for (&size, &crc) in pack.sizes.iter().zip(&pack.crcs) {
            if let Some(expected) = crc {
                if evidence.range_is_ambiguous(reader, offset, size) {
                    digests.push((size, offset, expected));
                }
            }
            offset += size;
        }
    }
    digests.sort_unstable();
    for (size, offset, expected) in digests {
        evidence.check_packed(reader, offset, size, expected)?;
    }
    Ok(())
}

impl SevenZipPasswordContext {
    /// Read and check the public descriptor once. Its tag selects either an
    /// encrypted header graph or the readable tree that locates data evidence.
    pub(crate) fn from_next_header<R: Read + Seek>(
        reader: &mut R,
        reader_len: u64,
        next: RelationNextHeader,
        enabled: bool,
        evidence: &impl SevenZipEvidenceReads<R>,
    ) -> Result<Option<Self>, std::borrow::Cow<'static, str>> {
        let raw = read_seven_zip_probe_range(
            reader,
            reader_len,
            next.offset,
            usize::try_from(next.size).map_err(|_| "7z next header is too large")?,
            "7z.next_header",
            FieldLocation::Tail,
        )
        .map_err(resource_error)?;
        if crc32(&raw) != next.crc {
            return Err("7z next header crc mismatch".into());
        }
        if !enabled && !evidence.checks_public_packs() {
            return Err("7z password probe is disabled".into());
        }
        let mut pos = 0;
        let mut nid = read_sz_vint(&raw, &mut pos);
        let raw = if nid == Some(u64::from(SZ_ENCODED_HEADER)) {
            let (pack, folder) = parse_seven_zip_encoded_header_descriptor(&raw[pos..])?;
            drop(raw);
            if folder.encrypted() {
                if !enabled {
                    check_public_packs(reader, next.offset, [&pack], evidence)?;
                    return Err("7z password probe is disabled".into());
                }
                if seven_zip_probe_folder_supported(&folder) {
                    let metadata = SevenZipMetadata::Header;
                    match prepare_seven_zip_header(reader, reader_len, next.offset, &pack, &folder, 0, metadata, evidence) {
                        Ok((packed, prefix)) => {
                            return Ok(Some(Self::Header(SevenZipPasswordProbe { packed, prefix, folder, metadata })))
                        }
                        Err(error) if error.starts_with("resource_unavailable:") => {
                            check_password_cancellation().map_err(std::borrow::Cow::Owned)?;
                        }
                        Err(error) => return Err(error),
                    }
                }
                // A distant or unsupported metadata graph may still expose
                // a valid compressor or Header prefix.
                check_public_packs(reader, next.offset, [&pack], evidence)?;
                let streams = SevenZipStreams {
                    pack: Some(pack),
                    folders: vec![folder],
                    ..Default::default()
                };
                return Self::from_streams(
                    reader, next.offset, streams, Some(SevenZipMetadata::Header), evidence,
                );
            }
            let packed =
                read_seven_zip_packed_data(reader, reader_len, next.offset, &pack, &folder, 0)?;
            let decoded = decode_seven_zip_encoded_folder(&packed, &folder)
                .map_err(std::borrow::Cow::Owned)?;
            if folder
                .expected_crc
                .is_some_and(|expected| crc32(&decoded) != expected)
            {
                return Err("7z payload probe decoded header crc is invalid".into());
            }
            pos = 0;
            nid = read_sz_vint(&decoded, &mut pos);
            decoded
        } else {
            raw
        };
        if nid != Some(u64::from(SZ_HEADER)) {
            return Err("7z payload probe header tree is unsupported".into());
        }
        let mut streams = SevenZipStreams::default();
        let mut additional_streams = SevenZipStreams::default();
        let mut encrypted_metadata = None;
        let mut additional = |streams: &mut SevenZipStreams, index, count| {
            let folder = streams.folders.get(index).ok_or("7z external folder stream index is invalid")?;
            let pack = streams.pack.as_ref().ok_or("7z external folder PackInfo is missing")?;
            let first: usize = streams.folders[..index].iter().map(|folder| folder.packed_streams.len()).sum();
            let encrypted = folder.encrypted();
            if encrypted && !enabled {
                return Err("7z password probe is disabled".into());
            }
            if encrypted && !seven_zip_probe_folder_supported(folder) {
                return Err("7z external folder encryption graph is unsupported".into());
            }
            if encrypted {
                let metadata = SevenZipMetadata::Folders(count);
                let (packed, prefix) = prepare_seven_zip_header(
                    reader, reader_len, next.offset, pack, folder, first, metadata, evidence,
                )?;
                let folder = streams.folders.remove(index);
                encrypted_metadata = Some(SevenZipPasswordProbe { packed, prefix, folder, metadata });
                return Err("7z external folder data needs password".into());
            }
            let packed = evidence.independent(reader, |reader| {
                read_seven_zip_packed_data(reader, reader_len, next.offset, pack, folder, first)
            })?;
            let decoded = decode_seven_zip_encoded_folder(&packed, folder)
                .map_err(std::borrow::Cow::Owned)?;
            if folder.expected_crc.is_some_and(|expected| crc32(&decoded) != expected) {
                return Err("7z external folder metadata crc mismatch".into());
            }
            Ok(decoded)
        };
        let parsed = parse_seven_zip_header_sections(
            &raw[pos..], &mut streams, &mut additional_streams, true, Some(&mut additional),
        );
        if parsed.is_ok() || encrypted_metadata.is_some()
            || parsed.as_ref().is_err_and(|error| error == "7z password probe is disabled") {
            // Main PackInfo is public even when an AdditionalStreams folder
            // supplies encrypted names or external Folder definitions.
            check_public_packs(reader, next.offset,
                streams.pack.iter().chain(&additional_streams.pack), evidence)?;
        }
        if !enabled {
            return Err("7z password probe is disabled".into());
        }
        if let Some(metadata) = encrypted_metadata {
            return Ok(Some(Self::Header(metadata)));
        }
        drop(raw);
        if parsed.as_ref().is_err_and(|error| matches!(
            error.as_ref(), "7z packed stream crc mismatch" | "7z external folder metadata crc mismatch"
        )) {
            return parsed.map(|_| None);
        }
        let mut additional_error = None;
        let mut additional_member_only = false;
        if additional_streams.folders.iter().any(SevenZipFolderAst::encrypted) {
            // The archive reader decodes these header streams even when the
            // member graph and its Folder definitions are themselves clear.
            let names = parsed.as_ref().ok().copied().flatten();
            if let Some(probe) = Self::additional_metadata_probe(
                reader, reader_len, next.offset, &mut additional_streams, names, evidence,
            )? {
                return Ok(Some(probe));
            }
            match Self::from_streams(
                reader, next.offset, additional_streams, Some(SevenZipMetadata::Additional), evidence,
            ) {
                Ok(Some(Self::MemberOnly)) => additional_member_only = true,
                Ok(Some(probe)) => return Ok(Some(probe)),
                Ok(None) => {}
                Err(error) => additional_error = Some(error),
            }
        }
        parsed?;
        match Self::from_streams(reader, next.offset, streams, None, evidence)? {
            Some(result) => Ok(Some(result)),
            None if additional_member_only => Ok(Some(Self::MemberOnly)),
            None => additional_error.map_or(Ok(None), Err),
        }
    }

    fn additional_metadata_probe<R: Read + Seek>(
        reader: &mut R,
        reader_len: u64,
        before: u64,
        streams: &mut SevenZipStreams,
        names: Option<(usize, u64)>,
        evidence: &impl SevenZipEvidenceReads<R>,
    ) -> Result<Option<Self>, SevenZipMetadataError> {
        let Some(pack) = &streams.pack else { return Ok(None) };
        let mut first = 0;
        let mut candidates = Vec::new();
        for (index, folder) in streams.folders.iter().enumerate() {
            let end = first + folder.packed_streams.len();
            let Some(sizes) = pack.sizes.get(first..end) else { return Ok(None) };
            let metadata = if folder.expected_crc.is_some() {
                Some(SevenZipMetadata::Additional)
            } else {
                names.filter(|&(folder, _)| folder == index)
                    .map(|(_, count)| SevenZipMetadata::Names(count))
            };
            if let Some(metadata) = metadata.filter(|_| seven_zip_probe_folder_supported(folder)) {
                let (cycles, _, _) = folder.coders.iter()
                    .find(|coder| coder.method_id.as_slice() == EncoderMethod::ID_AES256_SHA256)
                    .and_then(|coder| seven_zip_aes_properties(&coder.properties))
                    .expect("supported encrypted folder");
                let size = sizes.iter().copied().fold(0u64, u64::saturating_add);
                let strong = folder.expected_crc.is_some();
                candidates.push((seven_zip_payload_cost(cycles, size, strong), index, first, metadata));
            }
            first = end;
        }
        candidates.sort_unstable_by_key(|&(cost, index, _, _)| (cost, index));
        for (_, index, first, metadata) in candidates {
            let folder = &streams.folders[index];
            match prepare_seven_zip_header(reader, reader_len, before, pack, folder, first, metadata, evidence) {
                Ok((packed, prefix)) => {
                    let folder = streams.folders.remove(index);
                    return Ok(Some(Self::Header(SevenZipPasswordProbe { packed, prefix, folder, metadata })));
                }
                Err(error) if error.starts_with("resource_unavailable:") => {
                    check_password_cancellation().map_err(std::borrow::Cow::Owned)?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    fn from_streams<R: Read + Seek>(
        reader: &mut R,
        before: u64,
        streams: SevenZipStreams,
        metadata: Option<SevenZipMetadata>,
        evidence: &impl SevenZipEvidenceReads<R>,
    ) -> Result<Option<Self>, std::borrow::Cow<'static, str>> {
        if streams.folders.is_empty() && streams.pack.is_none() {
            return Ok(None);
        }
        let pack = streams
            .pack
            .as_ref()
            .ok_or("7z payload pack info is missing")?;
        if pack.num_streams != pack.sizes.len() {
            return Err("7z payload pack sizes are missing".into());
        }
        let mut pack_index = 0usize;
        let mut offset = (SEVEN_Z_HEADER_SIZE as u64)
            .checked_add(pack.pack_pos)
            .ok_or("7z payload pack offset overflow")?;
        let mut plans = Vec::new();
        let mut encrypted = false;
        let mut unchecked_copy = metadata.is_none() && !streams.has_encrypted_member_crc;
        for folder in &streams.folders {
            let needs_password = folder.encrypted();
            encrypted |= needs_password;
            for &input in folder.packed_streams.iter() {
                let size = *pack
                    .sizes
                    .get(pack_index)
                    .ok_or("7z payload pack stream count mismatch")?;
                let end = offset
                    .checked_add(size)
                    .ok_or("7z payload pack range overflow")?;
                if end > before {
                    return Err("7z payload pack range is unavailable".into());
                }
                if needs_password {
                    let header = matches!(metadata, Some(SevenZipMetadata::Header));
                    if let Some(plan) = seven_zip_payload_plan(folder, input, offset, size, header) {
                        let ambiguous = evidence.range_is_ambiguous(reader, plan.offset, 16);
                        plans.push((ambiguous, plan));
                    }
                }
                offset = end;
                pack_index += 1;
            }
            // Reversible filters on Copy do not provide a password check.
            if needs_password && unchecked_copy && plans.is_empty() && folder.unpack_size(folder.main_output_stream) != 0 {
                unchecked_copy = folder.expected_crc.is_none() && folder.coders.iter().all(|c| {
                    matches!(c.method_id.as_slice(), EncoderMethod::ID_COPY | EncoderMethod::ID_AES256_SHA256
                        | EncoderMethod::ID_DELTA) || seven_zip_bcj_start_pos(c).is_ok()
                });
            }
        }
        if pack_index != pack.sizes.len() {
            return Err("7z payload pack stream count mismatch".into());
        }
        if !encrypted { return Ok(None); }
        if plans.is_empty() {
            return Ok(Some(if unchecked_copy { Self::UncheckedCopy } else { Self::MemberOnly }));
        }
        drop(streams);
        plans.sort_by_key(|(ambiguous, plan)| (!ambiguous, plan.cost));
        let mut first_error = None;
        let mut plans = plans.into_iter().map(|(_, plan)| plan);
        let mut first = None;
        while let Some(plan) = plans.next() {
            check_password_cancellation().map_err(std::borrow::Cow::Owned)?;
            match SevenZipPayloadProbe::load_plan(reader, before, plan, evidence) {
                Ok(probe) => {
                    first = Some(probe);
                    break;
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
            check_password_cancellation().map_err(std::borrow::Cow::Owned)?;
        }
        if let Some(first) = first {
            let source = evidence.payload_source(reader);
            let rest = if source.is_some() { plans.collect() } else { Vec::new() };
            return Ok(Some(Self::Prefix {
                probe: SevenZipPayloadProbes { first, rest, source },
                header: metadata.is_some(),
            }));
        }
        first_error.map_or(Ok(Some(Self::MemberOnly)), Err)
    }
}

impl SevenZipPayloadProbe {
    fn load_plan<R: Read + Seek>(
        reader: &mut R,
        reader_len: u64,
        plan: SevenZipPayloadPlan,
        evidence: &impl SevenZipEvidenceReads<R>,
    ) -> Result<Self, std::borrow::Cow<'static, str>> {
        let mut encrypted = [0; 16];
        let read = |reader: &mut R, offset, bytes: &mut [u8]| -> std::io::Result<()> {
            let field = "7z.payload.evidence";
            seek_field(reader, offset, reader_len, field, FieldLocation::Body)
                .map_err(|fault| fault.into_io_error())?;
            read_exact_field(reader, bytes, reader_len, field, FieldLocation::Body)
                .map_err(|fault| fault.into_io_error())
        };
        evidence.independent(reader, |reader| read(reader, plan.offset, &mut encrypted))
            .map_err(resource_error)?;
        check_password_cancellation().map_err(std::borrow::Cow::Owned)?;
        Ok(Self {
            offset: plan.offset,
            properties: plan.properties,
            inner_aes: plan.inner_aes,
            encrypted,
            kind: plan.kind,
        })
    }

}

// One graph walk for encrypted headers and data-only evidence. Only byte
// identities justified by each input port reach a structural verifier.
struct SevenZipAesStream {
    aes_index: usize,
    inner_aes: Vec<usize>,
    plaintext_size: u64,
    unchanged_prefix: u64,
    consumer: Option<SevenZipAesConsumer>,
}

#[derive(Clone, Copy)]
enum SevenZipAesConsumer {
    Compressed(usize, u64),
    Bcj2Range,
}

fn seven_zip_aes_stream(
    folder: &SevenZipFolderAst,
    packed_input: u64,
    packed_size: u64,
) -> Option<SevenZipAesStream> {
    let mut input = packed_input;
    let mut aes_index = None;
    let mut inner_aes = Vec::new();
    let mut plaintext_size = 0;
    let mut unchanged_prefix = u64::MAX;
    let mut input_size = packed_size;
    for _ in 0..folder.coders.len() {
        let mut input_base = 0;
        let mut output_base = 0;
        let (index, coder, port, output) =
            folder
                .coders
                .iter()
                .enumerate()
                .find_map(|(index, coder)| {
                    let found = input.checked_sub(input_base)
                        .filter(|&port| port < coder.num_in_streams && coder.num_out_streams == 1)
                        .map(|port| (index, coder, port, output_base));
                    input_base += coder.num_in_streams;
                    output_base += coder.num_out_streams;
                    found
                })?;
        if coder.num_in_streams != 1 {
            if coder.method_id.as_slice() != EncoderMethod::ID_BCJ2 || !coder.properties.is_empty() ||
                coder.num_in_streams != 4 || port != 3 {
                return None;
            }
            return Some(SevenZipAesStream {
                aes_index: aes_index?,
                inner_aes,
                plaintext_size,
                unchanged_prefix,
                consumer: Some(SevenZipAesConsumer::Bcj2Range),
            });
        }
        if coder.method_id.as_slice() == EncoderMethod::ID_AES256_SHA256 {
            if aes_index.is_some() {
                inner_aes.push(index);
            } else {
                aes_index = Some(index);
            }
            seven_zip_aes_properties(&coder.properties)?;
            plaintext_size = folder.unpack_size(output);
            if plaintext_size == 0 || input_size % 16 != 0 || plaintext_size > input_size {
                return None;
            }
            // A later CBC layer can only consume complete unchanged blocks.
            if unchanged_prefix != u64::MAX {
                unchanged_prefix &= !15;
                if unchanged_prefix == 0 {
                    return None;
                }
            }
        } else if coder.method_id.as_slice() == EncoderMethod::ID_COPY && coder.properties.is_empty() {
            if aes_index.is_some() {
                plaintext_size = plaintext_size.min(folder.unpack_size(output));
                if plaintext_size == 0 {
                    return None;
                }
            }
        } else if coder.method_id.as_slice() == EncoderMethod::ID_DELTA {
            let [distance] = coder.properties.as_slice() else { return None; };
            if folder.unpack_size(output) != input_size {
                return None;
            }
            // Delta's initial history is zero. Its first distance bytes are
            // identical to the input, independent of all subsequent bytes.
            unchanged_prefix = unchanged_prefix.min(u64::from(*distance) + 1);
        } else {
            let aes_index = aes_index?;
            if !seven_zip_prefix_is_supported(coder.method_id.as_slice()) {
                return None;
            }
            return Some(SevenZipAesStream {
                aes_index,
                inner_aes,
                plaintext_size,
                unchanged_prefix,
                consumer: Some(SevenZipAesConsumer::Compressed(index, folder.unpack_size(output))),
            });
        }
        if output == folder.main_output_stream {
            return Some(SevenZipAesStream {
                aes_index: aes_index?,
                inner_aes,
                plaintext_size,
                unchanged_prefix,
                consumer: None,
            });
        }
        input_size = folder.unpack_size(output).min(input_size);
        input = folder.upstream.iter().position(|&source| source == Some(output as u8))? as u64;
    }
    None
}

fn seven_zip_payload_plan(
    folder: &SevenZipFolderAst,
    packed_input: u64,
    offset: u64,
    packed_size: u64,
    header: bool,
) -> Option<SevenZipPayloadPlan> {
    let stream = seven_zip_aes_stream(folder, packed_input, packed_size)?;
    let aes = &folder.coders[stream.aes_index];
    let kind = SevenZipPayloadEvidence::from_stream(folder, &stream, header)?;
    let size = kind.plaintext_prefix_size().div_ceil(16) as u64 * 16;
    let strong = matches!(&kind.verifier, SevenZipPayloadVerifier::Compressed { method, .. }
        if seven_zip_prefix_is_strong(method.as_slice()));
    let cycles = seven_zip_aes_properties(&aes.properties)?.0;
    let mut cost = seven_zip_payload_cost(cycles, size, strong);
    let inner_aes = stream.inner_aes.iter().map(|&index| {
        let properties = &folder.coders[index].properties;
        let cycles = seven_zip_aes_properties(properties).unwrap().0;
        cost = cost.saturating_add(seven_zip_payload_cost(cycles, size, strong));
        properties.clone()
    }).collect();
    Some(SevenZipPayloadPlan {
        offset,
        properties: aes.properties.clone(),
        inner_aes,
        kind,
        cost,
    })
}

fn seven_zip_payload_cost(cycles: u8, bytes: u64, strong: bool) -> u64 {
    // Approximate KDF input bytes plus evidence bytes. Weak checks have a
    // small tie-break penalty for the additional worker probe.
    let kdf = if cycles == SEVEN_Z_AES_DIRECT_KEY {
        0
    } else {
        (1u64 << cycles) * 40
    };
    kdf.saturating_add(bytes)
        .saturating_add(if strong { 0 } else { 1024 })
}
