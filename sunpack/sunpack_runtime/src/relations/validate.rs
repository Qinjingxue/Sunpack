use super::*;
use crate::formats::zip::RelationLocalFields;
use crate::io::reader::{ByteSource, ManagedReader};
use crate::path_keys::path_key_into;

impl ProposalValidation {
    fn volume_anchors(&self) -> impl DoubleEndedIterator<Item = (u32, Option<&VolumeAnchor>)> {
        let mut key = String::new();
        self.proposal.volumes.iter().map(move |(path, number)| {
            path_key_into(path, &mut key);
            (*number, self.anchor(&key))
        })
    }
}

// Only a fixed, checked mapping can subsume another mapping. Its final
// boundary must extend beyond the enclosed archive on the same last disk,
// and every slice of the shorter input must lie inside that same suffix.
pub(super) fn remove_enclosed(validations: &mut Vec<ProposalValidation>) {
    if validations.len() < 2 { return; }
    let fixed = |p: &&ProposalValidation| p.status == ProposalStatus::Valid
        && p.attempts.is_none() && p.unresolved.is_empty() && p.proposal.volumes.len() > 1;
    let mut ends = HashMap::new();
    for p in validations.iter().filter(fixed) {
        let mut parts = p.volume_anchors();
        let Some((1, Some(head))) = parts.next() else { continue };
        if head.declared_split_end().is_none() { continue; }
        if let Some((_, Some(last))) = parts.next_back() {
            if let Some(end) = last.proven_extent_end() {
                ends.insert(last.path.as_str(), (end, p));
            }
        }
    }
    if ends.is_empty() { return; }
    let mut enclosed = Vec::new();
    for (i, p) in validations.iter().enumerate().filter(|(_, p)| fixed(p)) {
        let Some((_, Some(last))) = p.volume_anchors().next_back() else { continue };
        let Some(&(end, outer)) = ends.get(last.path.as_str()) else { continue };
        if p.proposal.volumes.len() >= outer.proposal.volumes.len()
            || last.proven_extent_end().is_none_or(|n| n >= end) { continue; }
        if p.volume_anchors().rev().zip(outer.volume_anchors().rev()).all(|((_, a), (_, b))| {
            a.zip(b).is_some_and(|(a,b)| a.path == b.path && a.view == b.view
                && a.structure_offset.unwrap_or(0) >= b.structure_offset.unwrap_or(0)
                && a.extent_end() <= b.extent_end())
        }) {
            enclosed.push(i);
        }
    }
    if !enclosed.is_empty() {
        let mut enclosed = enclosed.into_iter().peekable();
        let mut index = 0;
        validations.retain(|_| {
            let keep = enclosed.next_if_eq(&index).is_none();
            index += 1;
            keep
        });
    }
}

// If the terminal is opaque the declared end can fall inside it. The
// only head boundaries we can test are the physical EOF and an existing
// carrier cut. A proven terminal instead determines the cut in the head.
fn declared_cuts(validation: &ProposalValidation) -> Option<impl Iterator<Item = (u64, u64)> + use<>> {
    let mut parts = validation.volume_anchors();
    let (1, Some(head)) = parts.next()? else { return None };
    let total = head.declared_split_end()?;
    let last = parts.next_back()?.1?;
    if last.has_any(TERMINAL) || last.proven_extent_end().is_some() || head.payload_end.is_some() {
        return None;
    }
    let ends = parts.try_fold(total, |sum, (_, a)| sum.checked_sub(a?.payload_size()))?;
    let limit = head.carrier_limit.filter(|&n| n < head.size && head.volume_header_within(n));
    let (start, available) = (last.structure_offset.unwrap_or(0), last.payload_size());
    Some(std::iter::once(head.size).chain(limit).filter_map(move |cut| {
        let tail = ends.checked_sub(cut)?;
        (tail != 0 && tail < available).then(|| (cut, start + tail))
    }))
}

fn set_end(validation: &mut ProposalValidation, key: &str, end: Option<u64>) {
    let anchor = match &mut validation.head_override {
        Some((path, head)) if path == key => head,
        _ => Arc::make_mut(&mut validation.facts).anchors.get_mut(key).unwrap(),
    };
    Arc::make_mut(anchor).payload_end = end;
}

/// Attempt plans and ZIPs proven on a joined view are already validated.
pub(super) fn validate(validation: &mut ProposalValidation) {
    if validation.status == ProposalStatus::Valid {
        return;
    }
    if validation.reason.is_some() {
        let mut needs_password = false;
        for anchor in validation.facts.anchors.values() {
            if anchor.probe_failed() {
                validation.status = ProposalStatus::Reject;
                validation.reason = Some(RelationFailureReason::CorruptArchive);
                return;
            }
            needs_password |= anchor.needs_password || anchor.wrong_password;
        }
        if needs_password {
            validation.status = ProposalStatus::NeedsPassword;
            validation.reason = Some(RelationFailureReason::NeedsPassword);
        }
        return;
    }
    let format = validation.proposal.format;
    let spanned = validation.proposal.style == "zip_spanned";
    if format == "7z" && validation.proposal.volumes.len() > 1 {
        if let Err(reason) = complete_seven_zip_start(validation) {
            validation.status = ProposalStatus::Reject;
            validation.reason = Some(reason);
            return;
        }
    }
    if let Some(cuts) = declared_cuts(validation) {
        for (head_end, tail_end) in cuts {
            let head = path_key(&validation.proposal.volumes[0].0);
            let tail = path_key(&validation.proposal.volumes.last().unwrap().0);
            set_end(validation, &head, Some(head_end));
            set_end(validation, &tail, Some(tail_end));
            validate_assignment(validation, true);
            if validation.status == ProposalStatus::Valid { return; }
            set_end(validation, &tail, None);
            set_end(validation, &head, None);
        }
    }
    let (unresolved, mapped) = {
        let mut parts = validation.volume_anchors();
        match parts.next() {
            Some((1, Some(head))) if head.has_unresolved_carrier_extent() => {
                let end = mapped_carrier_end(head, format, spanned, parts);
                (true, end.map(|end| (path_key(&head.path), end)))
            }
            _ => (false, None),
        }
    };
    if let Some((key, end)) = &mapped {
        set_end(validation, key, Some(*end));
    }
    validate_assignment(validation, unresolved);
    if validation.status != ProposalStatus::Valid {
        if let Some((key, _)) = mapped { set_end(validation, &key, None); }
    }
}

fn validate_assignment(validation: &mut ProposalValidation, unresolved: bool) {
    let proposal = &validation.proposal;
    let spanned = proposal.style == "zip_spanned";
    let result = assignment_status(proposal.format, spanned, validation.volume_anchors());
    (validation.status, validation.reason) = result;
    if proposal.format != "7z" || validation.status != ProposalStatus::Valid { return; }
    // A filename assignment only becomes a verified mapping when the
    // NextHeader agrees with the CRC stored in the already-read head.
    match verify_seven_zip_mapping(validation) {
        Ok(Some(true) | None) => {}
        Ok(Some(false)) if !unresolved => {
            validation.status = ProposalStatus::Reject;
            validation.reason = Some(RelationFailureReason::StructuralConflict);
        }
        _ => {
            // An unverified carrier cut may simply be missing its real tail.
            validation.status = ProposalStatus::Inconclusive;
            validation.reason = Some(RelationFailureReason::MissingVolume);
        }
    }
}

// The first chunk touched by the tail probe also backs reads immediately
// before it. Keep just that reader until the directory check finishes.
struct ZipChunks {
    parts: Vec<(u64, Arc<VolumeAnchor>)>,
    window_reader: OnceLock<(u64, ManagedReader)>,
    tail: Vec<u8>,
}

impl ByteSource for ZipChunks {
    fn len(&self) -> u64 {
        self.parts.last().map_or(0, |p| p.0)
    }

    fn read_at(&self, at: u64, len: usize) -> std::io::Result<Vec<u8>> {
        let len = len.min(self.len().saturating_sub(at) as usize);
        let mut bytes = crate::io::resource_error::bytes_with_capacity(len)?;
        bytes.resize(len, 0);
        self.read_into_at(at, &mut bytes)?;
        Ok(bytes)
    }

    fn read_direct_into_at(&self, at: u64, dst: &mut [u8]) -> std::io::Result<usize> {
        self.read_into_at(at, dst)
    }

    fn read_into_at(&self, mut at: u64, dst: &mut [u8]) -> std::io::Result<usize> {
        use std::io::ErrorKind::UnexpectedEof;
        let len = dst.len().min(self.len().saturating_sub(at) as usize);
        let start = self.len() - self.tail.len() as u64;
        let (mut dst, cached) = dst[..len].split_at_mut(len.min(start.saturating_sub(at) as usize));
        if !cached.is_empty() {
            let pos = at.saturating_sub(start) as usize;
            cached.copy_from_slice(&self.tail[pos..pos + cached.len()]);
        }
        if dst.is_empty() { return Ok(len); }
        for (end, a) in &self.parts[self.parts.partition_point(|p| p.0 <= at)..] {
            if dst.is_empty() { break; }
            let left = end - at;
            let n = dst.len().min(left as usize);
            let opened;
            let saved = self.window_reader.get();
            let reader = if let Some((_, reader)) = saved.filter(|(limit, _)| limit == end) {
                reader
            } else {
                opened = a.open()?;
                if opened.len() < a.size || (opened.len() != a.size
                    && !a.has_any(crate::analysis_native::volume_anchor::BOUNDED_SOURCE)) {
                    return Err(UnexpectedEof.into());
                }
                if saved.is_none() {
                    let _ = self.window_reader.set((*end, opened.clone()));
                }
                &opened
            };
            if reader.read_direct_into_at(a.extent_end() - left, &mut dst[..n])? != n {
                return Err(UnexpectedEof.into());
            }
            at += n as u64;
            dst = &mut dst[n..];
        }
        Ok(len)
    }
}

pub(super) fn split_zip_end(rows: &[RelationInput], assignment: &assignment::VolumeAssignment) -> Option<(usize, u64)> {
    use crate::formats::zip::{EOCD_MIN_SIZE, EOCD_SEARCH_BYTES, read_eocd_tail};
    let slots = &assignment.slots;
    if slots.len() < 2 { return None; }
    let mut end = 0u64;
    let mut parts = Vec::with_capacity(slots.len());
    for (&slot, &i) in slots {
        let a = rows[i].anchor.as_ref()?;
        // Mirror the raw continuation extents used when projecting this order.
        let size = if slot != 1 && a.has_any(ZIP_LOCAL_HEADER) { a.extent_end() } else { a.payload_size() };
        if size == 0 || a.probe_failed() { return None; }
        end = end.checked_add(size)?;
        parts.push((end, a.clone()));
    }
    let split_at = parts[parts.len() - 2].0;
    let last = end - split_at;
    if last >= EOCD_SEARCH_BYTES { return None; }
    let mut chunks = ZipChunks { parts, window_reader: OnceLock::new(), tail: Vec::new() };
    // A comment-free EOCD can cross the boundary only for a short last part.
    // Otherwise skip the fixed-size probe and read the window once.
    chunks.tail = if last < EOCD_MIN_SIZE {
        read_eocd_tail(0, end, &[], |at, len| chunks.read_at(at, len)).ok()?.0
    } else {
        chunks.read_at(end.saturating_sub(EOCD_SEARCH_BYTES), EOCD_SEARCH_BYTES as usize).ok()?
    };
    let start = end - chunks.tail.len() as u64;
    let source = Arc::new(chunks);
    let reader = ManagedReader::new(source.clone());
    let zip = crate::scan::embedded::root_zip_in_tail(&reader, &source.tail, start, Some(split_at)).ok()??;
    let offset = zip.zip_eocd_offset?;
    let i = source.parts.partition_point(|p| p.0 <= offset);
    let (limit, a) = &source.parts[i];
    Some((slots[&(i as u32 + 1)], a.extent_end() - (limit - offset)))
}

fn complete_seven_zip_start(validation: &mut ProposalValidation) -> Result<(), RelationFailureReason> {
    use crate::formats::seven_zip::{RelationNextHeader, SEVEN_Z_HEADER_SIZE};
    let Some((1, Some(head))) = validation.volume_anchors().next() else { return Ok(()) };
    if head.strong || head.format != "7z" || head.payload_size() >= SEVEN_Z_HEADER_SIZE as u64 {
        return Ok(());
    }
    let mut header = [0; SEVEN_Z_HEADER_SIZE];
    let mut filled = 0;
    let complete = visit_seven_zip_range(validation.volume_anchors(), 0, SEVEN_Z_HEADER_SIZE as u64,
        |reader, offset, len| {
            let part = &mut header[filled..filled + len as usize];
            filled += part.len();
            Ok(reader.read_direct_into_at(offset, part)? == part.len())
        }).map_err(|_| RelationFailureReason::CorruptArchive)?;
    if !complete { return Ok(()); }
    let next = RelationNextHeader::parse(&header)
        .filter(|n| n.size != 0 || n.offset == SEVEN_Z_HEADER_SIZE as u64)
        .ok_or(RelationFailureReason::StructuralConflict)?;
    // The completed header belongs to this mapping. Keep the shared bucket
    // intact even if several candidate sets use the same physical first disk.
    let mut completed = head.clone();
    completed.set_seven_zip_start(head.structure_offset.unwrap_or(0), Some(next));
    validation.head_override = Some((path_key(&validation.proposal.volumes[0].0), Arc::new(completed)));
    Ok(())
}

fn verify_seven_zip_mapping(validation: &ProposalValidation) -> std::io::Result<Option<bool>> {
    use crate::formats::seven_zip::NextHeaderCheck;
    let mut parts = validation.volume_anchors();
    let Some((1, Some(first))) = parts.next() else {
        return Ok(None);
    };
    let Some(next) = first.seven_zip_next_header.as_ref() else {
        return Ok(None);
    };
    let start = next.offset;
    let Some(end) = start.checked_add(next.size) else {
        return Ok(Some(false));
    };
    let last = parts.next_back();
    // The structure-only pass has already checked this exact terminal range.
    if let Some(tail) = last.and_then(|(_, anchor)| anchor)
        .filter(|a| a.has_any(TERMINAL) && !a.has_any(FIRST) && a.size >= next.size)
        .and_then(|a| a.seven_zip_next_header.as_ref()).filter(|tail| tail.size == next.size) {
        return Ok(Some(tail.crc == next.crc));
    }
    let mut check = NextHeaderCheck::default();
    let parts = std::iter::once((1, Some(first))).chain(parts).chain(last);
    let visited = visit_seven_zip_range(parts, start, end,
        |reader, offset, len| check.append(reader, offset, len))?;
    Ok(Some(visited && check.matches(next)))
}

fn visit_seven_zip_range<'a>(
    parts: impl Iterator<Item = (u32, Option<&'a VolumeAnchor>)>, start: u64, end: u64,
    mut visit: impl FnMut(&ManagedReader, u64, u64) -> std::io::Result<bool>,
) -> std::io::Result<bool> {
    let mut logical = 0u64;
    for (index, (number, part)) in parts.enumerate() {
        let Some(anchor) = part.filter(|_| index + 1 == number as usize) else {
            return Ok(false);
        };
        let base = anchor.structure_offset.unwrap_or(0);
        let Some(stop) = logical.checked_add(anchor.payload_size()) else {
            return Ok(false);
        };
        let begin = start.max(logical);
        let finish = end.min(stop);
        if begin < finish {
            let reader = anchor.open()?.probe_reader();
            if !visit(&reader, base + (begin - logical), finish - begin)? {
                return Ok(false);
            }
        }
        if stop >= end { return Ok(true); }
        logical = stop;
    }
    Ok(false)
}

pub(super) fn raw_zip_directory_heads(
    heads: &HashMap<(&[u8], RelationLocalFields), Vec<usize>>,
    tail: &VolumeAnchor,
    directory: crate::formats::zip::RelationDirectory,
    competing_views: bool,
) -> Option<(Vec<usize>, HashMap<usize, Option<u64>>)> {
    use crate::formats::zip::visit_relation_directory;
    let directory = directory.in_raw_tail()?;
    // Each row belongs to one local key. Fold repeated directory records
    // before expanding the matching group of physical views.
    let mut matched = Vec::new();
    let mut extra_groups = HashSet::new();
    let mut members = HashMap::new();
    let complete = visit_relation_directory(&tail.open().ok()?, directory, |record, values| {
        if values.disk == 0 && (competing_views || values.local_offset == 0) {
            let fields = RelationLocalFields::new(record.method, record.flags, record.crc32,
                values.compressed, values.uncompressed);
            let Some(locals) = heads.get(&(record.name, fields)) else { return };
            let group = locals[0];
            if values.local_offset == 0 {
                if matched.is_empty() || (matched[0] != group && extra_groups.insert(group)) {
                    matched.extend_from_slice(locals);
                }
            } else {
                let offset = match members.get(&group) {
                    None => Some(values.local_offset),
                    Some(Some(old)) if *old != values.local_offset => None,
                    _ => return,
                };
                members.extend(locals.iter().map(|&i| (i, offset)));
            }
        }
    }).ok()?;
    if !complete || matched.is_empty() { return None; }
    matched.sort_unstable();
    Some((matched, members))
}

/// A sibling's start is only an upper bound: padding is not archive data.
/// Solve the one carrier extent from the already collected set geometry.
/// This is shared by assignment and final validation, with no content reads.
pub(super) fn spanned_carrier_end(
    head: &VolumeAnchor,
    mut lengths: impl Iterator<Item = u64>,
) -> Option<u64> {
    let length = lengths.next()?;
    if lengths.any(|value| value != length) {
        return None;
    }
    carrier_end(head, length)
}

fn carrier_end(head: &VolumeAnchor, length: u64) -> Option<u64> {
    let end = head.structure_offset.unwrap_or(0).checked_add(length)?;
    (length > 0 && end <= head.carrier_limit.unwrap_or(head.size) && end <= head.size)
        .then_some(end)
}

fn seven_zip_carrier_end(head: &VolumeAnchor, rest: u64) -> Option<u64> {
    let end = head.expected_logical_size?.checked_sub(rest)?;
    (end > head.structure_offset.unwrap_or(0) && end <= head.size
        && (head.seven_zip_next_header.is_none() || head.volume_header_within(end))).then_some(end)
}

fn mapped_carrier_end<'a>(
    head: &VolumeAnchor,
    format: &str,
    spanned: bool,
    mut parts: impl DoubleEndedIterator<Item = (u32, Option<&'a VolumeAnchor>)>,
) -> Option<u64> {
    if format == "7z" {
        let rest = parts.try_fold(0u64, |sum, (_, a)| sum.checked_add(a?.payload_size()))?;
        return seven_zip_carrier_end(head, rest);
    }
    if format != "zip" { return None; }
    if !spanned {
        let tail = parts.next_back()?.1?;
        let directory = tail.zip_directory.as_ref()?;
        let tail_size = directory.end.checked_sub(tail.structure_offset.unwrap_or(0))?;
        let rest = parts.try_fold(tail_size, |sum, (_, a)| sum.checked_add(a?.payload_size()))?;
        let total = directory.offset.checked_add(directory.size)?;
        carrier_end(head, total.checked_sub(rest)?)
    } else {
        // PKZIP disks have disk-relative offsets, not a total byte length.
        // A consistent intermediate disk size supplies the split geometry;
        // extraction still validates the member CRCs using these extents.
        let lengths = parts
            .filter(|(_, a)| a.is_some_and(|a| !a.has_any(TERMINAL)))
            .filter_map(|(_, a)| a.map(VolumeAnchor::payload_size));
        spanned_carrier_end(head, lengths)
    }
}

/// Shared with filename tiers to stop as soon as a complete stronger mapping
/// exists. Borrows the collected anchors; no materialization or cloned cache.
pub(super) fn assignment_status<'a>(
    format: &str,
    spanned: bool,
    parts: impl Iterator<Item = (u32, Option<&'a VolumeAnchor>)>,
) -> (ProposalStatus, Option<RelationFailureReason>) {
    let mut head = None;
    let mut last = None;
    let mut previous = 0u32;
    let mut gap = false;
    let mut needs_password = false;
    let mut rar_conflict = false;
    let mut terminal_count = 0;
    let mut continuation_bytes = Some(0u64);
    for (number, anchor) in parts {
        if let Some(anchor) = anchor {
            if anchor.probe_failed() {
                return (ProposalStatus::Reject, Some(RelationFailureReason::CorruptArchive));
            }
            needs_password |= anchor.needs_password || anchor.wrong_password;
            match format {
                "rar" => rar_conflict |= anchor.format != "rar" || anchor.standalone
                    || anchor.internal_volume_number.is_some_and(|n| n != number),
                "zip" => terminal_count += usize::from(anchor.has_any(TERMINAL)),
                "7z" if number != 1 => {
                    continuation_bytes = continuation_bytes.and_then(|size| {
                        size.checked_add(anchor.extent_end().checked_sub(anchor.structure_offset.unwrap_or(0))?)
                    });
                }
                _ => {}
            }
        } else {
            continuation_bytes = None;
        }
        if number == 1 && head.is_none() {
            head = Some(anchor);
        }
        last = anchor;
        gap |= previous.checked_add(1) != Some(number);
        previous = number;
    }
    if needs_password {
        return (ProposalStatus::NeedsPassword, Some(RelationFailureReason::NeedsPassword));
    }
    let head = head.flatten();
    let mut status = match format {
        "rar" => {
            if rar_conflict {
                ProposalStatus::Reject
            } else if head.is_some_and(|a| a.has_any(FIRST))
                && last.is_some_and(|a| a.relation_has_next == Some(false))
            {
                ProposalStatus::Valid
            } else {
                ProposalStatus::Inconclusive
            }
        }
        "7z" => {
            if let Some(first) = head.filter(|a| a.format == "7z" && a.strong) {
                let base = first.structure_offset.unwrap_or(0);
                let expected = first.expected_logical_size.and_then(|end| end.checked_sub(base));
                let actual = continuation_bytes.and_then(|rest| {
                    let end = if first.has_unresolved_carrier_extent() {
                        seven_zip_carrier_end(first, rest)
                    } else { None };
                    rest.checked_add(end.unwrap_or_else(|| first.extent_end()).checked_sub(base)?)
                });
                match (expected, actual) {
                    // A local range has already gone through the embedded
                    // checker. A volume mapping must add actual bytes.
                    (Some(expected), Some(actual)) if actual == expected
                        && continuation_bytes != Some(0) => ProposalStatus::Valid,
                    (Some(expected), Some(actual)) if actual >= expected => ProposalStatus::Reject,
                    _ => ProposalStatus::Inconclusive,
                }
            } else {
                ProposalStatus::Inconclusive
            }
        }
        "zip" => {
            if terminal_count != 1 {
                ProposalStatus::Inconclusive
            } else if spanned {
                if head.is_some_and(|a| {
                    a.has_any(ZIP_SPLIT_START)
                        || a.has_any(ZIP_LOCAL_HEADER)
                }) && last.is_some_and(|a| {
                    a.has_any(ZIP_SPLIT_END)
                        && a.internal_volume_number == Some(previous)
                }) {
                    ProposalStatus::Valid
                } else {
                    ProposalStatus::Inconclusive
                }
            } else if head.is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER))
                && last.is_some_and(|a| {
                    a.has_any(ZIP_TAIL_WITHOUT_HEAD)
                })
            {
                ProposalStatus::Valid
            } else {
                ProposalStatus::Inconclusive
            }
        }
        _ => ProposalStatus::Unsupported,
    };
    if status == ProposalStatus::Valid && gap {
        status = ProposalStatus::Inconclusive;
    }
    let reason = match status {
        ProposalStatus::Valid => None,
        ProposalStatus::Inconclusive => Some(RelationFailureReason::MissingVolume),
        ProposalStatus::Reject => Some(RelationFailureReason::StructuralConflict),
        ProposalStatus::NeedsPassword => Some(RelationFailureReason::NeedsPassword),
        ProposalStatus::Unsupported => Some(RelationFailureReason::Unsupported),
    };
    (status, reason)
}
