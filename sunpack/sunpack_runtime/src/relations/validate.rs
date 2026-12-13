use super::*;
use crate::formats::zip::RelationLocalFields;

/// No I/O and no Python conversions: validate the unique mapping against the
/// head/tail/role facts that the collector already acquired.
pub(super) fn validate(validation: &mut ProposalValidation) {
    if validation.attempts.is_some() {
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
    let proposal = &validation.proposal;
    let unresolved_head = proposal.head_path()
        .and_then(|path| validation.facts.anchors.get(&path_key(path)).map(Arc::as_ref))
        .is_some_and(VolumeAnchor::has_unresolved_carrier_extent);
    if let Some((key, end)) = mapped_carrier_end(
        proposal.format,
        proposal.style == "zip_spanned",
        proposal
            .volumes
            .iter()
            .map(|p| (p.1, validation.facts.anchors.get(&path_key(&p.0)).map(Arc::as_ref))),
    )
    .map(|(head, end)| (path_key(&head.path), end))
    {
        let anchor = Arc::make_mut(&mut validation.facts).anchors.get_mut(&key).unwrap();
        Arc::make_mut(anchor).payload_end = Some(end);
    }
    let anchors = &validation.facts.anchors;
    let get = |path: &str| anchors.get(&path_key(path)).map(Arc::as_ref);
    (validation.status, validation.reason) = assignment_status(
        proposal.format,
        proposal.style == "zip_spanned",
        proposal.volumes.iter().map(|p| (p.1, get(&p.0))),
    );
    // A unique filename mapping is still only a hypothesis until the actual
    // NextHeader extent agrees with the CRC stored in the already-read head.
    if proposal.format == "7z" && validation.status == ProposalStatus::Valid {
        match verify_seven_zip_mapping(validation) {
            Ok(Some(true)) => {}
            Ok(Some(false)) => {
                if unresolved_head {
                    // Total size cannot locate carrier padding while a tail is
                    // absent. Preserve the entry and its known members, without
                    // publishing the speculative trim as a physical boundary.
                    if let Some(head) = Arc::make_mut(&mut validation.facts).anchors
                        .get_mut(&path_key(&proposal.volumes[0].0)) {
                        Arc::make_mut(head).payload_end = None;
                    }
                    validation.status = ProposalStatus::Inconclusive;
                    validation.reason = Some(RelationFailureReason::MissingVolume);
                } else {
                    validation.status = ProposalStatus::Reject;
                    validation.reason = Some(RelationFailureReason::StructuralConflict);
                }
            }
            Err(_) => {
                validation.status = ProposalStatus::Inconclusive;
                validation.reason = Some(RelationFailureReason::MissingVolume);
            }
            Ok(None) => {}
        }
    }
}

fn verify_seven_zip_mapping(validation: &ProposalValidation) -> std::io::Result<Option<bool>> {
    use crate::formats::seven_zip::update_relation_crc;
    let Some(first) = validation
        .proposal
        .volumes
        .first()
        .and_then(|p| validation.facts.anchors.get(&path_key(&p.0)))
    else {
        return Ok(None);
    };
    let Some(next) = first.seven_zip_next_header.as_ref() else {
        return Ok(None);
    };
    let start = next.offset;
    let Some(end) = start.checked_add(next.size) else {
        return Ok(Some(false));
    };
    let last = validation
        .proposal
        .volumes
        .last()
        .and_then(|p| validation.facts.anchors.get(&path_key(&p.0)));
    // The structure-only pass has already checked this exact terminal range.
    if let Some(tail) = last.filter(|a| a.has_any(TERMINAL) && !a.has_any(FIRST) && a.size >= next.size)
        .and_then(|a| a.seven_zip_next_header.as_ref()).filter(|tail| tail.size == next.size) {
        return Ok(Some(tail.crc == next.crc));
    }
    let mut crc = crc32fast::Hasher::new();
    let mut logical = 0u64;
    let mut consumed = 0u64;
    for part in &validation.proposal.volumes {
        let Some(anchor) = validation.facts.anchors.get(&path_key(&part.0)) else {
            return Ok(None);
        };
        let base = anchor.structure_offset.unwrap_or(0);
        let Some(stop) = logical.checked_add(anchor.payload_size()) else {
            return Ok(Some(false));
        };
        let begin = start.max(logical);
        let finish = end.min(stop);
        if begin < finish {
            let reader = anchor.open()?.probe_reader();
            update_relation_crc(&reader, base + begin - logical, finish - begin, &mut crc)?;
            consumed += finish - begin;
        }
        logical = stop;
    }
    Ok(Some(consumed == next.size && crc.finalize() == next.crc))
}

pub(super) fn raw_zip_directory_heads(
    heads: &HashMap<(&[u8], RelationLocalFields), Vec<usize>>,
    tail: &VolumeAnchor,
    directory: crate::formats::zip::RelationDirectory,
    competing_views: bool,
) -> Option<(Vec<usize>, HashMap<usize, Option<u64>>)> {
    use crate::formats::zip::visit_relation_directory;
    let directory = directory.in_raw_tail()?;
    let mut matched = Vec::new();
    let mut members = HashMap::new();
    let complete = visit_relation_directory(&tail.open().ok()?, directory, |record, values| {
        if values.disk == 0 && (competing_views || values.local_offset == 0) {
            let fields = RelationLocalFields::new(record.method, record.flags, record.crc32,
                values.compressed, values.uncompressed);
            let Some(locals) = heads.get(&(record.name, fields)) else { return };
            for &i in locals {
                if values.local_offset == 0 {
                    matched.push(i);
                } else {
                    members.entry(i).and_modify(|old| {
                        if *old != Some(values.local_offset) { *old = None; }
                    }).or_insert(Some(values.local_offset));
                }
            }
        }
    }).ok()?;
    matched.sort_unstable();
    matched.dedup();
    complete.then_some((matched, members))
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
    let end = head.structure_offset.unwrap_or(0).checked_add(length)?;
    (length > 0 && end <= head.carrier_limit.unwrap_or(head.size) && end <= head.size)
        .then_some(end)
}

fn mapped_carrier_end<'a>(
    format: &str,
    spanned: bool,
    parts: impl Iterator<Item = (u32, Option<&'a VolumeAnchor>)> + Clone,
) -> Option<(&'a VolumeAnchor, u64)> {
    let head = parts.clone().find(|(n, _)| *n == 1)?.1?;
    if !head.has_unresolved_carrier_extent() || format == "rar" {
        return None;
    }
    let limit = head.carrier_limit.unwrap_or(head.size);
    let base = head.structure_offset.unwrap_or(0);
    let length = if format == "7z" {
        let expected = head.expected_logical_size?.checked_sub(base)?;
        let rest = parts
            .clone()
            .filter(|(n, _)| *n > 1)
            .try_fold(0u64, |sum, (_, a)| sum.checked_add(a?.payload_size()))?;
        expected.checked_sub(rest)?
    } else if format == "zip" && !spanned {
        let tail = parts.clone().last()?.1?;
        let directory = tail.zip_directory.as_ref()?;
        let rest = parts
            .clone()
            .filter(|(n, _)| *n > 1)
            .try_fold(0u64, |sum, (_, a)| {
                let a = a?;
                sum.checked_add(if std::ptr::eq(a, tail) {
                    directory.end.checked_sub(a.structure_offset.unwrap_or(0))?
                } else {
                    a.payload_size()
                })
            })?;
        directory
            .offset
            .checked_add(directory.size)?
            .checked_sub(rest)?
    } else if format == "zip" {
        // PKZIP disks have disk-relative offsets, not a total byte length.
        // A consistent intermediate disk size supplies the split geometry;
        // extraction still validates the member CRCs using these extents.
        let lengths = parts
            .clone()
            .filter(|(n, a)| *n > 1 && a.is_some_and(|a| !a.has_any(TERMINAL)))
            .filter_map(|(_, a)| a.map(VolumeAnchor::payload_size));
        return spanned_carrier_end(head, lengths).map(|end| (head, end));
    } else {
        return None;
    };
    let end = base.checked_add(length)?;
    (length > 0 && end <= limit && end <= head.size).then_some((head, end))
}

/// Shared with filename tiers to stop as soon as a complete stronger mapping
/// exists. Borrows the collected anchors; no materialization or cloned cache.
pub(super) fn assignment_status<'a>(
    format: &str,
    spanned: bool,
    parts: impl Iterator<Item = (u32, Option<&'a VolumeAnchor>)> + Clone,
) -> (ProposalStatus, Option<RelationFailureReason>) {
    let mut head = None;
    let mut last = None;
    let mut previous = 0u32;
    let mut gap = false;
    let mut needs_password = false;
    let mut rar_conflict = false;
    let mut terminal_count = 0;
    for (number, anchor) in parts.clone() {
        if let Some(anchor) = anchor {
            if anchor.probe_failed() {
                return (ProposalStatus::Reject, Some(RelationFailureReason::CorruptArchive));
            }
            needs_password |= anchor.needs_password || anchor.wrong_password;
            match format {
                "rar" => rar_conflict |= anchor.format != "rar" || anchor.standalone
                    || anchor.internal_volume_number.is_some_and(|n| n != number),
                "zip" => terminal_count += usize::from(anchor.has_any(TERMINAL)),
                _ => {}
            }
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
                let mapped = mapped_carrier_end(format, spanned, parts.clone());
                let actual = parts.clone().try_fold(0u64, |size, (_, a)| {
                    a.and_then(|a| {
                        let end = mapped
                            .as_ref()
                            .filter(|(head, _)| std::ptr::eq(*head, a))
                            .map_or(a.extent_end(), |(_, end)| *end);
                        size.checked_add(end.checked_sub(a.structure_offset.unwrap_or(0))?)
                    })
                });
                let expected = first
                    .expected_logical_size
                    .and_then(|end| end.checked_sub(first.structure_offset.unwrap_or(0)));
                match (expected, actual) {
                    (Some(expected), Some(actual)) if actual == expected => ProposalStatus::Valid,
                    (Some(expected), Some(actual)) if actual > expected => ProposalStatus::Reject,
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
