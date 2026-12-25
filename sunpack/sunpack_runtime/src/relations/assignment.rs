use super::filename::{NameFeatures, NameProfile, NumberChannel};
use super::structural::{NumberingStyle, SfxRole, StructuralFacts};
use super::*;
#[cfg(test)]
use crate::analysis_native::volume_anchor::RAR_VERSION_5;
use std::cell::OnceCell;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RelationFailureReason {
    MissingVolume,
    AmbiguousVolumeMapping,
    StructuralConflict,
    NeedsPassword,
    CorruptArchive,
    Unsupported,
}

impl RelationFailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingVolume => "missing_volume",
            Self::AmbiguousVolumeMapping => "ambiguous_volume_mapping",
            Self::StructuralConflict => "structural_conflict",
            Self::NeedsPassword => "needs_password",
            Self::CorruptArchive => "corrupt_archive",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct VolumeAssignment {
    pub slots: BTreeMap<u32, usize>,
    pub companions: Vec<usize>,
    pub unresolved: Vec<usize>,
}

pub(super) struct BucketView<'a> {
    pub(super) rows: &'a [RelationInput],
    pub(super) indexes: &'a [usize],
    pub(super) facts: &'a HashMap<usize, StructuralFacts>,
    pub(super) features: &'a HashMap<usize, NameFeatures>,
    pub(super) format: &'static str,
    pub(super) loose_numeric_allowed: bool,
    spanned: OnceCell<bool>,
}

impl<'a> BucketView<'a> {
    pub(super) fn new(
        rows: &'a [RelationInput],
        indexes: &'a [usize],
        facts: &'a HashMap<usize, StructuralFacts>,
        features: &'a HashMap<usize, NameFeatures>,
        format: &'static str,
        loose_numeric_allowed: bool,
    ) -> Self {
        Self { rows, indexes, facts, features, format, loose_numeric_allowed, spanned: OnceCell::new() }
    }

    pub(super) fn channel_offset(
        &self,
        head: Option<usize>,
        channel: &NumberChannel<'_>,
        profile: &NameProfile<'_>,
    ) -> i64 {
        if matches!(channel, NumberChannel::Token(_))
            && matches!(self.format, "7z" | "zip")
            && !self.spanned()
        {
            head.and_then(|i| self.features.get(&i))
                .and_then(|f| profile.number(channel, f))
                .map_or(0, |n| 1 - i64::from(n))
        } else {
            0
        }
    }

    pub(super) fn legal(&self, i: usize, n: u32, terminal: Option<u32>) -> bool {
        let f = &self.facts[&i];
        n > 0
            && (!f.continues_from_previous || n > 1)
            && (!f.first || n == 1)
            && terminal.is_none_or(|end| {
                n <= end
                    && (f.has_next != Some(true) || n < end)
                    && (!f.terminal || n == end)
            })
    }

    fn terminal(&self) -> Option<u32> {
        self.indexes
            .iter()
            .filter_map(|i| {
                let f = &self.facts[i];
                (f.has_next == Some(false))
                    .then_some(f.exact_slot)
                    .flatten()
            })
            .min()
    }

    fn terminal_for_assignment(&self, fixed: &VolumeAssignment) -> Option<u32> {
        fixed
            .slots
            .iter()
            .filter_map(|(&n, i)| (self.facts[i].has_next == Some(false)).then_some(n))
            .min()
            .or_else(|| self.terminal())
    }

    fn complete(&self, fixed: &VolumeAssignment) -> bool {
        !fixed.unresolved.iter().any(|i| self.facts[i].owned)
            && validate::assignment_status(
                self.format,
                self.spanned(),
                fixed
                    .slots
                    .iter()
                    .map(|(&n, &i)| (n, self.rows[i].anchor.as_deref())),
            ).0 == ProposalStatus::Valid
    }

    pub(super) fn spanned(&self) -> bool {
        self.format == "zip"
            && *self.spanned.get_or_init(|| {
                self.indexes.iter().any(|&i| {
                    self.rows[i].anchor.as_ref().is_some_and(|a| a.has_any(ZIP_SPLIT_START | ZIP_SPLIT_END))
                })
            })
    }

    fn needs_attempts(&self, assignment: &VolumeAssignment) -> bool {
        if self.format == "rar" || !assignment.slots.contains_key(&1) {
            return false;
        }
        // A filename can close a gap by moving the tail forward, silently
        // dropping a middle disk. Only structural slots are irrevocable.
        let mut free = 0;
        let mut terminal = false;
        for i in self.indexes {
            let f = &self.facts[i];
            if f.terminal && f.exact_slot.is_some_and(|n| n as usize > self.indexes.len()) {
                return false; // A structural gap cannot be filled by reordering.
            }
            terminal |= f.terminal;
            if f.exact_slot.is_none() && !f.terminal {
                free += 1;
            }
        }
        terminal && (free > 1 || assignment.slots.len() < self.indexes.len()
            || assignment.slots.last_key_value().is_some_and(|(&end, i)|
                end as usize != assignment.slots.len() || !self.facts[i].terminal))
    }

    fn fixed(&self) -> Result<VolumeAssignment, RelationFailureReason> {
        let mut out = VolumeAssignment::default();
        let terminal = self.terminal();
        for &i in self.indexes {
            let f = &self.facts[&i];
            if let Some(n) = f.exact_slot {
                if !self.legal(i, n, terminal) || out.slots.insert(n, i).is_some() {
                    return Err(RelationFailureReason::StructuralConflict);
                }
            } else {
                out.unresolved.push(i);
            }
        }
        // A finite terminal bound is essential. Never infer #2 simply because
        // #1 and one unknown file are present. Inspect sparse gaps, not 1..N.
        if let [i] = out.unresolved.as_slice() {
            // A CRC-matched 7z suffix and a unique head can be checked
            // directly. The normal length check still catches missing data.
            if self.format == "7z" && out.slots.len() == 1 && out.slots.contains_key(&1)
                && self.facts[i].terminal && self.rows[*i].anchor.as_ref().is_some_and(|a| a.seven_zip_next_header.is_some())
            {
                out.slots.insert(2, *i);
                out.unresolved.clear();
            } else if let Some(end) = terminal {
                if end as usize == out.slots.len() + 1 {
                    let mut next = 1u32;
                    for &n in out.slots.keys() {
                        if n == next {
                            next += 1;
                        } else {
                            break;
                        }
                    }
                    if self.legal(*i, next, terminal) {
                        out.slots.insert(next, *i);
                        out.unresolved.clear();
                    }
                }
            }
        }
        Ok(out)
    }

    fn mapping_roles_legal(&self, mapping: &VolumeAssignment) -> bool {
        let end = mapping
            .slots
            .iter()
            .filter_map(|(&n, i)| (self.facts[i].has_next == Some(false)).then_some(n))
            .min();
        mapping.slots.iter().all(|(&n, &i)| self.legal(i, n, end))
    }

    fn name_terminal(&self, profile: &NameProfile<'_>) -> Option<u32> {
        let mut terminal = None;
        for &i in self.indexes {
            if self.facts[&i].has_next != Some(false) {
                continue;
            }
            let mut numbers = self
                .features
                .get(&i)?
                .numbers
                .iter()
                .filter(|n| n.value > 0 && profile.active(n));
            let value = numbers.next()?.value;
            if numbers.any(|n| n.value != value) || terminal.is_some_and(|old| old != value) {
                return None;
            }
            terminal = Some(value);
        }
        terminal
    }

    /// Only raw chunks may use sparse filename labels as relative order.
    /// Internal RAR/ZIP identities remain fixed. Work on the sparse ordered map,
    /// never enumerate 1..largest_label or try permutations of bucket members.
    pub(super) fn finish_mapping(
        &self,
        mut mapping: VolumeAssignment,
        domain_slack: u64,
        raw_continuations: bool,
    ) -> Option<VolumeAssignment> {
        if !self.mapping_roles_legal(&mapping) {
            return None;
        }
        if self.complete(&mapping)
            || !(self.format == "7z" || (self.format == "zip" && !self.spanned()))
            || mapping.unresolved.iter().any(|i| self.facts[i].owned)
        {
            return Some(mapping);
        }
        if mapping
            .slots
            .keys()
            .copied()
            .zip(1u32..)
            .all(|(label, rank)| label == rank)
        {
            return Some(mapping);
        }
        let mut compact = BTreeMap::new();
        for (&i, rank) in mapping.slots.values().zip(1u32..) {
            if self.facts[&i].exact_slot.is_some_and(|slot| slot != rank) {
                return Some(mapping);
            }
            compact.insert(rank, i);
        }
        // A raw ZIP's directory offsets are logical, while its tail facts are
        // physical. Missing chunks must not become complete merely by renaming.
        if self.format == "zip" {
            let Some((&last, &i)) = compact.last_key_value() else {
                return Some(mapping);
            };
            let Some(tail) = self.rows[i].anchor.as_ref() else {
                return Some(mapping);
            };
            let Some(directory) = tail.zip_directory.as_ref() else {
                return Some(mapping);
            };
            let prefix = compact.range(..last).try_fold(0u64, |sum, (&number, &i)| {
                let a = self.rows[i].anchor.as_ref()?;
                sum.checked_add(if raw_continuations && number > 1 { a.size } else { a.payload_size() })
            });
            let logical_end = prefix.and_then(|prefix| {
                prefix.checked_add(
                    tail.zip_eocd_offset?
                        .checked_sub(tail.structure_offset.unwrap_or(0))?,
                )
            });
            if !directory
                .offset
                .checked_add(directory.size)
                .zip(logical_end)
                .is_some_and(|(end, available)| end <= available)
            {
                return Some(mapping);
            }
        }
        let labels = std::mem::replace(&mut mapping.slots, compact);
        // A domain representative uses maximum extents. A different choice
        // may close the byte count; keep that hypothesis without enumerating
        // combinations. Unique mappings have zero slack and retain exact checks.
        let possible_size = domain_slack > 0
            && self.format == "7z"
            && mapping
                .slots
                .get(&1)
                .and_then(|i| self.rows[*i].anchor.as_ref())
                .filter(|head| head.strong)
                .and_then(|head| {
                    head.expected_logical_size?
                        .checked_sub(head.structure_offset.unwrap_or(0))
                })
                .zip(mapping.slots.values().try_fold(0u64, |total, i| {
                    total.checked_add(self.rows[*i].anchor.as_ref()?.payload_size())
                }))
                .is_some_and(|(expected, maximum)| {
                    expected <= maximum && expected >= maximum.saturating_sub(domain_slack)
                });
        if !self.mapping_roles_legal(&mapping) || !(self.complete(&mapping) || possible_size) {
            mapping.slots = labels;
        }
        Some(mapping)
    }

    fn evaluate(
        &self,
        fixed: &VolumeAssignment,
        structural: &VolumeAssignment,
        channel: &NumberChannel<'_>,
        generic: bool,
        profile: &NameProfile<'_>,
    ) -> Option<VolumeAssignment> {
        // Raw chunks may be labelled from zero (or another origin). Only a
        // structurally proven head establishes the translation to logical #1;
        // RAR/spanned ZIP internal volume numbers retain their exact meaning.
        let offset = self.channel_offset(structural.slots.get(&1).copied(), channel, profile);
        let number = |features: &NameFeatures| profile.shifted_number(channel, features, offset);
        // Bound the candidate before inserting optional files. A terminal whose
        // slot is inferred by this channel still excludes same-channel noise.
        let terminal = self.terminal_for_assignment(fixed).or_else(|| {
            self.indexes
                .iter()
                .filter(|i| self.facts[i].has_next == Some(false))
                .filter_map(|i| self.features.get(i).and_then(number))
                .min()
        });
        if generic {
            for (&n, &i) in &structural.slots {
                if let Some(features) = self.features.get(&i) {
                    // Only matching fields constrain this channel. Other
                    // filename fields cannot override a structural identity.
                    if number(features).is_some_and(|value| value != n) {
                        return None;
                    }
                }
            }
        } else {
            for (&n, &i) in &fixed.slots {
                if let Some(value) = self.features.get(&i).and_then(number) {
                    if value != n {
                        return None;
                    }
                }
            }
        }
        let mut out = VolumeAssignment {
            slots: fixed.slots.clone(),
            companions: fixed.companions.clone(),
            unresolved: Vec::with_capacity(fixed.unresolved.len()),
        };
        let mut inferred = 0;
        for &i in &fixed.unresolved {
            let features = self.features.get(&i)?;
            match number(features) {
                Some(n) if self.legal(i, n, terminal) => {
                    if out.slots.insert(n, i).is_some() {
                        return None;
                    }
                    inferred += 1;
                }
                _ => out.unresolved.push(i),
            }
        }
        // A channel that assigns nothing is not a successful hypothesis.
        if inferred == 0 {
            return None;
        }
        self.finish_mapping(out, 0, false)
    }

    fn solve_loose_numeric(
        &self,
        fixed: &VolumeAssignment,
        profile: &NameProfile<'_>,
    ) -> Result<VolumeAssignment, RelationFailureReason> {
        if !self.loose_numeric_allowed || !fixed.slots.contains_key(&1) {
            return Err(RelationFailureReason::MissingVolume);
        }
        let terminal = self
            .terminal_for_assignment(fixed)
            .or_else(|| self.name_terminal(profile));
        // This is only a weak filename bound, never a new structural fact.
        // Missing huge slot numbers remain available in the stronger tiers.
        let maximum =
            terminal.unwrap_or_else(|| u32::try_from(self.indexes.len()).unwrap_or(u32::MAX));
        let mut domains = Vec::with_capacity(fixed.unresolved.len());
        for &i in &fixed.unresolved {
            let mut numbers = BTreeMap::<u32, usize>::new();
            if let Some(features) = self.features.get(&i) {
                for n in features.numbers.iter() {
                    if n.value <= maximum
                        && profile.active(n)
                        && !fixed.slots.contains_key(&n.value)
                        && self.legal(i, n.value, terminal)
                    {
                        numbers
                            .entry(n.value)
                            .and_modify(|width| *width = (*width).min(n.width))
                            .or_insert(n.width);
                    }
                }
            }
            domains.push(numeric::NumericDomain {
                row: i,
                required: self.facts[&i].owned,
                numbers: numbers.into_iter().collect(),
            });
        }
        let mut out = fixed.clone();
        if numeric::solve(&mut out, domains)? {
            return Err(RelationFailureReason::AmbiguousVolumeMapping);
        }
        self.finish_mapping(out, 0, false)
            .ok_or(RelationFailureReason::StructuralConflict)
    }

    pub(super) fn channels(
        &self,
        structural: &VolumeAssignment,
        profile: &NameProfile<'_>,
    ) -> (Vec<NumberChannel<'_>>, Vec<NumberChannel<'_>>) {
        let numbering_style = self
            .indexes
            .iter()
            .find_map(|i| self.facts[i].numbering_style);
        let mut canonical: std::collections::BTreeSet<_> = self
            .indexes
            .iter()
            .flat_map(|i| self.features.get(i))
            .flat_map(|f| f.canonical.iter())
            .filter(|p| p.family == self.format)
            .filter(|p| {
                self.format != "rar"
                    || match numbering_style {
                        Some(NumberingStyle::RarOldStyle) => p.style == "rar_oldstyle",
                        Some(NumberingStyle::RarPart) => p.style != "rar_oldstyle",
                        None => true,
                    }
            })
            .map(|p| NumberChannel::Canonical {
                format: self.format,
                // EXE identifies the carrier, not a competing numbering
                // scheme. Encrypted SFX heads and ordinary RAR parts share
                // one canonical mapping before Main Header decryption.
                style: if p.style == "rar_sfx_part" {
                    "rar_part"
                } else {
                    p.style
                },
            })
            .collect();
        if self.format == "rar"
            && self
                .indexes
                .iter()
                .any(|i| self.facts[i].numbering_style == Some(NumberingStyle::RarPart))
        {
            canonical.insert(NumberChannel::RarPart);
        }
        // Seed hypotheses from a numbered structural anchor, then constrain
        // each by every other anchor. K does not grow with bucket size.
        let seed = structural
            .slots
            .iter()
            .find_map(|(&slot, i)| {
                self.features.get(i).filter(|f| {
                    f.numbers
                        .iter()
                        .any(|n| n.value == slot && profile.active(n))
                })
            })
            .or_else(|| {
                if !structural.slots.contains_key(&1) {
                    return None;
                }
                structural.unresolved.iter().find_map(|i| {
                    self.features
                        .get(i)
                        .filter(|f| f.numbers.iter().any(|n| n.value > 0 && profile.active(n)))
                })
            });
        (canonical.into_iter().collect(), profile.tokens(seed))
    }

    fn solve(
        &self,
        fixed: Result<VolumeAssignment, RelationFailureReason>,
    ) -> (VolumeAssignment, Option<RelationFailureReason>) {
        let mut fixed = match fixed {
            Ok(fixed) => fixed,
            Err(reason) => {
                // Preserve each physical member without inventing a slot for
                // conflicts. The attempt planner retains the competing slot domains.
                return (
                    VolumeAssignment {
                        unresolved: self.indexes.to_vec(),
                        ..Default::default()
                    },
                    Some(reason),
                );
            }
        };
        if fixed.unresolved.is_empty() {
            return (fixed, None);
        }
        let structural = fixed.clone();
        let profile = NameProfile::new(self.indexes.iter().filter_map(|i| self.features.get(i)));
        let (canonical, tokens) = self.channels(&structural, &profile);
        for (channels, generic) in [(&canonical, false), (&tokens, true)] {
            let mut mapping: Option<VolumeAssignment> = None;
            let mut complete = false;
            let mut ambiguous = false;
            for channel in channels {
                let Some(candidate) =
                    self.evaluate(&fixed, &structural, channel, generic, &profile)
                else {
                    continue;
                };
                let candidate_complete = self.complete(&candidate);
                if mapping.is_some() {
                    if complete && !candidate_complete {
                        continue;
                    }
                    if !complete && candidate_complete {
                        ambiguous = false;
                    } else if mapping
                        .as_ref()
                        .is_some_and(|old| old.slots != candidate.slots)
                    {
                        ambiguous = true;
                    }
                }
                complete = candidate_complete;
                mapping = Some(candidate);
            }
            if ambiguous {
                return (fixed, Some(RelationFailureReason::AmbiguousVolumeMapping));
            }
            if let Some(mapping) = mapping {
                fixed = mapping;
                if fixed.unresolved.is_empty() || complete {
                    fixed.unresolved.clear();
                    return (fixed, None);
                }
            }
        }
        // Exact RAR members do not need unrelated opaque same-stem files.
        if !fixed.slots.is_empty()
            && fixed.unresolved.iter().all(|i| !self.facts[i].owned)
            && self.format == "rar"
        {
            return (
                VolumeAssignment {
                    unresolved: Vec::new(),
                    ..fixed
                },
                None,
            );
        }
        match self.solve_loose_numeric(&fixed, &profile) {
            Ok(mapping) => (mapping, None),
            Err(reason) => (fixed, Some(reason)),
        }
    }
}

fn load_names(
    rows: &[RelationInput],
    indexes: &[usize],
    cached: Option<&RelationCache>,
    features: &mut HashMap<usize, NameFeatures>,
) {
    // The carrier expander emits slices of each physical file together.
    // Their structural facts differ, but the filename is identical.
    for group in indexes.chunk_by(|&i, &j| rows[i].path == rows[j].path) {
        let (&first, rest) = group.split_first().unwrap();
        let row = &rows[first];
        let name = features.entry(first).or_insert_with(|| cached
            .and_then(|cache| cache.names.get(&row.path_key)).cloned()
            .unwrap_or_else(|| NameFeatures::parse(row.name())));
        if !rest.is_empty() {
            let name = name.clone();
            for &i in rest {
                features.entry(i).or_insert_with(|| name.clone());
            }
        }
    }
}

/// Embedded may find ZIP member headers inside raw continuation chunks.
/// Resolve the head from the directory, then pass ambiguous slots to the
/// ordinary attempt planner with raw continuation extents.
fn raw_embedded_zip(
    view: &BucketView<'_>,
    cached: Option<&RelationCache>,
    features: &mut HashMap<usize, NameFeatures>,
    locals_cache: Option<&structural::ZipLocalKeys<'_>>,
) -> Option<Vec<ProposalValidation>> {
    let anchor = |i: usize| view.rows[i].anchor.as_deref();
    let weak = |a: &VolumeAnchor| {
        a.has_any(EMBEDDED_VOLUME) && a.has_any(ZIP_LOCAL_HEADER)
            && !a.has_any(TERMINAL)
    };
    let mut heads = view.indexes.iter().copied().filter(|&i| {
        anchor(i).is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER) && !a.has_any(TERMINAL))
    });
    let first = heads.next()?;
    let carrier = anchor(first).is_some_and(|a| a.carrier_limit.is_some() && a.has_any(EMBEDDED_VOLUME));
    let single_head = heads.clone().next().is_none();
    if locals_cache.is_none() && !carrier && single_head {
        // A physical tail uses the ordinary solver unless alternate views
        // compete. A split EOCD must start before its final chunk.
        if view.indexes.iter().any(|&i| anchor(i).is_some_and(|a| a.has_any(TERMINAL))) {
            if !view.indexes.iter().any(|&i| anchor(i).is_some_and(|a| a.view.is_some())) {
                return None;
            }
        } else if !view.indexes.iter().any(|&i| i != first &&
            anchor(i).is_some_and(|a| a.size < crate::formats::zip::EOCD_SEARCH_BYTES)) {
            return None;
        }
    }
    let heads = std::iter::once(first).chain(heads);

    let parent = Path::new(&view.rows[first].path).parent();
    let mut crosses_directories = false;
    let mut paths = HashSet::new();
    let mut alternatives = locals_cache.is_some();
    let mut tails = Vec::new();
    for &i in view.indexes {
        let row = &view.rows[i];
        crosses_directories |= Path::new(&row.path).parent() != parent;
        alternatives |= !paths.insert(&row.path_key);
        if let Some(a) = anchor(i) {
            if a.has_any(ZIP_SPLIT_START | ZIP_SPLIT_END | ZIP_DIRECTORY_MEMBER)
                || a.sfx || a.payload_end.is_some()
            {
                return None;
            }
            if a.has_any(TERMINAL) {
                let directory = a.zip_directory.as_deref()?;
                if !a.has_any(ZIP_TAIL_WITHOUT_HEAD) || directory.disk != 0 || directory.cd_disk != 0 {
                    return None;
                }
                tails.push((i, a, *directory));
            }
        }
    }
    drop(paths);
    load_names(view.rows, view.indexes, cached, features);
    let first_label = if !tails.is_empty()
        && heads.clone().any(|i| features[&i].numbers.iter().any(|n| n.value == 0))
    {
        0
    } else {
        1
    };
    let mut numbered_heads: Vec<_> = heads.clone().filter(|i|
        features[i].numbers.iter().any(|n| n.value == first_label)).collect();
    let inferred_head = tails.is_empty() && single_head && numbered_heads.is_empty();
    if inferred_head {
        numbered_heads.push(first);
    }
    let numbered_path = numbered_heads.first().map(|&i| &view.rows[i].path_key)
        .filter(|path| numbered_heads.iter().all(|&i| &view.rows[i].path_key == *path));
    let mut interior_heads = HashSet::new();
    let mut directory_groups = HashMap::new();
    let (candidates, minimum_total) = if tails.is_empty() {
        let path = numbered_path?;
        if heads.clone().any(|i| &view.rows[i].path_key != path && !anchor(i).is_some_and(weak)) {
            return None;
        }
        (numbered_heads, None)
    } else {
        let mut keys = Vec::new();
        for i in heads {
            let a = anchor(i)?;
            match structural::zip_local_key(a, a.structure_offset.unwrap_or(0), locals_cache) {
                Ok(Some(key)) => keys.push((i, key)),
                Err(error) if crate::io::cancellation::is_cancellation(&error) => return None,
                _ => {}
            }
        }
        if keys.is_empty() {
            return None;
        }
        let mut locals = HashMap::<_, Vec<_>>::new();
        for (i, key) in &keys {
            locals.entry((key.name.as_slice(), key.fields)).or_default().push(*i);
        }
        let mut candidates = Vec::new();
        let mut minimum = u64::MAX;
        let mut seen_directories = HashSet::new();
        for &(tail_index, tail, directory) in &tails {
            minimum = minimum.min(attempts::zip_total(tail)?);
            if directory.end < directory.size {
                // The first directory record lives on an earlier disk. Keep
                // the numbered local heads provisional and use the exact raw
                // length from this EOCD to validate the complete composition.
                if numbered_path.is_some() { candidates.append(&mut numbered_heads); }
                continue;
            }
            if tails.len() > 1 {
                let start = directory.end - directory.size;
                let ranges = crate::io::archive_state::PhysicalRanges::new(tail.view.as_deref(), start, Some(directory.end));
                if !seen_directories.insert((&tail.path, directory, ranges)) { continue; }
            }
            let Some((mut matches, members)) = validate::raw_zip_directory_heads(&locals, tail, directory, alternatives) else { continue };
            if !alternatives && keys.len() > 1 && (tails.len() > 1 || numbered_path.is_none()) {
                // A directory names its first local record. Heads with the same
                // key (e.g. AES with no public CRC) must remain alternatives for
                // that tail, even before another tail arrives. Represent each
                // class once, not every head/tail pair.
                let group = matches[0];
                directory_groups.insert(tail_index, group);
                if !directory_groups.contains_key(&group) {
                    directory_groups.extend(matches.iter().map(|&i| (i, group)));
                    candidates.extend(matches);
                }
                continue;
            }
            let first_path = &view.rows[matches[0]].path_key;
            if matches.iter().any(|&i| view.rows[i].path_key != *first_path) {
                // Repeated local records on distinct disks require the original
                // numbered-head tie breaker. Views of that disk remain alternatives.
                let mut numbered = matches.iter().filter(|&&i| {
                    features[&i].numbers.iter().any(|n| n.value == first_label)
                }).map(|&i| &view.rows[i].path_key);
                let path = numbered.next()?;
                if numbered.any(|other| other != path) { return None; }
                matches.retain(|&i| &view.rows[i].path_key == path);
            }
            if candidates.first().is_some_and(|&i: &usize| view.rows[i].path_key != view.rows[matches[0]].path_key) {
                return None;
            }
            if alternatives {
                let bases: HashSet<_> = matches.iter().filter_map(|&i| anchor(i)?.structure_offset).collect();
                for (i, offset) in members {
                    let on_head = view.rows[i].path_key == view.rows[matches[0]].path_key && offset
                        .and_then(|n| anchor(i)?.structure_offset?.checked_sub(n))
                        .is_some_and(|base| bases.contains(&base));
                    // The central directory fixes the raw tail's logical origin.
                    // A surviving member header at that exact disk-relative
                    // position is accounted for even on an optional terminal.
                    let on_tail = view.rows[i].path == tail.path && offset.is_some_and(|n| {
                        directory.end.checked_sub(directory.size)
                            .and_then(|at| at.checked_sub(directory.offset.checked_sub(n)?))
                            .is_some_and(|at| anchor(i).and_then(|a| a.structure_offset) == Some(at))
                    });
                    if on_head || on_tail { interior_heads.insert(i); }
                }
            }
            candidates.extend(matches);
        }
        candidates.sort_unstable();
        candidates.dedup();
        if candidates.is_empty() { return None; }
        (candidates, Some(minimum))
    };
    // A local record alone cannot connect unrelated directories. Independent
    // directory-proven heads can use the usual local-first volume search.
    if crosses_directories && (directory_groups.is_empty() || candidates.len() < 2) {
        return None;
    }
    let head = candidates[0];
    if view.indexes.iter().any(|&i| candidates.binary_search(&i).is_err() && anchor(i).is_some_and(|a| a.carrier_limit.is_some())) {
        return None;
    }
    let mut facts = view.facts.clone();
    for &i in &candidates { facts.get_mut(&i)?.exact_slot = Some(1); }
    let view = BucketView::new(view.rows, view.indexes, &facts, features, view.format, false);
    if !directory_groups.is_empty() && candidates.len() > 1 {
        // A directory beginning on an earlier chunk cannot rule out a head.
        // Preserve all opaque continuations, but never borrow another group's
        // proven tail to close a missing or incomplete set.
        let include = |head, other| directory_groups.get(&other).is_none_or(|group|
            directory_groups.get(&head) == Some(group));
        let plans = attempts::build_with_tails(&view, None, minimum_total, locals_cache, Some(&include));
        return (!plans.is_empty()).then_some(plans);
    }
    let logical = filename::logical_name(view.rows[head].name(), &view.features[&head], "zip");
    if alternatives {
        let mut attempts = attempts::build(&view, Some(&logical), Some(minimum_total?), locals_cache);
        if !attempts.is_empty() && (!interior_heads.is_empty() || attempts.len() < candidates.len()) {
            let surviving: HashSet<_> = attempts.iter().filter_map(|v| v.attempts.as_ref())
                .flat_map(|p| p.layouts.iter().filter_map(|l| l.slots.first()).flat_map(|(_, d)| d.iter())
                    .map(|&i| (&p.sources[i].path, p.sources[i].start, p.sources[i].view.as_deref()))).collect();
            let excluded = candidates.iter().chain(&interior_heads).filter_map(|i| view.rows[*i].anchor.as_ref())
                .filter(|a| !surviving.contains(&(&a.path, a.structure_offset.unwrap_or(0), a.view.as_deref())))
                .cloned().collect();
            attempts[0].attempts.as_mut()?.excluded_heads = excluded;
        }
        return (!attempts.is_empty()).then_some(attempts);
    }
    let (mut assignment, reason) = view.solve(view.fixed());
    let fixed_tail = match tails.as_slice() {
        [(i, _, _)] => Some(*i),
        _ => None,
    };
    let unique_mapping = reason.is_none()
        && assignment.slots.len() == view.indexes.len()
        && assignment.slots.keys().copied().zip(1..).all(|(slot, expected)| slot == expected)
        && (tails.is_empty() || assignment.slots.last_key_value().map(|(_, i)| *i) == fixed_tail);
    let split_end = if tails.is_empty() {
        // Keep an independently ordered prefix together while its tail is
        // missing. Only the directory can prove a speculative two-part order.
        if !unique_mapping {
            if view.indexes.len() != 2 || assignment.slots.get(&1) != Some(&head) {
                return None;
            }
            let other = *view.indexes.iter().find(|&&i| i != head)?;
            assignment.slots.retain(|&slot, _| slot == 1);
            assignment.slots.insert(2, other);
            assignment.unresolved.clear();
        }
        let end = validate::split_zip_end(view.rows, &assignment);
        if end.is_none() && (inferred_head || !unique_mapping) { return None; }
        end
    } else { None };
    let complete_geometry = (unique_mapping || split_end.is_some()) && minimum_total.is_none_or(|total| {
        assignment.slots.values().try_fold(0u64, |bytes, &i| {
            let size = if i == head {
                let a = anchor(i)?;
                a.size.checked_sub(a.structure_offset.unwrap_or(0))?
            } else if fixed_tail == Some(i) {
                anchor(i)?.extent_end()
            } else {
                view.rows[i].size?
            };
            bytes.checked_add(size)
        }) == Some(total)
    });
    if !complete_geometry {
        let attempts = attempts::build(&view, Some(&logical), Some(minimum_total?), locals_cache);
        return (!attempts.is_empty()).then_some(attempts);
    }
    let extend_head = anchor(head)?.carrier_limit.is_some() && fixed_tail.is_some();
    let mut validation = materialize(&view, assignment, &logical, None, None)?;
    let anchors = &mut Arc::make_mut(&mut validation.facts).anchors;
    if extend_head {
        // A separately closed archive inside the first chunk can give an
        // apparent end bound. Keep its Embedded candidate, but don't cut the
        // now-proven outer ZIP at that position.
        let a = Arc::make_mut(anchors.get_mut(&view.rows[head].path_key)?);
        a.payload_end = Some(a.size);
    }
    for &i in view.indexes {
        if i != head && anchor(i).is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER)) {
            // The chosen raw layout reads the continuation from byte zero.
            // Keep the original embedded facts for other interpretations.
            let a = Arc::make_mut(anchors.get_mut(&view.rows[i].path_key)?);
            a.structure_offset = None;
            a.flags &= !ZIP_LOCAL_HEADER;
        }
    }
    if let Some((i, offset)) = split_end {
        // Keep the physical offset on this proposal only. Projection already
        // translates it into a logical offset for all downstream consumers.
        Arc::make_mut(anchors.get_mut(&view.rows[i].path_key)?).zip_eocd_offset = Some(offset);
        validation.status = ProposalStatus::Valid;
    }
    Some(vec![validation])
}

// Two independent ZIP directories can share a filename stem and opaque disks.
// Each directory constrains only its own local records. Keep alternate views
// of identical directory bytes in the same domain.
fn directory_identity(anchor: &VolumeAnchor) -> Option<String> {
    let dir = anchor.zip_directory.as_ref()?;
    if dir.disk != dir.cd_disk { return None; }
    let mut offset = dir.end.checked_sub(dir.size)?;
    let reader = anchor.open().ok()?;
    let mut digest = xxhash_rust::xxh3::Xxh3::new();
    let mut buffer = vec![0; dir.size.min(64 * 1024) as usize];
    while offset < dir.end {
        crate::io::cancellation::Cancellation::check_current_io().ok()?;
        let n = (dir.end - offset).min(buffer.len() as u64) as usize;
        if reader.read_direct_into_at(offset, &mut buffer[..n]).ok()? != n { return None; }
        digest.update(&buffer[..n]);
        offset += n as u64;
    }
    Some(format!("{}-{}-{}-{}-{:032x}", dir.disk, dir.offset, dir.entries, dir.size, digest.digest128()))
}

fn competing_zip_directories(
    rows: &[RelationInput], members: &[usize], stem: &str, cached: Option<&RelationCache>,
) -> Option<Vec<ProposalValidation>> {
    let terminal = |i: usize| structural::zip_terminal_directory(&rows[i]);
    if members.iter().filter(|&&i| terminal(i).is_some()).take(2).count() < 2 {
        return None;
    }
    let mut identities = HashMap::new();
    let mut domains = Vec::<Vec<usize>>::new();
    let mut shared = Vec::new();
    for &i in members {
        let Some(dir) = terminal(i) else { shared.push(i); continue };
        let id = identities.entry(structural::zip_directory_key(&rows[i], *dir)).or_insert_with(|| {
            domains.push(Vec::new());
            domains.len() - 1
        });
        domains[*id].push(i);
    }
    if domains.len() < 2 { return None; }
    // An EOCD whose complete ZIP fits in the terminal slice cannot close a
    // byte-sliced archive with a nonempty prefix on earlier disks.
    domains.retain(|tails| {
        let a = rows[tails[0]].anchor.as_ref().unwrap();
        let dir = a.zip_directory.as_ref().unwrap();
        dir.disk != 0 || dir.cd_disk != 0 || attempts::zip_total(a).is_none_or(|n| n > a.payload_size())
    });
    if domains.is_empty() { return None; }
    let distinguish = domains.len() > 1;
    // Prefix variants share their local record. Read each logical address
    // once across all competing directories, independently of disk choices.
    let mut locals_cache = structural::ZipLocalKeys::new();
    let split_heads: HashSet<_> = shared.iter().filter_map(|&i| {
        let a = rows[i].anchor.as_ref().filter(|a| a.has_any(ZIP_SPLIT_START))?;
        Some((&rows[i].path_key, a.structure_offset))
    }).collect();
    for &i in &shared {
        let Some(a) = rows[i].anchor.as_ref().filter(|a| a.format == "zip") else { continue };
        let offset = a.structure_offset.unwrap_or(0);
        let local = a.has_any(ZIP_LOCAL_HEADER).then_some(offset);
        let split = offset.checked_add(4).filter(|_| split_heads.contains(&(&rows[i].path_key, a.structure_offset)));
        for at in local.into_iter().chain(split) {
            if let std::collections::hash_map::Entry::Vacant(entry) =
                locals_cache.entry((a.path.as_str(), a.view.as_deref(), at))
            {
                if let Ok(key) = structural::zip_local_key(a, at, None) {
                    entry.insert(key.map(std::borrow::Cow::into_owned));
                }
            }
        }
    }
    let mut output = Vec::<ProposalValidation>::new();
    let mut heads = HashMap::new();
    let mut alternatives = HashMap::<usize, Vec<attempts::VolumeAttempts>>::new();
    for tails in domains {
        let terminal = rows[tails[0]].anchor.as_ref()?;
        let raw = terminal.zip_directory.as_ref()?.disk == 0;
        let directory_id = std::cell::OnceCell::<Option<Arc<str>>>::new();
        // A byte-sliced ZIP has a single-disk EOCD. A positive PKZIP disk
        // marker in another view or file does not turn it into a native set.
        let compatible = |&&i: &&usize| !raw || !rows[i].anchor.as_ref().is_some_and(|a|
            a.has_any(ZIP_SPLIT_START | ZIP_SPLIT_END | ZIP_DIRECTORY_MEMBER));
        let mut scoped: Vec<_> = shared.iter().filter(compatible).chain(&tails)
            .map(|&i| rows[i].clone()).collect();
        let indexes = (0..scoped.len()).collect::<Vec<_>>();
        let mut interiors = HashMap::<_, Vec<_>>::new();
        structural::refine_zip_members(&mut scoped, &indexes, Some(&locals_cache), |a, base| {
            interiors.entry((path_key(&a.path), base)).or_default().push(a.clone());
        });
        let index = BucketIndex { rows_by_stem: HashMap::from([(stem.to_owned(), indexes)]) };
        for mut validation in resolve_buckets_inner(&scoped, &index, cached, Some(&locals_cache)) {
            if validation.attempts.is_some() {
                let path = path_key(validation.proposal.entry_path());
                let head = validation.anchor(&path).unwrap();
                let (offset, view) = (head.structure_offset, head.view.clone());
                let plan = validation.attempts.as_mut().unwrap();
                if let Some(local) = interiors.get(&(path.clone(), offset.unwrap_or(0))) {
                    let mut excluded = std::mem::take(&mut plan.excluded_heads).into_vec();
                    excluded.extend(local.iter().cloned());
                    plan.excluded_heads = excluded.into_boxed_slice();
                }
                // Hash a directory only if it has an admitted layout.
                // When it spans disks, keep the full identity of its local view.
                let id = directory_id.get_or_init(|| {
                    distinguish.then(|| {
                        directory_identity(terminal).unwrap_or_else(|| {
                            let path = &rows[tails[0]].path_key;
                            let end = terminal.zip_eocd_offset.unwrap_or(terminal.size);
                            match &terminal.view {
                                None => format!("{path}|0|{end}"),
                                Some(view) => format!("{path}|{}:{}|{end}", view.method, view.depth),
                            }
                        }).into()
                    })
                });
                plan.directory_id.clone_from(id);
                let key = (path, offset, view, validation.proposal.style, id.clone());
                let index = *heads.entry(key).or_insert(output.len());
                if index < output.len() {
                    alternatives.entry(index).or_insert_with(|| vec![output[index].attempts.take().unwrap()])
                        .push(validation.attempts.take().unwrap());
                    continue;
                }
            }
            output.push(validation);
        }
    }
    for (index, plans) in alternatives {
        output[index].attempts = Some(attempts::VolumeAttempts::join_zip_directories(plans));
    }
    Some(output)
}

pub(super) fn resolve_buckets(
    rows: &[RelationInput], index: &BucketIndex, cached: Option<&RelationCache>,
) -> Vec<ProposalValidation> {
    resolve_buckets_inner(rows, index, cached, None)
}

fn resolve_buckets_inner(
    rows: &[RelationInput],
    index: &BucketIndex,
    cached: Option<&RelationCache>,
    locals_cache: Option<&structural::ZipLocalKeys<'_>>,
) -> Vec<ProposalValidation> {
    const FORMATS: [&str; 3] = ["rar", "zip", "7z"];
    let mut output = Vec::new();
    for (stem, bucket) in &index.rows_by_stem {
        let mut present = [false; FORMATS.len()];
        let mut view_bucket = false;
        for anchor in bucket
            .iter()
            .filter_map(|i| rows[*i].anchor.as_ref())
            .filter(|a| !a.standalone)
        {
            view_bucket |= anchor.view.is_some();
            if let Some(index) = FORMATS.iter().position(|&format| format == anchor.format) {
                present[index] = true;
            }
        }
        let mut features = HashMap::new();
        for (format, found) in FORMATS.into_iter().zip(present) {
            if !found {
                continue;
            }
            let mut members = Vec::new();
            let mut companions = Vec::new();
            let mut facts = HashMap::new();
            let mut zip_terminal_kinds = (false, false);
            for &i in bucket {
                let row = &rows[i];
                if !row.relation_member_eligible {
                    continue;
                }
                if row.anchor.as_ref().is_some_and(|a| a.probe_failed()) {
                    continue;
                }
                let f = StructuralFacts::from_row(row, format);
                if f.sfx_role == SfxRole::LauncherCompanion {
                    companions.push(i);
                    continue;
                }
                if row.anchor.as_ref().is_some_and(|a| {
                    a.standalone
                        || (!a.format.is_empty() && a.format != format)
                        || (a.sfx
                            && f.sfx_role != SfxRole::ArchiveBearingFirst
                            && !a.needs_password)
                }) {
                    continue;
                }
                // An opaque slice can serve any compatible head. Only structural
                // facts above exclude a format; suffixes rank choices in the plan.
                if format == "zip" && !view_bucket {
                    if let Some(directory) = structural::zip_terminal_directory(row) {
                        if directory.disk == 0 { zip_terminal_kinds.0 = true; }
                        else { zip_terminal_kinds.1 = true; }
                    }
                }
                members.push(i);
                facts.insert(i, f);
            }
            // Keep the same candidate partition before and after decryption.
            // RAR volumes carry their own headers; different encryption salts
            // must not compete for the same numbered slots after password retry.
            let mut partitions = HashMap::new();
            if format == "rar" && members.iter().any(|i|
                rows[*i].anchor.as_ref().is_some_and(|a| a.rar5_encryption.is_some()))
            {
                for i in std::mem::take(&mut members) {
                    let identity = rows[i].anchor.as_ref().and_then(|a| a.rar5_encryption.as_deref());
                    partitions.entry(identity).or_insert_with(Vec::new).push(i);
                }
            }
            for mut members in (!members.is_empty()).then_some(members).into_iter().chain(partitions.into_values()) {
                if members.len() > 1 && members.iter().all(|i| rows[*i].anchor.as_ref()
                    .is_some_and(|a| a.needs_password && !a.multivolume && a.rar5_encryption.is_some()))
                {
                    let mut paths = HashSet::new();
                    if members.iter().all(|i| paths.insert(rows[*i].path_key.as_str())) {
                        // A representative is not a proven first volume. Keep
                        // every role unknown and block execution until retry.
                        members.sort_unstable_by(|a, b| rows[*a].path_key.cmp(&rows[*b].path_key));
                        let view = BucketView::new(rows, &members, &facts, &features, format, false);
                        output.push(ProposalValidation {
                            status: ProposalStatus::NeedsPassword,
                            proposal: RelationProposal {
                                format, logical_name: stem.clone(), style: "rar_part",
                                width: 3, volumes: members.iter().map(|i| (rows[*i].path.clone(), 0)).collect(),
                                companions: Vec::new(),
                            },
                            facts: proposal_facts(&view, &[]),
                            head_override: None,
                            reason: Some(RelationFailureReason::NeedsPassword),
                            unresolved: Vec::new(), attempts: None,
                        });
                        continue;
                    }
                }
                // Encryption hides the Main Header. A lone encrypted file has no
                // split identity until the password reveals volume structure.
                if members.len() == 1
                    && rows[members[0]].anchor.as_ref().is_some_and(|a| {
                        a.needs_password
                            && !a.multivolume
                            && !a.continuation_from_previous
                            && !a.continuation_to_next
                    })
                {
                    continue;
                }
                if format == "zip" {
                    if (view_bucket || zip_terminal_kinds == (true, true)) && locals_cache.is_none() {
                        if let Some(validations) = competing_zip_directories(rows, &members, stem, cached) {
                            output.extend(validations);
                            continue;
                        }
                    }
                    let no_features = HashMap::new();
                    let view = BucketView::new(rows, &members, &facts, &no_features, format, false);
                    if let Some(validations) = raw_embedded_zip(&view, cached, &mut features, locals_cache) {
                        output.extend(validations);
                        continue;
                    }
                }
                // A raw ZIP first chunk is proven only by an independent terminal
                // single-disk EOCD in this view, not by a local header alone.
                if format == "zip"
                    && members.iter().any(|i| {
                        rows[*i].anchor.as_ref().is_some_and(|a| {
                            a.has_any(ZIP_TAIL_WITHOUT_HEAD)
                        })
                    })
                {
                    let mut heads = members
                        .iter()
                        .copied()
                        .filter(|i| {
                            rows[*i]
                                .anchor
                                .as_ref()
                                .is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER))
                        });
                    if let (Some(head), None) = (heads.next(), heads.next()) {
                        facts.get_mut(&head).unwrap().exact_slot = Some(1);
                    }
                }
                // A spanned directory can omit every first-disk record from
                // its terminal fragment. Admit the surviving local head when
                // the other matched records already have later disk numbers.
                if format == "zip" && view_bucket && !members.iter().any(|i| facts[i].exact_slot == Some(1))
                    && members.iter().any(|&i| rows[i].anchor.as_ref().and_then(|a| a.zip_directory.as_ref())
                        .is_some_and(|d| d.cd_disk < d.disk))
                {
                    let locals: Vec<_> = members.iter().copied().filter(|i| facts[i].exact_slot.is_none()
                        && rows[*i].anchor.as_ref().is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER))).collect();
                    if locals.first().is_some_and(|&i| locals.iter().all(|&j| rows[i].path_key == rows[j].path_key)) {
                        for i in &locals { facts.get_mut(i).unwrap().exact_slot = Some(1); }
                    }
                }
                let is_head = |&i: &usize| {
                    let slot = facts[&i].exact_slot;
                    slot == Some(1)
                        || (format == "zip" && slot.is_none()
                            && rows[i].anchor.as_ref().is_some_and(|a| a.has_any(ZIP_LOCAL_HEADER)))
                };
                // RAR volumes have their own headers. Opaque unrelated files are
                // not required to complete an otherwise exact RAR assignment.
                if format == "rar"
                    && members
                        .iter()
                        .filter(|i| facts[i].owned)
                        .all(|i| facts[i].exact_slot.is_some())
                {
                    members.retain(|i| facts[i].owned);
                }
                // Several analyzed slices can occupy one physical carrier. The
                // unique-file assignment solver intentionally cannot express that;
                // feed the same full structural facts to the existing slot-domain
                // builder instead, before filename families can collapse a slice.
                let variants = locals_cache.is_some() || {
                    let mut physical = HashSet::new();
                    members.iter().any(|i| !physical.insert(rows[*i].path_key.as_str()))
                };
                if variants {
                    load_names(rows, &members, cached, &mut features);
                    let view = BucketView::new(rows, &members, &facts, &features, format, true);
                    let candidates = attempts::build(&view, None, None, locals_cache);
                    if !candidates.is_empty() {
                        output.extend(candidates);
                        continue;
                    }
                }
                let multiple_heads = members.iter().filter(|i| is_head(i)).nth(1).is_some();
                let mut initial_fixed = (!multiple_heads)
                    .then(|| BucketView::new(rows, &members, &facts, &features, format, false).fixed());
                let need_names = variants || !matches!(&initial_fixed, Some(Ok(a)) if a.unresolved.is_empty());
                if need_names && !variants {
                    load_names(rows, &members, cached, &mut features);
                }
                // A name partition must cover the entire bucket. Otherwise
                // retain opaque alternatives in the per-head planner.
                let mut competing_families = false;
                let mut families = None;
                if multiple_heads {
                    let mut head_rows = members.iter().filter(|i| is_head(i));
                    let mut grouped = HashMap::<String, Vec<usize>>::new();
                    competing_families = !head_rows.all(|i| {
                        features.get(i).and_then(|f| f.family(format))
                            .is_some_and(|family| grouped.insert(family, Vec::new()).is_none())
                    });
                    if !competing_families && !grouped.is_empty() {
                        let mut unmatched = false;
                        for &i in &members {
                            if let Some(group) = features
                                .get(&i)
                                .and_then(|f| f.family(format))
                                .and_then(|family| grouped.get_mut(&family))
                            {
                                group.push(i);
                            } else {
                                unmatched = true;
                            }
                        }
                        if unmatched {
                            competing_families = true;
                        } else {
                            families = Some(grouped.into_iter().collect());
                        }
                    }
                }
                // A RAR header proves a slot, not which archive owns it. Without
                // filename evidence a locally complete set may contain a swapped
                // disk. Let the local-first planner keep the other choices.
                let mut local_assignments = HashMap::new();
                if competing_families && (format != "rar" || members.iter().all(|i|
                    features[i].canonical.iter().any(|name| name.family == format))) {
                    let mut local: HashMap<String, Vec<usize>> = HashMap::new();
                    for &i in &members {
                        let parent = Path::new(&rows[i].path).parent().unwrap_or(Path::new(""));
                        local
                            .entry(path_key(&parent.to_string_lossy()))
                            .or_default()
                            .push(i);
                    }
                    if local.len() > 1 {
                        let mut complete = HashSet::new();
                        let mut local_families = Vec::new();
                        for indexes in local.into_values() {
                            let view = BucketView::new(rows, &indexes, &facts, &features, format, true);
                            let (assignment, reason) = view.solve(view.fixed());
                            if reason.is_none() && view.complete(&assignment) {
                                complete.extend(indexes.iter().copied());
                                local_assignments.insert(indexes[0], assignment);
                                local_families.push((stem.clone(), indexes));
                            }
                        }
                        if !complete.is_empty() {
                            let remaining: Vec<_> = members
                                .iter()
                                .copied()
                                .filter(|i| !complete.contains(i))
                                .collect();
                            competing_families = remaining.iter().filter(|i| is_head(i)).nth(1).is_some();
                            if !remaining.is_empty() {
                                local_families.push((stem.clone(), remaining));
                            }
                            families = Some(local_families);
                        }
                    }
                }
                let local_sets = !local_assignments.is_empty();
                let mut launchers: HashMap<String, Vec<usize>> = HashMap::new();
                for &i in &companions {
                    let a = rows[i].anchor.as_ref().unwrap();
                    let profile_matches = match format {
                        "7z" => a.has_any(SEVEN_ZIP_STUB),
                        "zip" => {
                            a.has_any(SEVEN_ZIP_STUB)
                                || a.has_any(WINRAR_STUB)
                        }
                        _ => false,
                    };
                    if profile_matches {
                        launchers
                            .entry(case_key(&get_logical_name(rows[i].name(), false)))
                            .or_default()
                            .push(i);
                    }
                }
                for (family, indexes) in families.unwrap_or_else(|| vec![(stem.clone(), members)]) {
                    // The display name may use canonical spelling even when every
                    // slot was structural. This never participates in assignment.
                    if !need_names {
                        if let Some(i) = indexes.iter().find(|i| facts[i].exact_slot == Some(1)) {
                            load_names(rows, std::slice::from_ref(i), cached, &mut features);
                        }
                    }
                    if indexes.is_empty() {
                        continue;
                    }
                    let loose_numeric_allowed = !competing_families
                        && indexes.iter().filter(|i| is_head(i)).take(2).count() == 1;
                    let view = BucketView::new(rows, &indexes, &facts, &features, format, loose_numeric_allowed);
                    let (mut assignment, reason) =
                        if let Some(assignment) = local_assignments.remove(&view.indexes[0]) {
                            (assignment, None)
                        } else if competing_families {
                            (
                                VolumeAssignment {
                                    unresolved: view.indexes.to_vec(),
                                    ..Default::default()
                                },
                                Some(RelationFailureReason::AmbiguousVolumeMapping),
                            )
                        } else {
                            // A one-head view retains the original membership.
                            // Its fixed slots were already checked before names.
                            view.solve(initial_fixed.take().unwrap_or_else(|| view.fixed()))
                        };
                    let logical = if family == *stem {
                        assignment
                            .slots
                            .get(&1)
                            .and_then(|i| {
                                features
                                    .get(i)
                                    .map(|f| filename::logical_name(rows[*i].name(), f, format))
                            })
                            .unwrap_or_else(|| family.clone())
                    } else {
                        family.clone()
                    };
                    // A launcher belongs to the physical head, regardless of
                    // whether the continuation order needs further validation.
                    let launcher = if reason.is_none() && !launchers.is_empty() {
                        launchers.get(&case_key(&logical)).and_then(|matching| {
                            let mut local = matching.iter().copied().filter(|i| !local_sets
                                || Path::new(&rows[*i].path).parent()
                                    == Path::new(&rows[view.indexes[0]].path).parent());
                            let first = local.next()?;
                            local.next().is_none().then_some(first)
                        })
                    } else { None };
                    if reason.is_some() || view.needs_attempts(&assignment) {
                        let raw_minimum = (format == "zip" && !view.spanned()).then(|| {
                            indexes.iter().filter_map(|i| rows[*i].anchor.as_deref()
                                .filter(|a| a.has_any(ZIP_TAIL_WITHOUT_HEAD))
                                .and_then(attempts::zip_total)).min()
                        }).flatten();
                        let mut candidates = attempts::build(&view, Some(&logical), raw_minimum, locals_cache);
                        if let (Some(i), [candidate]) = (launcher, candidates.as_mut_slice()) {
                            candidate.proposal.companions.push(rows[i].path.clone());
                        }
                        if !candidates.is_empty() {
                            output.extend(candidates);
                            continue;
                        }
                    }
                    assignment.companions.extend(launcher);
                    output.extend(materialize(&view, assignment, &logical, reason, None));
                }
            }
        }
    }
    output.sort_by(|a, b| {
        a.proposal
            .logical_name
            .cmp(&b.proposal.logical_name)
            .then(a.proposal.format.cmp(&b.proposal.format))
            .then(a.proposal.entry_path().cmp(b.proposal.entry_path()))
    });
    output
}

pub(super) fn materialize(
    view: &BucketView<'_>,
    assignment: VolumeAssignment,
    logical: &str,
    reason: Option<RelationFailureReason>,
    shared_facts: Option<&Arc<RelationCache>>,
) -> Option<ProposalValidation> {
    let rows = view.rows;
    if !assignment.slots.values().any(|i| {
        rows[*i].anchor.as_deref().is_some_and(VolumeAnchor::is_volume_entry)
    }) {
        return None;
    }
    let spanned = view.spanned();
    let sfx = view.format == "rar"
        && assignment
            .slots
            .get(&1)
            .is_some_and(|i| view.facts[i].sfx_role == SfxRole::ArchiveBearingFirst);
    let old_rar = view.format == "rar"
        && view
            .indexes
            .iter()
            .any(|i| view.facts[i].numbering_style == Some(NumberingStyle::RarOldStyle));
    let style = if spanned {
        "zip_spanned"
    } else if sfx {
        "rar_sfx_part"
    } else if old_rar {
        "rar_oldstyle"
    } else if view.format == "rar" {
        "rar_part"
    } else {
        "numeric_suffix"
    };
    // Sibling names requested by the worker derive their padding from the
    // canonical head; physical filename widths need not agree.
    let family_width = if spanned || old_rar {
        2
    } else {
        assignment
            .slots
            .get(&1)
            .and_then(|i| view.features.get(i))
            .and_then(|f| f.numbers.iter().find(|n| n.value == 1))
            .map_or(3, |n| n.width)
    };
    let volumes: Vec<_> = assignment
        .slots
        .iter()
        .map(|(&n, &i)| (rows[i].path.clone(), n))
        .collect();
    let unresolved: Vec<_> = assignment
        .unresolved
        .iter()
        .filter(|i| view.facts[i].owned)
        .map(|i| rows[*i].path.clone())
        .collect();
    let mut facts = match shared_facts {
        Some(facts) => Arc::clone(facts),
        None => proposal_facts(view, &assignment.companions),
    };
    let mut head_override = None;
    for (&number, &index) in &assignment.slots {
        let row = &rows[index];
        if let Some(anchor) = row.anchor.as_ref().filter(|anchor|
            !facts.anchors.get(&row.path_key).is_some_and(|saved| Arc::ptr_eq(saved, anchor)))
        {
            if shared_facts.is_some() {
                debug_assert_eq!(number, 1);
                head_override = Some((row.path_key.clone(), anchor.clone()));
            } else {
                Arc::make_mut(&mut facts).anchors.insert(row.path_key.clone(), anchor.clone());
            }
        }
    }
    Some(ProposalValidation {
        attempts: None,
        status: ProposalStatus::Inconclusive,
        proposal: RelationProposal {
            format: view.format,
            logical_name: logical.into(),
            style,
            width: family_width,
            volumes,
            companions: assignment
                .companions
                .iter()
                .map(|i| rows[*i].path.clone())
                .collect(),
        },
        facts,
        head_override,
        reason,
        unresolved,
    })
}

pub(super) fn proposal_facts(view: &BucketView<'_>, companions: &[usize]) -> Arc<RelationCache> {
    let rows = view.rows;
    let mut cache = RelationCache::default();
    // The cache is keyed by physical path. Pick the last available fact
    // from contiguous slices before cloning the key, independently per field.
    for group in view.indexes.chunk_by(|&a, &b| rows[a].path_key == rows[b].path_key) {
        let key = &rows[group[0]].path_key;
        if let Some(anchor) = group.iter().rev().find_map(|&i| rows[i].anchor.as_ref()) {
            cache.anchors.insert(key.clone(), Arc::clone(anchor));
        }
        if let Some(name) = group.iter().rev().find_map(|i| view.features.get(i)) {
            cache.names.insert(key.clone(), name.clone());
        }
    }
    for &i in companions {
        if let Some(anchor) = &rows[i].anchor {
            cache.anchors.insert(rows[i].path_key.clone(), Arc::clone(anchor));
        }
    }
    Arc::new(cache)
}

#[cfg(test)]
#[path = "../../tests/unit/relations/assignment/tests.rs"]
mod tests;
