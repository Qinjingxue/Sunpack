use crate::analysis_native::volume_anchor::{
    probe_volume_anchor_reader_at_offset, CheapAnchor, CheapAnchorCell, VolumeAnchor, BOUNDED_SOURCE, EMBEDDED_VOLUME, FIRST,
    MEMBER, RAR_END_CHECKED, RAR_OLD_NUMBERING, RAR_PART_NUMBERING, RAR_PASSWORD_MATCHED_INCOMPLETE,
    SEVEN_ZIP_STUB, SFX_CHECKED, TERMINAL, UNRESOLVED_VOLUME, WINRAR_STUB, ZIP_CARRIER_CHECKED,
    ZIP_DIRECTORY_MEMBER, ZIP_EOCD_HEAD, ZIP_LOCAL_HEADER, ZIP_SINGLE_DISK, ZIP_SPLIT_END,
    ZIP_AWAITING_TAIL, ZIP_SPLIT_START, ZIP_TAIL_CHECKED, ZIP_TAIL_WITHOUT_HEAD,
};
use crate::io::archive_state::{
    AnalysisOrigin, ArchiveInput, InputExtent, InputPart, InputRole, OpenMode, VolumeCompleteness,
};
use crate::path_keys::{case_key, component_root, path_components, path_key};
use crate::scan::directory::NativeDirectorySnapshot;
use crate::scan::executable_carrier::executable_sfx_stub_profile;
use crate::scan::pe_overlay::{inspect_pe_image_reader, inspect_pe_overlay_reader, PeState};
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock, RwLock};

mod assignment;
mod attempts;
mod bucket;
mod filename;
mod numeric;
mod scope;
mod structural;
mod validate;
use assignment::RelationFailureReason;
use bucket::BucketIndex;
use scope::{related_rows, CaseKey, RelationSource};

#[derive(Debug, Clone)]
pub(crate) struct RelationInput {
    path: String,
    pub(crate) path_key: String,
    size: Option<u64>,
    relation_member_eligible: bool,
    // Refine only the facts changed by this relation scope.
    anchor: Option<Arc<VolumeAnchor>>,
    anchor_cell: Option<CheapAnchorCell>,
}

impl RelationInput {
    fn name(&self) -> &str {
        physical_filename(&self.path)
    }

    fn into_continuation(mut self, format: &'static str) -> Self {
        if self.anchor.as_ref().is_some_and(|a| a.probe_failed()) { return self; }
        let (view, flags) = self.anchor.as_ref()
            .map(|a| (a.view.clone(), a.flags & BOUNDED_SOURCE)).unwrap_or_default();
        self.anchor = Some(Arc::new(VolumeAnchor {
            path: self.path.clone(), view, size: self.size.unwrap_or(0), format, flags,
            continuation_from_previous: true, ..Default::default()
        }));
        self.anchor_cell = None;
        self
    }

    fn anchor_mut(&mut self) -> Option<&mut VolumeAnchor> {
        self.anchor.as_mut().map(Arc::make_mut)
    }
}

fn physical_filename(path: &str) -> &str {
    Path::new(path).file_name().and_then(|name| name.to_str()).unwrap_or_default()
}

#[derive(Debug)]
struct RelationProposal {
    format: &'static str,
    logical_name: String,
    style: &'static str,
    width: usize,
    // Positive slots are in ascending order. A password-blocked proposal
    // whose physical roles are still hidden has only zero slots.
    volumes: Vec<(String, u32)>,
    companions: Vec<String>,
}

impl RelationProposal {
    fn entry_path(&self) -> &str {
        &self.volumes[0].0
    }

    fn head_path(&self) -> Option<&str> {
        (self.volumes[0].1 == 1).then(|| self.entry_path())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProposalStatus {
    Valid,
    NeedsPassword,
    Reject,
    Unsupported,
    Inconclusive,
}

#[derive(Debug)]
pub(crate) struct ProposalValidation {
    status: ProposalStatus,
    proposal: RelationProposal,
    facts: Arc<RelationCache>,
    // Several plans can share a bucket while choosing different slices of
    // the same path as their first disk.
    head_override: Option<(String, Arc<VolumeAnchor>)>,
    reason: Option<RelationFailureReason>,
    unresolved: Vec<String>,
    attempts: Option<attempts::VolumeAttempts>,
}

impl ProposalValidation {
    fn anchor(&self, key: &str) -> Option<&VolumeAnchor> {
        self.head_override.as_ref().filter(|(path, _)| path == key).map(|(_, a)| a)
            .or_else(|| self.facts.anchors.get(key)).map(Arc::as_ref)
    }

    fn rar_head(&self) -> Option<&VolumeAnchor> {
        self.proposal.head_path().filter(|_| self.proposal.format == "rar")
            .and_then(|path| self.anchor(&path_key(path)))
    }

    fn anchors(&self) -> impl Iterator<Item = &VolumeAnchor> {
        let head = self.head_override.as_ref();
        head.map(|(_, anchor)| anchor.as_ref()).into_iter().chain(
            self.facts.anchors.iter().filter_map(move |(key, anchor)| {
                (!head.is_some_and(|(path, _)| path == key)).then_some(anchor.as_ref())
            }),
        )
    }

    fn part_paths(&self) -> impl Iterator<Item = &str> {
        let (volumes, sources) = match &self.attempts {
            Some(plan) => (&[][..], plan.base_sources()),
            None => (self.proposal.volumes.as_slice(), &[][..]),
        };
        volumes
            .iter()
            .map(|part| part.0.as_str())
            .chain(sources.iter().map(|source| source.path.as_str()))
            .chain(self.unresolved.iter().map(String::as_str))
    }

    fn parts_len(&self) -> usize {
        self.attempts
            .as_ref()
            .map_or(self.proposal.volumes.len(), |plan| {
                plan.base_sources().len()
            })
            + self.unresolved.len()
    }
}

/// Structural facts shared by proposals and reused during the same scan.
#[derive(Clone, Debug, Default)]
pub(crate) struct RelationCache {
    pub(crate) anchors: HashMap<String, Arc<VolumeAnchor>>,
    names: HashMap<String, filename::NameFeatures>,
}

#[derive(Debug)]
pub(crate) enum NativeRelationGroup {
    // The discovery table can store either group beside a file row.
    Ordinary(Box<RelationInput>, bool),
    Proposal(Box<ProposalValidation>),
}

pub(crate) struct RelationCandidateData<'a> {
    group: &'a NativeRelationGroup,
    parsed: Option<ParsedVolume>,
    pub(crate) entry_path: &'a str,
    pub(crate) format_hint: &'a str,
    pub(crate) is_split: bool,
    pub(crate) needs_password: bool,
    pub(crate) multivolume: bool,
    pub(crate) relation_confirmed: bool,
    pub(crate) structural_non_head: bool,
}

impl<'a> RelationCandidateData<'a> {
    pub(crate) fn parts_len(&self) -> usize {
        match self.group {
            NativeRelationGroup::Ordinary(..) => 1,
            NativeRelationGroup::Proposal(validation) => validation.parts_len(),
        }
    }

    pub(crate) fn logical_name(&self) -> Cow<'a, str> {
        match self.group {
            NativeRelationGroup::Ordinary(row, _) => Cow::Owned(
                self.parsed
                    .as_ref()
                    .map(logical_name_from_parsed)
                    .unwrap_or_else(|| get_logical_name(row.name(), true)),
            ),
            NativeRelationGroup::Proposal(validation) => {
                Cow::Borrowed(&validation.proposal.logical_name)
            }
        }
    }
}

impl NativeRelationGroup {
    pub(crate) fn proven_zip_tails(&self) -> impl Iterator<Item = &attempts::AttemptSource> {
        let plan = match self {
            Self::Proposal(v) if v.proposal.format == "zip" && v.status == ProposalStatus::Valid => v.attempts.as_ref(),
            _ => None,
        };
        plan.into_iter().flat_map(|p| p.sources.iter().filter(|s| s.terminal))
    }

    pub(crate) fn excluded_heads(&self) -> &[Arc<VolumeAnchor>] {
        match self {
            Self::Proposal(v) => v.attempts.as_ref().map_or(&[], |plan| &plan.excluded_heads),
            Self::Ordinary(..) => &[],
        }
    }

    pub(crate) fn unresolved_password_group(&self) -> bool {
        matches!(self, Self::Proposal(validation) if validation.status == ProposalStatus::NeedsPassword
            && validation.proposal.volumes.iter().all(|(_, number)| *number == 0))
    }

    pub(crate) fn is_incomplete(&self) -> bool {
        matches!(self, Self::Proposal(validation) if matches!(validation.status,
            ProposalStatus::Inconclusive | ProposalStatus::NeedsPassword))
    }

    pub(crate) fn entry_path(&self) -> &str {
        match self {
            Self::Ordinary(row, _) => &row.path,
            Self::Proposal(validation) => validation.proposal.entry_path(),
        }
    }

    pub(crate) fn part_paths(&self) -> impl Iterator<Item = &str> {
        let (ordinary, proposal) = match self {
            Self::Ordinary(row, _) => (Some(row.path.as_str()), None),
            Self::Proposal(validation) => (None, Some(validation.as_ref())),
        };
        ordinary.into_iter().chain(
            proposal.into_iter().flat_map(ProposalValidation::part_paths),
        )
    }

    pub(crate) fn owned_paths(&self) -> impl Iterator<Item = &str> {
        let companions = match self {
            Self::Ordinary(..) => &[][..],
            Self::Proposal(validation) => &validation.proposal.companions,
        };
        self.part_paths().chain(companions.iter().map(String::as_str))
    }

    pub(crate) fn related_paths(&self) -> impl Iterator<Item = &str> {
        // Fixed proposals include the entry among their volumes. An attempt
        // plan supplies the physical members through its base source list.
        let entry = match self {
            Self::Proposal(validation) if validation.attempts.is_some() => {
                Some(validation.proposal.entry_path())
            }
            _ => None,
        };
        self.owned_paths().chain(entry).filter(|path| !path.is_empty())
    }

    pub(crate) fn relation_confirmed(&self) -> bool {
        match self {
            Self::Ordinary(_, confirmed) => *confirmed,
            Self::Proposal(validation) => validation_relation_confirmed(validation),
        }
    }

    // Only the part required by every complete layout belongs to this entry.
    // Mutually exclusive choices for one disk contribute at most their maximum.
    pub(crate) fn required_prefix(&self) -> Option<(&VolumeAnchor, u64)> {
        let Self::Proposal(p) = self else { return None };
        if p.status != ProposalStatus::Valid { return None; }
        let head = self.entry_anchor()?;
        let total = head.declared_split_end()?;
        let end = if let Some(plan) = &p.attempts {
            let mut lengths = HashMap::new();
            let mut required = None;
            for layout in &plan.layouts {
                if layout.slots.last()?.0 as usize != layout.slots.len() { continue; }
                let mut cut = total;
                for (_, choices) in layout.slots.iter().skip(1) {
                    let max = lengths.entry(Arc::as_ptr(choices)).or_insert_with(||
                        choices.iter().map(|&i| {
                            let s = &plan.sources[i];
                            s.end.saturating_sub(s.start)
                        }).max().unwrap_or(0));
                    cut = cut.checked_sub(*max)?;
                }
                if cut <= head.extent_end() {
                    required = Some(cut.min(required.unwrap_or(cut)));
                }
            }
            required?
        } else {
            head.extent_end()
        };
        (end > head.structure_offset.unwrap_or(0)).then_some((head, end))
    }

    pub(crate) fn entry_anchor(&self) -> Option<&VolumeAnchor> {
        match self {
            Self::Ordinary(row, _) => row.anchor.as_deref(),
            Self::Proposal(validation) => validation.anchor(&path_key(validation.proposal.entry_path())),
        }
    }

    pub(crate) fn format_hint(&self) -> &'static str {
        match self {
            Self::Ordinary(row, _) => row.anchor.as_ref().map_or("", |anchor| anchor.format),
            Self::Proposal(validation) => validation.proposal.format,
        }
    }

    pub(crate) fn entry_size(&self) -> Option<u64> {
        match self {
            Self::Ordinary(row, _) => row.size,
            Self::Proposal(_) => self.entry_anchor().map(|a| a.size),
        }
    }

    pub(crate) fn project_standalone(anchor: Arc<VolumeAnchor>) -> RelationProjection {
        let row = RelationInput {
            path: anchor.path.clone(),
            path_key: path_key(&anchor.path),
            size: Some(anchor.size),
            relation_member_eligible: false,
            anchor: Some(anchor),
            anchor_cell: None,
        };
        Self::Ordinary(Box::new(row), true).project()
    }

    pub(crate) fn project(&self) -> RelationProjection {
        let data = self.candidate_data();
        let anchor = self.entry_anchor();
        let mut input = ArchiveInput::file(
            data.entry_path.to_owned(),
            data.format_hint.to_owned(),
            data.logical_name().into_owned(),
        );
        input.analysis.password_required = data.needs_password;
        input.analysis.origin = AnalysisOrigin::Relations;
        input.analysis.standalone_truncated = matches!(self, Self::Ordinary(..))
            && anchor.is_some_and(VolumeAnchor::standalone_truncated);
        let zip_awaits_tail = anchor.is_some_and(|a| a.has_any(ZIP_AWAITING_TAIL))
            && match self {
                Self::Ordinary(..) => true,
                Self::Proposal(validation) => validation.proposal.volumes.len() == 1,
            };
        let failure_reason = match self {
            Self::Proposal(validation) => project_proposal(validation, &mut input),
            Self::Ordinary(..) => {
                if !data.relation_confirmed { input.analysis.origin = AnalysisOrigin::RelationsFallback; }
                if let Some(anchor) = anchor {
                    let start = anchor.structure_offset.unwrap_or(0);
                    if anchor.view.is_some() || start > 0 && (anchor.sfx || data.needs_password || anchor.has_any(EMBEDDED_VOLUME)) {
                        input.mode = OpenMode::FileRange;
                        input.parts = Box::new([InputPart::range(InputExtent { unconfirmed_volume: false,
                            view: anchor.view.clone(),
                            path: data.entry_path.to_owned(),
                            start,
                            end: anchor.expected_logical_size.filter(|end| *end > start).map(|end| end.min(anchor.size)),
                        })]);
                    }
                    if data.format_hint == "zip" {
                        input.analysis.zip_eocd_offset = anchor
                            .zip_eocd_offset
                            .and_then(|end| end.checked_sub(start));
                    }
                }
                if data.needs_password {
                    Some(password_failure(anchor))
                } else if !data.relation_confirmed
                    && ((data.multivolume && (data.is_split || data.structural_non_head))
                        || anchor
                            .is_some_and(|a| a.has_any(EMBEDDED_VOLUME)))
                {
                    Some("missing_volume")
                } else {
                    None
                }
            }
        };
        RelationProjection {
            input,
            standalone: matches!(self, Self::Ordinary(..))
                && anchor.is_some_and(|anchor| anchor.standalone),
            owned_paths: self.owned_paths().map(str::to_owned).collect(),
            failure_reason: if zip_awaits_tail { Some("corrupt_archive") } else { failure_reason },
        }
    }

    pub(crate) fn speculative_paths(&self) -> impl Iterator<Item = &str> {
        let plan = match self {
            Self::Proposal(validation) => validation.attempts.as_ref(),
            _ => None,
        };
        plan.into_iter().flat_map(|plan| {
            plan.base_sources()
                .iter()
                .map(|source| source.path.as_str())
        })
    }

    pub(crate) fn collect_source_ranges(
        &self,
        paths: &HashSet<String>,
        ranges: &mut HashMap<String, Vec<(u64, u64)>>,
        seen_facts: &mut HashSet<*const RelationCache>,
    ) {
        let mut record = |key: &str, start: u64, end: Option<u64>| {
            if paths.contains(key) {
                // Even an unbounded chunk owns its already known anchor,
                // but cannot suppress a different anchor later in the file.
                let end = end.unwrap_or_else(|| start.saturating_add(1));
                if let Some(extents) = ranges.get_mut(key) {
                    extents.push((start, end));
                } else {
                    ranges.insert(key.to_owned(), vec![(start, end)]);
                }
            }
        };
        match self {
            Self::Proposal(validation) => {
                if let Some(plan) = &validation.attempts {
                    for source in &plan.sources {
                        record(&path_key(&source.path), source.start, source.proven_end);
                    }
                } else if seen_facts.insert(Arc::as_ptr(&validation.facts)) {
                    // Multiple proposals can borrow the same bucket of anchors.
                    // Only ordered attempts carry proposal-specific ranges.
                    for (path, a) in &validation.facts.anchors {
                        record(path, a.structure_offset.unwrap_or(0), a.proven_extent_end());
                    }
                }
            }
            Self::Ordinary(row, _) => {
                if let Some(a) = &row.anchor {
                    record(
                        &row.path_key,
                        a.structure_offset.unwrap_or(0),
                        a.proven_extent_end(),
                    );
                }
            }
        }
    }

    pub(crate) fn split_alias(&self) -> Option<String> {
        let data = self.candidate_data();
        if !data.is_split { return None; }
        Path::new(data.logical_name().as_ref()).file_name().map(|name| case_key(&name.to_string_lossy()))
    }

    pub(crate) fn candidate_data(&self) -> RelationCandidateData<'_> {
        match self {
            Self::Ordinary(row, confirmed) => {
                let anchor = row.anchor.as_deref();
                let parsed = (!confirmed && anchor.is_some_and(anchor_has_split_identity))
                    .then(|| parse_relation_numbered_volume(row.name()))
                    .flatten();
                RelationCandidateData {
                    group: self,
                    is_split: parsed.is_some(),
                    parsed,
                    entry_path: &row.path,
                    format_hint: self.format_hint(),
                    needs_password: anchor.is_some_and(|a| a.needs_password),
                    multivolume: anchor.is_some_and(|a| a.multivolume),
                    relation_confirmed: *confirmed,
                    structural_non_head: anchor.is_some_and(|a| {
                        a.continuation_from_previous
                            || a.internal_volume_number.is_some_and(|number| number > 1)
                            || a.has_any(MEMBER)
                    }),
                }
            }
            Self::Proposal(validation) => {
                let proposal = &validation.proposal;
                let entry_path = proposal.entry_path();
                RelationCandidateData {
                    group: self,
                    parsed: None,
                    entry_path,
                    format_hint: self.format_hint(),
                    is_split: true,
                    needs_password: validation.status == ProposalStatus::NeedsPassword,
                    multivolume: true,
                    relation_confirmed: validation_relation_confirmed(validation),
                    structural_non_head: false,
                }
            }
        }
    }
}

pub(crate) struct RelationProjection {
    pub input: ArchiveInput,
    pub standalone: bool,
    pub owned_paths: Vec<String>,
    pub failure_reason: Option<&'static str>,
}

#[derive(Debug)]
struct ParsedVolume {
    prefix: String,
    number: u32,
    style: &'static str,
    family: &'static str,
    decorated: bool,
}

pub(crate) fn build_native_candidate_groups_from_snapshot(
    raw_snapshot: &NativeDirectorySnapshot,
    filtered_snapshot: &NativeDirectorySnapshot,
    cached: Option<&RelationCache>,
    prepared_zip_scans: Option<&mut crate::scan::embedded::PreparedZipScans>,
) -> Vec<NativeRelationGroup> {
    let filtered_keys: HashSet<String> = filtered_snapshot
        .rows()
        .filter(|&row| !filtered_snapshot.table.is_dir(row))
        .map(|row| path_key(&filtered_snapshot.table.paths[row]))
        .collect();
    if filtered_keys.is_empty() {
        return Vec::new();
    }
    build_candidate_groups(raw_snapshot, &filtered_keys, cached, None, prepared_zip_scans)
}

pub(crate) fn collect_relation_cache<'a>(
    groups: impl DoubleEndedIterator<Item = &'a NativeRelationGroup>,
    include_names: bool,
) -> RelationCache {
    let mut cache = RelationCache::default();
    let mut seen = HashSet::new();
    // Visit the last writer first. Several hypotheses can share an entire
    // bucket; copying it again cannot change the winners for any path.
    for group in groups.rev() {
        match group {
            NativeRelationGroup::Ordinary(row, _) => {
                if let Some(anchor) = &row.anchor {
                    cache
                        .anchors
                        .entry(row.path_key.clone())
                        .or_insert_with(|| anchor.clone());
                }
            }
            NativeRelationGroup::Proposal(validation) => {
                if let Some((path, anchor)) = &validation.head_override {
                    cache.anchors.entry(path.clone()).or_insert_with(|| anchor.clone());
                }
                if !seen.insert(Arc::as_ptr(&validation.facts)) {
                    continue;
                }
                for (path, anchor) in &validation.facts.anchors {
                    cache
                        .anchors
                        .entry(path.clone())
                        .or_insert_with(|| anchor.clone());
                }
                if include_names {
                    for (path, features) in &validation.facts.names {
                        cache
                            .names
                            .entry(path.clone())
                            .or_insert_with(|| features.clone());
                    }
                }
            }
        }
    }
    cache
}

// Compare the complete fixed header, including the order of its physical bytes.
fn zip_local_matcher(local: &VolumeAnchor) -> Option<impl Fn(Option<&crate::io::view::ReadView>, u64, u64) -> bool> {
    use crate::io::archive_state::PhysicalRanges;
    let at = local.structure_offset?;
    let end = at.checked_add(crate::formats::zip::LOCAL_HEADER_LEN as u64)?;
    if end > local.extent_end() { return None; }
    let header = PhysicalRanges::new(local.view.as_deref(), at, Some(end));
    Some(move |view: Option<&crate::io::view::ReadView>, lo, hi| {
        lo <= at && end <= hi && PhysicalRanges::new(view, at, Some(end)) == header
    })
}

/// Re-enter only the original same-stem buckets, borrowing this scan's raw
/// scope and verified anchors. No directory enumeration or Embedded scan.
pub(crate) fn resolve_embedded_volumes(
    snapshots: &[NativeDirectorySnapshot],
    anchors: Vec<Arc<VolumeAnchor>>,
    excluded: &HashSet<String>,
    cache: RelationCache,
) -> Vec<NativeRelationGroup> {
    // A mapped range needs its exact view identity even with just one source per file.
    // Ordinary directories can reuse their one-anchor-per-file cache.
    let mut remaining = HashSet::new();
    let shared = anchors.iter().any(|a| a.view.is_some()
        || a.has_any(crate::analysis_native::volume_anchor::BOUNDED_SOURCE)
        || !remaining.insert(CaseKey::new(&a.path)));
    let mut groups = if shared {
        drop(remaining);
        resolve_shared_carrier_volumes(snapshots, anchors, excluded, cache)
    } else {
        resolve_single_anchor_volumes(snapshots, &anchors, excluded, cache, remaining)
    };
    // A lone encrypted file keeps its existing embedded boundary result.
    // Only a real candidate proposal replaces those individual failures.
    groups.retain(|group| {
        let Some(head) = group.entry_anchor() else { return true };
        // A numbered fragment of the signature is only a search hint.
        // Ordinary short text such as "7" must never become an archive.
        if head.format == "7z" && !head.strong && head.size < crate::formats::seven_zip::SEVEN_Z_MAGIC.len() as u64 {
            return false;
        }
        if head.needs_password && !head.multivolume && head.rar5_encryption.is_some() {
            return group.unresolved_password_group();
        }
        // With no intervening archive, require a verified mapping (including
        // cross-disk headers) or a terminal from the shared suffix probe.
        if !head.has_any(crate::analysis_native::volume_anchor::SEVEN_ZIP_CARRIER_INTERRUPTED)
            || head.expected_logical_size.is_none_or(|end| end > head.carrier_limit.unwrap_or(head.size).min(head.size))
        {
            return true;
        }
        matches!(group, NativeRelationGroup::Proposal(v) if v.status == ProposalStatus::Valid
            && v.attempts.as_ref().map_or_else(
                || v.proposal.volumes.len() > 1 && head.payload_end.is_some(),
                |plan| plan.sources.iter().any(|s| s.terminal)))
    });
    // A failed NextHeader inside a carrier can also be damaged standalone
    // data. Require actual peers for this speculative split identity.
    // Index only nominated stems once, rather than rescan scopes per head.
    let speculative = |group: &NativeRelationGroup| {
        (group.is_incomplete() || !group.relation_confirmed())
            && group
                .entry_anchor()
                .is_some_and(|a| a.has_any(crate::analysis_native::volume_anchor::SEVEN_ZIP_CARRIER_INTERRUPTED))
    };
    let mut peers: HashMap<String, HashSet<String>> = groups
        .iter()
        .filter(|g| speculative(g))
        .map(|g| (crate::scan::catalog::catalog_stem(g.entry_path()), HashSet::new()))
        .collect();
    if !peers.is_empty() {
        let mut stem = String::new();
        let mut key = String::new();
        for snapshot in snapshots {
            for row in snapshot.rows() {
                if !snapshot.table.relation_member_eligible(row) {
                    continue;
                }
                let path = &snapshot.table.paths[row];
                crate::scan::catalog::catalog_stem_into(path, &mut stem);
                if let Some(paths) = peers.get_mut(stem.as_str()) {
                    // Only two distinct witnesses are needed. Retaining
                    // every peer would duplicate a large bucket's paths.
                    if paths.len() >= 2 {
                        continue;
                    }
                    crate::path_keys::path_key_into(path, &mut key);
                    if !excluded.contains(key.as_str()) && !paths.contains(key.as_str()) {
                        paths.insert(key.clone());
                    }
                }
            }
        }
        groups.retain(|g| {
            if !speculative(g) { return true; }
            crate::scan::catalog::catalog_stem_into(g.entry_path(), &mut stem);
            peers.get(stem.as_str()).is_some_and(|p| p.len() > 1)
        });
    }
    groups
}

fn resolve_single_anchor_volumes<'a>(
    snapshots: &'a [NativeDirectorySnapshot],
    anchors: &[Arc<VolumeAnchor>],
    excluded: &HashSet<String>,
    mut cache: RelationCache,
    mut remaining: HashSet<CaseKey<'a>>,
) -> Vec<NativeRelationGroup> {
    cache
        .anchors
        .extend(anchors.iter().map(|a| (path_key(&a.path), Arc::clone(a))));
    let mut output = Vec::new();
    for snapshot in snapshots {
        if remaining.is_empty() {
            break;
        }
        let mut keys = HashSet::new();
        for row in snapshot.rows() {
            let path = &snapshot.table.paths[row];
            if remaining.remove(&CaseKey::new(path)) {
                keys.insert(path_key(path));
                if remaining.is_empty() {
                    break;
                }
            }
        }
        if keys.is_empty() {
            continue;
        }
        output.extend(build_candidate_groups(
            snapshot,
            &keys,
            Some(&cache),
            Some(excluded),
            None,
        ));
    }
    output
}

/// Follow shared physical carriers from the requested paths, keeping each group once.
pub(crate) fn retain_connected_groups(
    groups: &mut Vec<NativeRelationGroup>, requested: &HashSet<String>,
) -> impl Iterator<Item = String> {
    let (mut parents, owners) = path_components(groups.iter().map(NativeRelationGroup::related_paths));
    let mut keep = vec![false; groups.len()];
    for &index in requested.iter().filter_map(|path| owners.get(path)) {
        keep[component_root(&mut parents, index)] = true;
    }
    let mut indexes = 0..groups.len();
    groups.retain(|_| keep[component_root(&mut parents, indexes.next().unwrap())]);
    owners.into_iter().filter_map(move |(path, index)| {
        keep[component_root(&mut parents, index)].then_some(path)
    })
}

/// Resolve logical heads independently while retaining physical snapshot/cache
/// sharing. Conflicting source extents remain speculative until execution.
fn resolve_shared_carrier_volumes(
    snapshots: &[NativeDirectorySnapshot],
    anchors: Vec<Arc<VolumeAnchor>>,
    excluded: &HashSet<String>,
    mut cache: RelationCache,
) -> Vec<NativeRelationGroup> {
    let mut by_path: HashMap<String, Vec<&Arc<VolumeAnchor>>> = HashMap::new();
    for anchor in &anchors {
        by_path
            .entry(path_key(&anchor.path))
            .or_default()
            .push(anchor);
    }
    // Index only paths with competing slices. A directory-confirmed ZIP head
    // can precede a local header in the same view, so its latest offset suffices.
    let mut offsets = HashSet::new();
    let mut last_local = HashMap::new();
    for (key, values) in &by_path {
        if let [only] = values.as_slice() {
            cache.anchors.insert(key.clone(), Arc::clone(only));
            continue;
        }
        if let Some(seed) = values.iter().filter(|a| BucketIndex::has_seed(a))
            .max_by_key(|a| a.declared_split_end().is_some())
        {
            cache.anchors.insert(key.clone(), Arc::clone(seed));
        }
        for anchor in values {
            let identity = (key.as_str(), anchor.format, anchor.view.as_ref());
            offsets.insert((identity, anchor.structure_offset));
            if anchor.has_any(ZIP_LOCAL_HEADER) {
                let last = last_local.entry(identity).or_insert(anchor.structure_offset);
                *last = (*last).max(anchor.structure_offset);
            }
        }
    }
    let selected = |key: &str| by_path.contains_key(key);
    // Materialize only the active stem scopes once, independently of the
    // number of logical heads. Never scan the entire directory per segment.
    let mut proposals = Vec::new();
    let mut mappings = HashSet::new();
    for snapshot in snapshots {
        let source = RelationSource::Snapshot(snapshot, Some(&cache));
        let mut buckets: HashMap<String, Vec<RelationInput>> = HashMap::new();
        for row in related_rows(&source, selected, Some(excluded)) {
            buckets.entry(case_key(first_dot_stem(row.name()))).or_default().push(row);
        }
        for (stem, scope) in buckets {
            // A physical row can contain several logical volume slices. Keep
            // all already analyzed anchors before slot/layout construction;
            // never choose a representative anchor and try to repair it later.
            let mut rows = Vec::with_capacity(scope.len());
            for mut row in scope {
                if let Some(options) = by_path.get(&row.path_key) {
                    let (last, previous) = options.split_last().expect("selected path has anchors");
                    row.anchor_cell = None;
                    // A single anchor was already installed in the cache
                    // and copied into this row by materialize().
                    if !previous.is_empty() {
                        row.anchor = None;
                        for anchor in previous {
                            let mut slice = row.clone();
                            slice.size = Some(anchor.size);
                            slice.anchor = Some((*anchor).clone());
                            rows.push(slice);
                        }
                        row.anchor = Some((*last).clone());
                    }
                }
                if let Some(anchor) = &row.anchor { row.size = Some(anchor.size); }
                rows.push(row);
            }
            if !rows.iter().any(|row| row.anchor.as_deref().is_some_and(BucketIndex::has_seed)) {
                continue;
            }
            // Expanding a physical row into slices never changes its filename.
            let mut name_index = BucketIndex { rows_by_stem: HashMap::from([(stem, (0..rows.len()).collect())]) };
            name_index.retain_selected(&rows, selected);
            if name_index.rows_by_stem.is_empty() { continue; }
            // Proven logical slices may share a physical lease. Ordinary path
            // arbitration would erase a blocked sibling when another succeeds.
            for validation in resolve_candidate_validations(&mut rows, name_index, Some(&cache), None) {
                if matches!(validation.status, ProposalStatus::Reject | ProposalStatus::Unsupported) {
                    continue;
                }
                let has_head = validation.proposal.volumes.iter().any(|(_, slot)| *slot == 1);
                let selected = validation.proposal.volumes.iter()
                    .filter(|(_, slot)| *slot == 1 || !has_head && *slot == 0)
                    .any(|(path, _)| {
                        let key = path_key(path);
                        let Some(head) = validation.anchor(&key) else { return false; };
                        let Some(options) = by_path.get(&key) else { return false; };
                        if let [only] = options.as_slice() {
                            return only.format == validation.proposal.format && only.view == head.view
                                && (only.structure_offset == head.structure_offset
                                    || head.has_any(ZIP_DIRECTORY_MEMBER) && only.has_any(ZIP_LOCAL_HEADER)
                                        && only.structure_offset >= head.structure_offset);
                        }
                        let identity = (key.as_str(), validation.proposal.format, head.view.as_ref());
                        offsets.contains(&(identity, head.structure_offset))
                            || head.has_any(ZIP_DIRECTORY_MEMBER)
                                && last_local.get(&identity).is_some_and(|&last| last >= head.structure_offset)
                    });
                if !selected {
                    continue;
                }
                let mapping: Vec<_> = validation.proposal.volumes.iter().map(|part| {
                    let key = path_key(&part.0);
                    let anchor = validation.anchor(&key);
                    (key, part.1, anchor.and_then(|a| a.structure_offset),
                        anchor.and_then(|a| a.payload_end), anchor.and_then(|a| a.view.clone()))
                }).collect();
                if mappings.insert((validation.proposal.format, mapping, validation.attempts.as_ref().and_then(|p| p.directory_id.clone()))) {
                    proposals.push(validation);
                }
            }
        }
    }
    // Release the scan's shared anchors before unresolved heads need
    // exclusive access below. Keep only the plain-path evidence for ZIP.
    drop((mappings, offsets, last_local, cache));
    let weak_zip = |a: &VolumeAnchor| a.view.is_some() && a.has_any(EMBEDDED_VOLUME)
        && a.has_any(ZIP_LOCAL_HEADER) && !a.standalone && !a.unpaired_zip_interior();
    let has_weak_zip = anchors.iter().any(|a| weak_zip(a));
    let plain_paths: HashSet<_> = by_path.into_iter()
        .filter(|(_, options)| has_weak_zip && options.iter().any(|a| a.view.is_none()))
        .map(|(key, _)| key).collect();
    // Alternative sources are request-owned leases. A successful input only
    // commits its selected extents; overlapping candidates do not erase heads.
    let mut covered = HashSet::new();
    let mut output = Vec::new();
    let mut zip_disks = HashMap::<String, HashSet<_>>::new();
    for validation in proposals {
        let zip = has_weak_zip && validation.proposal.format == "zip";
        for (path, number) in &validation.proposal.volumes {
            let key = path_key(path);
            if let Some(a) = validation.anchor(&key) {
                if zip && validation.attempts.is_none() && (*number == 1 || a.has_any(TERMINAL)) {
                    zip_disks.entry(key.clone()).or_default().insert((a.view.clone(), a.structure_offset.unwrap_or(0), a.extent_end()));
                }
                covered.insert((key, a.structure_offset, a.view.clone()));
            }
        }
        if let Some(plan) = &validation.attempts {
            covered.extend(plan.excluded_heads.iter().map(|a| (path_key(&a.path), a.structure_offset, a.view.clone())));
            let entry = validation.proposal.entry_path();
            for source in &plan.sources {
                let key = path_key(&source.path);
                if zip && (source.terminal || source.path == entry) {
                    zip_disks.entry(key.clone()).or_default().insert((source.view.clone(), source.start, source.end));
                }
                covered.insert((key, Some(source.start), source.view.clone()));
            }
        }
        output.push(NativeRelationGroup::Proposal(Box::new(validation)));
    }
    let mut identity = (String::new(), None, None);
    for mut anchor in anchors {
        crate::path_keys::path_key_into(&anchor.path, &mut identity.0);
        identity.1 = anchor.structure_offset;
        identity.2.clone_from(&anchor.view);
        if covered.contains(&identity) {
            continue;
        }
        let key = &identity.0;
        // Only an unresolved local with possible continuation can stand alone.
        // Keep its unknown slot out of numbered assignments.
        let local = weak_zip(&anchor) && anchor.structure_offset.is_some_and(|start| {
                // A recognized ZIP disk can contain a later local member. Its
                // missing marker must refer to the same physical header bytes.
                if let Some(disks) = zip_disks.get(key) {
                    if zip_local_matcher(&anchor).is_some_and(|matches|
                        disks.iter().any(|(v, lo, hi)| matches(v.as_deref(), *lo, *hi))) {
                        return false;
                    }
                }
                // Plain discovery already owns a local record whose entire
                // remaining slice is an unchanged prefix of that plain input.
                !anchor.view.as_ref().is_some_and(|v| v.unchanged(start, anchor.carrier_limit.unwrap_or(v.len()))
                    && plain_paths.contains(key))
            });
        let Some(number) = anchor.internal_volume_number.filter(|_| anchor.is_volume_entry())
            .or_else(|| local.then_some(0)) else {
            continue;
        };
        let needs_password = anchor.needs_password || anchor.wrong_password;
        Arc::make_mut(&mut anchor).flags |= UNRESOLVED_VOLUME;
        // Only an entry can retain an unresolved logical input. Orphan slices
        // remain available in the source snapshot for a later entry.
        let path = anchor.path.clone();
        let format = anchor.format;
        let name = Path::new(&path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        let logical_name = get_logical_name(name, true);
        let style = match format {
            "rar" => "rar_part",
            "zip" => "zip_spanned",
            _ => "numeric_suffix",
        };
        output.push(NativeRelationGroup::Proposal(Box::new(ProposalValidation {
            attempts: None,
            status: if needs_password {
                ProposalStatus::NeedsPassword
            } else {
                ProposalStatus::Inconclusive
            },
            proposal: RelationProposal {
                format,
                logical_name,
                style,
                width: 3,
                volumes: vec![(path, number)],
                companions: Vec::new(),
            },
            facts: Arc::new(RelationCache {
                anchors: HashMap::from([(std::mem::take(&mut identity.0), anchor)]),
                ..Default::default()
            }),
            head_override: None,
            reason: Some(if needs_password {
                RelationFailureReason::NeedsPassword
            } else {
                RelationFailureReason::MissingVolume
            }),
            unresolved: Vec::new(),
        })));
    }
    output
}

// An archive inside an opaque continuation describes a slice, not necessarily
// the whole source. Keep both roles in the existing slot solver. The new
// alternative carries neither an inferred disk number nor a claim to the path.
fn retain_continuations(rows: &mut Vec<RelationInput>, index: &mut BucketIndex) {
    for members in index.rows_by_stem.values_mut() {
        let mut heads = members.iter().filter_map(|&i| {
            rows[i].anchor.as_deref().filter(|a| a.declared_split_end().is_some())
        });
        let Some(first) = heads.next() else { continue };
        let format = first.format;
        let shared = heads.any(|a| a.format == format && a.path != first.path);
        let available = |a: &VolumeAnchor| a.format.is_empty()
            || (a.format == format && !a.standalone
                && (!shared || a.structure_offset.unwrap_or(0) == 0));

        // Slices of one physical row are adjacent. The ordinary case of
        // one anchor per file needs neither a path index nor copies.
        let mut extra = Vec::new();
        let mut seen = HashSet::new();
        for group in members.chunk_by(|&i, &j| rows[i].path_key == rows[j].path_key) {
            if group.len() > 1 {
                seen.clear();
                seen.extend(group.iter().filter_map(|&i| rows[i].anchor.as_deref())
                    .filter(|a| available(a)).map(|a| (a.view.as_ref(), a.size)));
            }
            for &i in group {
                let Some(a) = rows[i].anchor.as_deref() else { continue };
                if rows[i].relation_member_eligible && !a.probe_failed() && !available(a)
                    && (group.len() == 1 || seen.insert((a.view.as_ref(), a.size)))
                {
                    extra.push(i);
                }
            }
        }
        let original = rows.len();
        for i in extra {
            let row = rows[i].clone().into_continuation(format);
            members.push(rows.len());
            rows.push(row);
        }
        if structural::has_views(rows, members) {
            structural::refine_seven_zip_terminal(rows, members, original);
        }
    }
}

fn resolve_candidate_validations(
    rows: &mut Vec<RelationInput>,
    mut index: BucketIndex,
    cached: Option<&RelationCache>,
    prepared_zip_scans: Option<&mut crate::scan::embedded::PreparedZipScans>,
) -> Vec<ProposalValidation> {
    let original = rows.len();
    let interiors = structural::collect(rows, &index, prepared_zip_scans);
    retain_continuations(rows, &mut index);
    let mut validations = assignment::resolve_buckets(rows, &index, cached);
    for validation in &mut validations {
        interiors.attach(validation);
        attempts::resolve_carrier_geometry(validation);
        validate::validate(validation);
    }
    validate::remove_enclosed(&mut validations);
    rows.truncate(original);
    validations
}

fn build_candidate_groups(
    snapshot: &NativeDirectorySnapshot,
    filtered_keys: &HashSet<String>,
    cached: Option<&RelationCache>,
    excluded: Option<&HashSet<String>>,
    prepared_zip_scans: Option<&mut crate::scan::embedded::PreparedZipScans>,
) -> Vec<NativeRelationGroup> {
    let source = RelationSource::Snapshot(snapshot, cached);
    let mut output = Vec::new();
    let selected = |key: &str| filtered_keys.contains(key);
    let mut directory_rows: Vec<_> = related_rows(&source, selected, excluded).collect();
    let mut name_index = BucketIndex::build(&directory_rows);
    name_index.retain_selected(&directory_rows, selected);
    let mut validations = resolve_candidate_validations(&mut directory_rows, name_index, cached, prepared_zip_scans);
    validations.retain(|validation| match validation.status {
        ProposalStatus::Valid | ProposalStatus::NeedsPassword => true,
        ProposalStatus::Inconclusive => matches!(
            validation.reason,
            Some(RelationFailureReason::MissingVolume
                | RelationFailureReason::AmbiguousVolumeMapping
                | RelationFailureReason::StructuralConflict)
        ),
        ProposalStatus::Reject | ProposalStatus::Unsupported => false,
    });
    // Arbitration considers every candidate in the active stem bucket,
    // including competitors whose head was not selected by the caller.
    let validation_owned_paths: Vec<HashSet<String>> =
        validations.iter().map(validation_owned_paths).collect();
    let mut claimed_paths = HashSet::new();
    let mut selected_groups = Vec::new();
    // Validated groups take precedence. Encrypted and incomplete groups
    // must also be unambiguous among their peers before claiming any path.
    for status in [ProposalStatus::Valid, ProposalStatus::NeedsPassword, ProposalStatus::Inconclusive] {
        let indexes = validations.iter().enumerate()
            .filter_map(|(i, validation)| (validation.status == status).then_some(i));
        let conflicts = if status == ProposalStatus::Valid || indexes.clone().nth(1).is_none() {
            HashSet::new()
        } else {
            conflicting_indexes_among(&validation_owned_paths, indexes.clone())
        };
        for index in indexes {
            let owned = &validation_owned_paths[index];
            if status != ProposalStatus::Valid && (conflicts.contains(&index)
                || owned.iter().any(|path| claimed_paths.contains(path.as_str())))
            {
                continue;
            }
            claimed_paths.extend(owned.iter().map(String::as_str));
            if !owned.is_disjoint(filtered_keys) {
                selected_groups.push(index);
            }
        }
    }
    // Preserve arbitration order without copying the selected group's
    // anchors, filename features and attempt plan out of the working set.
    let mut validations: Vec<_> = validations.into_iter().map(Some).collect();
    output.extend(
        selected_groups
            .into_iter()
            .map(|index| NativeRelationGroup::Proposal(Box::new(validations[index].take().unwrap()))),
    );

    for row in directory_rows.into_iter().filter(|row| {
        filtered_keys.contains(&row.path_key)
            && (!claimed_paths.contains(row.path_key.as_str()) || row.anchor.as_deref().is_some_and(|a| a.standalone))
            && !row.anchor.as_ref().is_some_and(|a| {
                a.unpaired_zip_interior() || (!a.standalone && !a.is_volume_entry()
                    && (a.multivolume || a.continuation_from_previous))
            })
    }) {
        let confirmed = row.anchor.as_deref().is_some_and(anchor_is_relation_archive);
        output.push(NativeRelationGroup::Ordinary(Box::new(row), confirmed));
    }
    output
}

fn anchor_is_relation_archive(anchor: &VolumeAnchor) -> bool {
    let offset = anchor.structure_offset.unwrap_or(0);
    let proven_sfx = offset > 0 && anchor.sfx && anchor.pe_state == PeState::Confirmed;
    if !crate::formats::supports_volume_relations(anchor.format)
        || !anchor.strong
        || !(anchor.standalone || anchor.needs_password || proven_sfx)
    {
        return false;
    }
    offset == 0 || proven_sfx
}

pub(crate) fn promote_sfx_archive_anchor(
    facts: &VolumeAnchor,
    reader: &crate::io::reader::ManagedReader,
) -> Option<VolumeAnchor> {
    if facts.pe_state != PeState::Confirmed {
        return None;
    }
    let Some(image_end) = facts.pe_image_end else {
        return None;
    };
    if image_end == 0 {
        return None;
    }
    let overlay = inspect_pe_overlay_reader(reader, facts.size, image_end);
    if overlay
        .as_ref()
        .is_some_and(|archive| !crate::formats::supports_volume_relations(archive.format))
    {
        return None;
    }

    // Relations only owns genuine self-extracting archives.  A PE with an
    // arbitrary archive overlay is not enough: normal Embedded discovery skips
    // executable carriers, while explicit deep-detect may scan them separately.
    // Prove the decompressor stub first with a bounded image-only probe, then
    // validate the archive at the overlay offset below.
    let sfx_profile = executable_sfx_stub_profile(reader, image_end).ok()?;
    let Some(overlay) = overlay else {
        let stub = match sfx_profile {
            "seven_zip_sfx" => SEVEN_ZIP_STUB,
            "winrar_sfx" => WINRAR_STUB,
            _ => return None,
        };
        let mut anchor = facts.clone();
        anchor.pe_state = PeState::Confirmed;
        anchor.pe_image_end = Some(image_end);
        anchor.sfx = true;
        anchor.flags |= stub;
        return Some(anchor);
    };
    let format = overlay.format;
    let sfx_matches_format = match sfx_profile {
        "seven_zip_sfx" => matches!(format, "7z" | "zip"),
        "winrar_sfx" => matches!(format, "rar" | "zip"),
        _ => false,
    };
    if !sfx_matches_format {
        return None;
    }

    let archive_offset = overlay.offset;

    let mut anchor =
        probe_volume_anchor_reader_at_offset(reader, &facts.path, archive_offset, format)
            .ok()?;
    if anchor.format != format || !anchor.strong {
        return None;
    }
    anchor.pe_state = PeState::Confirmed;
    anchor.pe_image_end = Some(image_end);
    anchor.sfx = true;
    Some(anchor)
}

fn validation_owned_paths(validation: &ProposalValidation) -> HashSet<String> {
    validation
        .part_paths()
        .chain(validation.proposal.companions.iter().map(String::as_str))
        .map(path_key)
        .collect()
}

fn conflicting_indexes_among(
    owned_paths: &[HashSet<String>],
    indexes: impl Iterator<Item = usize>,
) -> HashSet<usize> {
    let mut owner_by_path: HashMap<&str, usize> = HashMap::new();
    let mut conflicted = HashSet::new();
    for index in indexes {
        for path in &owned_paths[index] {
            match owner_by_path.entry(path) {
                std::collections::hash_map::Entry::Occupied(first) => {
                    conflicted.insert(*first.get());
                    conflicted.insert(index);
                }
                std::collections::hash_map::Entry::Vacant(first) => {
                    first.insert(index);
                }
            }
        }
    }
    conflicted
}

fn anchor_has_split_identity(anchor: &VolumeAnchor) -> bool {
    !anchor.standalone
        && (anchor.multivolume || anchor.continuation_from_previous || anchor.continuation_to_next)
}

fn validation_relation_confirmed(validation: &ProposalValidation) -> bool {
    validation.attempts.is_some()
        || (validation.unresolved.is_empty()
            && validation.proposal.volumes.iter().all(|part| part.1 > 0)
            && !validation.reason.is_some_and(|reason| {
                matches!(
                    reason,
                    RelationFailureReason::AmbiguousVolumeMapping
                        | RelationFailureReason::StructuralConflict
                )
            }))
}

fn password_failure<'a>(anchors: impl IntoIterator<Item = &'a VolumeAnchor>) -> &'static str {
    let mut reason = RelationFailureReason::NeedsPassword.as_str();
    for anchor in anchors {
        // A confirmed password with an unreadable RAR5 main header cannot be fixed by retrying.
        if anchor.has_any(RAR_PASSWORD_MATCHED_INCOMPLETE) {
            return RelationFailureReason::CorruptArchive.as_str();
        }
        if anchor.wrong_password {
            reason = "wrong_password";
        }
    }
    reason
}

fn project_proposal(
    validation: &ProposalValidation,
    input: &mut ArchiveInput,
) -> Option<&'static str> {
    let proposal = &validation.proposal;
    let head = validation.rar_head();
    let style = proposal_split_family(proposal, head);
    input.analysis.zip_spanned = style == "zip_spanned";
    input.analysis.rar_native_volume = head.is_some_and(|head| head.has_any(RAR_OLD_NUMBERING | RAR_PART_NUMBERING));
    input.mode = if style == "rar_sfx_part" {
        OpenMode::SfxWithVolumes
    } else {
        OpenMode::NativeVolumes
    };
    input.analysis.zip_directory_id = validation.attempts.as_ref().and_then(|p| p.directory_id.clone());
    let mut missing_disks = false;
    input.volume_attempts = validation.attempts.as_ref().and_then(|attempts| {
        let mut plan = attempts.project(proposal, &style);
        if input.analysis.zip_spanned {
            missing_disks = plan.prune_missing_zip_layouts();
        }
        (!plan.layouts.is_empty()).then(|| Arc::new(plan))
    });
    // Keep the fixed composition for the Rust password probe. Ordered attempts
    // replace it in the worker request and are materialized only on success.
    let mut zip_position = (proposal.format == "zip" && input.volume_attempts.is_none()).then_some(0u64);
    let mut zip_eocd_offset = None;
    input.parts = proposal
        .volumes
        .iter()
        .map(|(path, number)| {
            let anchor = validation.anchor(&path_key(path));
            if let Some(position) = zip_position {
                zip_position = anchor.and_then(|anchor| {
                    let start = anchor.structure_offset.unwrap_or(0);
                    if let Some(eocd) = anchor.zip_eocd_offset.and_then(|eocd| eocd.checked_sub(start)) {
                        zip_eocd_offset = position.checked_add(eocd);
                        None
                    } else {
                        Some(position.saturating_add(anchor.payload_size()))
                    }
                });
            }
            let terminal = proposal.style == "zip_spanned"
                && anchor.is_some_and(|anchor| anchor.has_any(TERMINAL));
            InputPart {
                role: if *number == 0 { InputRole::Main } else if terminal { InputRole::Terminal } else if *number == 1 { InputRole::First } else { InputRole::Member },
                extent: InputExtent {
                    unconfirmed_volume: input.analysis.zip_spanned && *number > 1 && !terminal
                        && anchor.is_none_or(|a| !a.has_any(ZIP_DIRECTORY_MEMBER)),
                    view: anchor.and_then(|a| a.view.clone()),
                    path: path.clone(),
                    start: anchor.and_then(|a| a.structure_offset).unwrap_or(0),
                    end: anchor.and_then(|a| {
                        let end = a.extent_end();
                        (end < a.size || a.view.is_some() || a.has_any(crate::analysis_native::volume_anchor::BOUNDED_SOURCE)).then_some(end)
                    }),
                },
                volume_number: (*number > 0).then_some(*number),
                canonical_name: if *number == 0 { String::new() } else { canonical_volume_name(
                    &proposal.logical_name,
                    *number,
                    &style,
                    proposal.width,
                    terminal,
                ) },
            }
        })
        .collect::<Vec<_>>()
        .into_boxed_slice();
    input.volume_style = style.into_owned();
    input.analysis.zip_eocd_offset = zip_eocd_offset;
    let incomplete = missing_disks || validation.status == ProposalStatus::Inconclusive
        || (input.volume_attempts.is_none() && validation.status == ProposalStatus::Valid
            && validation.anchors().any(|anchor| anchor.has_any(UNRESOLVED_VOLUME)));
    input.analysis.volume_completeness = Some(
        if missing_disks {
            VolumeCompleteness::Missing
        } else if input.volume_attempts.is_some() || validation.status == ProposalStatus::NeedsPassword
            || !incomplete && input.parts.iter().any(|p| p.extent.unconfirmed_volume) {
            VolumeCompleteness::Unknown
        } else if incomplete {
            VolumeCompleteness::Missing
        } else {
            VolumeCompleteness::Complete
        },
    );
    let reason = match validation.status {
        _ if missing_disks => Some("missing_volume"),
        ProposalStatus::Valid => None,
        ProposalStatus::NeedsPassword => Some(password_failure(validation.anchors())),
        ProposalStatus::Inconclusive => validation.reason.map(RelationFailureReason::as_str),
        ProposalStatus::Reject | ProposalStatus::Unsupported => {
            unreachable!("only admitted proposals become relation groups")
        }
    };
    if incomplete && reason == Some("missing_volume") {
        input.analysis.missing_volume_evidence = Some("relation_missing_volume".to_owned());
    }
    reason
}

/// Finalize candidate sources with public layout evidence before password
/// selection. The same parse supplies the task-local Rust password material.
pub(crate) fn prepare_volume_candidates(
    input: &mut ArchiveInput,
    sessions: &[crate::io::reader::NativeArchiveSession],
    preparation: &mut crate::password::context::Preparation<'_>,
) -> std::io::Result<()> {
    let (Some(plan), Some(head)) = (input.volume_attempts.as_ref(), input.parts.first()) else {
        return Ok(());
    };
    let material = match input.format_hint.as_str() {
        "7z" => crate::password::seven_zip::prepare_seven_zip_volume_input(&head.extent, plan, sessions),
        "rar" => crate::password::rar::prepare_rar_volume_input(&head.extent, plan, sessions, input.analysis.rar_native_volume),
        _ => return Ok(()),
    };
    crate::io::cancellation::Cancellation::check_current_io()?;
    use crate::password::context::PasswordContext;
    input.analysis.password_required |= match &material {
        Ok(PasswordContext::SevenZip(_)) => true,
        Ok(PasswordContext::Evidence(evidence)) if input.format_hint == "7z" => {
            evidence.unresolved.is_none() && !evidence.alternatives.is_empty()
                && evidence.alternatives.iter().all(|(context, _)| matches!(context, PasswordContext::SevenZip(_)))
        }
        _ => false,
    };
    if let Some(plan) = preparation.prepare_volume_candidates(material)? {
        input.volume_attempts = Some(plan);
    }
    Ok(())
}

fn canonical_volume_name(
    prefix: &str,
    number: u32,
    style: &str,
    width: usize,
    terminal: bool,
) -> String {
    let base = basename(prefix);
    let width = if width == 0 { 3 } else { width };
    match style {
        "rar_part" => format!("{base}.part{number:0width$}.rar"),
        "rar_sfx_part" => {
            let extension = if number == 1 { "exe" } else { "rar" };
            format!("{base}.part{number:0width$}.{extension}")
        }
        "rar_oldstyle" if number == 1 => format!("{base}.rar"),
        "rar_oldstyle" => format!("{base}.r{:02}", number - 2),
        "zip_spanned" if terminal => format!("{base}.zip"),
        "zip_spanned" => format!("{base}.z{number:02}"),
        _ => format!("{base}.{number:03}"),
    }
}

/// Split family used for canonical volume names.  RAR volume names are
/// derived by the handler from the archive's own numbering scheme, so a
/// structurally proven scheme overrides the (possibly disguised) filename
/// style: `x.part1.rar` files of an old-numbering RAR4 set must be exposed as
/// `x.rar`/`x.r00`, and `x.rar`/`x.r00` files of a new-numbering set as parts.
fn proposal_split_family(
    proposal: &RelationProposal,
    head: Option<&VolumeAnchor>,
) -> Cow<'static, str> {
    let style = proposal.style;
    if proposal.format == "rar" && style != "rar_sfx_part" {
        let old_naming = head.is_some_and(|anchor| anchor.has_any(RAR_OLD_NUMBERING));
        let new_naming = head.is_some_and(|anchor| anchor.has_any(RAR_PART_NUMBERING));
        if old_naming && style != "rar_oldstyle" {
            return Cow::Borrowed("rar_oldstyle");
        }
        if new_naming && style == "rar_oldstyle" {
            return Cow::Borrowed("rar_part");
        }
    }
    split_family_for_proposal(proposal.format, style)
}

fn split_family_for_proposal<'a>(format: &str, style: &'a str) -> Cow<'a, str> {
    match (format, style) {
        (_, "zip_spanned" | "rar_part" | "rar_sfx_part" | "rar_oldstyle") => Cow::Borrowed(style),
        (_, "part_numbered") => Cow::Owned(format!("{format}_part")),
        ("7z", _) => Cow::Borrowed("7z_numbered"),
        ("zip", _) => Cow::Borrowed("zip_numbered"),
        _ => Cow::Owned(format!("{format}_numbered")),
    }
}

pub(crate) fn get_logical_name(filename: &str, is_archive: bool) -> String {
    // A volume marker always follows a dot. The display fallback also accepts
    // Unicode decimal digits, so non-ASCII suffixes still need the regexes.
    if filename.split_once('.').is_some_and(|(_, suffix)| {
        suffix.bytes().any(|b| b.is_ascii_digit() || !b.is_ascii())
    }) {
        let regexes = regex_cache().acquire();
        if let Some(parsed) = primary_numbered_volume(basename(filename), &regexes) {
            return logical_name_from_parsed(&parsed);
        }
        if let Some(suffix) = regexes
            .zip_zero_numbered_suffix_re()
            .find(filename)
            .or_else(|| regexes.archive_numbered_suffix_re().find(filename))
            .or_else(|| regexes.plain_numeric_suffix_re().find(filename))
        {
            return clean_logical_name(&filename[..suffix.start()]);
        }
    }

    let (base, ext) = split_ext(filename);
    if is_archive
        || [".7z", ".rar", ".zip", ".zipx", ".gz", ".bz2", ".xz", ".exe"]
            .iter()
            .any(|suffix| ext.eq_ignore_ascii_case(suffix))
    {
        return clean_logical_name(base);
    }
    clean_logical_name(filename)
}

fn logical_name_from_parsed(parsed: &ParsedVolume) -> String {
    clean_logical_name(&parsed.prefix)
}

pub(crate) fn is_numbered_first_part(path: &str) -> bool {
    // The signature fragment still needs a checked logical header, so a
    // decorated name (e.g. .part0001.jpg) can nominate a candidate here.
    let name = basename(path);
    has_numbered_suffix(name) && volume_candidates(name, &regex_cache().acquire())
        .next().is_some_and(|part| part.number == 1)
}

fn parse_relation_numbered_volume(path: &str) -> Option<ParsedVolume> {
    let filename = basename(path);
    has_numbered_suffix(filename)
        .then(|| primary_numbered_volume(filename, &regex_cache().acquire()))
        .flatten()
}

fn primary_numbered_volume(filename: &str, regexes: &RelationRegexes) -> Option<ParsedVolume> {
    volume_candidates(filename, regexes)
        .find(|candidate| {
            // Only the marker parser emits these styles with decoration.
            !candidate.decorated
                || matches!(candidate.style, "rar_part" | "rar_sfx_part")
        })
}

// One stem can anchor more than one numbering scheme (notably .zip).
// Keep one normalized key per stem and combine its eligible families.
const SIZE_ARCHIVE_NUMERIC: u8 = 1;
const SIZE_ZIP_ZERO: u8 = 1 << 1;
const SIZE_ZIP_SPANNED: u8 = 1 << 2;
const SIZE_RAR_OLD: u8 = 1 << 3;
const SIZE_RAR_PART: u8 = 1 << 4;
const SIZE_PLAIN_NUMERIC: u8 = 1 << 5;
const SIZE_PART_NUMBERED: u8 = 1 << 6;

/// The scanner can retain a size-rejected row when one of these exact
/// families has an accepted anchor. Relations still validates the layout.
pub(crate) fn size_filter_families(path: &str) -> impl Iterator<Item = (String, u8)> + '_ {
    let path = basename(path);
    let (base, ext) = split_ext(path);
    let (full, stem) = if ext.eq_ignore_ascii_case(".7z") {
        (SIZE_ARCHIVE_NUMERIC, 0)
    } else if ext.eq_ignore_ascii_case(".zip") {
        (SIZE_ARCHIVE_NUMERIC | SIZE_ZIP_ZERO, SIZE_ZIP_SPANNED)
    } else if ext.eq_ignore_ascii_case(".zipx") {
        (0, SIZE_ZIP_SPANNED)
    } else if ext.eq_ignore_ascii_case(".rar") {
        (SIZE_ARCHIVE_NUMERIC, SIZE_RAR_OLD)
    } else {
        (0, 0)
    };
    let numbered = if (full | stem) != 0 {
        // A canonical .7z extension is not itself a volume number.
        has_numbered_suffix(base)
    } else {
        has_numbered_suffix(path) && may_have_size_deferred_split_identity(path)
    };
    let numbered = numbered.then(|| primary_numbered_volume(path, &regex_cache().acquire()))
        .flatten().map(|parsed| {
            let family = match parsed.style {
                "rar_part" | "rar_sfx_part" => SIZE_RAR_PART,
                "rar_oldstyle" => SIZE_RAR_OLD,
                "zip_spanned" => SIZE_ZIP_SPANNED,
                "zip_zero_numbered" => SIZE_ZIP_ZERO,
                "numeric_suffix" => SIZE_ARCHIVE_NUMERIC,
                "plain_numeric_suffix" => SIZE_PLAIN_NUMERIC,
                "part_numbered" => SIZE_PART_NUMBERED,
                _ => unreachable!("unknown numbering style"),
            };
            (case_key(&parsed.prefix), family)
        });
    numbered.into_iter().chain([(path, full), (base, stem)].into_iter()
        .filter_map(|(name, family)| (family != 0).then(|| (case_key(name), family))))
}

fn may_have_size_deferred_split_identity(name: &str) -> bool {
    let suffix = name.rsplit('.').next().unwrap_or_default();
    // The numbering parser accepts any positive width, e.g. x.7z.1.
    if !suffix.is_empty() && suffix.as_bytes().iter().all(u8::is_ascii_digit) {
        return true;
    }
    if suffix.len() >= 3
        && matches!(suffix.as_bytes().first(), Some(b'z' | b'r' | b'Z' | b'R'))
        && suffix.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    if suffix.len() >= 4
        && suffix.as_bytes()[..2].eq_ignore_ascii_case(b"zx")
        && suffix.as_bytes()[2..].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    let name = name.to_ascii_lowercase();
    let has_family_token = ["7z", "zip", "rar", "exe"]
        .iter()
        .any(|token| name.contains(token));
    if has_family_token && (name.contains(".part") || name.contains("vol") || name.contains(".z")) {
        return true;
    }
    // A positive numeric token immediately after "part" also qualifies.
    // The actual family parser runs only once the marker has a numeral.
    let fields = name.split_once('.').map_or(name.as_str(), |(_, fields)| fields);
    fields.match_indices("part").any(|(start, marker)| {
        let tail = &fields[start + marker.len()..];
        let end = tail.bytes().position(|b| !b.is_ascii_digit()).unwrap_or(tail.len());
        tail[..end].parse::<u32>().is_ok_and(|number| number > 0)
    })
}

fn has_numbered_suffix(filename: &str) -> bool {
    filename
        .split_once('.')
        .is_some_and(|(_, suffix)| suffix.bytes().any(|b| b.is_ascii_digit()))
}

/// Parse standard numbering schemes in descending semantic strength.
/// Format-specific offsets stay here; seeded loose recovery uses the linear
/// suffix scanner instead of inventing additional format/number spellings.
///
/// A structural marker such as `part2` deliberately outranks a final numeric
/// token.  For example, `movie.part2.456` is primarily part #2 with `.456` as
/// decoration; the naked-number interpretation remains available only as a
/// weak fallback candidate.
fn volume_candidates<'a>(
    filename: &'a str,
    regexes: &'a RelationRegexes,
) -> impl Iterator<Item = ParsedVolume> + 'a {
    let suffixes: [(&str, fn(&RelationRegexes) -> &Regex); 5] = [
        ("zip_zero_numbered", RelationRegexes::parse_zip_zero_numbered_re),
        ("numeric_suffix", RelationRegexes::parse_archive_numbered_re),
        ("rar_part", RelationRegexes::parse_rar_part_re),
        ("rar_oldstyle", RelationRegexes::parse_old_rar_re),
        ("plain_numeric_suffix", RelationRegexes::parse_plain_numbered_re),
    ];
    let suffixes = suffixes.into_iter().filter_map(move |(style, regex)| {
        let captures = regex(regexes).captures(filename)?;
        let raw_number = captures.name("number")?.as_str();
        let number = raw_number.parse::<u32>().ok()?;
        let prefix = captures.name("prefix")?.as_str();
        let decorated = captures.name("tail").is_some_and(|tail| !tail.as_str().is_empty());
        let (prefix, number, style, family) = match style {
            "zip_zero_numbered" => (prefix.to_owned(), number.saturating_add(1), style, "zip"),
            "rar_oldstyle" => (prefix.to_owned(), number.saturating_add(2), style, "rar"),
            _ if number == 0 => return None,
            "numeric_suffix" => {
                let family = archive_family(captures.name("format")?.as_str())?;
                (format!("{prefix}.{family}"), number, style, family)
            }
            "rar_part" => {
                let style = if captures.name("format")?.as_str().eq_ignore_ascii_case("exe") {
                    "rar_sfx_part"
                } else {
                    style
                };
                (prefix.to_owned(), number, style, "rar")
            }
            _ => (prefix.to_owned(), number, style, "generic"),
        };
        Some(ParsedVolume { prefix, number, style, family, decorated })
    });
    std::iter::once_with(move || parse_zip_split_volume(filename, regexes))
        .chain(std::iter::once_with(move || parse_marker_numbered_volume(filename, regexes)))
        .flatten()
        .chain(suffixes)
}

fn parse_volume_candidates_with_regexes(filename: &str, regexes: &RelationRegexes) -> Vec<ParsedVolume> {
    let mut candidates = Vec::new();
    for candidate in volume_candidates(filename, regexes) {
        push_unique_volume_candidate(&mut candidates, candidate);
    }
    candidates
}

fn parse_zip_split_volume(filename: &str, regexes: &RelationRegexes) -> Option<ParsedVolume> {
    let captures = regexes.parse_zip_split_re().captures(filename)?;
    let raw_number = captures.name("number")?.as_str();
    let number = raw_number.parse::<u32>().ok().filter(|value| *value > 0)?;
    let tail = captures
        .name("tail")
        .map(|value| value.as_str())
        .unwrap_or_default();
    Some(ParsedVolume {
        prefix: captures.name("prefix")?.as_str().to_string(),
        number,
        style: "zip_spanned",
        family: "zip",
        decorated: !tail.is_empty(),
    })
}

fn push_unique_volume_candidate(candidates: &mut Vec<ParsedVolume>, candidate: ParsedVolume) {
    if candidates.iter().any(|existing| {
        existing.style == candidate.style
            && existing.family == candidate.family
            && existing.number == candidate.number
            && (existing.prefix == candidate.prefix
                || case_key(&existing.prefix) == case_key(&candidate.prefix))
    }) {
        return;
    }
    candidates.push(candidate);
}

fn parse_marker_numbered_volume(path: &str, regexes: &RelationRegexes) -> Option<ParsedVolume> {
    let captures = regexes.parse_marker_numbered_re().captures(path)?;
    let raw_number = captures.name("number")?.as_str();
    let number = raw_number.parse::<u32>().ok()?;
    if number == 0 {
        return None;
    }

    let raw_prefix = captures.name("prefix")?.as_str();
    let tail = captures
        .name("tail")
        .map(|value| value.as_str())
        .unwrap_or_default();
    let (prefix, trailing_prefix_family) = strip_trailing_archive_token(raw_prefix);
    let mut declared_families = basename(raw_prefix)
        .split('.')
        .filter_map(archive_family)
        .chain(tail.split('.').filter_map(archive_family_hint));
    let family = declared_families
        .next()
        .filter(|first| declared_families.all(|family| family == *first))
        .unwrap_or("generic");
    let prefix_has_exe = raw_prefix
        .rsplit('.')
        .next()
        .is_some_and(|token| token.eq_ignore_ascii_case("exe"));
    let has_exe = prefix_has_exe
        || tail
            .split('.')
            .any(|token| token.eq_ignore_ascii_case("exe"));
    let style = if family == "rar" {
        if has_exe && number == 1 {
            "rar_sfx_part"
        } else {
            "rar_part"
        }
    } else {
        "part_numbered"
    };
    Some(ParsedVolume {
        prefix: if trailing_prefix_family.is_some() {
            prefix.to_string()
        } else {
            raw_prefix.to_string()
        },
        number,
        style,
        family,
        decorated: !(tail.eq_ignore_ascii_case(".rar")
            || tail.eq_ignore_ascii_case(".7z")
            || tail.eq_ignore_ascii_case(".zip")
            || tail.eq_ignore_ascii_case(".zipx")
            || (number == 1 && tail.eq_ignore_ascii_case(".exe"))),
    })
}

/// RAR's `partN` token is often the only stable part of a disguised name.
/// Keep this fallback out of the generic filename parser: without a structural
/// RAR anchor, accepting arbitrary `partN` names would merge unrelated files.
fn strip_trailing_archive_token(value: &str) -> (&str, Option<&'static str>) {
    let Some((prefix, token)) = value.rsplit_once('.') else {
        return (value, None);
    };
    archive_family(token)
        .map(|family| (prefix, Some(family)))
        .unwrap_or((value, None))
}

fn archive_family(value: &str) -> Option<&'static str> {
    [("7z", "7z"), ("zip", "zip"), ("zipx", "zip"), ("rar", "rar"), ("exe", "rar")]
        .into_iter()
        .find_map(|(token, family)| value.eq_ignore_ascii_case(token).then_some(family))
}

fn archive_family_hint(value: &str) -> Option<&'static str> {
    if let Some(family) = archive_family(value) {
        return Some(family);
    }
    let lower = if value.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(value.to_ascii_lowercase())
    } else {
        Cow::Borrowed(value)
    };
    match (
        lower.contains("7z"),
        lower.contains("zip"),
        lower.contains("rar") || lower.contains("exe"),
    ) {
        (true, false, false) => Some("7z"),
        (false, true, false) => Some("zip"),
        (false, false, true) => Some("rar"),
        _ => None,
    }
}

pub(crate) fn first_dot_stem(name: &str) -> &str {
    name.split_once('.').map(|(stem, _)| stem).unwrap_or(name)
}

fn split_ext(filename: &str) -> (&str, &str) {
    let basename_start = filename
        .rfind(['\\', '/'])
        .map(|index| index + 1)
        .unwrap_or(0);
    let basename = &filename[basename_start..];
    let Some(dot_in_base) = basename.rfind('.') else {
        return (filename, "");
    };
    if dot_in_base == 0 {
        return (filename, "");
    }
    let dot = basename_start + dot_in_base;
    filename.split_at(dot)
}

fn basename(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn clean_logical_name(value: &str) -> String {
    let mut name = value.trim().trim_end_matches('.');
    // Keep archive suffixes in the format/volume attributes, never in the
    // logical filename. Work on borrowed slices even for compound suffixes.
    let basename_start = name.len() - basename(name).len();
    while let Some((stem, suffix)) = name[basename_start..].rsplit_once('.') {
        if stem.is_empty()
            || !(crate::formats::StreamFormat::known_suffix(suffix)
                || ["7z", "rar", "zip", "zipx", "exe"].iter().any(|ext| suffix.eq_ignore_ascii_case(ext)))
        {
            break;
        }
        name = &name[..basename_start + stem.len()];
    }
    let base = basename(name);
    let component = crate::output_names::output_name_component(base);
    if base.len() == name.len() {
        component
    } else {
        format!("{}{component}", &name[..name.len() - base.len()])
    }
}

fn re(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .expect("relation regex should compile")
}

// Each parse owns one generation. Idle cleanup can retire it without waiting
// for active readers; their last Arc drops the search pools when they finish.
#[derive(Default)]
struct RelationRegexCache(RwLock<Option<Arc<RelationRegexes>>>);

impl RelationRegexCache {
    fn acquire(&self) -> Arc<RelationRegexes> {
        {
            let current = self.0.read().unwrap_or_else(|error| error.into_inner());
            if let Some(regexes) = current.as_ref() {
                return Arc::clone(regexes);
            }
        }
        let mut current = self.0.write().unwrap_or_else(|error| error.into_inner());
        Arc::clone(current.get_or_insert_with(|| Arc::new(RelationRegexes::default())))
    }

    fn clear(&self) {
        let retired = self
            .0
            .write()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        // Destruction of the potentially large search pools stays outside the lock.
        drop(retired);
    }
}

fn regex_cache() -> &'static RelationRegexCache {
    static CACHE: OnceLock<RelationRegexCache> = OnceLock::new();
    CACHE.get_or_init(RelationRegexCache::default)
}

pub(crate) fn clear_regex_caches() {
    regex_cache().clear()
}

#[derive(Default)]
struct RelationRegexes {
    archive_numbered_suffix_re: OnceLock<Regex>,
    zip_zero_numbered_suffix_re: OnceLock<Regex>,
    plain_numeric_suffix_re: OnceLock<Regex>,
    parse_archive_numbered_re: OnceLock<Regex>,
    parse_zip_zero_numbered_re: OnceLock<Regex>,
    parse_zip_split_re: OnceLock<Regex>,
    parse_rar_part_re: OnceLock<Regex>,
    parse_old_rar_re: OnceLock<Regex>,
    parse_plain_numbered_re: OnceLock<Regex>,
    parse_marker_numbered_re: OnceLock<Regex>,
}

impl RelationRegexes {
    fn archive_numbered_suffix_re(&self) -> &Regex {
        self.archive_numbered_suffix_re
            .get_or_init(|| re(r"\.(7z|zip|rar)\.\d{3}(?:\.[^.]+)?$"))
    }

    fn zip_zero_numbered_suffix_re(&self) -> &Regex {
        self.zip_zero_numbered_suffix_re
            .get_or_init(|| re(r"\.zip\.\d{4}(?:\.[^.]+)?$"))
    }

    fn plain_numeric_suffix_re(&self) -> &Regex {
        self.plain_numeric_suffix_re.get_or_init(|| re(r"\.\d{3}$"))
    }

    fn parse_archive_numbered_re(&self) -> &Regex {
        self.parse_archive_numbered_re.get_or_init(|| {
            re(r"^(?P<prefix>.+)\.(?P<format>7z|zip|rar)\.(?P<number>\d+)(?P<tail>(?:\.[^.]+)*)$")
        })
    }

    fn parse_zip_zero_numbered_re(&self) -> &Regex {
        self.parse_zip_zero_numbered_re
            .get_or_init(|| re(r"^(?P<prefix>.+\.zip)\.(?P<number>\d{4})(?P<tail>(?:\.[^.]+)*)$"))
    }

    fn parse_zip_split_re(&self) -> &Regex {
        self.parse_zip_split_re
            .get_or_init(|| re(r"^(?P<prefix>.+)\.zx?(?P<number>\d{2,})(?P<tail>(?:\..+)?)$"))
    }

    fn parse_rar_part_re(&self) -> &Regex {
        self.parse_rar_part_re
            .get_or_init(|| re(r"^(?P<prefix>.+)\.part(?P<number>\d+)\.(?P<format>rar|exe)$"))
    }

    fn parse_old_rar_re(&self) -> &Regex {
        self.parse_old_rar_re
            .get_or_init(|| re(r"^(?P<prefix>.+)\.r(?P<number>\d{2,})(?P<tail>(?:\.[^.]+)*)$"))
    }

    fn parse_plain_numbered_re(&self) -> &Regex {
        self.parse_plain_numbered_re
            .get_or_init(|| re(r"^(?P<prefix>.+)\.(?P<number>\d+)$"))
    }

    fn parse_marker_numbered_re(&self) -> &Regex {
        self.parse_marker_numbered_re.get_or_init(|| {
            re(r"^(?P<prefix>.+)\.(?:part|vol(?:ume)?)[-_ ]*(?P<number>\d+)(?:[-_ ][^.]*)?(?P<tail>(?:\.[^.]+)*)$")
        })
    }
}

#[cfg(test)]
#[path = "../../tests/unit/relations/tests.rs"]
mod tests;
