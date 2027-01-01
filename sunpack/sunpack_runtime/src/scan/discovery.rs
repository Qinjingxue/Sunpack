use crate::analysis_native::volume_anchor::{
    CheapAnchor, VolumeAnchor, EMBEDDED_VOLUME,
};
use crate::io::view::ViewProbes;
use crate::path_keys::{case_key, case_key_into, path_key, path_key_into};
use crate::relations::{
    build_native_candidate_groups_from_snapshot, collect_relation_cache, resolve_embedded_volumes,
    NativeRelationGroup, RelationCache,
};
use crate::scan::catalog::{catalog_stem, catalog_stem_into};
use crate::scan::directory::{
    filesystem_logical_name, DirectorySnapshotTable,
    NativeDirectorySnapshot, FILE_ROUTE_DETECTION, FILE_ROUTE_RELATIONS, FILE_ROUTE_RESIDUAL,
};
use crate::scan::embedded::{
    scan_embedded_path, NativeScanResult, PreparedZipScan, RarInputResolution,
    ResolvedEmbeddedScan, SevenZipViewEvidence,
};
use crate::scan::pe_overlay::{inspect_pe_image_native, PeProbe, PeState};
use rayon::prelude::*;
use std::collections::{hash_map::Entry, BTreeMap, HashMap, HashSet};
use std::io;
use std::sync::Arc;

use super::dispatch;

pub(crate) struct EmbeddedPageRow {
    pub(crate) index: usize,
    pub(crate) result: Result<Arc<NativeScanResult>, Arc<io::Error>>,
}

pub(crate) enum EmbeddedVolumeOutcome {
    Embedded { index: usize, scan: ResolvedEmbeddedScan },
    Relation { index: usize, password: Option<Arc<str>> },
}

impl EmbeddedVolumeOutcome {
    fn index(&self) -> usize {
        match self {
            Self::Embedded { index, .. } | Self::Relation { index, .. } => *index,
        }
    }
}

pub(crate) enum Candidate {
    File(Arc<DirectorySnapshotTable>, usize),
    Relation(NativeRelationGroup),
}

impl Candidate {
    fn path(&self) -> &str {
        match self {
            Self::File(table, row) => &table.paths[*row],
            Self::Relation(group) => group.entry_path(),
        }
    }

    pub(crate) fn summary(&self) -> (&str, &str) {
        match self {
            Self::File(table, index) => (
                &table.paths[*index],
                table.relation_anchors[*index].as_ref().and_then(CheapAnchor::anchor).map_or("", |a| a.format),
            ),
            Self::Relation(group) => (group.entry_path(), group.format_hint()),
        }
    }

    fn embedded_source(&self) -> (&str, Option<PeState>) {
        match self {
            Self::File(table, row) => (
                table.paths[*row].as_str(),
                table.relation_anchors[*row]
                    .as_ref()
                    .map(|a| a.anchor().map_or(PeState::None, |a| a.pe_state)),
            ),
            Self::Relation(group) => (group.entry_path(), group.entry_anchor().map(|a| a.pe_state)),
        }
    }
}

#[derive(Default)]
pub(crate) struct NativeCandidateTable {
    pub(crate) empty_middles: HashMap<String, (crate::io::reader::PhysicalFileGeneration, std::ops::Range<u64>)>,
    pub(crate) seven_zip_view_evidence: HashMap<String, Arc<SevenZipViewEvidence>>,
    pub(crate) plain_volume_anchors: HashMap<String, Vec<Arc<VolumeAnchor>>>,
    // Only supplemental physical rows, and only while a mixed-view scope is pending.
    // None records a completed scan with no independent sibling to project.
    pub(crate) plain_peer_scans: HashMap<String, Option<Arc<NativeScanResult>>>,
    pub(crate) read_scopes: Vec<ReadScope>,
    rows: Vec<Candidate>,
    prepared_zip_scan: Option<PreparedZipScan>,
    // Decrypted continuations may outlive their headless proposal. Transfer
    // their existing facts to the same embedded peer frontier, without I/O.
    volume_seeds: Vec<(Arc<DirectorySnapshotTable>, usize, Arc<VolumeAnchor>)>,
    volume_entry_peers: Vec<(Arc<DirectorySnapshotTable>, usize)>,
    // Shared physical facts; row indices survive only for this discovery scan.
    relation_sources: Vec<NativeDirectorySnapshot>,
}

pub(crate) struct ReadScope {
    pub root: Box<str>,
    pub raw: NativeDirectorySnapshot,
    pub selected: NativeDirectorySnapshot,
    pub aliases: Option<Box<SplitAliases>>,
    pub probes: ViewProbes,
}

pub(crate) struct SplitAliases {
    pub names: HashSet<String>,
    pub stems: HashSet<String>,
}

impl ReadScope {
    pub(crate) fn new(root: &str, raw: &NativeDirectorySnapshot, filtered: &NativeDirectorySnapshot,
        targets: Option<(&FileTargets, NativeDirectorySnapshot)>, probes: ViewProbes) -> Self {
        let mut aliases = None;
        let selected = match targets {
            None => filtered.clone(),
            Some((targets, selected)) => {
                if selected.rows().len() < targets.names_by_path.len() {
                    let mut key = String::new();
                    let found: HashSet<_> = selected.rows().filter_map(|r| {
                        path_key_into(&selected.table.paths[r], &mut key);
                        targets.names_by_path.get_key_value(key.as_str()).map(|(path, _)| path)
                    }).collect();
                    let names: HashSet<_> = targets.names_by_path.iter().filter(|(p, _)| !found.contains(*p))
                        .map(|(_, name)| name.clone()).collect();
                    let mut stems = HashSet::new();
                    let mut stem = String::new();
                    let mut logical_name = String::new();
                    for row in filtered.rows().filter(|&r| !filtered.table.is_dir(r)) {
                        let path = &filtered.table.paths[row];
                        catalog_stem_into(path, &mut stem);
                        if stems.contains(&stem) {
                            continue;
                        }
                        if !names.contains(&stem) {
                            case_key_into(&filesystem_logical_name(path), &mut logical_name);
                            if !names.contains(&logical_name) {
                                continue;
                            }
                        }
                        stems.insert(stem.clone());
                    }
                    if !stems.is_empty() { aliases = Some(Box::new(SplitAliases { names, stems })); }
                }
                selected
            }
        };
        Self { root: root.into(), raw: raw.clone(), selected, aliases, probes }
    }
}

pub(crate) struct FileTargets {
    names_by_path: HashMap<String, String>,
}

impl FileTargets {
    pub(crate) fn new(targets: Vec<(String, String)>) -> Self {
        Self {
            names_by_path: targets
                .into_iter()
                .map(|(path, name)| (path_key(&path), case_key(&name)))
                .collect(),
        }
    }

    pub(crate) fn contains_key(&self, key: &str) -> bool {
        self.names_by_path.contains_key(key)
    }

    pub(crate) fn only_path(&self) -> Option<&str> {
        (self.names_by_path.len() == 1).then(|| self.names_by_path.keys().next().unwrap().as_str())
    }

    pub(crate) fn into_singles(self) -> impl Iterator<Item = (String, Self)> {
        self.names_by_path.into_iter().map(|(path, name)| {
            let target = Self { names_by_path: HashMap::from([(path.clone(), name)]) };
            (path, target)
        })
    }

    fn selected_rows(&self, snapshot: &NativeDirectorySnapshot) -> Vec<usize> {
        let mut key = String::new();
        snapshot.rows().filter(|&row| {
            path_key_into(&snapshot.table.paths[row], &mut key);
            self.contains_key(&key)
        }).collect()
    }

    pub(crate) fn selected_view(&self, snapshot: &NativeDirectorySnapshot) -> NativeDirectorySnapshot {
        snapshot.view(self.selected_rows(snapshot))
    }

    pub(crate) fn select(&self, snapshot: &NativeDirectorySnapshot) -> Option<NativeDirectorySnapshot> {
        let rows = self.selected_rows(snapshot);
        // Preserve logical-name recovery for targets excluded from the view.
        (rows.len() == self.names_by_path.len()).then(|| snapshot.view(rows))
    }

    fn retain(&self, rows: &mut Vec<Candidate>) {
        let mut matched = Vec::with_capacity(rows.len());
        let mut physical_matches = HashSet::new();
        let mut key = String::new();
        for row in rows.iter() {
            let mut matches = |path: &str| {
                path_key_into(path, &mut key);
                if let Some((key, _)) = self.names_by_path.get_key_value(key.as_str()) {
                    physical_matches.insert(key.as_str());
                    true
                } else {
                    false
                }
            };
            let contains = match row {
                Candidate::File(table, index) => matches(&table.paths[*index]),
                Candidate::Relation(group) => {
                    let mut contains = false;
                    for path in group.related_paths() {
                        contains |= matches(path);
                    }
                    contains
                }
            };
            matched.push(contains);
        }
        if physical_matches.len() == self.names_by_path.len() {
            let mut selected = matched.into_iter();
            rows.retain(|_| selected.next().unwrap());
            return;
        }
        let expected: HashSet<&str> = self
            .names_by_path
            .iter()
            .filter(|(path, _)| !physical_matches.contains(path.as_str()))
            .map(|(_, name)| name.as_str())
            .collect();
        let mut selected = matched.into_iter();
        rows.retain(|row| {
            let contains = selected.next().unwrap();
            contains || matches!(row, Candidate::Relation(group) if group.split_alias()
                .is_some_and(|name| expected.contains(name.as_str())))
        });
    }
}

impl NativeCandidateTable {
    fn append_speculative_files(&mut self, snapshot: &NativeDirectorySnapshot) {
        let mut pending: HashSet<_> = self
            .rows
            .iter()
            .filter_map(|row| match row {
                Candidate::Relation(group) => Some(group),
                _ => None,
            })
            .flat_map(|group| {
                let head = group.entry_path();
                group
                    .speculative_paths()
                    .filter(move |path| *path != head)
                    .map(path_key)
            })
            .collect();
        if pending.is_empty() {
            return;
        }
        let mut key = String::new();
        for row in &self.rows {
            if let Candidate::File(table, row) = row {
                path_key_into(&table.paths[*row], &mut key);
                pending.remove(key.as_str());
            }
        }
        if pending.is_empty() {
            return;
        }
        // Password resolution can introduce candidates after filesystem routing.
        // Borrow their original rows; no new enumeration, analysis or file I/O.
        for row in snapshot.rows() {
            path_key_into(&snapshot.table.paths[row], &mut key);
            if pending.remove(key.as_str()) {
                self.rows
                    .push(Candidate::File(Arc::clone(&snapshot.table), row));
                if pending.is_empty() {
                    break;
                }
            }
        }
    }

    fn relation_cache(&self, include_names: bool) -> RelationCache {
        collect_relation_cache(self.rows.iter().filter_map(|row| match row {
            Candidate::Relation(group) => Some(group),
            Candidate::File(..) => None,
        }), include_names)
    }

    fn relation_groups(
        &mut self,
        raw: &NativeDirectorySnapshot,
        filtered: &NativeDirectorySnapshot,
        targeted: Option<&NativeDirectorySnapshot>,
        cached: Option<&RelationCache>,
        reuse_embedded: bool,
    ) -> Vec<NativeRelationGroup> {
        let routed_view;
        let selection = if let Some(targeted) = targeted {
            targeted
        } else {
            routed_view = filtered.file_route_view(FILE_ROUTE_RELATIONS);
            &routed_view
        };
        let prepared = (reuse_embedded && targeted.is_some_and(|view| view.rows().len() == 1))
            .then_some(&mut self.prepared_zip_scan);
        let mut groups =
            build_native_candidate_groups_from_snapshot(raw, selection, cached, prepared);
        // Only an explicit selection can nominate files on other routes.
        // Relations can claim them as parts, but ordinary results stay on
        // their original route.
        if let Some(targeted) = targeted {
            let routed: HashSet<_> = targeted
                .rows()
                .filter(|&row| targeted.table.file_route(row) == FILE_ROUTE_RELATIONS)
                .map(|row| path_key(&targeted.table.paths[row]))
                .collect();
            groups.retain(|group| match group {
                NativeRelationGroup::Ordinary(row, _) => routed.contains(&row.path_key),
                _ => true,
            });
        }
        groups
    }

}

#[derive(Default)]
pub(crate) struct NativeDiscoveryRoutes {
    pub(crate) relations: Vec<(usize, bool)>,
    pub(crate) detected: Vec<usize>,
    embedded: Vec<usize>,
}

impl NativeDiscoveryRoutes {
    pub(crate) fn resolved_relations(&self) -> impl Iterator<Item = usize> + '_ {
        self.relations
            .iter()
            .filter_map(|&(index, confirmed)| confirmed.then_some(index))
    }
}

/// One file-level decision shared by all readers of this discovery scope.
#[derive(Clone, Copy, Default)]
pub(crate) enum EmbeddedAdmission {
    #[default]
    Disabled,
    All,
    MinimumBytes(f64),
}

impl EmbeddedAdmission {
    pub(crate) fn accepts(self, size: u64) -> bool {
        match self {
            Self::Disabled => false,
            Self::All => true,
            Self::MinimumBytes(minimum) => size > 0 && size as f64 >= minimum,
        }
    }
}

enum EmbeddedOutcome {
    Residual,
    Failed(Arc<io::Error>),
    Scan(Arc<NativeScanResult>),
}

#[derive(Default)]
pub(crate) struct NativeEmbeddedBatch {
    relation_cache: RelationCache,
    ids: Vec<usize>,
    // Both peer passes append to the table. Until volume resolution finishes,
    // every row after this prefix is supplemental, including later frontiers.
    primary_len: usize,
    peer_rows: Option<HashMap<usize, HashMap<String, Vec<usize>>>>,
    seen_paths: HashSet<String>,
    force_scan: bool,
    pending_volumes: Vec<PendingEmbeddedVolume>,
    excluded: HashSet<String>,
    claimed_ranges: HashMap<String, Vec<(u64, u64)>>,
}

struct PendingEmbeddedVolume {
    index: usize,
    anchor: Arc<VolumeAnchor>,
    scan: Option<Arc<NativeScanResult>>,
}

fn normalize_ranges(by_path: &mut HashMap<String, Vec<(u64, u64)>>) {
    for ranges in by_path.values_mut() {
        ranges.sort_unstable();
        // A contained or empty interval cannot extend coverage. Keep
        // increasing ends so the last preceding start answers a lookup.
        let mut end = 0;
        ranges.retain(|&(start, stop)| {
            if stop <= end || stop <= start {
                return false;
            }
            end = stop;
            true
        });
    }
}

impl NativeEmbeddedBatch {
    /// Whole-file exclusions also cover later nominations from the raw inventory.
    /// Only a new anchor within an already queued source can reopen its path.
    pub(crate) fn settled_paths<'a>(&'a self, table: &NativeCandidateTable) -> HashSet<&'a str> {
        let mut settled: HashSet<_> = self.excluded.iter().map(String::as_str).collect();
        let mut key = String::new();
        for row in &table.rows {
            path_key_into(row.path(), &mut key);
            settled.remove(key.as_str());
            if let Candidate::Relation(group) = row {
                for path in group.related_paths() {
                    path_key_into(path, &mut key);
                    settled.remove(key.as_str());
                }
            }
        }
        settled
    }

    fn claims_offset(&self, key: &str, offset: u64) -> bool {
        self.claimed_ranges.get(key).is_some_and(|ranges| {
            offset < super::embedded::covering_end(ranges, offset, |range| *range)
        })
    }

    fn record_outcome(&self, table: &NativeCandidateTable, position: usize, index: usize,
        outcome: EmbeddedOutcome, updates: &std::sync::Mutex<FrontierUpdates>,
    ) -> Option<EmbeddedPageRow> {
        let supplemental = index >= self.primary_len;
        let result = match outcome {
            EmbeddedOutcome::Residual => return None,
            EmbeddedOutcome::Failed(error) => Err(error),
            EmbeddedOutcome::Scan(scan) => {
                let path = table.rows[index].path();
                let retain_evidence = !table.read_scopes.is_empty() &&
                    (supplemental || scan.empty_middle.is_some() || scan.seven_zip_view_evidence.is_some());
                let interrupted = scan.seven_zip_view_evidence.as_deref()
                    .filter(|_| !table.relation_sources.is_empty());
                if !retain_evidence && !scan.has_candidates() && interrupted.is_none() { return None; }
                let key = path_key(path);
                if retain_evidence {
                    let mut update = updates.lock().unwrap();
                    if let Some(proof) = &scan.empty_middle {
                        update.empty_middles.insert(key.clone(), proof.clone());
                    }
                    if let Some(proof) = &scan.seven_zip_view_evidence {
                        update.view_evidence.insert(path.to_owned(), Arc::clone(proof));
                    }
                    if supplemental {
                        update.peer_scans.insert(key.clone(), scan.has_independent_archive().then(|| Arc::clone(&scan)));
                    }
                }
                if !scan.has_candidates() && interrupted.is_none() { return None; }
                let mut anchors = scan.relation_anchors(path, None);
                if let Some(proof) = interrupted {
                    anchors.extend(proof.interrupted.iter().cloned().map(|mut head| {
                        head.path = path.to_owned();
                        head
                    }));
                }
                // A concurrent writer can invalidate the plan before Watch
                // ever claims a group. Remember only the direction of this
                // edge, on the same generation as the cheap probe. A later
                // raw continuation still has to prove the complete relation.
                if let Candidate::File(facts, row) = &table.rows[index] {
                    if let Some(cell) = facts.relation_anchor_cells.get(*row).and_then(Option::as_ref) {
                        if anchors.iter().any(|a| a.multivolume && a.is_volume_entry()) {
                            CheapAnchor::remember_embedded_volume_entry(cell);
                        }
                    }
                }
                let has_claims = self.claimed_ranges.contains_key(&key);
                let independent = (has_claims || !anchors.is_empty()) && scan.has_independent_archive();
                if has_claims {
                    anchors.retain(|a| a.standalone || (!a.multivolume && a.needs_password)
                        || !self.claims_offset(&key, a.structure_offset.unwrap_or(0)));
                    if anchors.is_empty() && !independent { return None; }
                }
                if !anchors.is_empty() {
                    let mut update = updates.lock().unwrap();
                    for anchor in anchors {
                        let retain_scan = anchor.needs_password || independent;
                        update.volumes.push((position, PendingEmbeddedVolume {
                            index, anchor: Arc::new(anchor), scan: retain_scan.then(|| Arc::clone(&scan)),
                        }));
                    }
                    return None;
                }
                table.extend_path_keys(index, &mut updates.lock().unwrap().excluded, Some(key));
                Ok(scan)
            }
        };
        (!supplemental).then_some(EmbeddedPageRow { index, result })
    }
}

#[derive(Default)]
struct FrontierUpdates {
    empty_middles: HashMap<String, (crate::io::reader::PhysicalFileGeneration, std::ops::Range<u64>)>,
    view_evidence: HashMap<String, Arc<SevenZipViewEvidence>>,
    peer_scans: HashMap<String, Option<Arc<NativeScanResult>>>,
    volumes: Vec<(usize, PendingEmbeddedVolume)>,
    excluded: HashSet<String>,
}

fn scan_embedded_jobs<R: Send>(
    table: &NativeCandidateTable, batch: &NativeEmbeddedBatch,
    delivered: impl Fn(&str) -> Option<super::embedded::CompletedRanges> + Sync,
    project: impl Fn(&NativeCandidateTable, EmbeddedPageRow) -> io::Result<R> + Sync,
    updates: &std::sync::Mutex<FrontierUpdates>,
) -> std::io::Result<Vec<R>> {
    let cancellation = crate::io::cancellation::Cancellation::current();
    cancellation.check_io()?;
    let jobs = &batch.ids;
    let run = |position: usize| {
        let index = jobs[position];
        let (path, pe) = table.rows[index].embedded_source();
        let retention = match table.read_scopes.first() {
            None => ScanRetention::Archives,
            Some(_) if index >= batch.primary_len => ScanRetention::Peer,
            Some(scope) => match &table.rows[index] {
                Candidate::File(facts, row) if !facts.could_derive_view(*row, scope.probes) => ScanRetention::Archives,
                _ => ScanRetention::ViewEvidence,
            },
        };
        let outcome = scan_embedded_candidate(path, batch.force_scan, pe,
            table.prepared_zip_scan.as_ref(), retention, delivered(path));
        batch.record_outcome(table, position, index, outcome, updates)
            .map(|row| project(table, row))
    };
    let outcomes = dispatch::scan(0..jobs.len(), |&position| {
        table.embedded_size(jobs[position])
    }, &cancellation, run);
    cancellation.check_io()?;
    outcomes.into_iter().map(|(_, result)| result).collect()
}

impl EmbeddedOutcome {
    fn read_error(path: &str, error: Arc<io::Error>) -> Self {
        // Discovery proposals do not pin physical inputs. A peer may consume
        // one between its snapshot/password proof and any later read. Preserve
        // the typed error until this decision, across detection and policy
        // gates. Confirm the source itself departed: a missing spill/temp file
        // or a newly recreated input must still expose the original I/O error.
        // This extra metadata read occurs only on the NotFound error path.
        if error.kind() == io::ErrorKind::NotFound
            && std::fs::metadata(path)
                .is_err_and(|current| current.kind() == io::ErrorKind::NotFound)
        {
            Self::Residual
        } else {
            Self::Failed(error)
        }
    }
}

impl NativeEmbeddedBatch {
    pub(crate) fn len(&self) -> usize {
        self.ids.len()
    }

    /// Completing these scans can nominate more peers in this root.
    pub(crate) fn scan_frontier<R: Send>(
        &mut self, table: &mut NativeCandidateTable,
        delivered: impl Fn(&str) -> Option<super::embedded::CompletedRanges> + Sync,
        project: impl Fn(&NativeCandidateTable, EmbeddedPageRow) -> io::Result<R> + Sync,
    ) -> io::Result<Vec<R>> {
        let updates = std::sync::Mutex::new(FrontierUpdates::default());
        let results = scan_embedded_jobs(table, self, delivered, project, &updates)?;
        self.ids = Vec::new();
        let mut updates = updates.into_inner().unwrap();
        table.empty_middles.extend(updates.empty_middles);
        table.seven_zip_view_evidence.extend(updates.view_evidence);
        table.plain_peer_scans.extend(updates.peer_scans);
        self.excluded.extend(updates.excluded);
        // Preserve the order of multiple anchors from the same carrier.
        updates.volumes.sort_by_key(|(position, _)| *position);
        let first_new = self.pending_volumes.len();
        self.pending_volumes.extend(updates.volumes.into_iter().map(|(_, volume)| volume));
        self.enqueue_volume_peers(table, first_new);
        if self.ids.is_empty() {
            self.peer_rows = None;
            self.seen_paths = HashSet::new();
            table.prepared_zip_scan = None;
        }
        Ok(results)
    }

    // Volume evidence extends the same physical discovery frontier. Index raw
    // row references only when needed, then consume each source/stem once.
    fn enqueue_volume_peers(&mut self, table: &mut NativeCandidateTable, first_new: usize) {
        let pending = &self.pending_volumes[first_new..];
        if pending.is_empty() || table.relation_sources.is_empty()
            || self.peer_rows.as_ref().is_some_and(HashMap::is_empty) {
            return;
        }
        let mut selected = HashSet::new();
        let mut relations = HashMap::new();
        let mut path = String::new();
        // A merged request can have many independent directory tables. Look up
        // only views of this file's table, preserving overlapping selections.
        let sources = &table.relation_sources;
        let mut by_table = None;
        for item in pending {
            if !item.anchor.multivolume && !item.anchor.needs_password {
                continue;
            }
            let stem = catalog_stem(&item.anchor.path);
            match &table.rows[item.index] {
                Candidate::File(facts, row) => {
                    if let [snapshot] = sources.as_slice() {
                        if Arc::ptr_eq(facts, &snapshot.table) && snapshot.contains_row(*row) {
                            selected.insert((0, stem));
                        }
                        continue;
                    }
                    let views = by_table.get_or_insert_with(|| {
                        use crate::collections::SmallOrderedSet;
                        let mut views = HashMap::<_, SmallOrderedSet<_>>::new();
                        for (source, snapshot) in sources.iter().enumerate() {
                            views.entry(Arc::as_ptr(&snapshot.table)).or_default().insert(source);
                        }
                        views
                    });
                    if let Some(ids) = views.get(&Arc::as_ptr(facts)) {
                        for &source in ids.iter() {
                            if sources[source].contains_row(*row) {
                                selected.insert((source, stem.clone()));
                            }
                        }
                    }
                }
                Candidate::Relation(_) => {
                    relations.insert(path_key(&item.anchor.path), stem);
                }
            }
        }
        if !relations.is_empty() {
            // Several relation anchors can come from one carrier or one page.
            // Test their membership together, even when source views overlap.
            let mut matched = HashSet::new();
            for (source, snapshot) in table.relation_sources.iter().enumerate() {
                matched.clear();
                for row in snapshot.rows() {
                    path_key_into(&snapshot.table.paths[row], &mut path);
                    if let Some((key, stem)) = relations.get_key_value(path.as_str()) {
                        if matched.insert(key) {
                            selected.insert((source, stem.clone()));
                        }
                        if matched.len() == relations.len() {
                            break;
                        }
                    }
                }
            }
        }
        if selected.is_empty() { return; }
        let index = self.peer_rows.get_or_insert_with(|| {
            let existing: HashSet<_> = table.rows.iter().map(|row| path_key(row.path())).collect();
            let mut index = HashMap::<usize, HashMap<String, Vec<usize>>>::new();
            // Original candidates already bound every stem this frontier can
            // nominate; appended peers cannot introduce another filename stem.
            // Build this set only if a raw unknown peer actually exists.
            let mut candidate_stems = None;
            let mut stem = String::new();
            for (source, snapshot) in table.relation_sources.iter().enumerate() {
                let mut source_rows = HashMap::<String, Vec<usize>>::new();
                for row in snapshot.rows() {
                    if snapshot.table.is_dir(row) || !snapshot.table.relation_member_eligible(row)
                        || (!self.force_scan && snapshot.table.relation_anchors[row].as_ref().and_then(CheapAnchor::anchor).is_some()) {
                        continue;
                    }
                    let candidate = &snapshot.table.paths[row];
                    path_key_into(candidate, &mut path);
                    if existing.contains(path.as_str()) || self.excluded.contains(path.as_str())
                        || self.relation_cache.anchors.contains_key(path.as_str()) { continue; }
                    let stems = candidate_stems.get_or_insert_with(|| table.rows.iter()
                        .map(|row| catalog_stem(row.path()))
                        .collect::<HashSet<_>>());
                    catalog_stem_into(candidate, &mut stem);
                    if let Some(rows) = source_rows.get_mut(stem.as_str()) {
                        rows.push(row);
                    } else if stems.contains(stem.as_str()) {
                        source_rows.insert(stem.clone(), vec![row]);
                    }
                }
                if !source_rows.is_empty() {
                    index.insert(source, source_rows);
                }
            }
            index
        });
        for (source, stem) in selected {
            let Some(source_rows) = index.get_mut(&source) else { continue; };
            let Some(rows) = source_rows.remove(stem.as_str()) else { continue; };
            if source_rows.is_empty() {
                index.remove(&source);
            }
            let snapshot = &table.relation_sources[source];
            for row in rows {
                path_key_into(&snapshot.table.paths[row], &mut path);
                if self.excluded.contains(path.as_str()) || self.seen_paths.contains(path.as_str()) { continue; }
                self.seen_paths.insert(path.clone());
                let row_index = table.rows.len();
                table.rows.push(Candidate::File(Arc::clone(&snapshot.table), row));
                self.ids.push(row_index);
            }
        }
        if index.is_empty() {
            self.seen_paths = HashSet::new();
            *index = HashMap::new();
        }
    }

    fn encrypted_volume_paths<'a>(&'a self, table: &'a NativeCandidateTable) -> HashSet<&'a str> {
        let mut requests: HashSet<_> = self
            .pending_volumes
            .iter()
            .filter(|pending| pending.anchor.needs_password)
            .map(|pending| pending.anchor.path.as_str())
            .collect();
        if requests.is_empty() {
            return requests;
        }
        let selected: HashSet<_> = requests.iter().map(|path| path_key(path)).collect();
        let cache = &self.relation_cache;
        let mut key = String::new();
        let mut stem = String::new();
        for snapshot in &table.relation_sources {
            let stems: HashSet<_> = snapshot
                .rows()
                .filter_map(|row| {
                    let path = &snapshot.table.paths[row];
                    path_key_into(path, &mut key);
                    selected.contains(key.as_str()).then(|| catalog_stem(path))
                })
                .collect();
            if stems.is_empty() {
                continue;
            }
            for row in snapshot.rows() {
                if !snapshot.table.relation_member_eligible(row) {
                    continue;
                }
                let direct = snapshot.table.relation_anchors[row]
                    .as_ref()
                    .and_then(CheapAnchor::anchor);
                if cache.anchors.is_empty() && !direct.is_some_and(|anchor| anchor.needs_password) {
                    continue;
                }
                let path = &snapshot.table.paths[row];
                catalog_stem_into(path, &mut stem);
                if !stems.contains(stem.as_str()) {
                    continue;
                }
                path_key_into(path, &mut key);
                if self.excluded.contains(key.as_str()) {
                    continue;
                }
                let anchor = cache.anchors.get(key.as_str()).map(Arc::as_ref).or(direct);
                if anchor.is_some_and(|a| a.needs_password) {
                    requests.insert(path.as_str());
                }
            }
        }
        requests
    }

    /// One directed Relations call per source scope, using native scan facts.
    /// Standalone and sibling scan facts return to Embedded.
    pub(crate) fn resolve_volumes(
        mut self,
        table: &mut NativeCandidateTable,
        mut passwords: impl FnMut(&str) -> Arc<[Arc<str>]>,
    ) -> io::Result<Vec<EmbeddedVolumeOutcome>> {
        use crate::analysis_native::volume_anchor::resolve_encrypted_relation_anchor;
        if self.pending_volumes.is_empty() {
            return Ok(Vec::new());
        }
        let candidates: HashMap<_, _> = self.encrypted_volume_paths(table)
            .into_iter()
            .map(|path| (path_key(path), passwords(path)))
            .collect();
        drop(passwords);
        let mut cache = std::mem::take(&mut self.relation_cache);
        let mut pending = std::mem::take(&mut self.pending_volumes);
        let mut path_counts = HashMap::new();
        for item in &pending {
            *path_counts.entry(path_key(&item.anchor.path)).or_insert(0usize) += 1;
        }
        // Pending anchors and overrides already own their facts. Only look
        // through raw rows for peer anchors that still need to be imported.
        let mut external: HashSet<&str> = candidates.keys()
            .filter(|key| !path_counts.contains_key(*key) && !cache.anchors.contains_key(*key))
            .map(String::as_str)
            .collect();
        'sources: for snapshot in &table.relation_sources {
            if external.is_empty() {
                break;
            }
            for row in snapshot.rows() {
                let Some(anchor) = snapshot.table.relation_anchors[row]
                    .as_ref()
                    .and_then(CheapAnchor::shared_anchor) else { continue; };
                let key = path_key(&snapshot.table.paths[row]);
                if external.remove(key.as_str()) {
                    cache.anchors.insert(key, anchor.clone());
                    if external.is_empty() {
                        break 'sources;
                    }
                }
            }
        }
        let encrypted: Vec<_> = pending
            .iter_mut()
            .map(|item| &mut item.anchor)
            .filter(|anchor| anchor.needs_password)
            .filter_map(|anchor| {
                candidates
                    .get(&path_key(&anchor.path))
                    .map(|values| (anchor, values))
            })
            .chain(cache.anchors.iter_mut().filter_map(|(key, anchor)| {
                if anchor.needs_password && !path_counts.contains_key(key) {
                    candidates.get(key).map(|values| (anchor, values))
                } else {
                    None
                }
            }))
            .collect();
        let cancellation = crate::io::cancellation::Cancellation::current();
        cancellation.check_io()?;
        let matched = (|| {
            // Independent headers share the existing Rayon pool. Preserve the
            // request's cancellation on each worker, including expensive KDFs.
            encrypted
                .into_par_iter()
                .map(|(anchor, values)| {
                    cancellation.run(|| -> io::Result<_> {
                        let reader = anchor.open()?.probe_reader();
                        let (resolved, index) =
                            resolve_encrypted_relation_anchor(anchor, &reader, values, true, None)?;
                        if let Some(current) = Arc::get_mut(anchor) {
                            *current = resolved;
                        } else {
                            *anchor = Arc::new(resolved);
                        }
                        Ok(index.map(|index| {
                            (
                                (path_key(&anchor.path), anchor.structure_offset.unwrap_or(0)),
                                values[index].clone(),
                            )
                        }))
                    })
                })
                .collect::<io::Result<Vec<_>>>()
                .map(|rows| rows.into_iter().flatten().collect::<HashMap<_, _>>())
        })()?;
        drop(candidates);
        cancellation.check_io()?;
        // Own one scan reference and one sparse resolution table per physical
        // carrier. Project its hits/candidates only after every head is resolved.
        let mut fallback_scans = BTreeMap::new();
        let mut anchors = Vec::new();
        // Frontier updates were sorted by job position. All anchors from
        // one scan are adjacent, including on carriers with many signatures.
        let mut last_projected = None;
        for item in pending {
            let key = path_key(&item.anchor.path);
            let mut anchor = item.anchor;
            if anchor.standalone || (!anchor.multivolume && anchor.needs_password) {
                if !anchor.standalone && anchor.rar5_encryption.is_some() {
                    // Relations decides whether these public header facts have
                    // peers. Keep the ordinary fallback until that decision.
                    anchors.push(anchor.clone());
                }
                let offset = anchor.structure_offset.unwrap_or(0);
                let password = if matched.is_empty() || item.scan.is_none() {
                    None
                } else {
                    matched.get(&(key.clone(), offset)).cloned()
                };
                if path_counts[&key] == 1 {
                    self.excluded.insert(key);
                }
                if let Some(scan) = item.scan {
                    let (_, resolutions) = fallback_scans
                        .entry(item.index)
                        .or_insert_with(|| (scan, HashMap::new()));
                    resolutions.insert(
                        offset, RarInputResolution::from_anchor(&anchor, password),
                    );
                }
                continue;
            }
            // Encrypted RAR exposes its split role only after password
            // resolution. Apply the same ownership evidence at that point.
            if !anchor.multivolume
                || !self.claims_offset(&key, anchor.structure_offset.unwrap_or(0))
            {
                Arc::make_mut(&mut anchor).flags |= EMBEDDED_VOLUME;
                anchors.push(anchor);
            }
            // Project once after Relations; the planner combines logical inputs
            // sharing this carrier under the existing multi-segment task.
            if let Some(scan) = item
                .scan
                .filter(|scan| last_projected.replace(item.index) != Some(item.index) && scan.has_independent_archive())
            {
                fallback_scans
                    .entry(item.index)
                    .or_insert_with(|| (scan, HashMap::new()));
            }
        }
        drop(path_counts);
        let mut fallback: Vec<_> = fallback_scans
            .into_iter()
            .map(|(index, (scan, resolutions))| EmbeddedVolumeOutcome::Embedded {
                index,
                scan: ResolvedEmbeddedScan { scan, resolutions },
            })
            .collect();
        if anchors.is_empty() {
            fallback.retain(|row| row.index() < self.primary_len);
            return Ok(fallback);
        }
        if !table.read_scopes.is_empty() {
            for anchor in &anchors {
                table.plain_volume_anchors.entry(path_key(&anchor.path)).or_default().push(anchor.clone());
            }
        }
        let sources = &table.relation_sources;
        // Only these newly discovered slices may re-enter a claimed carrier.
        // Other files retain the existing whole-file ownership exclusion.
        let anchor_paths: HashSet<_> = anchors.iter().map(|a| path_key(&a.path)).collect();
        self.excluded.retain(|key| !anchor_paths.contains(key));
        let excluded = &self.excluded;
        let mut groups = resolve_embedded_volumes(sources, anchors, excluded, cache);
        let mut covered = HashMap::<_, Vec<_>>::new();
        if !fallback.is_empty() || groups.len() > 1 {
            for (head, end) in groups.iter().filter_map(NativeRelationGroup::required_prefix) {
                // The outer head itself is not part of its interior.
                let start = head.structure_offset.unwrap_or(0);
                covered.entry(path_key(&head.path)).or_default().push((start + 1, end));
            }
            normalize_ranges(&mut covered);
        }
        if !covered.is_empty() || !self.claimed_ranges.is_empty() {
            groups.retain(|group| group.entry_anchor().is_none_or(|a| {
                let key = path_key(&a.path);
                // Do not rematerialize an unpaired hint on a disk already
                // considered by Relations. Closed archives retain their role.
                if matches!(group, NativeRelationGroup::Ordinary(_, false)) && !a.standalone && !a.needs_password
                    && self.claimed_ranges.contains_key(&key) {
                    return false;
                }
                let at = a.structure_offset.unwrap_or(0);
                !covered.get(&key).is_some_and(|ranges| at < super::embedded::covering_end(ranges, at, |r| *r))
            }));
        }
        if self.primary_len < table.rows.len() {
            // Ownership is physical: a related carrier may also hold a second
            // split head. Keep its connected groups before cleanup can own the
            // carrier, without promoting unrelated same-stem archives.
            let requested: HashSet<_> = table.rows[..self.primary_len].iter()
                .map(|row| path_key(row.path())).collect();
            let owned: HashSet<_> = crate::relations::retain_connected_groups(&mut groups, &requested).collect();
            fallback.retain(|row| row.index() < self.primary_len
                || owned.contains(&path_key(table.rows[row.index()].path())));
        }
        let mut grouped_ranges = HashMap::new();
        let mut seen_facts = HashSet::new();
        for group in groups.iter().filter(|group| group.unresolved_password_group()) {
            group.collect_source_ranges(&anchor_paths, &mut grouped_ranges, &mut seen_facts);
        }
        for ranges in grouped_ranges.values_mut() {
            ranges.sort_unstable();
        }
        for row in &mut fallback {
            if let EmbeddedVolumeOutcome::Embedded { index, scan } = row {
                let key = path_key(table.rows[*index].path());
                if let Some(spans) = covered.get(&key) {
                    Arc::make_mut(&mut scan.scan).remove_covered(spans);
                }
                if let Some(ranges) = grouped_ranges.get(&key) {
                    scan.resolutions.retain(|offset, _| {
                        ranges.binary_search_by_key(offset, |(start, _)| *start).is_err()
                    });
                }
            }
        }
        for group in groups {
            // Keep the decrypted head's password request-local. Execution uses
            // LogicalArchiveInput's existing proof instead of deriving it again.
            let password = group
                .entry_anchor()
                .filter(|_| !matched.is_empty())
                .and_then(|anchor| {
                    matched.get(&(path_key(&anchor.path), anchor.structure_offset.unwrap_or(0)))
                })
                .cloned();
            let index = table.rows.len();
            table.rows.push(Candidate::Relation(group));
            fallback.push(EmbeddedVolumeOutcome::Relation {
                index,
                password,
            });
        }
        Ok(fallback)
    }
}

impl NativeCandidateTable {
    // Physical projection is complete. Read scopes own the snapshots they
    // still need and share only the sparse evidence maps with later views.
    pub(crate) fn take_read_scopes(&mut self) -> Vec<ReadScope> {
        self.rows = Vec::new();
        self.relation_sources = Vec::new();
        self.prepared_zip_scan = None;
        std::mem::take(&mut self.read_scopes)
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.rows.extend(other.rows);
        self.read_scopes.extend(other.read_scopes);
        for snapshot in other.relation_sources {
            if self.relation_sources.last().is_none_or(|last| !last.same_view(&snapshot)) {
                self.relation_sources.push(snapshot);
            }
        }
        self.volume_seeds.extend(other.volume_seeds);
        self.volume_entry_peers.extend(other.volume_entry_peers);
    }

    #[cfg(test)]
    pub(crate) fn from_directory(
        raw: &NativeDirectorySnapshot,
        filtered: &NativeDirectorySnapshot,
        targets: Option<&FileTargets>,
        deep: bool,
    ) -> Self {
        let targets = targets.map(|targets| (targets, targets.selected_view(filtered)));
        Self::from_directory_with_shared_zip_scan(
            raw, filtered, targets.as_ref().map(|(targets, rows)| (*targets, rows)), deep, false, false,
        )
    }

    pub(crate) fn from_directory_with_shared_zip_scan(
        raw: &NativeDirectorySnapshot,
        filtered: &NativeDirectorySnapshot,
        targets: Option<(&FileTargets, &NativeDirectorySnapshot)>,
        deep: bool,
        reuse_embedded: bool,
        opaque_peers: bool,
    ) -> Self {
        debug_assert!(raw.rows().zip(raw.rows().skip(1)).all(|(a, b)| a < b));
        let mut table = Self::default();
        // Only a complete physical selection can narrow Relations. Otherwise
        // it must still try split aliases from the original filtered view.
        let selected = targets.and_then(|(targets, selected)| {
            (selected.rows().len() == targets.names_by_path.len()).then_some(selected)
        });
        let groups = if deep { Vec::new() } else {
            table.relation_groups(raw, filtered, selected, None, reuse_embedded)
        };
        // Embedded is the only producer in deep mode. Keep raw peers for
        // directed volume recovery on both discovery paths.
        let selected = selected.unwrap_or(filtered);
        let file_rows = || {
            selected.rows().filter(|&row| !selected.table.is_dir(row)
                && (deep || selected.table.file_route(row) != FILE_ROUTE_RELATIONS))
        };
        let file_capacity = if groups.is_empty() {
            selected.rows().len()
        } else {
            file_rows().count()
        };
        table.rows.reserve_exact(groups.len() + file_capacity);
        table.rows.extend(groups.into_iter().map(Candidate::Relation));
        table.rows.extend(file_rows()
            .map(|row| Candidate::File(Arc::clone(&selected.table), row)));
        if let Some((targets, _)) = targets {
            targets.retain(&mut table.rows);
            if deep || opaque_peers || (raw.watch_peers.is_some() && filtered.rows().any(|row|
                filtered.table.relation_anchors[row].as_ref().is_some_and(CheapAnchor::has_embedded_volume_entry))) {
                table.find_volume_entry_peers(filtered, targets, opaque_peers);
            }
        }
        if !deep {
            table.append_speculative_files(raw);
        }
        table.relation_sources.push(raw.clone());
        table
    }

    // An explicitly selected raw continuation may have no signature. Use
    // existing split-entry evidence, plus eligible opaque peers when a
    // configured view can hide the other disk, within the targeted stem.
    fn find_volume_entry_peers(&mut self, filtered: &NativeDirectorySnapshot, targets: &FileTargets, opaque_peers: bool) {
        if self.rows.is_empty() || self.rows.len() >= filtered.rows().len() {
            return;
        }
        let stems: HashSet<_> = self.rows.iter().filter_map(|candidate| {
            let Candidate::File(facts, row) = candidate else { return None; };
            facts.relation_anchors[*row].as_ref().and_then(CheapAnchor::anchor).is_none()
                .then(|| catalog_stem(candidate.path()))
        }).collect();
        if stems.is_empty() {
            return;
        }
        let facts = &filtered.table;
        let mut stem = String::new();
        let mut key = String::new();
        for row in filtered.rows() {
            let probe = facts.relation_anchors[row].as_ref();
            if !facts.relation_member_eligible(row) || !(probe.is_some_and(CheapAnchor::has_embedded_volume_entry)
                || probe.and_then(CheapAnchor::anchor).map_or(opaque_peers, |a| a.multivolume && a.is_volume_entry()))
            {
                continue;
            }
            let path = &facts.paths[row];
            catalog_stem_into(path, &mut stem);
            if !stems.contains(stem.as_str()) { continue; }
            path_key_into(path, &mut key);
            if !targets.contains_key(&key) {
                self.volume_entry_peers.push((Arc::clone(facts), row));
            }
        }
    }

    /// Decrypt only nominated RAR families. Until the hidden main header is
    /// read, an encrypted RAR5 file can be either the entry or a continuation.
    /// Keep the resulting byte facts in the same request-local relation cache.
    pub(crate) fn encrypted_rar_anchors(&self) -> Vec<crate::analysis_native::volume_anchor::VolumeAnchor> {
        let mut stems = HashSet::new();
        let mut anchors: HashMap<_, _> = self.rows.iter().filter_map(|row| match row {
            Candidate::Relation(group) => group.entry_anchor()
                .filter(|a| a.format == "rar" && a.needs_password)
                .map(|a| {
                    if !a.standalone {
                        stems.insert(catalog_stem(&a.path));
                    }
                    (path_key(&a.path), a.clone())
                }),
            _ => None,
        }).collect();
        if stems.is_empty() { return anchors.into_values().collect(); }
        for snapshot in &self.relation_sources {
            for row in snapshot.rows() {
                if !snapshot.table.relation_member_eligible(row) { continue; }
                let Some(anchor) = snapshot.table.relation_anchors[row].as_ref()
                    .and_then(CheapAnchor::anchor)
                    .filter(|a| a.format == "rar" && a.needs_password)
                    .filter(|a| stems.contains(&catalog_stem(&a.path))) else { continue; };
                anchors.entry(path_key(&anchor.path)).or_insert_with(|| anchor.clone());
            }
        }
        anchors.into_values().collect()
    }

    /// Replace the relation evidence for one table after a password is found.
    pub(crate) fn retry_relations(
        &mut self,
        raw_snapshot: &NativeDirectorySnapshot,
        filtered_snapshot: &NativeDirectorySnapshot,
        targets: Option<&FileTargets>,
        anchors: impl IntoIterator<Item = crate::analysis_native::volume_anchor::VolumeAnchor>,
        departed: &HashSet<String>,
    ) {
        let mut cached = self.relation_cache(true);
        let mut previous: HashSet<_> = cached.anchors.iter()
            .filter(|(_, a)| a.needs_password && a.rar5_encryption.is_some())
            .map(|(path, _)| path.clone()).collect();
        cached.anchors.extend(anchors.into_iter().map(|a| (path_key(&a.path), Arc::new(a))));
        let current_snapshots = (!departed.is_empty()).then(|| {
            (
                raw_snapshot.without_path_keys(departed),
                filtered_snapshot.without_path_keys(departed),
            )
        });
        let (raw, filtered) = current_snapshots
            .as_ref()
            .map(|(raw, filtered)| (raw, filtered))
            .unwrap_or((raw_snapshot, filtered_snapshot));
        let selected = targets.and_then(|targets| targets.select(filtered));
        let groups = self.relation_groups(
            raw,
            filtered,
            selected.as_ref(),
            Some(&cached),
            false,
        );
        for group in &groups {
            for path in group.part_paths().chain([group.entry_path()]) {
                previous.remove(&path_key(path));
            }
        }
        // A recovered continuation is not a standalone task, but still
        // nominates same-stem opaque carriers when the head is embedded.
        for row in raw.rows() {
            if previous.is_empty() { break; }
            let key = path_key(&raw.table.paths[row]);
            if previous.remove(&key) && cached.anchors.get(&key).is_some_and(|a|
                a.multivolume && !a.needs_password && !a.is_volume_entry()) {
                self.volume_seeds.push((Arc::clone(&raw.table), row, cached.anchors.remove(&key).unwrap()));
            }
        }
        self.rows.retain(|row| matches!(row, Candidate::File(..)));
        let mut replacement = Vec::with_capacity(groups.len() + self.rows.len());
        replacement.extend(groups.into_iter().map(Candidate::Relation));
        replacement.append(&mut self.rows);
        self.rows = replacement;
        if let Some(targets) = targets {
            targets.retain(&mut self.rows);
        }
        self.append_speculative_files(raw);
    }

    pub(crate) fn dedupe(&mut self, unique_files: bool) {
        // A lossless worker manifest has already reserved distinct names
        // using the same NT case mapping. Relation entries can still overlap.
        if self.rows.len() < 2 || (unique_files && self.rows.iter().all(|row| matches!(row, Candidate::File(..)))) {
            return;
        }
        let mut positions: HashMap<String, usize> = HashMap::new();
        let mut unique_len = 0;
        for index in 0..self.rows.len() {
            // Relations has already grouped alternative layouts by entry.
            // Independent heads can share both a display name and every
            // continuation candidate. Only collapse routes to the same entry.
            let key = path_key(self.rows[index].path());
            match positions.entry(key) {
                Entry::Occupied(existing) => {
                    let position = *existing.get();
                    if candidate_rank(&self.rows[index]) > candidate_rank(&self.rows[position]) {
                        self.rows.swap(position, index);
                    }
                }
                Entry::Vacant(slot) => {
                    slot.insert(unique_len);
                    if unique_len != index {
                        self.rows.swap(unique_len, index);
                    }
                    unique_len += 1;
                }
            }
        }
        self.rows.truncate(unique_len);
    }

    pub(crate) fn candidate(&self, index: usize) -> io::Result<&Candidate> {
        self.rows.get(index).ok_or_else(|| io::Error::other(index.to_string()))
    }

    pub(crate) fn extend_path_keys(&self, index: usize, paths: &mut HashSet<String>, file_key: Option<String>) {
        match &self.rows[index] {
            Candidate::File(table, index) => {
                paths.insert(file_key.unwrap_or_else(|| path_key(&table.paths[*index])));
            }
            Candidate::Relation(group) => paths.extend(group.related_paths().map(path_key)),
        }
    }

    pub(crate) fn resolve(&self, include_embedded: bool) -> std::io::Result<NativeDiscoveryRoutes> {
        let cancellation = crate::io::cancellation::Cancellation::current();
        cancellation.check_io()?;
        let mut routes = NativeDiscoveryRoutes::default();
        let mut relation_residual = Vec::new();
        for (index, row) in self.rows.iter().enumerate() {
            let Candidate::Relation(group) = row else {
                continue;
            };
            let data = group.candidate_data();
            if !data.relation_confirmed
                && (data.needs_password
                    || (data.multivolume && (data.is_split || data.structural_non_head)))
            {
                routes.relations.push((index, false));
            } else if data.relation_confirmed && crate::formats::supports_volume_relations(data.format_hint) {
                routes.relations.push((index, true));
                if include_embedded && group.entry_anchor().is_some_and(super::root::RootRoute::zip_directory_belongs_to_later_archive) {
                    routes.embedded.push(index);
                }
            } else if include_embedded && super::root::RootRoute::from_facts(group.entry_anchor(), None) != super::root::RootRoute::PeImage {
                relation_residual.push(index);
            }
        }
        cancellation.check_io()?;
        if routes.relations.len() == self.rows.len() {
            return Ok(routes);
        }
        // Only other discovery routes consume the path claims. When Relations
        // covers the entire batch, no normalized path copies are needed here.
        // Both confirmed ownership and an unresolved relation exclude the
        // path from ordinary detection. Speculative peers can still re-enter.
        let mut excluded = HashSet::new();
        let mut speculative = HashSet::new();
        let mut detection_residual = Vec::new();
        for &(index, confirmed) in &routes.relations {
            let Candidate::Relation(group) = &self.rows[index] else {
                unreachable!();
            };
            if confirmed {
                excluded.extend(group.owned_paths().map(path_key));
                if include_embedded {
                    speculative.extend(group.speculative_paths()
                        .filter(|path| *path != group.entry_path()).map(path_key));
                }
            } else {
                excluded.extend(group.related_paths().map(path_key));
            }
        }
        // Ordinary detection uses only the leading structure already read by
        // the filesystem probe. Embedded discovery owns carrier boundaries.
        for (index, row) in self.rows.iter().enumerate() {
            let Candidate::File(table, file_index) = row else { continue; };
            if table.file_route(*file_index) != FILE_ROUTE_DETECTION {
                continue;
            }
            cancellation.check_io()?;
            let anchor = table.relation_anchors[*file_index].as_ref().and_then(CheapAnchor::anchor);
            if super::root::RootRoute::from_facts(anchor, None) == super::root::RootRoute::Detection {
                let key = path_key(&table.paths[*file_index]);
                // A standalone stream may share a source with an opaque
                // volume choice. The latter does not prove exclusive ownership.
                excluded.insert(key);
                routes.detected.push(index);
            } else if include_embedded {
                detection_residual.push(index);
            }
        }
        cancellation.check_io()?;
        if !include_embedded { return Ok(routes); }
        // Preserve the former stage order: filesystem residuals, Relations
        // residuals, then Detection residuals.
        let unconstrained = excluded.is_empty() && speculative.is_empty();
        let mut key = String::new();
        for (index, row) in self.rows.iter().enumerate() {
            if let Candidate::File(table, file_index) = row {
                let residual = table.file_route(*file_index) == FILE_ROUTE_RESIDUAL;
                if unconstrained {
                    if residual {
                        routes.embedded.push(index);
                    }
                    continue;
                }
                if !residual && speculative.is_empty() {
                    continue;
                }
                path_key_into(&table.paths[*file_index], &mut key);
                if speculative.contains(&key) || (residual && !excluded.contains(&key)) {
                    routes.embedded.push(index);
                }
            }
        }
        for index in relation_residual {
            if let Candidate::Relation(group) = &self.rows[index] {
                if excluded.is_empty() || group.related_paths().all(|path| {
                    path_key_into(path, &mut key);
                    !excluded.contains(&key)
                }) {
                    routes.embedded.push(index);
                }
            }
        }
        if unconstrained {
            routes.embedded.extend(detection_residual);
            return Ok(routes);
        }
        for index in detection_residual {
            if let Candidate::File(table, file_index) = &self.rows[index] {
                path_key_into(&table.paths[*file_index], &mut key);
                if !speculative.contains(&key) && !excluded.contains(&key) {
                    routes.embedded.push(index);
                }
            }
        }
        Ok(routes)
    }

    pub(crate) fn deep_routes(&self) -> NativeDiscoveryRoutes {
        NativeDiscoveryRoutes { embedded: (0..self.rows.len()).collect(), ..Default::default() }
    }

    pub(crate) fn scan_bytes(&self) -> u64 {
        (0..self.rows.len()).fold(0u64, |sum, index| sum.saturating_add(self.embedded_size(index)))
    }

    fn embedded_size(&self, index: usize) -> u64 {
        match &self.rows[index] {
            Candidate::File(table, row) => table.size(*row),
            Candidate::Relation(group) => group.entry_size(),
        }.unwrap_or(0)
    }

    pub(crate) fn residual_files<'a>(&'a self, routes: &'a NativeDiscoveryRoutes)
        -> impl Iterator<Item = (&'a str, u64)> + 'a {
        routes.embedded.iter().map(|&i| (self.rows[i].path(), self.embedded_size(i)))
    }

    fn append_entry_peers(&mut self, batch: &mut NativeEmbeddedBatch) {
        if !self.volume_entry_peers.is_empty() {
            let mut seen: HashSet<_> = self.rows.iter().map(|row| path_key(row.path())).collect();
            for (facts, row) in std::mem::take(&mut self.volume_entry_peers) {
                if seen.insert(path_key(&facts.paths[row])) {
                    let index = self.rows.len();
                    self.rows.push(Candidate::File(facts, row));
                    batch.ids.push(index);
                }
            }
        }
    }

    /// Finish primary projection before calling: only embedded/relation rows survive.
    pub(crate) fn prepare_embedded(
        &mut self,
        routes: &mut NativeDiscoveryRoutes,
        admission: EmbeddedAdmission,
        deep: bool,
    ) -> NativeEmbeddedBatch {
        let mut ids = std::mem::take(&mut routes.embedded);
        match admission {
            EmbeddedAdmission::Disabled => ids.clear(),
            EmbeddedAdmission::MinimumBytes(_) => ids.retain(|&i| admission.accepts(self.embedded_size(i))),
            EmbeddedAdmission::All if deep => {
                let mut batch = NativeEmbeddedBatch { ids, primary_len: self.rows.len(), force_scan: true, ..Default::default() };
                self.append_entry_peers(&mut batch);
                return batch;
            }
            EmbeddedAdmission::All => {}
        }
        if ids.is_empty() && self.volume_seeds.is_empty() {
            // Physical discovery has finished. Exact read views can still
            // contribute independent archives and mixed-volume proposals.
            let read_scopes = std::mem::take(&mut self.read_scopes);
            let mut plain_volume_anchors = std::mem::take(&mut self.plain_volume_anchors);
            if !read_scopes.is_empty() {
                for (key, anchor) in self.relation_cache(false).anchors {
                    plain_volume_anchors.entry(key).or_default().push(anchor);
                }
            }
            *self = Self { read_scopes, plain_volume_anchors, ..Self::default() };
            return NativeEmbeddedBatch::default();
        }
        let mut excluded = HashSet::new();
        for index in routes.resolved_relations().filter(|&index| {
            !matches!(&self.rows[index], Candidate::Relation(group) if group.is_incomplete())
        }).chain(routes.detected.iter().copied()) {
            self.extend_path_keys(index, &mut excluded, None);
        }
        // Keep only the evidence used by volume recovery, not resolved groups
        // and their execution metadata from every root. Raw snapshots still
        // supply all eligible peers; primary decisions have been projected.
        let relation_cache = self.relation_cache(true);
        if !self.read_scopes.is_empty() {
            for (key,anchor) in &relation_cache.anchors {
                self.plain_volume_anchors.entry(key.clone()).or_default().push(anchor.clone());
            }
        }
        let mut claimed_ranges = HashMap::new();
        let mut scanned_paths = None;
        let mut seen_facts = HashSet::new();
        for index in routes.resolved_relations() {
            if let Candidate::Relation(group) = &self.rows[index] {
                let scanned_paths = scanned_paths.get_or_insert_with(|| {
                    ids.iter()
                        .map(|&index| path_key(self.rows[index].path()))
                        .collect()
                });
                group.collect_source_ranges(scanned_paths, &mut claimed_ranges, &mut seen_facts);
                // Candidate membership is a lease, not exclusive ownership.
                // Independent heads may need the same peer domains.
                // The confirmed head is not an alternative peer. A genuinely
                // new slice in that carrier re-enters via anchor_paths above.
                let head = group.entry_path();
                for path in group.speculative_paths().filter(|path| *path != head) {
                    excluded.remove(&path_key(path));
                }
            }
        }
        normalize_ranges(&mut claimed_ranges);
        if ids.len() != self.rows.len() {
            // A single route already follows table order. Only interleaved
            // routes need a reverse index to preserve their scan order.
            let positions = (!ids.is_sorted()).then(|| {
                ids.iter().enumerate().map(|(pos, &id)| (id, pos)).collect::<HashMap<_, _>>()
            });
            let mut rows = Vec::with_capacity(ids.len());
            for (index, row) in std::mem::take(&mut self.rows).into_iter().enumerate() {
                if rows.len() == ids.len() { break; }
                let position = match &positions {
                    Some(map) => map.get(&index).copied(),
                    None => (ids[rows.len()] == index).then_some(rows.len()),
                };
                let Some(position) = position else { continue; };
                ids[position] = rows.len();
                rows.push(row);
            }
            self.rows = rows;
        }
        let mut pending_volumes = Vec::with_capacity(self.volume_seeds.len());
        for (facts, row, anchor) in std::mem::take(&mut self.volume_seeds) {
            let index = self.rows.len();
            self.rows.push(Candidate::File(facts, row));
            pending_volumes.push(PendingEmbeddedVolume { index, anchor, scan: None });
        }
        let mut batch = NativeEmbeddedBatch {
            relation_cache,
            pending_volumes,
            excluded,
            claimed_ranges,
            ids,
            primary_len: self.rows.len(),
            force_scan: deep,
            ..Default::default()
        };
        if !matches!(admission, EmbeddedAdmission::Disabled) {
            self.append_entry_peers(&mut batch);
            batch.enqueue_volume_peers(self, 0);
        }
        batch
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanRetention {
    Archives,
    ViewEvidence,
    Peer,
}

fn scan_embedded_candidate(
    path: &str,
    force_scan: bool,
    pe_state: Option<PeState>,
    prepared_zip_scan: Option<&PreparedZipScan>,
    retention: ScanRetention,
    delivered: Option<super::embedded::CompletedRanges>,
) -> EmbeddedOutcome {
    if path.is_empty() {
        return EmbeddedOutcome::Residual;
    }
    if !force_scan {
        // Only residuals reach Embedded. Consume refined native facts; filename
        // extensions never establish executable identity or SFX policy.
        let is_pe = match pe_state {
            Some(PeState::Confirmed) => true,
            Some(PeState::None) => false,
            Some(PeState::Candidate) | None => match inspect_pe_image_native(path) {
                Ok(PeProbe::Confirmed(_)) => true,
                Ok(_) => false,
                Err(error) => return EmbeddedOutcome::read_error(path, Arc::new(error)),
            },
        };
        if is_pe {
            return EmbeddedOutcome::Residual;
        }
    }
    let keep_scan = |scan: &NativeScanResult| scan.has_candidates() || scan.seven_zip_view_evidence.is_some() || match retention {
        ScanRetention::Archives => false,
        ScanRetention::ViewEvidence => scan.empty_middle.is_some(),
        ScanRetention::Peer => true,
    };
    if let Some(scan) = prepared_zip_scan.and_then(|prepared| prepared.reuse(path)) {
        return if keep_scan(&scan) { EmbeddedOutcome::Scan(scan) } else { EmbeddedOutcome::Residual };
    }
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) => return EmbeddedOutcome::read_error(path, Arc::new(error)),
    };
    if !metadata.is_file() || metadata.len() == 0 {
        return EmbeddedOutcome::Residual;
    }
    #[cfg(test)]
    peer_scan_tests::record_scan(path);
    let result = if retention == ScanRetention::Archives && delivered.is_none() {
        scan_embedded_path(path)
    } else {
        super::embedded::scan_physical(path, delivered)
    };
    match result {
        Ok(scan) if keep_scan(&scan) => EmbeddedOutcome::Scan(Arc::new(scan)),
        Ok(_) => EmbeddedOutcome::Residual,
        Err(error) => EmbeddedOutcome::read_error(path, Arc::new(error)),
    }
}

fn candidate_rank(row: &Candidate) -> (u8, usize, usize) {
    match row {
        Candidate::File(..) => (1, 0, 1),
        Candidate::Relation(group) => {
            let data = group.candidate_data();
            let count = data.parts_len();
            (
                if data.is_split && !data.needs_password {
                    2
                } else {
                    1
                },
                if data.is_split { count } else { 0 },
                count,
            )
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/discovery/peer_scan_tests.rs"]
mod peer_scan_tests;
