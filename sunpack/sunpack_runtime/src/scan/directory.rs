use crate::io::directory_errors::{DirectoryReadError, DirectoryReadErrors};
use rayon::prelude::*;
use std::collections::{hash_map::Entry, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use crate::postprocess::FileBaseline;
use super::catalog::{catalog_stem, CatalogInput, CatalogRow, NativeWatchObservation, ScopeCatalog};
use super::path_filter::{FilterPath, PathRule, PathRuleScratch};
use super::scope::NativeDiscoveryScope;
use crate::core::config::NumericBounds;
use std::borrow::Cow;
use crate::analysis_native::volume_anchor::{
    cheap_fast_probe_pool, probe_volume_anchor_from_head, probe_volume_anchor_path_cheap,
    probe_volume_anchor_record_cheap, CheapAnchor, CheapAnchorCell, ZIP_LOCAL_HEADER,
};
use crate::io::reader::{capture_file_generation, PhysicalFileGeneration};
use crate::io::resource_lifecycle::{NativeReadScope, PromotionCompletion};
use crate::path_keys::relative_to;

#[derive(Debug, Default, Clone)]
pub(crate) struct DirectoryEntryRecord {
    pub(crate) path: String,
    pub(super) is_dir: bool,
    pub(super) size: Option<u64>,
    pub(super) mtime_ns: Option<u64>,
    pub(super) relation_member_eligible: bool,
    pub(super) relation_anchor: Option<CheapAnchor>,
}

#[derive(Debug)]
pub(crate) struct DirectorySnapshotTable {
    scan_errors: Vec<DirectoryReadError>,
    pub(crate) paths: Vec<String>,
    sizes: Vec<u64>,
    mtimes_ns: Vec<u64>,
    pub(crate) relation_anchors: Vec<Option<CheapAnchor>>,
    pub(crate) relation_anchor_cells: Vec<Option<CheapAnchorCell>>,
    row_flags: Vec<u8>,
}

const DIRECTORY_ROUTE: u8 = 0;
pub(crate) const FILE_ROUTE_RELATIONS: u8 = 1;
pub(crate) const FILE_ROUTE_DETECTION: u8 = 2;
pub(crate) const FILE_ROUTE_RESIDUAL: u8 = 3;
const ROUTE_MASK: u8 = 0b11;
const RELATION_ELIGIBLE: u8 = 1 << 2;
const HAS_SIZE: u8 = 1 << 3;
const HAS_MTIME: u8 = 1 << 4;

impl DirectorySnapshotTable {
    pub(crate) fn could_derive_view(&self, row: usize, probes: crate::io::view::ViewProbes) -> bool {
        !self.is_dir(row) && probes.could_derive(self.size(row),
            self.relation_anchors[row].as_ref().map_or(0, CheapAnchor::probe_evidence))
    }

    pub(crate) fn size(&self, row: usize) -> Option<u64> {
        (self.row_flags[row] & HAS_SIZE != 0).then_some(self.sizes[row])
    }

    fn mtime_ns(&self, row: usize) -> Option<u64> {
        (self.row_flags[row] & HAS_MTIME != 0).then_some(self.mtimes_ns[row])
    }

    pub(crate) fn file_route(&self, row: usize) -> u8 {
        self.row_flags[row] & ROUTE_MASK
    }

    pub(crate) fn is_dir(&self, row: usize) -> bool {
        self.file_route(row) == DIRECTORY_ROUTE
    }

    pub(crate) fn relation_member_eligible(&self, row: usize) -> bool {
        self.row_flags[row] & RELATION_ELIGIBLE != 0
    }
}

#[derive(Clone)]
pub(crate) struct NativeDirectorySnapshot {
    pub(crate) table: Arc<DirectorySnapshotTable>,
    pub(crate) watch_peers: Option<Arc<WatchMembers>>,
    // An unfiltered snapshot uses the table's implicit row order.
    selected_rows: Option<Arc<Vec<usize>>>,
}

impl NativeDirectorySnapshot {
    pub(crate) fn view(&self, mut rows: Vec<usize>) -> Self {
        debug_assert!(rows.windows(2).all(|pair| pair[0] < pair[1]));
        if rows.len() == self.table.paths.len() && self.selected_rows.is_none() {
            return self.clone();
        }
        crate::collections::trim_vec(&mut rows);
        Self {
            table: Arc::clone(&self.table),
            watch_peers: self.watch_peers.clone(),
            selected_rows: Some(Arc::new(rows)),
        }
    }

    pub(crate) fn rows(&self) -> impl ExactSizeIterator<Item = usize> + DoubleEndedIterator + '_ {
        let selected = self.selected_rows.as_deref();
        (0..selected.map_or(self.table.paths.len(), Vec::len))
            .map(move |index| selected.map_or(index, |rows| rows[index]))
    }

    // Relation views keep their rows in table order.
    pub(crate) fn contains_row(&self, row: usize) -> bool {
        self.selected_rows.as_deref().map_or_else(
            || row < self.table.paths.len(),
            |rows| rows.binary_search(&row).is_ok(),
        )
    }

    pub(crate) fn same_view(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.table, &other.table)
            && match (&self.selected_rows, &other.selected_rows) {
                (None, None) => true,
                (Some(left), Some(right)) => Arc::ptr_eq(left, right),
                _ => false,
            }
    }

    pub(crate) fn file_route_view(&self, route: u8) -> Self {
        self.view(
            self.rows()
                .filter(|&row| self.table.file_route(row) == route)
                .collect(),
        )
    }

    pub(super) fn from_views(
        filtered_rows: Vec<usize>,
        raw: impl IntoIterator<Item = DirectoryEntryRecord>,
        errors: DirectoryReadErrors,
        mut cells: Vec<Option<CheapAnchorCell>>,
    ) -> (Self, Self) {
        let records = raw.into_iter();
        let foreground = cells.is_empty();
        let capacity = records.size_hint().0;
        let mut table = DirectorySnapshotTable {
            scan_errors: errors.into_messages(),
            paths: Vec::with_capacity(capacity),
            sizes: Vec::with_capacity(capacity),
            mtimes_ns: Vec::with_capacity(capacity),
            relation_anchors: Vec::with_capacity(capacity),
            relation_anchor_cells: Vec::new(),
            row_flags: Vec::with_capacity(capacity),
        };
        for record in records {
            let fact = record.relation_anchor.as_ref();
            let route = if record.is_dir { DIRECTORY_ROUTE } else { super::root::RootRoute::directory_stage(fact) };
            // Watch supplies shared cells. Foreground retries need a slot only
            // for a ZIP head whose negative tail search may be reused.
            if foreground && fact.and_then(CheapAnchor::anchor)
                .is_some_and(|anchor| !anchor.standalone && anchor.has_any(ZIP_LOCAL_HEADER))
            {
                let row = table.paths.len();
                cells.resize_with(row + 1, || None);
                cells[row] = Some(CheapAnchorCell::default());
            }
            table.paths.push(record.path);
            table.sizes.push(record.size.unwrap_or_default());
            table.mtimes_ns.push(record.mtime_ns.unwrap_or_default());
            table.relation_anchors.push(record.relation_anchor);
            table.row_flags.push(route
                | (u8::from(record.relation_member_eligible) * RELATION_ELIGIBLE)
                | (u8::from(record.size.is_some()) * HAS_SIZE)
                | (u8::from(record.mtime_ns.is_some()) * HAS_MTIME));
        }
        debug_assert!(foreground || cells.len() == table.paths.len());
        table.relation_anchor_cells = cells;
        let raw = Self { table: Arc::new(table), watch_peers: None, selected_rows: None };
        (raw.view(filtered_rows), raw)
    }

    pub(crate) fn records(&self) -> impl Iterator<Item = (&str, bool, Option<u64>)> {
        self.rows().map(|row| {
            (
                self.table.paths[row].as_str(),
                self.table.is_dir(row),
                self.table.size(row),
            )
        })
    }

    pub(crate) fn without_path_keys(&self, excluded: &HashSet<String>) -> Self {
        if excluded.is_empty() {
            return self.clone();
        }
        let mut key = String::new();
        self.view(
            self.rows()
                .filter(|&row| {
                    crate::path_keys::path_key_into(&self.table.paths[row], &mut key);
                    !excluded.contains(key.as_str())
                })
                .collect(),
        )
    }
}

pub(crate) fn filesystem_logical_name(path: &str) -> String {
    let filename = path
        .rsplit(|ch| ch == '/' || ch == '\\')
        .next()
        .unwrap_or(path);
    // The logical name becomes the output directory name.  Keeping the
    // (possibly disguised) extension would name the directory exactly like
    // the archive beside it and force a numbered collision name.
    let logical = crate::relations::get_logical_name(filename, true);
    if logical.is_empty() {
        filename.to_string()
    } else {
        logical
    }
}

struct DirectoryScanRecords {
    filtered: Vec<usize>,
    raw: Vec<DirectoryEntryRecord>,
    errors: DirectoryReadErrors,
}

#[derive(Debug)]
pub(crate) struct OutputFileRecord {
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) status: u8,
    pub(crate) mtime_ns: Option<u64>,
    pub(crate) magic: Box<[u8]>,
}

pub(crate) struct NativeWorkerManifest {
    files: ManifestFiles,
    complete: bool,
    total_size: u64,
}

enum ManifestFiles {
    Summary(usize),
    Rows(Vec<OutputFileRecord>),
}

impl NativeWorkerManifest {
    pub(crate) fn from_parts(
        files: Vec<OutputFileRecord>,
        complete: bool,
        total_size: u64,
    ) -> Self {
        // The immutable table owns this fact. Consumers must not repeatedly
        // walk every row, or trust a complete summary with incomplete rows.
        let complete = complete && files.iter().all(|item| item.status == 1);
        Self {
            files: ManifestFiles::Rows(files),
            complete,
            total_size,
        }
    }

    pub(super) fn summary(file_count: usize, complete: bool, total_size: u64) -> Self {
        Self { files: ManifestFiles::Summary(file_count), complete, total_size }
    }

    #[cfg(test)]
    pub(crate) fn records(&self) -> Option<&[OutputFileRecord]> {
        match &self.files {
            ManifestFiles::Summary(_) => None,
            ManifestFiles::Rows(rows) => Some(rows),
        }
    }

    #[cfg(test)]
    pub(crate) fn complete(&self) -> bool {
        self.complete
    }

    /// Failed jobs may have written intact archives whose enclosing member failed CRC.
    /// Keep only decoder-confirmed rows for discovery, even when the bytes look valid.
    pub(crate) fn partial_inventory(self, root: &str, watch: bool, collect_rows: bool) -> (Option<NativeOutputInventory>, Vec<String>) {
        let ManifestFiles::Rows(mut files) = self.files else { return (None, Vec::new()); };
        if !collect_rows && !watch { return (None, Vec::new()); }
        let prefix = watch.then(|| lexical_normalize_path(Path::new(root)).join(""));
        let prefix = prefix.as_deref().map(Path::to_string_lossy);
        let mut excluded = Vec::new();
        files.retain(|row| {
            if row.status == 1 { return true; }
            if let Some(path) = prefix.as_deref().and_then(|prefix| inventory_file_path(prefix, &row.path)) {
                excluded.push(path);
            }
            false
        });
        if collect_rows { crate::collections::trim_vec(&mut files); }
        let inventory = (collect_rows && !files.is_empty()).then(|| NativeOutputInventory {
            root: root.to_owned(), files: OutputInventoryFiles::Manifest(files),
        });
        (inventory, excluded)
    }

    pub(crate) fn into_output_stats(self, root: &str, collect_rows: bool) -> Option<OutputStats> {
        if !self.complete {
            return None;
        }
        let (file_count, inventory) = match self.files {
            ManifestFiles::Summary(count) if !collect_rows => (count, None),
            ManifestFiles::Summary(_) => return None,
            ManifestFiles::Rows(files) => (files.len(), collect_rows.then(|| NativeOutputInventory {
                root: root.to_owned(),
                files: OutputInventoryFiles::Manifest(files),
            })),
        };
        Some(OutputStats { file_count: file_count as u64, total_size: self.total_size, inventory })
    }
}

#[derive(Default)]
pub(crate) struct OutputStats {
    pub(crate) file_count: u64,
    pub(crate) total_size: u64,
    pub(crate) inventory: Option<NativeOutputInventory>,
}

pub(crate) struct NativeOutputInventory {
    root: String,
    files: OutputInventoryFiles,
}

enum OutputInventoryFiles {
    Disk(OutputTreeInventory),
    Manifest(Vec<OutputFileRecord>),
}

/// Prepared before prompting, so the manifest and its prefix bytes can retire.
pub(crate) struct OutputSnapshot {
    pub(crate) root: String,
    pub(crate) filtered: NativeDirectorySnapshot,
    pub(crate) raw: NativeDirectorySnapshot,
}

impl OutputSnapshot {
    pub(crate) fn has_files(&self) -> bool {
        // Inventory construction puts every directory before every file.
        self.filtered.rows().next_back().is_some_and(|row| !self.filtered.table.is_dir(row))
    }
}

impl NativeOutputInventory {
    pub(crate) fn into_snapshot(
        self,
        options: &NativeDirectoryScanOptions,
    ) -> (OutputSnapshot, Vec<DirectoryReadError>) {
        let root = lexical_normalize_path(Path::new(&self.root));
        let (mut files, directory_ends, manifest_prefixes, lossy_paths, errors) = match self.files {
            OutputInventoryFiles::Disk(inventory) => {
                (inventory.files, Some(inventory.directory_ends), None, inventory.lossy_paths, inventory.errors)
            }
            OutputInventoryFiles::Manifest(manifest) => {
                let prefix = root.join("");
                let prefix = prefix.to_string_lossy();
                let mut lossy = false;
                let mut records = Vec::with_capacity(manifest.len());
                let mut prefixes = Vec::with_capacity(manifest.len());
                for item in manifest {
                    let Some(path) = inventory_file_path(&prefix, &item.path) else {
                        continue;
                    };
                    lossy |= item.path.contains(char::REPLACEMENT_CHARACTER);
                    records.push(output_file_record(path, item.size, item.mtime_ns));
                    // Filtering now owns the path and metadata. Keep only the probe bytes.
                    prefixes.push(item.magic);
                }
                (records, None, Some(prefixes), lossy, DirectoryReadErrors::default())
            }
        };
        let (directories, filtered) = build_inventory_snapshot_views(
            &root,
            &mut files,
            directory_ends,
            manifest_prefixes,
            options,
            lossy_paths,
        );
        if let Some(probes) = options.probes(true, None) {
            probes.populate(&mut files, &mut [], &self.root);
        }
        let (filtered, raw) = NativeDirectorySnapshot::from_views(
            filtered,
            // Directory rows precede files in both views. Consume the two
            // buffers directly instead of copying every file into one Vec.
            directories.into_iter().chain(files),
            DirectoryReadErrors::default(),
            Vec::new(),
        );
        (OutputSnapshot { root: self.root, filtered, raw }, errors.into_messages())
    }
}

impl NativeDirectorySnapshot {
    pub(crate) fn scan_errors(&self) -> Vec<DirectoryReadError> {
        self.table.scan_errors.clone()
    }
}

#[derive(Clone)]
pub(crate) struct NativeDirectoryScanOptions {
    pub(crate) probe_plain: bool,
    pub(crate) probe_views: crate::io::view::ViewProbes,
    pub(crate) blacklist_rules: Vec<Arc<PathRule>>,
    pub(crate) whitelist_rules: Vec<Arc<PathRule>>,
    pub(crate) size_range: Option<NumericBounds>,
    pub(crate) mtime_range: Option<NumericBounds>,
}

impl Default for NativeDirectoryScanOptions {
    fn default() -> Self {
        Self {
            probe_plain: true,
            probe_views: Default::default(),
            blacklist_rules: Vec::new(),
            whitelist_rules: Vec::new(),
            size_range: None,
            mtime_range: None,
        }
    }
}

impl NativeDirectoryScanOptions {
    fn has_directory_rules(&self) -> bool {
        self.blacklist_rules.iter().chain(&self.whitelist_rules).any(|rule| rule.has_directory_rules())
    }

    fn accepts_size(&self, size: Option<u64>) -> bool {
        self.size_range.is_none_or(|range| size.is_some_and(|value| range.contains(value)))
    }

    pub(crate) fn has_path_filters(&self) -> bool {
        !self.blacklist_rules.is_empty() || !self.whitelist_rules.is_empty()
    }

    pub(crate) fn rename_preserves_filters<'a>(
        &'a self, scratch: &mut Option<PathFilterScratch<'a>>, root: &Path, old: &Path, new: &Path, size: u64,
    ) -> bool {
        if self.has_path_filters() {
            let filters = scratch.get_or_insert_with(|| PathFilterScratch::new(self, false));
            let rejected = filters.rejects_file(old, root);
            if rejected != filters.rejects_file(new, root) { return false; }
            if rejected { return true; }
        }
        // A short volume can borrow eligibility from an in-range anchor.
        // Let discovery re-evaluate it only if the possible families changed.
        self.accepts_size(Some(size)) || crate::relations::size_filter_families(&old.to_string_lossy())
            .eq(crate::relations::size_filter_families(&new.to_string_lossy()))
    }

    // Index only eligible anchors. Test short parts in table order, without
    // holding their family strings until the end of a directory scan.
    fn size_filter(&self, rows: &[DirectoryEntryRecord]) -> impl Fn(&DirectoryEntryRecord) -> bool + '_ {
        use crate::relations::size_filter_families;
        let mut accepted = HashMap::<String, u8>::new();
        if self.size_range.is_some() && rows.iter().any(|row| !row.is_dir && !self.accepts_size(row.size)) {
            for row in rows {
                if row.relation_member_eligible && self.accepts_size(row.size) {
                    for (name, families) in size_filter_families(&row.path) {
                        *accepted.entry(name).or_default() |= families;
                    }
                }
            }
        }
        move |row| self.accepts_size(row.size)
            || (!accepted.is_empty() && size_filter_families(&row.path)
                .any(|(name, families)| accepted.get(&name).is_some_and(|anchor| anchor & families != 0)))
    }

    fn accepts_mtime(&self, mtime: Option<u64>) -> bool {
        self.mtime_range.is_none_or(|range| mtime.is_some_and(|value| range.contains(value)))
    }

    fn probes<'a>(&self, full_directory: bool, target: Option<WatchTarget<'a>>) -> Option<DirectoryProbes<'a>> {
        let views = self.probe_plain.then(|| if full_directory { self.probe_views } else { Default::default() });
        (views.is_some() || target.is_some()).then_some(DirectoryProbes { views, target })
    }

    pub(crate) fn can_share_recursive_context(&self) -> bool {
        self.size_range.is_none() && !self.has_directory_rules()
    }

    pub(crate) fn catalog_update(
        &self, state: &NativeWatchCatalog, scope: &NativeDiscoveryScope, changed: Option<&str>,
        update: CatalogUpdate<'_>,
    ) -> std::io::Result<(Vec<DirectoryReadError>, Vec<String>, Vec<String>)> {
        let target = changed.unwrap_or(&scope.root);
        let scan = || scan_catalog(self, state, scope, target, None);
        let revision = state.catalogs.lock().unwrap_or_else(|e| e.into_inner()).revision;
        let prepared = scan();
        #[cfg(test)]
        AFTER_CATALOG_SCAN.with(|hook| {
            if let Some(hook) = hook.take() { hook(); }
        });
        let mut tables = state.catalogs.lock().unwrap_or_else(|e| e.into_inner());
        let prepared = if tables.revision == revision {
            prepared?
        } else {
            // A concurrent edit may have published a previously excluded output
            // or removed a row. Retry with the original writer ordering, once.
            drop(prepared);
            scan()?
        };
        apply_catalog_scan(state, self, scope, changed, update, prepared, tables.edit())
    }

    pub(crate) fn catalog_snapshot(
        &self,

        state: &NativeWatchCatalog,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        stem: &str,
        is_target: impl Fn(&str) -> bool + Sync,
    ) -> std::io::Result<(NativeDirectorySnapshot, NativeDirectorySnapshot)> {
        let baselines = {
            let tables = state.catalogs.lock().unwrap();
            tables.scopes.get(scope.key()).filter(|table| !table.generated.is_empty()).map(|table| {
                table.buckets.get(stem).into_iter().flat_map(|bucket| bucket.iter())
                    .filter_map(|key| table.generated_baseline(key)).collect()
            }).unwrap_or_default()
        };
        state.validate_generated(scope, baselines, None)?;
        let mut peers = HashMap::new();
        let (filtered, mut raw) = (|| {
            let root = Path::new(&scope.root);
            let mut filters = PathFilterScratch::new(self, false);
            let (mut raw, mut cells): (Vec<_>, Vec<_>) = {
                let mut data = state.catalogs.lock().unwrap_or_else(|e| e.into_inner());
                let mut records = Vec::new();
                let mut cells = Vec::new();
                if let Some(catalog) = data.scopes.get_mut(scope.key()) {
                    if let Some(bucket) = catalog.buckets.get(stem) {
                        for key in bucket.iter() {
                            let Some(row) = catalog.rows.get_mut(key) else {
                                continue;
                            };
                            let in_scope = scope.contains_key(key);
                            if (in_scope || catalog.generated.contains_key(key))
                                && !crate::watch_store::active_outputs::covers_key(&state.outputs, key)
                            {
                                let mut record = row.record(key);
                                let path = Path::new(&record.path);
                                let root = if in_scope { root } else { path.parent().unwrap_or(root) };
                                record.relation_member_eligible = self.accepts_mtime(record.mtime_ns)
                                    && !filters.rejects_file(path, root);
                                cells.push(CatalogProbe {
                                    key: Arc::clone(key),
                                    id: row.observation.as_ref().map(|seen| seen.baseline.file_id.bytes),
                                    cell: (self.probe_plain && record.relation_member_eligible).then(|| {
                                        Arc::clone(row.cheap_anchor.get_or_insert_with(Default::default))
                                    }),
                                    generation: None,
                                });
                                records.push(record);
                            }
                        }
                    }
                }
                (records, cells)
            };
            // A lone submitted file already passed Watch admission.
            let lone = matches!(cells.as_slice(), [one] if is_target(&one.key));
            let probes = DirectoryProbes {
                views: self.probe_plain.then_some(self.probe_views),
                target: (!lone).then_some(&is_target),
            };
            probes.populate(&mut raw, &mut cells, &scope.root);
            let cells = cells.into_iter().zip(&mut raw).map(|(probe, row)| {
                // A retained group must retry under its original owner and
                // checkpoints. Mask only the fallback direction in this
                // snapshot, leaving the generation's shared probe intact.
                if let Some(anchor) = row.relation_anchor.as_mut() {
                    if anchor.has_embedded_volume_entry() && !is_target(&probe.key)
                        && state.volume_owners.contains(&probe.key) {
                        anchor.hide_embedded_volume_entry();
                    }
                }
                if let Some(generation) = probe.generation {
                    peers.insert(probe.key, generation);
                }
                probe.cell
            }).collect();
            let accepts = self.size_filter(&raw);
            let filtered = raw
                .iter()
                .enumerate()
                .filter(|(_, r)| r.relation_member_eligible && accepts(r))
                .map(|(index, _)| index)
                .collect();
            NativeDirectorySnapshot::from_views(filtered, raw, DirectoryReadErrors::report(), cells)
        })();
        if !peers.is_empty() { raw.watch_peers = Some(Arc::new(peers)); }
        Ok((filtered, raw))
    }

    /// Watch recovery uses its catalog, including generated dependencies.
    /// Foreground recovery refreshes filesystem names and reuses unchanged heads.
    pub(crate) fn refresh_relation_bucket(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        seed: &str,
        previous: Option<&NativeDirectorySnapshot>,
        state: Option<&NativeWatchCatalog>,
        watch: bool,
    ) -> std::io::Result<(NativeDirectorySnapshot, NativeDirectorySnapshot)> {
        let stem = catalog_stem(seed);
        let seed_key = watch.then(|| crate::path_keys::path_key(seed));
        let is_target = |key: &str| seed_key.as_deref() == Some(key);
        if let Some(state) = state {
            return self.catalog_snapshot(state, scope, &stem, is_target);
        }
        let mut records = scan_directory_impl(scope, self, ScanTarget::Relation(&stem))?;
        if watch {
            records.exclude_unready_watch_peers(&is_target);
        }
        if let Some(probes) = self.probes(true, None) {
            if let Some(previous) = previous {
                reuse_retry_anchors(&mut records.raw, previous);
            }
            probes.populate(&mut records.raw, &mut [], &scope.root);
        }
        Ok(NativeDirectorySnapshot::from_views(
            records.filtered,
            records.raw,
            records.errors,
            Vec::new(),
        ))
    }

    pub(crate) fn scan_scope(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        watch_target: Option<WatchTarget<'_>>,
        full_directory: bool,
    ) -> std::io::Result<(NativeDirectorySnapshot, NativeDirectorySnapshot)> {
        let records = scan_directory_impl(scope, self,
            ScanTarget::Discovery(self.probes(full_directory, watch_target)))?;
        Ok(NativeDirectorySnapshot::from_views(
            records.filtered,
            records.raw,
            records.errors,
            Vec::new(),
        ))
    }
}

fn reuse_retry_anchors(records: &mut [DirectoryEntryRecord], previous: &NativeDirectorySnapshot) {
    let mut live: HashMap<_, Option<usize>> = records
        .iter()
        .filter(|record| record.relation_member_eligible && record.size.is_some() && record.mtime_ns.is_some())
        .map(|record| (record.path.as_str(), None))
        .collect();
    if live.is_empty() {
        return;
    }
    let table = &previous.table;
    let mut remaining = live.len();
    // Match the latest row for each spelling, then stop once the smaller
    // refreshed bucket has all its matches in the previous inventory.
    for row in previous.rows().rev() {
        if let Some(saved @ None) = live.get_mut(table.paths[row].as_str()) {
            *saved = Some(row);
            remaining -= 1;
            if remaining == 0 { break; }
        }
    }
    let matching: Vec<_> = records.iter().enumerate().filter_map(|(index, record)| {
        let row = live.get(record.path.as_str()).copied().flatten()?;
        (record.relation_member_eligible && record.size.is_some() && record.mtime_ns.is_some()
            && record.size == table.size(row) && record.mtime_ns == table.mtime_ns(row))
            .then_some((index, row))
    }).collect();
    drop(live);
    for (index, row) in matching {
        let record = &mut records[index];
        record.relation_anchor = table.relation_anchor_cells.get(row).and_then(Option::as_ref)
            .and_then(|cell| {
                let saved = cell.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
                let generation = saved.anchor()?.zip_eocd_absent_generation()?;
                capture_file_generation(Path::new(&record.path))
                    .is_ok_and(|current| &current == generation)
                    .then_some(saved)
            })
            .or_else(|| table.relation_anchors[row].as_ref()
                // Equal size and mtime do not identify a replacement.
                // Re-read a rejected footer unless its generation was proved above.
                .filter(|anchor| anchor.reusable()
                    && !crate::io::view::ViewProbes::has_view_rejection(anchor.probe_evidence()))
                .cloned());
    }
}

impl DirectoryScanRecords {
    fn exclude_unready_watch_peers(&mut self, is_target: &dyn Fn(&str) -> bool) {
        for record in &mut self.raw {
            exclude_unready_watch_peer(record, is_target, None);
        }
        self.filtered.retain(|&row| self.raw[row].relation_member_eligible || self.raw[row].is_dir);
    }
}

// A readable peer can supply bytes while its writer is still open. Leave the
// completeness check to archive discovery. A live download under a staging
// name can still be renamed for publication, so wait for its rename or close.
fn exclude_unready_watch_peer(record: &mut DirectoryEntryRecord, is_target: &dyn Fn(&str) -> bool,
    probe: Option<&mut CatalogProbe>) -> bool {
    if record.is_dir || !record.relation_member_eligible { return false; }
    let target = match &probe {
        Some(p) => is_target(&p.key),
        None => is_target(&crate::path_keys::path_key(&record.path)),
    };
    if target && probe.is_none() { return false; }
    let staging = !target && Path::new(&record.path).extension().and_then(|value| value.to_str())
        .is_some_and(|ext| ["crdownload", "downloading", "part", "tmp"]
            .iter().any(|staging| ext.eq_ignore_ascii_case(staging)));
    // A catalog scan can predate the last write. Use the existing shared
    // open to bind both the relation geometry and its lease to the same file.
    let opened = crate::filesystem::with_readable_watch_file(Path::new(&record.path), !staging, |file| {
        if let Some(probe) = probe {
            let metadata = file.metadata()?;
            let generation = crate::io::reader::physical_file_generation_from_metadata(file, &metadata)?;
            let mtime = metadata_mtime_ns(&metadata);
            if record.size != Some(generation.len) || record.mtime_ns != mtime
                || probe.id.is_some_and(|id| generation.object_id().1 != id)
            {
                // Neither read nor publish tail facts in the previous version's slot.
                probe.cell = None;
            }
            record.size = Some(generation.len);
            record.mtime_ns = mtime;
            probe.generation = Some(generation);
        }
        Ok(())
    });
    // Explicit inputs report their own discovery errors; never silently filter them out.
    let unavailable = !target && match opened {
        Ok(file) => file.is_none(),
        Err(error) => matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
    };
    if unavailable {
        record.relation_member_eligible = false;
        record.relation_anchor = None;
    }
    unavailable
}

/// Filesystem target classification only; archive analysis remains in discovery.
pub(crate) fn classify_scan_targets(paths: &[String]) -> (Vec<u8>, DirectoryReadErrors) {
    let mut kinds = Vec::with_capacity(paths.len());
    let mut errors = DirectoryReadErrors::report();
    for path in paths {
        match fs::metadata(path) {
            Ok(metadata) => kinds.push(if metadata.is_file() {
                1
            } else if metadata.is_dir() {
                2
            } else {
                3
            }),
            Err(error) => {
                kinds.push(0);
                errors.push(Path::new(path), "metadata", error);
            }
        }
    }
    (kinds, errors)
}

fn build_inventory_snapshot_views(
    root: &Path,
    raw_files: &mut [DirectoryEntryRecord],
    directory_ends: Option<Vec<usize>>,
    manifest_prefixes: Option<Vec<Box<[u8]>>>,
    options: &NativeDirectoryScanOptions,
    lossy_paths: bool,
) -> (Vec<DirectoryEntryRecord>, Vec<usize>) {
    // The worker numbers collisions before reporting a final relative name.
    // Only lossy UTF-16 conversion can collapse those names or disk entries.
    if lossy_paths {
        let mut seen = HashSet::new();
        for record in raw_files.iter_mut().rev() {
            if record.path.contains(char::REPLACEMENT_CHARACTER) && !seen.insert(record.path.as_str()) {
                record.relation_member_eligible = false;
            }
        }
    }
    // As in CLI scans and Watch, mtime is a hard exclusion. A stale part
    // must neither seed a size exception nor re-enter as a raw sibling.
    let mut filters = PathFilterScratch::new(options, false);
    let mut pre_mtime_accepted = Vec::with_capacity(raw_files.len());
    for record in raw_files.iter_mut() {
        let path = Path::new(&record.path);
        let eligible = record.relation_member_eligible && !filters.rejects_file(path, root);
        pre_mtime_accepted.push(eligible);
        record.relation_member_eligible = eligible && options.accepts_mtime(record.mtime_ns);
        if record.relation_member_eligible && record.size == Some(0) {
            record.relation_anchor = Some(probe_volume_anchor_from_head(&record.path, 0, &[]));
        }
    }
    drop(filters);
    if options.size_range.is_some() {
        let accepts = options.size_filter(raw_files);
        for (eligible, record) in pre_mtime_accepted.iter_mut().zip(raw_files.iter()) {
            *eligible = *eligible && accepts(record);
        }
    }
    if let Some(prefixes) = manifest_prefixes {
        for (record, prefix) in raw_files.iter_mut().zip(prefixes) {
            if !record.relation_member_eligible || record.relation_anchor.is_some() { continue; }
            let Some(size) = record.size.filter(|&size| prefix.len() >= size.min(512) as usize) else { continue; };
            record.relation_anchor = Some(probe_volume_anchor_from_head(&record.path, size, &prefix));
        }
    }

    // Keep parents of files accepted before the final mtime filter, even
    // when that final filter removes every file in a directory.
    let (directories, mut filtered) = if let Some(directory_ends) = directory_ends {
        let mut start = 0;
        ancestor_directory_records(
            root,
            directory_ends.into_iter().map(|end| {
                let accepted = pre_mtime_accepted[start..end].contains(&true);
                let file = &raw_files[start];
                start = end;
                (file, accepted)
            }),
        )
    } else {
        ancestor_directory_records(
            root,
            raw_files.iter().zip(pre_mtime_accepted.iter().copied()),
        )
    };
    let file_start = directories.len();
    let accepted = raw_files
        .iter()
        .enumerate()
        .filter(|(index, record)| pre_mtime_accepted[*index] && record.relation_member_eligible);
    filtered.extend(accepted.map(|(index, _)| file_start + index));
    (directories, filtered)
}

fn output_file_record(path: String, size: u64, mtime_ns: Option<u64>) -> DirectoryEntryRecord {
    DirectoryEntryRecord {
        path,
        is_dir: false,
        size: Some(size),
        mtime_ns,
        relation_member_eligible: true,
        relation_anchor: None,
    }
}

// Only relative, sanitized components are emitted by the worker, including
// on replay. Reuse the normalized directory prefix for the entire manifest.
fn inventory_file_path(prefix: &str, relative: &str) -> Option<String> {
    let mut path = String::with_capacity(prefix.len() + relative.len());
    path.push_str(prefix);
    for (index, part) in relative.split(['/', '\\']).enumerate() {
        if part.is_empty() || part.ends_with([' ', '.']) || part.contains(':') {
            return None;
        }
        if index != 0 { path.push('\\'); }
        path.push_str(part);
    }
    Some(path)
}

fn lexical_normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    normalized
}

fn ancestor_directory_records<'a>(
    root: &Path,
    files: impl Iterator<Item = (&'a DirectoryEntryRecord, bool)>,
) -> (Vec<DirectoryEntryRecord>, Vec<usize>) {
    let mut directories = HashMap::new();
    for (file, accepted) in files {
        for directory in Path::new(&file.path).ancestors().skip(1) {
            if directory == root {
                break;
            }
            match directories.entry(directory) {
                Entry::Vacant(entry) => {
                    if relative_to(directory, root).is_none_or(|path| path.as_os_str().is_empty()) {
                        break;
                    }
                    entry.insert(accepted);
                }
                Entry::Occupied(mut entry) if accepted && !*entry.get() => {
                    entry.insert(true);
                }
                // This directory's ancestors already have the same visibility.
                Entry::Occupied(_) => break,
            }
        }
    }
    let mut directories: Vec<_> = directories.into_iter().collect();
    directories.sort_by_cached_key(|(path, _)| {
        (
            path.components().count(),
            crate::path_keys::case_key(&path.to_string_lossy()),
        )
    });
    let mut raw = Vec::with_capacity(directories.len());
    let mut filtered = Vec::new();
    for (path, accepted) in directories {
        if accepted {
            filtered.push(raw.len());
        }
        raw.push(DirectoryEntryRecord {
            path: path_to_string(path),
            is_dir: true,
            ..Default::default()
        });
    }
    (raw, filtered)
}

pub(crate) fn scan_output_stats(output_dir: &str, collect_rows: bool) -> OutputStats {
    let root = Path::new(output_dir);
    let mut stats = OutputStats::default();
    let mut inventory = collect_rows.then(OutputTreeInventory::default);
    match fs::metadata(root) {
        Ok(metadata) if metadata.is_dir() => walk_output_tree(root, &mut stats, inventory.as_mut()),
        Ok(_) => {
            if let Some(inventory) = &mut inventory {
                inventory.errors.push(root, "read_dir", std::io::ErrorKind::NotADirectory.into());
            }
        }
        Err(error) => {
            if let Some(inventory) = &mut inventory {
                inventory.errors.push(root, "metadata", error);
            }
        }
    }
    stats.inventory = inventory.map(|inventory| NativeOutputInventory {
        root: output_dir.to_owned(),
        files: OutputInventoryFiles::Disk(inventory),
    });
    stats
}

#[derive(Default)]
struct OutputTreeInventory {
    errors: DirectoryReadErrors,
    files: Vec<DirectoryEntryRecord>,
    directory_ends: Vec<usize>,
    lossy_paths: bool,
}

fn walk_output_tree(root: &Path, stats: &mut OutputStats, mut inventory: Option<&mut OutputTreeInventory>) {
    let normalized_root = inventory.as_ref().map(|_| lexical_normalize_path(root));
    let mut pending = vec![root.to_path_buf()];
    while let Some(current) = pending.pop() {
        let entries = match fs::read_dir(&current) {
            Ok(entries) => entries,
            Err(error) => {
                if let Some(inventory) = &mut inventory {
                    inventory.errors.push(&current, "read_dir", error);
                }
                continue;
            }
        };
        // Let Path supply the correct separator once for this directory.
        let prefix = normalized_root.as_ref().map(|normalized_root| {
            current.strip_prefix(root)
                .map(|path| lexical_normalize_path(&normalized_root.join(path)))
                .unwrap_or_else(|_| normalized_root.clone())
                .join("")
        });
        let prefix = prefix.as_ref().map(|prefix| prefix.to_string_lossy());
        let first_file = inventory.as_mut().zip(prefix.as_ref()).map(|(inventory, prefix)| {
            inventory.lossy_paths |= matches!(prefix, std::borrow::Cow::Owned(_));
            inventory.files.len()
        });
        for item in entries {
            let entry = match item {
                Ok(entry) => entry,
                Err(error) => {
                    if let Some(inventory) = &mut inventory {
                        inventory.errors.push(&current, "read_dir_entry", error);
                    }
                    continue;
                }
            };
            let metadata = match entry.metadata() {
                Ok(metadata) => metadata,
                Err(error) => {
                    if let Some(inventory) = &mut inventory {
                        inventory.errors.push(&entry.path(), "metadata", error);
                    }
                    continue;
                }
            };
            if is_reparse_point(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                pending.push(entry.path());
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let size = metadata.len();
            stats.file_count += 1;
            stats.total_size = stats.total_size.saturating_add(size);
            if let Some((inventory, prefix)) = inventory.as_mut().zip(prefix.as_ref()) {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                inventory.lossy_paths |= matches!(name, std::borrow::Cow::Owned(_));
                let mut path = String::with_capacity(prefix.len() + name.len());
                path.push_str(prefix);
                path.push_str(&name);
                inventory.files.push(output_file_record(path, size, metadata_mtime_ns(&metadata)));
            }
        }
        if let Some((inventory, _)) = inventory.as_mut().zip(first_file)
            .filter(|(inventory, first_file)| inventory.files.len() != *first_file) {
            // Direct children are contiguous; ancestor projection visits a
            // directory once even if it contains many accepted files.
            inventory.directory_ends.push(inventory.files.len());
        }
    }
}

pub(crate) fn walk_can_reach(root: &str, target: &str) -> bool {
    walk_reachable_keys(target).any(|key| key == root)
}

pub(crate) fn walk_reachable_keys(target: &str) -> impl Iterator<Item = String> + '_ {
    // A scan can start at a reparse point, but cannot reach it from its parent.
    // Check the previous component only when the caller wants to walk higher.
    Path::new(target).ancestors().scan(None::<&Path>, |previous, path| {
        if previous.replace(path).is_some_and(|child| {
            fs::symlink_metadata(child).map_or(true, |metadata| is_reparse_point(&metadata))
        }) {
            return None;
        }
        let mut key = crate::path_keys::path_key(&path.to_string_lossy());
        key.truncate(key.trim_end_matches('\\').len());
        Some(key)
    }).fuse()
}

pub(crate) fn is_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    metadata.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

type WatchTarget<'a> = &'a (dyn Fn(&str) -> bool + Sync);

// Disjoint probe slots are local to one catalog bucket, never resident rows.
pub(crate) type WatchMembers = HashMap<Arc<str>, PhysicalFileGeneration>;

struct CatalogProbe {
    key: Arc<str>,
    id: Option<[u8; 16]>,
    cell: Option<CheapAnchorCell>,
    generation: Option<PhysicalFileGeneration>,
}

#[derive(Clone, Copy)]
struct DirectoryProbes<'a> {
    views: Option<crate::io::view::ViewProbes>,
    target: Option<WatchTarget<'a>>,
}

impl DirectoryProbes<'_> {
    fn read_scope(&self, root: &str) -> Option<NativeReadScope> {
        self.views.and_then(|_| NativeReadScope::new(Path::new(root)).ok())
    }

    fn with_scope<R: Send>(&self, root: &str, work: impl FnOnce(Option<&NativeReadScope>,
        &crate::io::cancellation::Cancellation) -> R + Send) -> R {
        let cancellation = crate::io::cancellation::Cancellation::current();
        cheap_fast_probe_pool().install(|| {
            // Only hold the promotion guard on the probe pool. A caller waiting
            // in another Rayon pool may execute cleanup on that same root.
            let scope = self.read_scope(root);
            work(scope.as_ref(), &cancellation)
        })
    }

    fn prepare(&self, row: &mut DirectoryEntryRecord, mut slot: Option<&mut CatalogProbe>,
        scope: Option<&NativeReadScope>) {
        if row.is_dir || !row.relation_member_eligible { return; }
        if self.target.is_some_and(|target| exclude_unready_watch_peer(row, target, slot.as_deref_mut())) {
            if let Some(slot) = slot { slot.cell = None; }
            return;
        }
        let cell = slot.and_then(|slot| slot.cell.as_ref());
        let Some(views) = self.views.filter(|_| row.relation_anchor.is_none()) else { return; };
        row.relation_anchor = Some(match row.size {
            Some(size) => probe_volume_anchor_record_cheap(&row.path, size, cell, scope, views),
            None => CheapAnchor::Full(Arc::new(probe_volume_anchor_path_cheap(&row.path))),
        });
    }

    fn populate(&self, records: &mut [DirectoryEntryRecord], cells: &mut [CatalogProbe], root: &str) {
        if !records.iter().any(|row| !row.is_dir && row.relation_member_eligible &&
            (self.target.is_some() || row.relation_anchor.is_none())) { return; }
        if let [row] = records {
            // No pool handoff or nested Rayon work while this guard is held.
            self.prepare(row, cells.first_mut(), self.read_scope(root).as_ref());
            return;
        }
        self.with_scope(root, |scope, cancel| self.probe_batch(records, cells, scope, cancel));
    }

    fn probe_batch(&self, rows: &mut [DirectoryEntryRecord], cells: &mut [CatalogProbe],
        scope: Option<&NativeReadScope>, cancel: &crate::io::cancellation::Cancellation) {
        if rows.is_empty() { return; }
        // Bind cancellation once per worker-sized slice, including on stolen work.
        let width = rows.len().div_ceil(rayon::current_num_threads());
        let probe = |(chunk, slots): (&mut [DirectoryEntryRecord], &mut [CatalogProbe])| {
            cancel.run(|| {
                for (index, row) in chunk.iter_mut().enumerate() {
                    self.prepare(row, slots.get_mut(index), scope);
                }
            });
        };
        if cells.is_empty() {
            rows.par_chunks_mut(width).for_each(|chunk| probe((chunk, &mut [])));
        } else {
            rows.par_chunks_mut(width).zip_eq(cells.par_chunks_mut(width)).for_each(probe);
        }
    }

    fn collect(&self, root: &str, mut rows: impl Iterator<Item = DirectoryEntryRecord> + Send) -> Vec<DirectoryEntryRecord> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let Some(first) = rows.next() else { return Vec::new(); };
        self.with_scope(root, |guard, cancel| {
            let rows = std::iter::once(first).chain(rows);
            if rayon::current_num_threads() == 1 {
                return cancel.run(|| rows.map(|mut row| {
                    self.prepare(&mut row, None, guard);
                    row
                }).collect());
            }
            // While one batch is being probed, enumerate the next. Its size follows
            // the relative costs of enumeration and probing, even in a single directory.
            let completed = Mutex::new(Vec::new());
            let ready = AtomicBool::new(true);
            let mut raw = Vec::new();
            let mut next = Vec::new();
            rayon::scope_fifo(|tasks| {
                for row in rows {
                    let needs_probe = !row.is_dir && row.relation_member_eligible;
                    next.push(row);
                    if !needs_probe || !ready.load(Ordering::Acquire) { continue; }
                    let mut batch = std::mem::take(&mut *completed.lock().unwrap());
                    raw.append(&mut batch);
                    std::mem::swap(&mut batch, &mut next);
                    ready.store(false, Ordering::Relaxed);
                    let (completed, ready) = (&completed, &ready);
                    tasks.spawn_fifo(move |_| {
                        self.probe_batch(&mut batch, &mut [], guard, cancel);
                        *completed.lock().unwrap() = batch;
                        ready.store(true, Ordering::Release);
                    });
                }
                self.probe_batch(&mut next, &mut [], guard, cancel);
            });
            raw.append(&mut completed.into_inner().unwrap());
            raw.append(&mut next);
            raw
        })
    }
}

enum ScanTarget<'a> {
    Discovery(Option<DirectoryProbes<'a>>),
    Relation(&'a str),
    Catalog(&'a str, &'a fs::Metadata),
    Recovery(&'a mut (dyn FnMut(String) + Send)),
}

fn scan_directory_impl(
    scope: &NativeDiscoveryScope,
    options: &NativeDirectoryScanOptions,
    mut target: ScanTarget<'_>,
) -> std::io::Result<DirectoryScanRecords> {
    // Catalog updates have already checked containment and read metadata.
    // They collect raw rows only, deferring file filters to bucket discovery.
    let collect_filtered = matches!(target, ScanTarget::Discovery(_) | ScanTarget::Relation(_));
    let probes = if let ScanTarget::Discovery(probes) = target { probes } else { None };
    let relation_stem = if let ScanTarget::Relation(stem) = target { Some(stem) } else { None };
    let root_path = if let ScanTarget::Catalog(path, _) = target { path } else { scope.root.as_str() };
    let root = Path::new(root_path);
    let max_depth = scope.max_depth;
    let filter_root = Path::new(&scope.root);
    let mut errors = DirectoryReadErrors::default();
    let observed;
    let metadata = if let ScanTarget::Catalog(_, metadata) = target {
        metadata
    } else {
        observed = match fs::metadata(root) {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(root, "metadata", error);
                return Ok(DirectoryScanRecords { filtered: Vec::new(), raw: Vec::new(), errors });
            }
        };
        if !scope.contains(root_path) {
            return Ok(DirectoryScanRecords { filtered: Vec::new(), raw: Vec::new(), errors });
        }
        &observed
    };
    let mut filters = PathFilterScratch::new(options, !collect_filtered);
    if root != filter_root
        && ((metadata.is_dir() && filters.rejects(root, filter_root, true))
            || filters.parent_rejected(root, filter_root))
    {
        return Ok(DirectoryScanRecords {
            filtered: Vec::new(),
            raw: Vec::new(),
            errors,
        });
    }
    if metadata.is_file() {
        let size = metadata.len();
        if let ScanTarget::Recovery(visit) = target {
            if size != 0 { visit(root_path.to_owned()); }
            return Ok(DirectoryScanRecords { filtered: Vec::new(), raw: Vec::new(), errors });
        }
        let mtime_ns = metadata_mtime_ns(metadata);
        let eligible = collect_filtered
            && !filters.rejects(root, filter_root, false)
            && options.accepts_mtime(mtime_ns);
        // Raw and filtered views describe the same observation. File events
        // already supplied metadata; repeated queries can also split the views
        // across two different writes during a download.
        let record = DirectoryEntryRecord {
            path: root_path.to_owned(),
            is_dir: false,
            size: Some(size),
            mtime_ns,
            relation_member_eligible: eligible,
            relation_anchor: None,
        };
        let accepted = eligible && options.accepts_size(Some(size));
        let mut raw = vec![record];
        if let Some(probes) = probes {
            probes.populate(&mut raw, &mut [], root_path);
        }
        let filtered = if accepted && raw[0].relation_member_eligible { vec![0] } else { Vec::new() };
        return Ok(DirectoryScanRecords { filtered, raw, errors });
    }

    let mut records = Vec::new();
    let exclusion_scope = scope.has_exclusions().then_some(scope);
    let start_depth = if matches!(target, ScanTarget::Catalog(..)) { scope.directory_depth(root_path).unwrap_or(0) } else { 0 };
    if max_depth.is_some_and(|limit| start_depth > limit) {
        return Ok(DirectoryScanRecords {
            filtered: Vec::new(),
            raw: Vec::new(),
            errors,
        });
    }
    let mut stack = vec![(root.to_owned(), start_depth)];
    let mut entry_stem = String::new();
    let mut current: Option<(PathBuf, usize, fs::ReadDir)> = None;
    let mut child_dirs = Vec::new();
    let mut next_row = 0;
    let cancellation = crate::io::cancellation::Cancellation::current();
    let rows = std::iter::from_fn(|| loop {
        if cancellation.cancelled() { return None; }
        if current.is_none() {
            let (dir, depth) = stack.pop()?;
            match fs::read_dir(&dir) {
                Ok(entries) => current = Some((dir, depth, entries)),
                Err(error) => {
                    errors.push(&dir, "read_dir", error);
                    continue;
                }
            }
        }
        let (dir, depth, entries) = current.as_mut().unwrap();
        let Some(item) = entries.next() else {
            // Recovery collects into a BTreeMap, independent of walk order.
            if !matches!(target, ScanTarget::Recovery(_)) { child_dirs.sort(); }
            let next_depth = *depth + 1;
            stack.extend(child_dirs.drain(..).rev().map(|child| (child, next_depth)));
            current = None;
            continue;
        };
        let entry = match item {
            Ok(entry) => entry,
            Err(error) => {
                errors.push(dir, "read_dir_entry", error);
                continue;
            }
        };
        let path = entry.path();
        if exclusion_scope.is_some_and(|scope| scope.excludes(&path.to_string_lossy())) {
            continue;
        }
        let outside_relation = relation_stem.is_some_and(|stem| {
            super::catalog::catalog_stem_into(&path.to_string_lossy(), &mut entry_stem);
            entry_stem != stem
        });
        // Windows caches file_type in the directory entry. Skip unrelated
        // files before building full metadata, but keep directories and
        // unknown types on the existing traversal/reparse-point path.
        // A failed type query also falls back to normal metadata handling.
        if outside_relation && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                errors.push(&path, "metadata", error);
                continue;
            }
        };
        if is_reparse_point(&metadata) {
            continue;
        }
        if !metadata.is_dir() && outside_relation {
            continue;
        }
        let row = next_row;
        next_row += 1;
        if metadata.is_dir() {
            let rejected = max_depth.is_some_and(|limit| *depth >= limit)
                || filters.rejects(&path, filter_root, true);
            if matches!(target, ScanTarget::Recovery(_)) {
                if !rejected { child_dirs.push(path); }
                continue;
            }
            let record = DirectoryEntryRecord {
                path: path_to_string(&path),
                is_dir: true,
                size: None,
                mtime_ns: None,
                relation_member_eligible: false,
                relation_anchor: None,
            };
            if !rejected {
                if collect_filtered {
                    records.push(row);
                }
                child_dirs.push(path);
            }
            return Some(record);
        }

        let size = metadata.len();
        // Queue from enumeration metadata. Admission still opens the file
        // to verify its current generation before processing.
        if let ScanTarget::Recovery(visit) = &mut target {
            if metadata.is_file() && size != 0 { visit(path_to_string(&path)); }
            continue;
        }
        let mtime_ns = metadata_mtime_ns(&metadata);
        let hard_rejected = !collect_filtered || !metadata.is_file()
            || filters.rejects(&path, filter_root, false)
            || !options.accepts_mtime(mtime_ns);
        let record = DirectoryEntryRecord {
            path: path_to_string(&path),
            is_dir: false,
            size: Some(size),
            mtime_ns,
            relation_member_eligible: !hard_rejected,
            relation_anchor: None,
        };
        if !hard_rejected {
            records.push(row);
        }
        return Some(record);
    });
    let raw_records = match probes {
        Some(probes) => probes.collect(root_path, rows),
        None => rows.collect(),
    };
    cancellation.check_io()?;
    if !records.is_empty() && (options.size_range.is_some() || probes.is_some_and(|probes| probes.target.is_some())) {
        let accepts = options.size_filter(&raw_records);
        records.retain(|&index| {
            let row = &raw_records[index];
            row.is_dir || (row.relation_member_eligible && accepts(row))
        });
    }
    Ok(DirectoryScanRecords {
        filtered: records,
        raw: raw_records,
        errors,
    })
}

pub(crate) struct PathFilterScratch<'a> {
    rules: Vec<(&'a PathRule, bool, PathRuleScratch)>,
    check_directories: bool,
    directories: HashMap<PathBuf, bool>,
}

impl<'a> PathFilterScratch<'a> {
    fn new(options: &'a NativeDirectoryScanOptions, directories_only: bool) -> Self {
        let count = options.blacklist_rules.len() + options.whitelist_rules.len();
        let capacity = if directories_only {
            options.blacklist_rules.iter().chain(&options.whitelist_rules)
                .filter(|rule| rule.has_directory_rules()).count()
        } else { count };
        let mut rules = Vec::with_capacity(capacity);
        let mut check_directories = false;
        for (list, whitelist) in [(&options.blacklist_rules, false), (&options.whitelist_rules, true)] {
            for rule in list {
                let directory_rule = rule.has_directory_rules();
                check_directories |= directory_rule;
                if directory_rule || !directories_only {
                    rules.push((rule.as_ref(), whitelist, PathRuleScratch::default()));
                }
            }
        }
        Self { rules, check_directories, directories: HashMap::new() }
    }

    fn rejects(&mut self, path: &Path, root: &Path, is_dir: bool) -> bool {
        if self.rules.is_empty() || (is_dir && !self.check_directories) {
            return false;
        }
        let candidate = FilterPath::new(path, root);
        self.rules.iter_mut().any(|(rule, whitelist, scratch)| {
            rule.rejects(&candidate, is_dir, *whitelist, scratch)
        })
    }

    fn rejects_file(&mut self, path: &Path, root: &Path) -> bool {
        self.rejects(path, root, false) || self.parent_rejected(path, root)
    }

    fn parent_rejected(&mut self, path: &Path, root: &Path) -> bool {
        if !self.check_directories { return false; }
        let Some(directory) = path.parent() else { return false; };
        // A generated file can use its own parent as root in the same bucket.
        // A rejection relative to the watched root does not apply there.
        if directory == root { return false; }
        if let Some(rejected) = self.directories.get(directory) {
            return *rejected;
        }
        let Some(relative) = relative_to(directory, root) else { return true; };
        if relative.as_os_str().is_empty() { return false; }
        let rejected = self.parent_rejected(directory, root) || self.rejects(directory, root, true);
        self.directories.insert(directory.to_owned(), rejected);
        rejected
    }
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn metadata_mtime_ns(metadata: &fs::Metadata) -> Option<u64> {
    let modified = metadata.modified().ok()?;
    let duration = modified.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(duration.as_nanos()).ok()
}

pub(crate) fn scan_recovery_files(
    scope: &crate::scan::scope::NativeDiscoveryScope,
    mut visit: impl FnMut(String) + Send,
) -> std::io::Result<Vec<DirectoryReadError>> {
    let records = scan_directory_impl(scope, &NativeDirectoryScanOptions::default(), ScanTarget::Recovery(&mut visit))?;
    Ok(records.errors.into_messages())
}

/// One native path table with derived filename buckets and a disposable cache WAL.
pub(crate) struct NativeWatchCatalog {
    catalogs: Mutex<CatalogTables>,
    outputs: crate::watch_store::active_outputs::OutputReservations,
    volume_owners: crate::watch_store::VolumeOwners,
    store: Mutex<Option<super::catalog_store::CatalogStore>>,
    error: Mutex<Option<String>>,
}

pub(crate) type GeneratedBaseline = (Arc<str>, String, FileBaseline);

#[derive(Clone, Copy)]
pub(crate) enum OutputOrigin<'a> {
    Foreground,
    Watch(&'a str),
    // A delayed directory move may only carry existing dependency receipts.
    Relocated(&'a str),
}

#[derive(Clone, Copy)]
pub(crate) enum CatalogUpdate<'a> {
    Inventory,
    Refresh,
    // Adopt observed generations without admitting changes while paused.
    Adopt,
    Publish(OutputOrigin<'a>),
}

struct CatalogTables {
    scopes: HashMap<String, ScopeCatalog>,
    revision: u64,
    committed: Option<u64>,
}

impl CatalogTables {
    // Observations belong to the closest root, or to the transient table
    // for an external dependency. Generated baselines have separate owners.
    fn observation_scope<'a>(&self, key: &'a str) -> &'a str {
        crate::path_keys::path_ancestors(key)
            .find(|parent| self.scopes.contains_key(*parent)).unwrap_or("")
    }

    // Inventory changes can invalidate an in-flight enumeration. Cache fills
    // and capacity changes don't change the inventory observed by the scan.
    fn edit(&mut self) -> &mut HashMap<String, ScopeCatalog> {
        self.mark_changed();
        &mut self.scopes
    }

    fn mark_changed(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

impl NativeWatchCatalog {
    pub(crate) fn new(
        outputs: &crate::watch_store::NativeWatchState,
        folder: Option<String>,
    ) -> Self {
        let mut catalogs = HashMap::new();
        let mut error = None;
        let store = folder.and_then(|folder| {
            match super::catalog_store::CatalogStore::open(Path::new(&folder), &mut catalogs) {
                Ok(store) => Some(store),
                Err(e) => {
                    error = Some(e.to_string());
                    None
                }
            }
        });
        Self {
            catalogs: Mutex::new(CatalogTables { scopes: catalogs, revision: 0, committed: None }),
            outputs: Arc::clone(&outputs.outputs),
            volume_owners: outputs.volume_owners(),
            store: Mutex::new(store),
            error: Mutex::new(error),
        }
    }

    /// Publish settled output trees as ordinary inventory, never as arrivals.
    /// The catalog lock also excludes concurrent scans until all aliases have
    /// baselines and the process-local reservations have been released.
    pub(crate) fn publish_outputs<'a>(
        &self, paths: &[impl AsRef<Path>], scopes: impl IntoIterator<Item = &'a crate::scan::scope::NativeDiscoveryScope>,
        options: &NativeDirectoryScanOptions, origin: OutputOrigin<'_>,
    ) -> std::io::Result<Vec<(String, HashSet<Arc<str>>)>> {
        let (records, roots) = crate::watch_store::active_outputs::records(&self.outputs, paths);
        if records.is_empty() { return Ok(Vec::new()); }
        let mut tables = self.catalogs.lock().unwrap_or_else(|e| e.into_inner());
        let catalogs = tables.edit();
        let mut published = Vec::new();
        for scope in scopes {
            let mut covered = HashSet::new();
            let dependency = match origin {
                OutputOrigin::Foreground => false,
                OutputOrigin::Watch(root) => root == scope.key(),
                OutputOrigin::Relocated(previous) => catalogs.get(scope.key()).is_some_and(|table| {
                    !table.generated.is_empty() && table.generated_keys_under(previous.to_owned()).next().is_some()
                }),
            };
            for (key, record) in &records {
                let target_key = match roots.target(scope, key) {
                    Some(target) => target,
                    None if dependency => Cow::Borrowed(key.as_ref()),
                    None => continue,
                };
                if crate::path_keys::path_ancestors(&target_key).any(|parent| covered.contains(parent)) {
                    continue;
                }
                let path = record.path(key);
                let target = if target_key == key.as_ref() { Cow::Borrowed(path) }
                    else { roots.target_path(scope, path, &target_key) };
                let target = target.as_ref();
                // Ordinary recursive enumeration never descends through an
                // interior junction. Publish the physical alias, not both views.
                if Path::new(target).exists() && !walk_can_reach(scope.key(), target) {
                    // Dependency files use one canonical alias even outside ordinary enumeration.
                    if !dependency || key.as_ref() != crate::path_keys::resolved_path_key(Path::new(path)) { continue; }
                }
                let prepared = scan_catalog(options, self, scope, target, Some(scope.output_inventory(target, dependency)))?;
                let (errors, _, _) = apply_catalog_scan(self, options, scope, Some(target), CatalogUpdate::Publish(origin), prepared, catalogs)?;
                if !errors.is_empty() { return Err(std::io::Error::other(format!("output inventory publication failed: {errors:?}"))); }
                let target_key = target_key.trim_end_matches('\\');
                covered.insert(if target_key == key.as_ref() { Arc::clone(key) } else { Arc::from(target_key) });
            }
            // A waiter can be registered by the same completion, after this
            // publication. Hand off the covered ranges, not every file stem.
            if !covered.is_empty() { published.push((scope.root.clone(), covered)); }
        }
        // Persist ordinary observations before releasing visibility. A restart
        // can then ignore old USN writes even before the root cursor catches up.
        if let Some(store) = self.store.lock().unwrap().as_mut() { store.commit()?; }
        crate::watch_store::active_outputs::release(&self.outputs, &records);
        Ok(published)
    }

    pub(crate) fn published_stems(&self, scope: &NativeDiscoveryScope, targets: &HashSet<Arc<str>>) -> HashSet<String> {
        let mut stems = HashSet::new();
        let tables = self.catalogs.lock().unwrap_or_else(|e| e.into_inner());
        let Some(table) = tables.scopes.get(scope.key()) else { return stems; };
        for target in targets {
            // Different completions may have published nested directories.
            if targets.len() > 1 && crate::path_keys::path_ancestors(target).skip(1).any(|key| targets.contains(key)) {
                continue;
            }
            for (key, row) in table.rows_at_or_under(target) {
                if !row.is_dir() { stems.insert(super::catalog::key_stem(key).to_owned()); }
            }
        }
        stems
    }

    fn extend_visible_paths(&self, scope: &NativeDiscoveryScope, directories: bool, paths: &mut impl Extend<String>) {
        let tables = self.catalogs.lock().unwrap_or_else(|error| error.into_inner());
        let Some(catalog) = tables.scopes.get(scope.key()) else { return; };
        // Catalog keys already name absolute Watch paths. Check the reservation
        // before rebuilding the original spelling, just as for relation probes.
        paths.extend(catalog.rows_at_or_under(scope.key())
            .filter(|(key, row)| row.persistent() && row.is_dir() == directories
                && scope.contains_key(key) && !crate::watch_store::active_outputs::covers_key(&self.outputs, key))
            .map(|(key, row)| row.path(key)));
    }

    pub(crate) fn candidate_paths(&self, scope: &NativeDiscoveryScope) -> Vec<String> {
        let mut paths = Vec::new();
        self.extend_visible_paths(scope, false, &mut paths);
        paths
    }

    /// Freeze known paths before a live dedup policy change. The rebuild may
    /// refresh this catalog, but a later arrival must go through admission.
    pub(crate) fn dedup_baseline_paths<'a>(
        &self,
        scopes: impl Iterator<Item = &'a crate::scan::scope::NativeDiscoveryScope>,
    ) -> HashSet<Arc<str>> {
        let catalogs = self.catalogs.lock().unwrap_or_else(|error| error.into_inner());
        let mut paths = HashSet::new();
        for scope in scopes {
            if let Some(table) = catalogs.scopes.get(scope.key()) {
                paths.extend(table.rows_at_or_under(scope.key()).filter(|(key, row)| {
                    !row.is_dir() && scope.contains_key(key)
                }).map(|(key, _)| Arc::clone(key)));
            }
        }
        paths
    }

    pub(crate) fn generated_observation(&self, path: &str) -> Option<FileBaseline> {
        let key = crate::path_keys::path_key(path);
        self.catalogs.lock().unwrap().scopes.values()
            .find_map(|table| table.generated.get(key.as_str()).cloned())
    }
    pub(crate) fn dependency_contains(&self, scope: &crate::scan::scope::NativeDiscoveryScope, path: &str) -> bool {
        let key = crate::path_keys::path_key(path);
        self.catalogs.lock().unwrap().scopes.get(scope.key()).is_some_and(|table| {
            (scope.contains_key(&key) && table.rows.contains_key(key.as_str())) || table.generated.contains_key(key.as_str())
        })
    }

    pub(crate) fn generated_under_key(&self, scope: &crate::scan::scope::NativeDiscoveryScope, key: &str) -> bool {
        self.catalogs.lock().unwrap().scopes.get(scope.key()).is_some_and(|table| {
            if table.generated.is_empty() { return false; }
            let mut prefix = String::with_capacity(key.len() + 1);
            prefix.push_str(key);
            table.generated_keys_under(prefix).next().is_some()
        })
    }

    pub(crate) fn generated_baselines<'a>(
        &self, scope: &NativeDiscoveryScope, paths: Option<impl Iterator<Item = &'a Path>>,
    ) -> Vec<GeneratedBaseline> {
        let tables = self.catalogs.lock().unwrap();
        let Some(table) = tables.scopes.get(scope.key()) else { return Vec::new(); };
        if table.generated.is_empty() { return Vec::new(); }
        let Some(paths) = paths else {
            return table.generated.iter().map(|(key, baseline)| {
                (Arc::clone(key), table.rows[key].path(key), *baseline)
            }).collect();
        };
        let mut keys = HashSet::new();
        for path in paths {
            let key = crate::path_keys::path_key(&path.to_string_lossy());
            keys.extend(table.generated_keys_under(key));
        }
        keys.into_iter().filter_map(|key| table.generated_baseline(key)).collect()
    }

    /// Exact-path receipts never follow a rename. Notifications, startup and
    /// dependency lookup all use this validator, including USN content reasons.
    pub(crate) fn validate_generated(
        &self, scope: &NativeDiscoveryScope, baselines: Vec<GeneratedBaseline>,
        mut defer: Option<&mut dyn FnMut(PromotionCompletion, String)>,
    ) -> std::io::Result<Vec<String>> {
        let mut stale = Vec::new();
        for (key, path, before) in baselines {
            let invalid = match crate::postprocess::watch_candidate_for_path(Path::new(&path), Some(before.change_usn)) {
                Ok(Some(current)) => before.source_changed(&current),
                Ok(None) => true,
                Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => true,
                Err(error) => {
                    let Some((promotion, defer)) = PromotionCompletion::from_error(&error).zip(defer.as_deref_mut()) else {
                        return Err(error);
                    };
                    defer(promotion, path);
                    continue;
                }
            };
            if invalid {
                stale.push((key, path, before));
            }
        }
        if stale.is_empty() {
            return Ok(Vec::new());
        }
        let mut guard = self.catalogs.lock().unwrap();
        let tables = guard.edit();
        let Some(table) = tables.get_mut(scope.key()) else { return Ok(Vec::new()); };
        let mut invalidated = Vec::new();
        let mut removed = Vec::new();
        let mut changed = Vec::new();
        for (key, path, before) in stale {
            // File I/O ran outside the catalog lock. Apply the result only
            // to the same path and baseline we observed.
            if table.generated.get(key.as_ref()) != Some(&before) || !table.rows[&key].matches_path(&key, &path) {
                continue;
            }
            if scope.contains_key(&key) {
                table.invalidate_member(&key, false);
                changed.push(key);
            } else {
                removed.push(key.to_string());
            }
            invalidated.push(path);
        }
        table.remove_many(removed.iter().map(String::as_str));
        if !removed.is_empty() || !changed.is_empty() {
            let rows = changed.iter().filter_map(|key| tables[scope.key()].row_view(key)).collect();
            self.persist(tables, super::catalog_store::DeltaView { scope: scope.key(), removed: &removed,
                rows, stamp: None }, false);
        }
        Ok(invalidated)
    }

    pub(crate) fn retire_consumed<'a>(&self, paths: impl Iterator<Item = &'a Path>) -> Vec<String> {
        let missing: Vec<_> = paths.filter(|path| matches!(path.try_exists(), Ok(false)))
            .map(|path| crate::path_keys::path_key(&path.to_string_lossy())).collect();
        if missing.is_empty() { return missing; }
        let mut guard = self.catalogs.lock().unwrap();
        let tables = guard.edit();
        let mut changes = Vec::new();
        for (scope, table) in tables.iter_mut() {
            let removed: Vec<_> = missing.iter().filter(|key| table.rows.contains_key(key.as_str())).cloned().collect();
            table.remove_many(removed.iter().map(String::as_str));
            if !removed.is_empty() { changes.push((scope.clone(), removed)); }
        }
        for (scope, removed) in changes {
            self.persist(tables, super::catalog_store::DeltaView { scope: &scope, removed: &removed, rows: Vec::new(), stamp: None }, false);
        }
        missing
    }
    pub(crate) fn observation_by_key(&self, key: &str) -> Option<NativeWatchObservation> {
        let tables = self.catalogs.lock().unwrap();
        let lookup = |table: &ScopeCatalog| table.rows.get(key)?.observation.as_deref().cloned();
        if tables.scopes.len() == 1 { return lookup(tables.scopes.values().next()?); }
        let owner = tables.observation_scope(key);
        let observation = tables.scopes.get(owner).and_then(lookup);
        // A dependency may have been observed before its root was indexed.
        // Never take a stale observation from an enclosing configured root.
        if observation.is_none() && !owner.is_empty() {
            return tables.scopes.get("").and_then(lookup);
        }
        observation
    }

    pub(crate) fn remember_observation(
        &self,
        path: &str,
        baseline: FileBaseline,
        phase_boundary: bool,
    ) {
        let key = crate::path_keys::path_key(path);
        self.remember_observation_by_key(None, &key, path, baseline, phase_boundary);
    }

    pub(crate) fn remember_observation_by_key(
        &self, root: Option<&str>, key: &str, path: &str, baseline: FileBaseline, phase_boundary: bool,
    ) {
        let mut tables = self.catalogs.lock().unwrap();
        // The first admission can precede the first inventory. Put its
        // observation in the same row the checkpoint will promote.
        let scope = root.unwrap_or_else(|| tables.observation_scope(key));
        let table = match tables.scopes.get_mut(scope) {
            Some(table) => table,
            None => tables.scopes.entry(scope.to_owned()).or_default(),
        };
        if let Some(row) = table.rows.get_mut(key) {
            if row.remember_observation(key, baseline, phase_boundary) {
                tables.mark_changed();
            }
            return;
        }
        table.insert_row(
            Arc::from(key),
            DirectoryEntryRecord {
                path: path.to_owned(),
                is_dir: false,
                size: Some(baseline.size),
                mtime_ns: Some((baseline.mtime * 1e9) as u64),
                relation_member_eligible: false,
                relation_anchor: None,
            },
            CatalogInput::Transient,
        );
        table.rows.get_mut(key).unwrap()
            .remember_observation(key, baseline, phase_boundary);
        tables.mark_changed();
    }

    pub(crate) fn content_changed(&self, key: &str, sealed_empty: bool, visible: impl Fn(&str) -> bool) {
        let mut guard = self.catalogs.lock().unwrap();
        let tables = guard.edit();
        let mut removed = Vec::new();
        for (root, table) in tables.iter_mut() {
            // Another root may own this pathname as ordinary input. Once the
            // output generation is gone, no scan will revisit its external row.
            if table.generated.contains_key(key) && !visible(root) {
                table.remove(key);
                removed.push(root.clone());
            } else {
                table.invalidate_member(key, sealed_empty);
            }
        }
        if !removed.is_empty() {
            let keys = [key.to_owned()];
            for root in removed {
                self.persist(tables, super::catalog_store::DeltaView {
                    scope: &root, removed: &keys, rows: Vec::new(), stamp: None,
                }, false);
            }
        }
    }

    pub(crate) fn retire_observation(
        &self,
        path: &str,
        quiet: super::catalog::QuietSummary,
        newly_available: bool,
    ) -> bool {
        let key = crate::path_keys::path_key(path);
        let mut changed = false;
        for table in self.catalogs.lock().unwrap().edit().values_mut() {
            changed |= table.admit_member(&key, newly_available, Some(quiet));
        }
        changed
    }

    pub(crate) fn forget_missing_observation(&self, path: &str, recursive: bool) {
        let mut key = crate::path_keys::path_key(path);
        key.truncate(key.trim_end_matches('\\').len());
        let mut observed: Vec<_> = {
            let tables = self.catalogs.lock().unwrap();
            tables.scopes.iter().filter_map(|(scope, table)| {
                let observed = |(key, row): (&Arc<str>, &CatalogRow)| {
                    let before = row.observation.as_deref()?;
                    Some((Arc::clone(key), row.path(key), before.clone()))
                };
                let rows: Vec<_> = if recursive {
                    table.rows_at_or_under(&key).filter_map(observed).collect()
                } else {
                    table.rows.get_key_value(key.as_str()).and_then(observed).into_iter().collect()
                };
                (!rows.is_empty()).then(|| (scope.clone(), rows))
            }).collect()
        };
        for (_, rows) in &mut observed {
            rows.retain(|(_, path, _)| crate::watch_store::recorded_file_is_absent(path));
        }
        if observed.iter().all(|(_, rows)| rows.is_empty()) {
            return;
        }
        let mut tables = self.catalogs.lock().unwrap();
        let scopes = tables.edit();
        for (scope, rows) in observed {
            let Some(table) = scopes.get_mut(&scope) else { continue; };
            let mut removed = Vec::new();
            for (key, path, before) in rows {
                let Some(row) = table.rows.get_mut(key.as_ref()) else { continue; };
                // A newer observation may have arrived during the metadata read.
                if row.observation.as_deref() != Some(&before) || !row.matches_path(&key, &path) {
                    continue;
                }
                if row.persistent() {
                    row.observation = None;
                } else {
                    removed.push(key);
                }
            }
            table.remove_many(removed.iter().map(AsRef::as_ref));
        }
    }

    pub(crate) fn cursor(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        identity: crate::filesystem::ObjectId,
    ) -> Option<(String, u64, i64)> {
        let store = self.store.lock().unwrap();
        let saved = store.as_ref()?.stamps.get(scope.key())?;
        (saved.identity == identity
            && saved.depth == scope.max_depth
            && saved.excluded == scope.excluded)
            .then(|| saved.cursor.clone())
    }
    pub(crate) fn bucket_ready_revision(&self, scope: &crate::scan::scope::NativeDiscoveryScope, seed: &str) -> u64 {
        self.catalogs.lock().unwrap().scopes.get(scope.key())
            .and_then(|table| table.buckets.get(catalog_stem(seed).as_str())).map_or(0, |bucket| bucket.ready_revision)
    }

    pub(crate) fn peer_needs_inventory(&self, scope: &crate::scan::scope::NativeDiscoveryScope, key: &str, path: &str) -> bool {
        self.catalogs.lock().unwrap().scopes.get(scope.key()).is_some_and(|table|
            table.rows.get(key).is_none_or(|row| !row.persistent())
                && table.buckets.contains_key(catalog_stem(path).as_str()))
    }

    pub(crate) fn bucket_keys(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        stem: &str,
    ) -> Vec<Arc<str>> {
        let tables = self.catalogs.lock().unwrap();
        tables
            .scopes
            .get(scope.key())
            .and_then(|table| table.buckets.get(stem))
            .into_iter()
            .flat_map(|bucket| bucket.iter().cloned())
            .collect()
    }

    pub(crate) fn path_is_directory(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        path: &str,
    ) -> Option<bool> {
        self.catalogs
            .lock()
            .unwrap()
            .scopes
            .get(scope.key())?
            .rows
            .get(crate::path_keys::path_key(path).as_str())
            .map(CatalogRow::is_dir)
    }
    pub(crate) fn retain_roots(&self, scopes: &[crate::scan::scope::NativeDiscoveryScope]) {
        let keys: HashSet<_> = scopes.iter().map(|scope| scope.key()).collect();
        let mut guard = self.catalogs.lock().unwrap();
        let tables = guard.edit();
        let previous = tables.len();
        tables.retain(|key, _| keys.contains(key.as_str()));
        if previous != tables.len() {
            crate::collections::trim_map(tables);
            if let Some(store) = self.store.lock().unwrap().as_mut() {
                store.stamps.retain(|key, _| keys.contains(key.as_str()));
                crate::collections::trim_map(&mut store.stamps);
                store.mark_rebuilt();
            }
        }
        for key in keys {
            if !tables.contains_key(key) { tables.insert(key.to_owned(), ScopeCatalog::default()); }
        }
    }
    pub(crate) fn recover_changes(
        &self,
        scopes: &[crate::scan::scope::NativeDiscoveryScope],
        volume: &str,
        journal: u64,
        start_usn: i64,
        end_usn: i64,
        cache: &mut crate::filesystem::DirectoryRecoveryCache,
    ) -> std::io::Result<Vec<(String, String)>> {
        if start_usn == end_usn || scopes.is_empty() {
            return Ok(Vec::new());
        }
        let mut directories = HashSet::new();
        for scope in scopes {
            // Always query the root, even when its children are excluded.
            directories.insert(scope.root.clone());
            if scope.max_depth != Some(0) {
                self.extend_visible_paths(scope, true, &mut directories);
            }
        }
        cache.changes(
            directories, scopes.iter().map(|scope| scope.root.as_str()), volume, journal, start_usn, end_usn,
        )
    }
    pub(crate) fn set_cursor(
        &self,
        scope: &crate::scan::scope::NativeDiscoveryScope,
        identity: crate::filesystem::ObjectId,
        volume: String,
        journal: u64,
        next_usn: i64,
    ) {
        let stamp = super::catalog_store::Stamp {
            identity,
            depth: scope.max_depth,
            excluded: scope.excluded.clone(),
            cursor: (volume, journal, next_usn),
        };
        // A cursor delta commits its own WAL batch without changing the inventory.
        let tables = self.catalogs.lock().unwrap();
        self.persist(
            &tables.scopes,
            super::catalog_store::DeltaView {
                scope: scope.key(),
                removed: &[],
                rows: Vec::new(),
                stamp: Some(stamp),
            },
            false,
        );
    }
    pub(crate) fn error(&self) -> Option<String> {
        self.error.lock().unwrap().clone()
    }

    pub(crate) fn commit_pending(&self) -> bool {
        let tables = self.catalogs.lock().unwrap();
        tables.committed != Some(tables.revision)
    }

    pub(crate) fn commit(&self, idle: bool) {
        let mut tables = self.catalogs.lock().unwrap();
        // Commit is already event-driven. Reclaim deletion high water even
        // when no pipeline completion has armed Watch's idle-maintenance timer.
        for table in tables.scopes.values_mut() {
            table.trim_capacity();
        }
        tables.committed = Some(tables.revision);
        let mut slot = self.store.lock().unwrap();
        if let Some(store) = slot.as_mut() {
            if let Err(error) = store.commit().and_then(|_| {
                if store.checkpoint_due(idle) {
                    store.checkpoint(&tables.scopes, true)
                } else {
                    Ok(())
                }
            }) {
                *self.error.lock().unwrap() = Some(error.to_string());
                *slot = None;
            }
        }
    }
    pub(crate) fn flush(&self) -> std::io::Result<()> {
        self.commit(false);
        if let Some(error) = self.error() { return Err(std::io::Error::other(error)); }
        if let Some(store) = self.store.lock().unwrap().as_mut() { store.flush()?; }
        Ok(())
    }
    pub(crate) fn close(&self) {
        let tables = self.catalogs.lock().unwrap();
        let store = self.store.lock().unwrap().take();
        if let Some(mut store) = store {
            if let Err(error) = store.checkpoint(&tables.scopes, false) {
                *self.error.lock().unwrap() = Some(error.to_string());
            }
        }
    }
}

impl NativeWatchCatalog {
    pub(crate) fn output_roots(&self, under: &str) -> Vec<String> {
        crate::watch_store::active_outputs::owned_roots(&self.outputs, under)
    }

    pub(crate) fn is_owned(&self, path: &str) -> bool {
        crate::watch_store::active_outputs::covers_path(&self.outputs, path)
    }
}

impl NativeWatchCatalog {
    fn persist(
        &self,
        tables: &HashMap<String, ScopeCatalog>,
        delta: super::catalog_store::DeltaView<'_>,
        rebuilt: bool,
    ) {
        let mut slot = self.store.lock().unwrap();
        let Some(store) = slot.as_mut() else {
            return;
        };
        let result = if rebuilt {
            store.mark_rebuilt();
            store.checkpoint(tables, true)
        } else {
            store.append(delta).and_then(|_| {
                if store.checkpoint_due(false) {
                    store.checkpoint(tables, true)
                } else {
                    Ok(())
                }
            })
        };
        if let Err(error) = result {
            *self.error.lock().unwrap() = Some(error.to_string());
            *slot = None;
        }
    }
}

struct CatalogScan<'a> {
    target_key: String,
    effective: Cow<'a, NativeDiscoveryScope>,
    raw: Vec<DirectoryEntryRecord>,
    errors: Vec<DirectoryReadError>,
}

fn scan_catalog<'a>(
    options: &NativeDirectoryScanOptions,
    state: &NativeWatchCatalog,
    scope: &'a NativeDiscoveryScope,
    target: &str,
    inventory: Option<NativeDiscoveryScope>,
) -> std::io::Result<Option<CatalogScan<'a>>> {
    let baseline = inventory.is_some();
    let mut effective = inventory.map_or(Cow::Borrowed(scope), Cow::Owned);
    let metadata = fs::metadata(target);
    let target_owned = !baseline && state.is_owned(target);
    let target_key = crate::path_keys::path_key(target);
    let mut contained = effective.contains_key(&target_key);
    if metadata.as_ref().is_ok_and(|m| m.is_dir())
        && contained
        && !target_owned && !baseline
    {
        let excluded = state.output_roots(target);
        if !excluded.is_empty() {
            effective.to_mut().exclude_roots(excluded.into_iter());
            contained = effective.contains_key(&target_key);
        }
    }
    let mut records = if !contained || target_owned {
        DirectoryScanRecords {
            filtered: Vec::new(),
            raw: Vec::new(),
            errors: DirectoryReadErrors::report(),
        }
    } else {
        match &metadata {
            Ok(metadata) => {
                // Catalog rows use raw metadata. Discovery applies file rules
                // later when it builds the filtered view for a relation bucket.
                scan_directory_impl(&effective, options, ScanTarget::Catalog(target, metadata))?
            }
            Err(error) => {
                let mut errors = DirectoryReadErrors::default();
                if error.kind() != std::io::ErrorKind::NotFound {
                    errors.push(
                        Path::new(target),
                        "metadata",
                        std::io::Error::new(error.kind(), error.to_string()),
                    );
                }
                DirectoryScanRecords {
                    filtered: Vec::new(),
                    raw: Vec::new(),
                    errors,
                }
            }
        }
    };
    if let Ok(meta) = &metadata {
        if meta.is_dir()
            && target_key.trim_end_matches('\\') != scope.key()
            && contained
            && (baseline || !state.is_owned(target))
        {
            records.raw.push(DirectoryEntryRecord {
                path: target.to_owned(),
                is_dir: true,
                size: None,
                mtime_ns: metadata_mtime_ns(meta),
                relation_member_eligible: false,
                relation_anchor: None,
            });
        }
    }
    // Validate directory/deletion observations before touching resident rows.
    // Existing file updates already prove their root was accessible.
    if (!metadata.as_ref().is_ok_and(|m| m.is_file()) || records.raw.is_empty())
        && !Path::new(&scope.root).is_dir()
    {
        return Ok(None);
    }
    Ok(Some(CatalogScan {
        target_key,
        effective,
        raw: records.raw,
        errors: records.errors.into_messages(),
    }))
}

fn apply_catalog_scan(
    state: &NativeWatchCatalog,
    options: &NativeDirectoryScanOptions,
    scope: &crate::scan::scope::NativeDiscoveryScope,
    changed: Option<&str>,
    update: CatalogUpdate<'_>,
    prepared: Option<CatalogScan<'_>>,
    catalogs: &mut HashMap<String, ScopeCatalog>,
) -> std::io::Result<(Vec<DirectoryReadError>, Vec<String>, Vec<String>)> {
    let Some(CatalogScan { mut target_key, effective, raw, errors }) = prepared else {
        return Ok((
            vec![(scope.root.clone(), "metadata".into(), "watch root unavailable".into())],
            Vec::new(), Vec::new(),
        ));
    };
    let scope_key = scope.key();
    target_key.truncate(target_key.trim_end_matches('\\').len());
    let catalog = match catalogs.get_mut(scope_key) {
        Some(table) => table,
        None => catalogs.entry(scope_key.to_owned()).or_default(),
    };
    let baseline = matches!(update, CatalogUpdate::Publish(_));
    let needs_removal = errors.is_empty() && catalog.begin_reconciliation(&target_key);
    let mut prior_path = String::new();
    let mut changed_paths = Vec::new();
    let mut mutated = false;
    let mut changed_keys = Vec::new();
    let mut normalized = String::new();
    let mut filters = None;
    for record in raw {
        crate::path_keys::path_key_into(&record.path, &mut normalized);
        let key = normalized.as_str();
        if !effective.contains_key(key) { continue; }
        // Outside ordinary enumeration only generated dependencies are visible.
        // Directories and empty files cannot acquire a generation. Leaving them
        // unmarked also retires a previous non-empty member at the same name.
        let observable = !record.is_dir && record.size.is_some_and(|size| size > 0);
        let outside = baseline && !scope.contains_key(key);
        if outside && !observable { continue; }
        let observation = if !observable || matches!(update, CatalogUpdate::Inventory | CatalogUpdate::Refresh) {
            None
        } else if let CatalogUpdate::Publish(OutputOrigin::Relocated(previous)) = update {
            // A directory ID proves the move but cannot authorize a file
            // added, rewritten or replaced while the scheduler was stopped.
            prior_path.clear();
            prior_path.push_str(previous);
            prior_path.push_str(&key[target_key.len()..]);
            let Some(before) = catalog.generated.get(prior_path.as_str()) else { continue; };
            let Some(current) = crate::postprocess::watch_candidate_for_path(
                Path::new(&record.path), Some(before.change_usn),
            )? else { continue; };
            if before.source_changed(&current) { continue; }
            Some(current.baseline)
        } else {
            // Enumeration already supplies size and mtime. Only read the
            // identity/USN once; do not stat every settled output again.
            match crate::filesystem::watch_file_observation(Path::new(&record.path)) {
                Ok(observation) => Some(FileBaseline {
                    size: record.size.unwrap(), mtime: record.mtime_ns.unwrap_or(0) as f64 / 1e9,
                    file_id: observation.file_id, change_usn: observation.change_usn,
                }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            }
        };
        // Only a successful identity open can protect an observed file
        // from removal. Ordinary scans update same-name rows in place.
        let report = matches!(update, CatalogUpdate::Refresh) && !record.is_dir;
        let mut existing = catalog.rows.get_mut(key);
        if let Some(row) = existing.take_if(|row| row.same_entry(key, &record)) {
            let updated = row.refresh(&record, CatalogInput::Scan);
            // Unchanged metadata cannot prove the accepted file still exists
            // under this name. Admission checks its saved identity and USN.
            if report && (updated || row.observation.is_some()) {
                changed_paths.push(record.path);
            }
            if !updated && observation.is_none() { continue; }
            if changed.is_some() {
                changed_keys.push(Arc::clone(catalog.rows.get_key_value(key).unwrap().0));
            }
        } else {
            if report {
                changed_paths.push(record.path.clone());
                // A persistent file at the same key differs only in spelling.
                // A removal notification may already have admitted this USN.
                if let Some(row) = existing.filter(|row| row.persistent() && !row.is_dir() && options.has_path_filters()) {
                    let new = Path::new(&record.path);
                    let old = row.path(key);
                    row.observation.take_if(|before| {
                        !options.rename_preserves_filters(&mut filters, Path::new(&scope.root),
                            Path::new(&old), new, before.baseline.size)
                            && !crate::filesystem::watch_file_observation(new).is_ok_and(|now|
                                now.file_id == before.baseline.file_id && now.change_usn == before.baseline.change_usn)
                    });
                }
            }
            let stored: Arc<str> = Arc::from(key);
            if changed.is_some() { changed_keys.push(Arc::clone(&stored)); }
            catalog.insert_row(stored, record, CatalogInput::Scan);
        }
        mutated = true;
        if baseline { catalog.admit_member(key, true, None); }
        if let Some(observed) = observation {
            if baseline { catalog.set_generated(key, observed); }
            if !outside {
                catalog.rows.get_mut(key).unwrap().remember_observation(key, observed, true);
            }
        }
    }
    let removed_keys = if needs_removal {
        let removed: Vec<_> = catalog
            .rows_at_or_under(&target_key)
            .filter(|(key, row)| {
                row.persistent()
                    && row.unseen()
                    && (if baseline { !effective.has_exclusions() } else { !catalog.generated.contains_key(*key) }
                        || effective.contains_key(key))
            })
            .map(|(key, _)| key.to_string())
            .collect();
        catalog.remove_many(removed.iter().map(String::as_str));
        removed
    } else {
        Vec::new()
    };
    if mutated || !removed_keys.is_empty() {
        state.persist(
            catalogs,
            super::catalog_store::DeltaView {
                scope: scope_key,
                removed: &removed_keys,
                rows: changed_keys
                    .iter()
                    .filter_map(|key| catalogs[scope_key].row_view(key))
                    .collect(),
                stamp: None,
            },
            changed.is_none(),
        );
    }
    // Named removals already have a scheduler event. A full or subtree
    // scan can discover additional departures without an event of their own.
    let mut removed = if matches!(update, CatalogUpdate::Refresh) { removed_keys } else { Vec::new() };
    if changed.is_some() { removed.retain(|key| key != &target_key); }
    Ok((errors, changed_paths, removed))
}

#[cfg(test)]
thread_local! {
    static AFTER_CATALOG_SCAN: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
#[path = "../../tests/unit/scan/directory/watch_cache_lifetime_tests.rs"]
mod watch_cache_lifetime_tests;
