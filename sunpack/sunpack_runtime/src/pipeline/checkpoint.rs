//! Durable receipts hold physical layouts, retry facts and counters, never
//! archive file tables, analysis caches, password lists, or native reader handles.

use super::{ArchiveResult, DiscoverySource, Failure, FailureKind};
use crate::io::archive_state::{AnalysisOrigin, ArchiveInput, OpenMode, VolumeCompleteness};
use crate::io::reader::PhysicalFileGeneration;
use crate::io::view::ReadView;
use crate::path_keys::path_key;
use crate::postprocess::FileBaseline;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::Arc,
};

const SCHEMA_VERSION: u8 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InputCheckpoint {
    schema_version: u8,
    carrier: PathBuf,
    input: Arc<ArchiveInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    report: Option<ReportState>,
    sources: Arc<[SourceGeneration]>,
    output: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_id: Option<Arc<str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    planned_output: Option<PathBuf>,
    container: Option<PathBuf>,
    files: u64,
    bytes: u64,
    encrypted: Option<bool>,
    discovery_source: DiscoverySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<Arc<FailureReceipt>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct FailureReceipt {
    partial: bool,
    password_signature: Option<String>,
    failure: Failure,
    complete_files: u64,
}

/// Facts captured before content cleanup/recursion. Execution output ownership
/// remains separate: a diagnostic output name need not name retained bytes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ReportState {
    input_id: Arc<str>,
    position: usize,
    input_count: usize,
    output: PathBuf,
    files: u64,
    bytes: u64,
    recovered_complete_files: u64,
}

/// A bounded failure report references the same input descriptors as the durable
/// receipts. It owns no handles, inventories, or additional filesystem probes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct InputRecovery {
    inputs: Vec<RecoveryReceipt>,
    output: PathBuf,
    input_count: usize,
    had_checkpoints: bool,
    retry_output: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecoveryReceipt {
    input: Arc<ArchiveInput>,
    report: ReportState,
    sources: Arc<[SourceGeneration]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    failure: Option<Arc<FailureReceipt>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SourceGeneration {
    path: PathBuf,
    generation: PhysicalFileGeneration,
}

/// Storage only. A closed embedded input needs no copy of the carrier path,
/// source generation, logical name, parent directory or recovery report per range.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) enum StoredCheckpoints {
    #[default]
    Empty,
    Ranges(Arc<StoredCarrier>),
    Recovery(Box<str>),
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct StoredCarrier {
    volume: u64,
    container: Option<PathBuf>,
    ranges: Box<[StoredRange]>,
    #[serde(default, skip_serializing_if = "<[_]>::is_empty")]
    views: Box<[Arc<ReadView>]>,
}

#[derive(Debug, Serialize, Deserialize)]
struct StoredRange {
    start: u64,
    end: u64,
    format: Box<str>,
    zip_eocd: Option<u64>,
    password_required: bool,
    output: Box<Path>,
    output_id: Arc<str>,
    files: u64,
    bytes: u64,
    encrypted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    view: Option<std::num::NonZeroU32>,
}

#[derive(PartialEq, Eq, Hash)]
pub(super) enum CheckpointKey {
    Logical(Arc<str>),
    Segment(crate::io::archive_state::PhysicalRanges),
}

impl CheckpointKey {
    pub(super) fn segment(input: &ArchiveInput, append: bool) -> Option<Self> {
        // Directory alternatives can share a byte range but have distinct logical IDs.
        if !append || input.analysis.zip_directory_id.is_some() { return None; }
        Some(Self::Segment(input.closed_segment()?.physical_ranges()))
    }
}

impl super::Request {
    pub(super) fn completed_ranges(&self, path: &str, view: Option<&ReadView>) -> Option<crate::scan::embedded::CompletedRanges> {
        let checkpoints = &self.checkpoints[self.delivered.get(path)?.clone()];
        let mut segments: Vec<_> = checkpoints.iter().filter_map(|c| {
            if c.input.analysis.origin != AnalysisOrigin::Embedded || c.sources.len() != 1 { return None; }
            crate::scan::embedded::EmbeddedCandidate::delivered(&c.input, view)
        }).collect();
        if segments.is_empty() { return None; }
        segments.sort_unstable_by_key(|item| item.offset);
        let first = checkpoints.first()?;
        let generation = first.sources.iter().find(|s| s.path == first.carrier)?.generation.clone();
        Some(crate::scan::embedded::CompletedRanges { generation, segments })
    }
}

impl StoredCheckpoints {
    pub(crate) fn is_empty(&self) -> bool { matches!(self, Self::Empty) }

    pub(crate) fn pack(baseline: &FileBaseline, rows: &[impl std::borrow::Borrow<InputCheckpoint> + Serialize]) -> Self {
        let checkpoints = rows.iter().map(std::borrow::Borrow::borrow);
        let Some(first) = checkpoints.clone().next() else { return Self::Empty; };
        // Failures and multi-source layouts need full retry facts. Test the
        // entire group before allocating anything for the compact case.
        let container = checkpoints.clone().find_map(|c| c.container());
        let Some(generation) = first.sources.first().map(|s| &s.generation) else { return Self::Empty; };
        let (volume, id) = generation.object_id();
        if baseline.size == generation.len && baseline.file_id.bytes == id
            && checkpoints.clone().all(|c| c.sources.len() == 1
                && &c.sources[0].generation == generation
                && c.input.analysis.origin == AnalysisOrigin::Embedded && !c.input.analysis.distinguish_end
                && c.input.analysis.zip_directory_id.is_none() && !c.input.mode.structured()
                && match c.container() {
                    Some(root) => Some(root) == container && c.output.parent() == container,
                    None => c.output.is_absolute(),
                })
        {
            let mut views = Vec::new();
            let ranges = checkpoints.map(|c| {
                let extent = c.input.physical_extents().next();
                let start = extent.map_or(0, |e| e.start);
                let end = extent.and_then(|e| e.end).unwrap_or(generation.len);
                // Share a mapping only where the original coordinates need it.
                let view = extent.and_then(|e| e.view.as_ref()).filter(|v| !v.unchanged(start, end)).and_then(|view| {
                    let slot = match views.iter().position(|v| Arc::ptr_eq(v, view) || v == view) {
                        Some(index) => index + 1,
                        None => { views.push(view.clone()); views.len() }
                    };
                    std::num::NonZeroU32::new(slot.try_into().expect("view index fits in u32"))
                });
                StoredRange {
                    start, end, view,
                    format: c.input.format_hint.as_str().into(), zip_eocd: c.input.analysis.zip_eocd_offset,
                    password_required: c.input.analysis.password_required,
                    output: c.container().and_then(|root| c.output.strip_prefix(root).ok()).unwrap_or(&c.output).into(),
                    output_id: c.output_id.clone().unwrap(), files: c.files, bytes: c.bytes, encrypted: c.encrypted,
                }
            }).collect();
            return Self::Ranges(Arc::new(StoredCarrier {
                volume, container: container.map(Path::to_owned), ranges, views: views.into_boxed_slice(),
            }));
        }
        Self::for_retry(rows)
    }

    pub(crate) fn for_retry(checkpoints: &[impl Serialize]) -> Self {
        if checkpoints.is_empty() { return Self::Empty; }
        Self::Recovery(serde_json::to_string(checkpoints).expect("serializable input checkpoints").into_boxed_str())
    }

    pub(crate) fn recovery(&self) -> std::io::Result<Vec<InputCheckpoint>> {
        match self {
            Self::Recovery(data) => serde_json::from_str(data).map_err(std::io::Error::other),
            _ => Ok(Vec::new()),
        }
    }

    pub(crate) fn container(&self) -> Option<&Path> {
        match self {
            Self::Ranges(stored) => stored.container.as_deref(),
            _ => None,
        }
    }

    /// Only called after the journal proves a pure append. The old size and
    /// file ID live in the Watch baseline. Bind the new generation once.
    pub(crate) fn on_append(&self, owner: &str, baseline: &FileBaseline, generation: &PhysicalFileGeneration)
        -> std::io::Result<Vec<InputCheckpoint>>
    {
        let Self::Ranges(stored) = self else {
            let mut checkpoints = self.recovery()?;
            checkpoints.retain_mut(|c| c.rebase_append(Path::new(owner), baseline.size, generation));
            return Ok(checkpoints);
        };
        let StoredCarrier { volume, container, ranges, views } = stored.as_ref();
        if generation.object_id() != (*volume, baseline.file_id.bytes) { return Ok(Vec::new()); }
        let name = crate::scan::directory::filesystem_logical_name(owner);
        let sources: Arc<[SourceGeneration]> = Arc::new([SourceGeneration { path: owner.into(), generation: generation.clone() }]);
        Ok(ranges.iter().filter_map(|r| {
            let view = match r.view {
                Some(id) => Some(views.get(id.get() as usize - 1)?),
                None => None,
            };
            let mut input = super::discovery::file_segment(owner, name.clone(), &r.format, view,
                r.start, Some(r.end), generation.len);
            super::discovery::set_embedded_facts(&mut input, true, r.zip_eocd, r.password_required);
            let container = container.as_ref().filter(|_| r.output.is_relative());
            Some(InputCheckpoint {
                schema_version: SCHEMA_VERSION, carrier: owner.into(), input: Arc::new(input), sources: Arc::clone(&sources),
                report: None, planned_output: None, failure: None, output_id: Some(r.output_id.clone()),
                output: container.map_or_else(|| r.output.to_path_buf(), |root| root.join(&r.output)),
                container: container.cloned(),
                files: r.files, bytes: r.bytes, encrypted: r.encrypted, discovery_source: DiscoverySource::Embedded,
            })
        }).collect())
    }
}

/// A generated source generation, retained at its original path for a later retry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct GeneratedSource(SourceGeneration);

impl GeneratedSource {
    pub(crate) fn from_generation(path: &Path, generation: &PhysicalFileGeneration) -> Self {
        Self(SourceGeneration {
            path: path.to_path_buf(),
            generation: generation.clone(),
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0.path
    }

    pub(crate) fn matches(&self, generation: &PhysicalFileGeneration) -> bool {
        generation == &self.0.generation
    }

}

impl InputCheckpoint {

    pub fn carrier(&self) -> &Path {
        &self.carrier
    }
    pub fn output(&self) -> &Path {
        &self.output
    }
    pub fn source_paths(&self) -> impl Iterator<Item = &Path> {
        self.sources.iter().map(|source| source.path.as_path())
    }

    pub(super) fn input(&self) -> &ArchiveInput { &self.input }
    pub(super) fn failure(&self) -> Option<&Failure> { self.failure.as_ref().map(|receipt| &receipt.failure) }

    pub(super) fn key(&self) -> CheckpointKey {
        CheckpointKey::Logical(self.report.as_ref().map_or_else(|| checkpoint_input_id(&self.input).into(),
            |report| Arc::clone(&report.input_id)))
    }

    pub(super) fn create(
        carrier: &Path,
        input: Arc<ArchiveInput>,
        result: &ArchiveResult,
        generations: &HashMap<String, PhysicalFileGeneration>,
        container: Option<&Path>,
    ) -> Option<Self> {
        // A stale live mapping must never acquire a receipt for the new file.
        if result.failure.as_ref().is_some_and(|failure| failure.kind == FailureKind::Cancelled)
            || super::coordinator::changed_view_source(&input, generations).is_some()
        {
            return None;
        }
        let mut sources = Vec::with_capacity(result.source_paths.len());
        for path in &result.source_paths {
            let Some(generation) = generations.get(&path_key(&path.to_string_lossy())) else {
                return None;
            };
            sources.push(SourceGeneration {
                path: path.clone(),
                generation: generation.clone(),
            });
        }
        if sources.is_empty() {
            return None;
        }
        Some(Self {
            schema_version: SCHEMA_VERSION,
            carrier: carrier.to_path_buf(),
            input,
            report: None,
            sources: sources.into(),
            output: result.output.clone().unwrap_or_default(),
            output_id: None,
            planned_output: None,
            container: container.map(Path::to_path_buf),
            files: result.files,
            bytes: result.bytes,
            encrypted: result.encrypted,
            discovery_source: result.discovery_source,
            failure: result.failure.as_ref().map(|failure| Arc::new(FailureReceipt {
                partial: result.partial,
                password_signature: None,
                failure: failure.clone(),
                complete_files: result.recovered_complete_files,
            })),
        })
    }

    pub(super) fn report_state(
        input: &ArchiveInput, result: &ArchiveResult, planned: Option<&Path>,
        previous: Option<&Self>, position: usize, input_count: usize,
    ) -> Option<ReportState> {
        if result.failure.as_ref().is_some_and(|failure| match failure.context.as_deref() {
            Some(super::FailureContext::InputAdmission { .. }) => true,
            // A single blocked discovery only tries to replace its volume plan.
            // If it remains blocked, the extraction state machine never ran.
            Some(super::FailureContext::Discovery { .. }) => input_count == 1,
            _ => false,
        }) {
            return None;
        }
        let old = previous.and_then(|checkpoint| checkpoint.report.as_ref());
        if result.retained {
            if let Some(old) = old {
                let mut state = old.clone(); state.input_count = input_count; return Some(state);
            }
        }
        Some(ReportState {
            input_id: old.map_or_else(|| checkpoint_input_id(input).into(), |old| Arc::clone(&old.input_id)),
            position: old.map_or(position, |old| old.position), input_count,
            output: result.output.as_deref().or(planned).unwrap_or(Path::new("")).to_path_buf(),
            files: result.files, bytes: result.bytes,
            recovered_complete_files: result.recovered_complete_files,
        })
    }

    // Extraction facts are final at creation. Descendants can consume an
    // output directory or flatten it to a different path.
    pub(super) fn settle_output(&mut self, output: Option<&Path>) {
        let output = output.unwrap_or(Path::new(""));
        if self.output.as_os_str() != output.as_os_str() {
            self.output_id = None;
            self.output = output.to_owned();
        }
    }

    pub(super) fn install_report(&mut self, state: Option<ReportState>) { self.report = state; }

    /// Replacement preserves the old checkpoint only when the new logical ID
    /// differs. Main's ID deliberately excludes display name and open mode.
    pub(super) fn same_report_input(&self, input: &ArchiveInput) -> bool {
        let Some(report) = &self.report else { return false; };
        report.input_id.as_ref() == checkpoint_input_id(input)
    }

    pub(super) fn clear_recovery_output(&mut self) {
        Self::clear_report_output(&mut self.report);
        self.output.clear();
        self.planned_output = None;
        if let Some(failure) = &mut self.failure {
            Arc::make_mut(failure).complete_files = 0;
        }
    }

    pub(super) fn report_position(&self) -> Option<usize> {
        self.report.as_ref().map(|report| report.position)
    }

    pub(super) fn report_input_count(&self) -> usize {
        self.report.as_ref().map_or(0, |report| report.input_count)
    }

    pub(super) fn clear_report_output(state: &mut Option<ReportState>) {
        if let Some(state) = state {
            state.output.clear();
            state.recovered_complete_files = 0;
        }
    }

    fn layout_matches(&self, input: &ArchiveInput) -> bool {
        let saved = &self.input;
        if saved.mode != input.mode
            || !saved.analysis.compatible_directory(&input.analysis)
            || saved.format_hint != input.format_hint
        {
            return false;
        }
        match &input.volume_attempts {
            Some(plan) => saved.volume_attempts.is_none() && saved.volume_style == input.volume_style && plan.admits_parts(&saved.parts),
            None => saved.parts == input.parts || self.output_id.is_some()
                && saved.closed_segment().zip(input.closed_segment())
                .is_some_and(|(old, new)| old.path == new.path
                    && old.project_into(new.view.as_deref()) == new.end.map(|end| (new.start, end))),
        }
    }

    pub(super) fn valid_for(
        &self,
        input: &ArchiveInput,
        generations: &HashMap<String, PhysicalFileGeneration>,
    ) -> bool {
        self.schema_version == SCHEMA_VERSION
            // A worker or output device failure says nothing about this input. Keep
            // its output slot and sibling receipts, but run the input again.
            && self.failure.as_ref().is_none_or(|receipt| !receipt.failure.worker_lost() && !receipt.failure.output_filesystem_error()
                    // A discarded extraction can keep its planned slot only.
                    && (self.has_output() || self.report.as_ref().is_none_or(|state| state.files == 0))
                    && self.input.logical_name == input.logical_name
                    && self.input.volume_style == input.volume_style
                    && self.input.analysis == input.analysis
                    && self.input.volume_attempts == input.volume_attempts
            )
            && (if self.failure.is_some() {
                self.input.entry_path == input.entry_path
                    && self.input.mode == input.mode && self.input.format_hint == input.format_hint
                    && self.input.parts == input.parts
            } else { self.layout_matches(input) })
            && self.sources.iter().all(|source| {
                generations
                    .get(&path_key(&source.path.to_string_lossy()))
                    .is_some_and(|generation| generation.matches_input(&source.generation))
            })

    }

    pub(super) fn output_slot(&self) -> Option<&Path> {
        if self.has_output() { Some(self.output()) } else { self.planned_output.as_deref() }
    }

    pub(super) fn set_planned_output(&mut self, path: Option<PathBuf>) {
        self.planned_output = if self.has_output() { None } else { path };
    }

    pub(super) fn output_slot_for(&self, input: &ArchiveInput, container: &Path) -> bool {
        // The caller has selected this logical identity (including a unique
        // source-anchor match). Generation changes do not revoke its old slot.
        self.schema_version == SCHEMA_VERSION
            && self.container() == Some(container)
            && self.output_slot().is_some_and(|output| output.strip_prefix(container)
                .is_ok_and(|relative| !relative.as_os_str().is_empty()))
            && self.input.format_hint == input.format_hint
    }

    pub(crate) fn container(&self) -> Option<&Path> {
        self.container
            .as_ref()
            .map(|container| container.as_path())
    }
    pub(crate) fn retained_container(&self) -> Option<&Path> {
        let container = self.container.as_ref()?;
        self.continuable_output().then_some(container.as_path())
    }
    pub(super) fn continuable_output(&self) -> bool {
        self.has_output() && self.failure.as_ref().is_none_or(|receipt| receipt.complete_files > 0)
    }
    pub(super) fn retained_input(&self, current: ArchiveInput) -> Arc<ArchiveInput> {
        // A pure append may move a closed segment to another logical offset
        // or view. Never publish the previous view as the current layout.
        if current.mode == OpenMode::FileRange && self.output_id.is_some()
            && current.parts != self.input.parts {
            Arc::new(current)
        } else {
            Arc::clone(&self.input)
        }
    }

    pub(super) fn retained(&self, input: Arc<ArchiveInput>) -> Self {
        Self { input, ..self.clone() }
    }

    pub(super) fn relocate(&mut self, source: &Path, destination: &Path) -> bool {
        let relocate = |path: &Path| {
            let relative = path.strip_prefix(source).ok()?;
            Some(if relative.as_os_str().is_empty() {
                destination.to_path_buf()
            } else {
                destination.join(relative)
            })
        };
        let mut changed = false;
        let mut mapped = |path: &mut PathBuf| {
            if let Some(target) = relocate(path) {
                *path = target;
                changed = true;
            }
        };
        let has_output = self.has_output();
        mapped(&mut self.carrier);
        if let Some(planned) = &mut self.planned_output { mapped(planned); }
        if let Some(report) = &mut self.report { mapped(&mut report.output); }
        if has_output { mapped(&mut self.output); }
        if let Some(container) = &mut self.container { mapped(container); }
        if self.sources.iter().any(|generation| generation.path.starts_with(source)) {
            for generation in Arc::make_mut(&mut self.sources) { mapped(&mut generation.path); }
        }
        drop(mapped);
        // Output flattening usually does not move the archive descriptor.
        // Do not copy a shared plan unless one of its physical paths changes.
        let moves_plan_source = self.input.volume_attempts.as_ref().is_some_and(|plan| {
            plan.sources.iter().any(|extent| Path::new(&extent.path).starts_with(source))
        });
        if !moves_plan_source && !Path::new(&self.input.entry_path).starts_with(source)
            && !self.input.physical_extents().any(|extent| Path::new(&extent.path).starts_with(source))
        { return changed; }
        let input = Arc::make_mut(&mut self.input);
        if let Some(target) = relocate(Path::new(&input.entry_path)) {
            input.entry_path = target.to_string_lossy().into_owned();
            changed = true;
        }
        for extent in input
            .parts
            .iter_mut()
            .map(|part| &mut part.extent)
        {
            if let Some(target) = relocate(Path::new(&extent.path)) {
                extent.path = target.to_string_lossy().into_owned();
                changed = true;
            }
        }
        if moves_plan_source {
            let plan = Arc::make_mut(input.volume_attempts.as_mut().unwrap());
            for extent in &mut plan.sources {
                if let Some(target) = relocate(Path::new(&extent.path)) {
                    extent.path = target.to_string_lossy().into_owned(); changed = true;
                }
            }
        }
        changed
    }

    pub(super) fn relocate_flatten(&mut self, root: &Path, leaf: &Path, destination: &Path) -> bool {
        // Only directory receipts can refer to wrappers that disappear entirely.
        let mut wrapper = false;
        let mut relocate_wrapper = |path: &mut PathBuf| {
            if path != leaf && leaf.starts_with(&*path) && path.starts_with(root) {
                *path = destination.to_path_buf();
                wrapper = true;
            }
        };
        if self.has_output() { relocate_wrapper(&mut self.output); }
        if let Some(planned) = &mut self.planned_output { relocate_wrapper(planned); }
        if let Some(container) = &mut self.container { relocate_wrapper(container); }
        if let Some(report) = &mut self.report {
            relocate_wrapper(&mut report.output);
        }
        self.relocate(leaf, destination) || wrapper
    }

    pub(crate) fn has_output(&self) -> bool { !self.output.as_os_str().is_empty() }

    /// A full-file worker input can still have a proven end exactly at EOF.
    /// Mapped views and unresolved volume choices depend on the old layout.
    pub(super) fn can_append(input: &ArchiveInput) -> bool {
        input.volume_attempts.is_none() && (input.mode != OpenMode::File
            || input.analysis.origin == AnalysisOrigin::Embedded
                && input.analysis.volume_completeness == Some(VolumeCompleteness::Complete))
    }

    /// Use the identity of the committed directory. A retained receipt already
    /// owns its original identity and must never be rebound to a replacement.
    pub(crate) fn bind_segment_output(&mut self, identity: Option<&str>) {
        if self.output_id.is_some() || self.failure.is_some() || !self.has_output()
            || !Self::can_append(&self.input) { return; }
        let Some(source) = self.sources.iter().find(|s| s.path == self.carrier) else { return; };
        let mut closed = self.input.mode == OpenMode::File;
        for extent in self.input.physical_extents().filter(|e| Path::new(&e.path) == self.carrier) {
            let len = extent.view.as_deref().map_or(source.generation.len, ReadView::len);
            if !extent.end.is_some_and(|end| extent.start < end && end <= len) {
                return;
            }
            closed = true;
        }
        if closed {
            self.output_id = identity.map(Arc::from).or_else(||
                crate::filesystem::directory_identity(&self.output).ok().map(Into::into));
        }
    }

    pub(crate) fn bound_segment(&self, carrier: &Path) -> bool {
        self.output_id.is_some() && self.carrier == carrier
    }

    pub(crate) fn output_unchanged(&self) -> bool {
        self.output_id.as_deref().is_some_and(|id|
            crate::filesystem::directory_identity(&self.output).is_ok_and(|now| now == id))
    }

    fn rebase_append(&mut self, carrier: &Path, size: u64, current: &PhysicalFileGeneration) -> bool {
        if !self.bound_segment(carrier) { return false; }
        let Some(source) = Arc::make_mut(&mut self.sources).iter_mut().find(|s| s.path == carrier) else { return false; };
        if source.generation.len != size || current.len <= size || source.generation.object_id() != current.object_id()
        { return false; }
        // Discovery emits FileRange once the old exact end is inside the file.
        // Require that same end, never match a newly extended logical archive.
        if self.input.mode == OpenMode::File {
            let input = Arc::make_mut(&mut self.input);
            let mut bounded = super::discovery::file_segment(&input.entry_path, std::mem::take(&mut input.logical_name),
                &input.format_hint, None, 0, Some(size), current.len);
            bounded.analysis = std::mem::take(&mut input.analysis);
            *input = bounded;
        }
        // A moved segment must get its new logical report ID and position.
        if self.input.mode == OpenMode::FileRange { self.report = None; }
        // Other volumes, current layout and destination still pass valid_for
        // and checkpoint_for. Never relax the source cleanup generation check.
        source.generation.clone_from(current);
        true
    }

    pub(super) fn set_password_signature(&mut self, signature: impl FnOnce(&str) -> String) {
        if let Some(receipt) = self.failure.as_mut().filter(|receipt| receipt.failure.is_password_retry()) {
            Arc::make_mut(receipt).password_signature = Some(signature(&self.input.entry_path));
        }
    }

    pub(super) fn password_unchanged(&self, signature: impl FnOnce() -> String) -> bool {
        self.failure.as_ref().is_none_or(|receipt| !receipt.failure.is_password_retry()
            || receipt.password_signature.as_ref().is_some_and(|saved| *saved == signature()))
    }

    pub(super) fn result(&self, depth: usize) -> ArchiveResult {
        self.result_for(&self.input, depth)
    }

    pub(super) fn result_for(&self, input: &ArchiveInput, depth: usize) -> ArchiveResult {
        let failure = self.failure.as_ref().map(|receipt| receipt.failure.clone());
        let extent = input.physical_extents().next();
        ArchiveResult {
            path: PathBuf::from(&input.entry_path),
            format: input.format_hint.clone(),
            output: self.has_output().then(|| self.output.clone()),
            volume_completeness: input.mode.structured().then(|| {
                if failure
                    .as_ref()
                    .is_some_and(|failure| failure.kind == FailureKind::MissingVolume)
                {
                    super::VolumeCompleteness::Missing
                } else {
                    super::VolumeCompleteness::Complete
                }
            }),
            failure,
            files: self.files,
            bytes: self.bytes,
            encrypted: self.encrypted,
            depth,
            offset: extent.map_or(0, |extent| extent.start),
            end_offset: extent.and_then(|extent| extent.end),
            volume_attempts: None,
            source_paths: self
                .sources
                .iter()
                .map(|source| source.path.clone())
                .collect(),
            password: None,
            discovery_source: self.discovery_source,
                        partial: self.failure.as_ref().is_some_and(|receipt| receipt.partial),
            retained: true,
            recovered_complete_files: self
                .failure
                .as_ref()
                .map_or(0, |receipt| receipt.complete_files),

            scan_layout: super::ScanLayout::default(),
        }
    }
}

impl InputRecovery {
    pub(super) fn capture<'a>(
        checkpoints: impl IntoIterator<Item = &'a InputCheckpoint>, carrier: &Path, relocated_carrier: Option<&Path>, output: Option<&Path>,
        input_count: usize, had_checkpoints: bool, retry_output: bool,
    ) -> Option<Arc<Self>> {
        let inputs: Vec<_> = checkpoints.into_iter()
            .filter(|checkpoint| checkpoint.carrier() == carrier || relocated_carrier == Some(checkpoint.carrier()))
            .filter_map(|checkpoint| Some(RecoveryReceipt {
                report: checkpoint.report.as_ref()?.clone(),
                input: Arc::clone(&checkpoint.input),
                sources: Arc::clone(&checkpoint.sources),
                failure: checkpoint.failure.clone(),
            }))
            .collect();
        if inputs.is_empty() { return None; }
        let cleared = inputs.iter().all(|input| input.report.output.as_os_str().is_empty());
        let output = if cleared { PathBuf::new() } else { output.map(Path::to_path_buf).unwrap_or_else(||
            inputs[0].report.output.clone()) };
        Some(Arc::new(Self { inputs, output, input_count, had_checkpoints, retry_output: retry_output && !cleared }))
    }

    pub(crate) fn aggregated(&self) -> bool { self.had_checkpoints || self.input_count > 1 }
    pub(crate) fn input_count(&self) -> usize { self.input_count }
    pub(crate) fn retry_output(&self) -> Option<&Path> {
        self.retry_output.then_some(self.output.as_path())
    }

    pub(crate) fn has_password_blocker(&self) -> bool {
        self.inputs.iter().filter_map(|input| input.failure.as_ref()).any(|receipt| receipt.failure.is_password_retry())
    }

    /// Borrow receipts until the final writer consumes them.
    pub(crate) fn report_view<'a, T: Serialize + 'a>(
        &'a self, failure: impl Fn(&'a Failure) -> T + 'a,
    ) -> impl Serialize + 'a {
        RecoveryReport { recovery: self, failure }
    }

    #[cfg(test)]
    pub(crate) fn report(&self, failure: impl Fn(&Failure) -> serde_json::Value) -> serde_json::Value {
        serde_json::to_value(self.report_view(failure)).expect("recovery report serializes")
    }

    pub(super) fn relocate_flatten(&mut self, root: &Path, leaf: &Path, destination: &Path) {
        super::relocate_flatten_output(&mut self.output, root, leaf, destination);
        for input in &mut self.inputs {
            if !input.report.output.as_os_str().is_empty() {
                super::relocate_flatten_output(&mut input.report.output, root, leaf, destination);
            }
        }
    }
}

pub(super) fn checkpoint_input_id(input: &ArchiveInput) -> String {
    let extent = input.physical_extents().next();
    crate::io::archive_state::logical_input_id(
        &path_key(&input.entry_path), &input.format_hint, extent.map_or(0, |e| e.start),
        extent.and_then(|e| e.view.as_deref()).map(Into::into).as_ref(),
        input.analysis.zip_directory_id.as_deref(),
        extent.filter(|_| input.analysis.distinguish_end).and_then(|e| e.end),
    )
}

struct RecoveryReport<'a, F> { recovery: &'a InputRecovery, failure: F }
struct RecoveryInputs<'a, F> { recovery: &'a InputRecovery, failure: F }
struct RecoveryInput<'a, F> { receipt: &'a RecoveryReceipt, failure: F }

impl<'a, F, T> Serialize for RecoveryReport<'a, F>
where F: Fn(&'a Failure) -> T, T: Serialize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(3))?;
        map.serialize_entry("input_count", &self.recovery.input_count)?;
        map.serialize_entry("inputs", &RecoveryInputs { recovery: self.recovery, failure: &self.failure })?;
        map.serialize_entry("output_dir", &self.recovery.output)?;
        map.end()
    }
}
impl<'a, F, T> Serialize for RecoveryInputs<'a, F>
where F: Fn(&'a Failure) -> T, T: Serialize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(Some(self.recovery.inputs.len()))?;
        for receipt in &self.recovery.inputs {
            seq.serialize_element(&RecoveryInput { receipt, failure: &self.failure })?;
        }
        seq.end()
    }
}
impl<'a, F, T> Serialize for RecoveryInput<'a, F>
where F: Fn(&'a Failure) -> T, T: Serialize {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let receipt = self.receipt;
        let state = &receipt.report;
        let error = receipt.failure.as_ref().map(|receipt| &receipt.failure);
        let mut blockers = [""; 2];
        let mut count = 0;
        if let Some(error) = error {
            if error.kind == FailureKind::MissingVolume
                || receipt.input.execution_evidence().is_some()
                || receipt.input.analysis.volume_completeness == Some(crate::io::archive_state::VolumeCompleteness::Missing)
                || error.evidence.as_deref().is_some_and(|e| e.classification_evidence.as_deref() == Some("password_or_volume_inconclusive"))
            { blockers[count] = "missing_volume"; count += 1; }
            if error.is_password_retry() { blockers[count] = "password"; count += 1; }
        }
        let mut map = serializer.serialize_map(Some(11))?;
        map.serialize_entry("archive_input", &receipt.input.report())?;
        map.serialize_entry("blockers", &blockers[..count])?;
        map.serialize_entry("bytes_written", &state.bytes)?;
        map.serialize_entry("complete", &error.is_none())?;
        map.serialize_entry("failure", &error.map(&self.failure))?;
        map.serialize_entry("files_written", &state.files)?;
        map.serialize_entry("generation", &receipt.sources)?;
        map.serialize_entry("input_id", &state.input_id)?;
        map.serialize_entry("output_dir", &state.output)?;
        map.serialize_entry("position", &state.position)?;
        map.serialize_entry("recovered_complete_files", &state.recovered_complete_files)?;
        map.end()
    }
}
#[cfg(test)]
#[path = "../../tests/unit/pipeline/checkpoint/tests.rs"]
mod tests;
