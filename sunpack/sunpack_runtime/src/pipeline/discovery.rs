#[path = "read_views.rs"]
mod read_views;
use super::passwords::CandidateSet;
use super::{DiscoverySource, Failure, FailureKind, InputError, InputErrorKind, Origin, Request};
use crate::core::config::{CleanupMode, Config, ContentRequirement, ScanFilterKind};
use crate::io::archive_state::{
    AnalysisOrigin, ArchiveInput, InputExtent, InputPart, OpenMode, VolumeCompleteness,
};
use crate::io::directory_errors::{DirectoryReadError, DirectoryReadErrors};
use crate::io::reader::{InputChanged, ManagedReader, NativeArchiveSession, PhysicalFileGeneration};
use crate::password::rar::resolve_embedded_rar_boundaries;
use crate::path_keys::{component_root, path_ancestors, path_components, path_key, path_key_into};
use crate::scan::directory::{
    classify_scan_targets, filesystem_logical_name, walk_reachable_keys, NativeDirectoryScanOptions,
    NativeDirectorySnapshot, NativeWatchCatalog, OutputSnapshot,
};
use crate::scan::discovery::{
    Candidate, EmbeddedAdmission, EmbeddedPageRow, EmbeddedVolumeOutcome, FileTargets, NativeCandidateTable,
    NativeEmbeddedBatch,
};
use crate::scan::embedded::{NativeScanResult, RarInputResolution};
use crate::scan::nested_authorization::authorize_nested_candidates;
use crate::scan::scope::NativeDiscoveryScope;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub(super) struct LogicalInput {
    // Password evidence may have a bounded view without a proven extraction end.
    pub input: ArchiveInput,
    pub password: Option<Arc<str>>,
    pub failure: Option<Failure>,
}

pub(super) struct Task {
    pub inputs: Vec<LogicalInput>,
    // Physical ownership is independent of logical execution order.
    pub primary: usize,
    pub owned_paths: Vec<String>,
    pub source: DiscoverySource,
    pub context: Option<TaskContext>,
}

// Scope-only tasks can drop the retry inventory as soon as discovery is complete.
pub(super) enum TaskContext {
    Report(Arc<NativeDiscoveryScope>),
    Retry(Arc<RetryScope>),
    // A replacement is admitted once and cannot itself be retried.
    Peers(Arc<crate::scan::directory::WatchMembers>),
}

impl Task {
    fn single(
        input: ArchiveInput,
        owned_paths: Vec<String>,
        source: DiscoverySource,
        failure: Option<Failure>,
    ) -> Self {
        Self {
            inputs: vec![LogicalInput {
                input,
                password: None,
                failure,
            }],
            primary: 0,
            owned_paths,
            source,
            context: None,
        }
    }

    fn apply_content_requirement(&mut self, require_complete: bool) {
        let logical = &mut self.inputs[0];
        if require_complete && logical.input.analysis.standalone_truncated && logical.failure.is_none() {
            logical.failure = discovery_failure("corrupt_archive", self.source, &logical.input.entry_path);
        }
    }

    pub(super) fn entry(&self) -> &ArchiveInput {
        &self.inputs[self.primary].input
    }

    pub(super) fn retain_inputs(&mut self, mut keep: impl FnMut(&LogicalInput) -> bool) {
        let mut retained = 0;
        let mut position = 0;
        self.inputs.retain(|input| {
            let keep = keep(input);
            if position == self.primary {
                self.primary = if keep { retained } else { 0 };
            }
            position += 1;
            retained += usize::from(keep);
            keep
        });
    }

    pub(super) fn visit_inputs<T>(&self, visit: impl FnOnce(&Path, &[&ArchiveInput]) -> T) -> T {
        let path = Path::new(&self.entry().entry_path);
        if let [logical] = self.inputs.as_slice() {
            visit(path, &[&logical.input])
        } else {
            let inputs: Vec<_> = self.inputs.iter().map(|logical| &logical.input).collect();
            visit(path, &inputs)
        }
    }

    pub(super) fn ordinary_volumes(&self) -> bool {
        if self.source != DiscoverySource::Relations || self.inputs.len() != 1 { return false; }
        let input = self.entry();
        if input.volume_attempts.is_none() {
            return input.mode == OpenMode::NativeVolumes && input.parts.len() > 1;
        }
        input.source_extents().all(|extent| extent.start == 0 && extent.view.is_none())
    }

    pub(super) fn ordinary_volume_plan(&self) -> bool {
        self.ordinary_volumes() && self.entry().volume_attempts.is_some()
    }

    pub(super) fn input_paths(&self) -> impl Iterator<Item = &str> {
        self.inputs.iter().flat_map(|logical| logical.input.physical_paths())
    }

    pub(super) fn watch_peers(&self) -> Option<&crate::scan::directory::WatchMembers> {
        match &self.context {
            Some(TaskContext::Retry(scope)) => scope.watch_peers.as_deref(),
            Some(TaskContext::Peers(peers)) => Some(peers),
            _ => None,
        }
    }

    pub(super) fn planned_generation(&self, path: &str, key: &str) -> io::Result<PhysicalFileGeneration> {
        match self.watch_peers().and_then(|peers| peers.get(key)) {
            Some(before) => Ok(before.clone()),
            None => crate::io::reader::capture_file_generation(Path::new(path)),
        }
    }

    pub(super) fn take_context(&mut self, report: bool) -> (Option<Arc<NativeDiscoveryScope>>, Option<RetrySource>) {
        match self.context.take() {
            Some(TaskContext::Report(scope)) => (report.then_some(scope), None),
            Some(TaskContext::Retry(retry)) => {
                // The peer generations belong to admission only. Siblings
                // already extracting must not pin them through a worker wait.
                let scope = report.then(|| Arc::clone(&retry.source.scope));
                (scope, (self.inputs.len() == 1).then(|| retry.source.clone()))
            }
            Some(TaskContext::Peers(_)) | None => (None, None),
        }
    }
}

pub(super) struct Discovered {
    pub tasks: Vec<Task>,
    pub errors: Vec<InputError>,
    pub scan_errors: DirectoryReadErrors,
    pub(super) blocked_paths: HashSet<String>,
}

pub(super) struct PreparedVolumePlan {
    path: String,
    generations: Vec<(String, crate::io::reader::PhysicalFileGeneration)>,
    tasks: Vec<Task>,
}

impl Default for Discovered {
    fn default() -> Self {
        Self {
            tasks: Vec::new(),
            errors: Vec::new(),
            scan_errors: DirectoryReadErrors::report(),
            blocked_paths: HashSet::new(),
        }
    }
}

#[derive(Clone)]
pub(super) struct RetrySource {
    scope: Arc<NativeDiscoveryScope>,
    snapshot: Option<NativeDirectorySnapshot>,
}

pub(super) struct RetryScope {
    pub(super) source: RetrySource,
    watch_peers: Option<Arc<crate::scan::directory::WatchMembers>>,
    bucket: String,
}

impl RetryScope {
    fn new(scope: NativeDiscoveryScope, mut snapshot: NativeDirectorySnapshot, bucket: String, request: &Request) -> Self {
        Self {
            watch_peers: snapshot.watch_peers.take(),
            source: RetrySource {
                snapshot: retry_catalog(request, &scope).is_none().then_some(snapshot),
                scope: Arc::new(scope),
            },
            bucket,
        }
    }
}

fn retry_catalog<'a>(request: &'a Request, scope: &NativeDiscoveryScope) -> Option<&'a NativeWatchCatalog> {
    request.watch_catalog.as_deref().filter(|_| request.discovery_scope.as_ref()
        .is_some_and(|active| active.key() == scope.key()))
}

type InputHeadKey = (String, u64, Option<Arc<crate::io::view::ReadView>>);
type VerifiedPasswords = HashMap<InputHeadKey, Arc<str>>;

fn input_head_key(input: &ArchiveInput) -> InputHeadKey {
    let head = input
        .physical_extents()
        .find(|extent| extent.path == input.entry_path);
    (path_key(&input.entry_path), head.map_or(0, |e| e.start), head.and_then(|e| e.view.clone()))
}

struct ScopeDiscovery {
    table: NativeCandidateTable,
    passwords: VerifiedPasswords,
    retry: Option<Arc<RetryScope>>,
    errors: Vec<InputError>,
    scan_errors: Vec<DirectoryReadError>,
}

type ScopedTargets = (usize, NativeDiscoveryScope, Option<(String, FileTargets)>);
type ScopeViews = (NativeDirectorySnapshot, NativeDirectorySnapshot);

// A shared walk has one unrestricted recursive scope per selected root. Route
// each row to its selected ancestors once, preserving table order in both views.
fn scope_views(
    group: &[ScopedTargets], root: &str, root_views: ScopeViews,
) -> Vec<ScopeViews> {
    let mut children = HashMap::new();
    for (_, scope, _) in group {
        if scope.key() != root {
            debug_assert!(scope.max_depth.is_none() && !scope.has_exclusions());
            children.insert(scope.key(), (Vec::new(), Vec::new()));
        }
    }
    if children.is_empty() { return vec![root_views; group.len()]; }
    let (filtered, raw) = &root_views;
    debug_assert!(Arc::ptr_eq(&filtered.table, &raw.table));
    let unfiltered = filtered.same_view(raw);
    let mut selected = filtered.rows().peekable();
    let mut key = String::new();
    for row in raw.rows() {
        let include = !unfiltered && selected.next_if_eq(&row).is_some();
        path_key_into(&raw.table.paths[row], &mut key);
        for ancestor in path_ancestors(&key).take_while(|path| path.len() > root.len()) {
            if let Some((matches, all)) = children.get_mut(ancestor) {
                all.push(row);
                if include { matches.push(row); }
            }
        }
    }
    let views: HashMap<_, _> = children.into_iter().map(|(key, (matches, all))| {
        let child = raw.view(all);
        let visible = if unfiltered || matches.len() == child.rows().len() {
            child.clone()
        } else {
            raw.view(matches)
        };
        (key, (visible, child))
    }).collect();
    group.iter().map(|(_, scope, _)| views.get(scope.key()).unwrap_or(&root_views).clone()).collect()
}

fn build_scope_group(
    group: Vec<ScopedTargets>, shared_roots: &HashMap<String, String>,
    options: &NativeDirectoryScanOptions, request: &Request, candidates: &CandidateSet,
    retain_task_context: bool,
) -> io::Result<Vec<(usize, ScopeDiscovery)>> {
    use rayon::prelude::*;
    request.cancel.run(|| {
        request.cancel.check_io()?;
        let shared = group.first().and_then(|(_, scope, selected)| {
            let root = NativeDiscoveryScope::new(shared_roots.get(scope.key())?.clone(), None, Vec::new());
            Some(options.scan_scope(&root, None, selected.is_none()).map(|views| scope_views(&group, root.key(), views)))
        }).transpose()?;
        let build = |(index, (position, scope, selected))| request.cancel.run(|| {
            build_scope(scope, selected, options, request, candidates,
                shared.as_ref().map(|views| &views[index]), retain_task_context)
                .map(|built| (position, built))
        });
        let mut completed: Vec<_> = if group.len() <= 1 {
            group.into_iter().enumerate().map(build).collect::<io::Result<_>>()?
        } else {
            // Keep the original scoped order, including which error wins.
            group.into_par_iter().enumerate().map(build).collect::<Vec<_>>().into_iter().collect::<io::Result<_>>()?
        };
        if let (Some((_, last)), Some(views)) = (completed.last_mut(), shared) {
            last.scan_errors = views[0].0.scan_errors();
        }
        Ok(completed)
    })
}

fn build_scope(
    scope: NativeDiscoveryScope, selected: Option<(String, FileTargets)>,
    options: &NativeDirectoryScanOptions, request: &Request, candidates: &CandidateSet,
    shared: Option<&ScopeViews>,
    retain_task_context: bool,
) -> io::Result<ScopeDiscovery> {
    request.cancel.check_io()?;
    let mut passwords = VerifiedPasswords::new();
    let mut errors = Vec::new();
    let (filtered, raw) = match (&selected, &request.watch_catalog) {
        (Some((bucket, targets)), Some(catalog)) =>
            options.catalog_snapshot(catalog, &scope, bucket,
                |key| targets.contains_key(key))?,
        (Some((_, targets)), None) if request.origin == Origin::Watch =>
            options.scan_scope(&scope, Some(&|key| targets.contains_key(key)), false)?,
        _ => match shared {
            Some(views) => views.clone(),
            None => options.scan_scope(&scope, None, selected.is_none())?,
        },
    };
    let scan_errors = if shared.is_some() { Vec::new() } else { filtered.scan_errors() };
    let is_directory = selected.is_none();
    let (bucket, targets) = selected.map_or((String::new(), None), |(bucket, targets)| (bucket, Some(targets)));
    let mut table = configured_table(&scope.root, &raw, &filtered, targets.as_ref(), request,
        !is_directory && request.config.embedded_scan.enabled);
    let mut retain_retry = retain_task_context;
    if let Err(error) = probe_relations(&mut table, &filtered, &raw, targets.as_ref(), candidates, &mut passwords, request) {
        let Some(targets) = targets.filter(|_| request.watch_catalog.is_some()
            && !crate::io::cancellation::is_cancellation(&error)) else { return Err(error); };
        table = NativeCandidateTable::default();
        if let Some(path) = targets.only_path() {
            errors.push(watch_discovery_error(path.into(), error));
            retain_retry = false;
        } else {
            // A real probe error must preserve the original per-target
            // failure boundaries. Reuse the bucket and successful proofs.
            for (path, target) in targets.into_singles() {
                request.cancel.check_io()?;
                match directory_table(&scope.root, &filtered, &raw, Some(target), candidates, &mut passwords, request) {
                    Ok(single) => table.extend(single),
                    Err(error) if crate::io::cancellation::is_cancellation(&error) => return Err(error),
                    Err(error) => errors.push(watch_discovery_error(path.into(), error)),
                }
            }
        }
    }
    let retry = retain_retry.then(|| Arc::new(if is_directory {
        RetryScope { source: RetrySource { scope: Arc::new(scope), snapshot: Some(raw) }, watch_peers: None, bucket }
    } else { RetryScope::new(scope, raw, bucket, request) }));
    Ok(ScopeDiscovery { table, passwords, retry, errors, scan_errors })
}

pub(crate) fn scan_options(config: &Config, deep: bool) -> io::Result<NativeDirectoryScanOptions> {
    let mut options = NativeDirectoryScanOptions {
        probe_plain: config.filesystem.read_views.plain,
        probe_views: config.filesystem.read_views.probes(),
        keep_watch_sources: config.post_extract.archive_cleanup_mode == CleanupMode::Keep,
        ..Default::default()
    };
    if !deep && config.filesystem.scan_filters_enabled {
        for filter in config
            .filesystem
            .scan_filters
            .iter()
            .filter(|filter| filter.enabled)
        {
            match &filter.kind {
                ScanFilterKind::Blacklist(rule) => options.blacklist_rules.push(rule.compile()?),
                ScanFilterKind::Whitelist(rule) => options.whitelist_rules.push(rule.compile()?),
                ScanFilterKind::SizeRange(range) => {
                    options.size_range = Some(options.size_range.map_or(*range, |old| old.intersect(*range)));
                }
                ScanFilterKind::MtimeRange(range) => {
                    options.mtime_range = Some(options.mtime_range.map_or(*range, |old| old.intersect(*range)));
                }
                ScanFilterKind::Unknown(name) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Unknown filesystem scan filter: {name}"),
                    ));
                }
            }
        }
    }
    Ok(options)
}

pub(super) fn discover(
    request: &Request,
    options: &NativeDirectoryScanOptions,
    candidates: &CandidateSet,
    retain_task_context: bool,
) -> io::Result<Discovered> {
    discover_ready(request, options, candidates, retain_task_context, None)
}

pub(super) fn discover_ready(
    request: &Request,
    options: &NativeDirectoryScanOptions,
    candidates: &CandidateSet,
    retain_task_context: bool,
    ready: Option<&mut dyn FnMut(Vec<Task>)>,
) -> io::Result<Discovered> {
    let mut result = Discovered::default();
    let mut seen = HashSet::new();
    let mut prepared_tasks = Vec::new();
    for plan in &request.prepared_volumes {
        let plan = plan.0.lock().unwrap().take();
        if let Some(mut plan) = plan.filter(|plan| plan.generations.iter().all(|(path, before)|
            crate::io::reader::capture_file_generation(Path::new(path)).is_ok_and(|now| now == *before))) {
            seen.insert(plan.path);
            if !retain_task_context {
                for task in &mut plan.tasks {
                    task.context = None;
                }
            }
            prepared_tasks.extend(plan.tasks);
        }
    }
    let mut paths = Vec::new();
    for input in request.inputs.iter() {
        let path = std::path::absolute(input)?.to_string_lossy().into_owned();
        if request
            .discovery_scope
            .as_ref()
            .is_none_or(|scope| scope.contains(&path) || (request.watch_catalog.as_ref().is_some_and(|catalog| catalog.dependency_contains(scope, &path))))
        {
            if seen.insert(path_key(&path)) {
                paths.push(path);
            }
        }
    }
    drop(seen);
    let (kinds, errors) = classify_scan_targets(&paths);
    result.scan_errors = errors;
    let mut directories = Vec::new();
    let mut files = Vec::new();
    for (path, kind) in paths.into_iter().zip(kinds) {
        match kind {
            1 => files.push(path),
            2 => directories.push(path),
            3 => result.errors.push(InputError {
                path: PathBuf::from(path),
                message: "A regular input file is required".to_owned(),
                kind: InputErrorKind::InvalidInput,
                failure: None,
                scan_operation: None,
            }),
            _ => {}
        }
    }
    let max_depth = (!request.recursive).then_some(0);
    let mut seen_roots = HashSet::new();
    let mut scopes: Vec<_> = directories
        .into_iter()
        .filter_map(|directory| {
            let scope = if let Some(scope) = request
                .discovery_scope
                .as_ref()
                .filter(|scope| scope.key() == path_key(&directory).trim_end_matches('\\'))
            {
                scope.clone()
            } else {
                NativeDiscoveryScope::new(directory, max_depth, Vec::new())
            };
            seen_roots.insert(scope.key().to_owned()).then_some(scope)
        })
        .collect();
    // Enumeration may be covered by an ancestor target; main still retains
    // every explicitly selected boundary for missing-volume replacement.
    // Only covered targets lack a RetryScope of their own after enumeration.
    let mut logical_scopes = BTreeMap::new();
    if request.recursive && scopes.len() > 1 {
        // Recursive directory targets are unrestricted except for a scope
        // inherited from Watch. Reuse the root keys while moving covered rows.
        let covered = |scope: &mut NativeDiscoveryScope| {
            path_ancestors(scope.key()).skip(1).any(|parent| {
                seen_roots.contains(parent) && request.discovery_scope.as_ref()
                    .filter(|root| root.key() == parent)
                    .is_none_or(|root| root.max_depth.is_none() && root.contains_key(scope.key()))
            })
        };
        for scope in scopes.extract_if(.., covered) {
            if retain_task_context {
                logical_scopes.insert(scope.key().to_owned(), scope);
            }
        }
    }
    drop(seen_roots);
    let roots: HashMap<_, _> = if files.is_empty() {
        HashMap::new()
    } else {
        scopes.iter().map(|scope| (scope.key(), scope)).collect()
    };
    let covering_root = |key: &str| {
        path_ancestors(key).any(|parent| {
            roots
                .get(parent)
                .is_some_and(|scope| scope.contains_key(key))
        })
    };
    let mut verified = HashMap::new();
    let mut retry_scopes = Vec::new();
    let mut by_parent = BTreeMap::<_, (_, Vec<_>)>::new();
    let requested_scope = request.discovery_scope.as_ref();
    for path in files {
        let (key, root) = if let Some(scope) = requested_scope {
            (scope.key().to_owned(), std::borrow::Cow::Borrowed(scope.root.as_str()))
        } else {
            let path = Path::new(&path);
            let parent = path.parent().unwrap_or(path).to_string_lossy();
            let mut key = path_key(&parent);
            key.truncate(key.trim_end_matches('\\').len());
            (key, parent)
        };
        if !roots.is_empty() && covering_root(&path_key(&path)) {
            if retain_task_context && !roots.contains_key(key.as_str()) {
                logical_scopes.entry(key).or_insert_with(|| requested_scope.cloned().unwrap_or_else(||
                    NativeDiscoveryScope::new(root.into_owned(), max_depth, Vec::new())));
            }
            continue;
        }
        let bucket = if request.watch_catalog.is_some() {
            crate::scan::catalog::catalog_stem(&path)
        } else {
            String::new()
        };
        let name = filesystem_logical_name(&path);
        by_parent
            .entry((key, bucket))
            .or_insert_with(|| (root.into_owned(), Vec::new()))
            .1
            .push((path, name));
    }
    drop(roots);
    // Share physical enumeration, never the logical relation boundary. Each
    // selected file keeps its original parent scope, including replacement retry.
    let mut shared_roots = HashMap::new();
    if request.recursive && !by_parent.is_empty() && scopes.len() + by_parent.len() > 1
        && options.can_share_recursive_context()
        && request.discovery_scope.is_none()
        && request.watch_catalog.is_none()
    {
        let file_roots: HashMap<_, _> = by_parent
            .iter()
            .map(|((key, _), (root, _))| (key.as_str(), root.as_str()))
            .collect();
        for (key, path) in file_roots.iter().map(|(&key, &path)| (key, path)).chain(
            scopes.iter().map(|scope| (scope.key(), scope.root.as_str())),
        ) {
            let ancestors = path_ancestors(key);
            let Some(highest) = ancestors.filter(|ancestor| file_roots.contains_key(ancestor)).last()
            else { continue; };
            let mut shared = None;
            for ancestor in walk_reachable_keys(path) {
                if let Some(&root) = file_roots.get(ancestor.as_str()) {
                    shared = Some(root);
                }
                if ancestor == highest { break; }
            }
            if let Some(root) = shared {
                shared_roots.insert(key.to_owned(), root.to_owned());
            }
        }
    }
    // build_scope_group already processes its scopes in parallel and preserves
    // their order. All independent roots (including Watch buckets) can use one
    // group with no shared snapshot. Only shared enumerations need other groups.
    use rayon::prelude::*;
    let work = scopes.into_iter().map(|scope| (scope, None)).chain(
        by_parent.into_iter().map(|((_, bucket), (parent, targets))| {
            let scope = requested_scope.cloned().unwrap_or_else(||
                NativeDiscoveryScope::new(parent, max_depth, Vec::new()));
            (scope, Some((bucket, FileTargets::new(targets))))
        })
    );
    let mut groups = Vec::<Vec<_>>::new();
    let mut owners = HashMap::new();
    for (position, (scope, targets)) in work.enumerate() {
        let index = *owners.entry(shared_roots.get(scope.key())).or_insert(groups.len());
        if index == groups.len() { groups.push(Vec::new()); }
        groups[index].push((position, scope, targets));
    }
    drop(owners);
    let build_group = |group| build_scope_group(group, &shared_roots, options, request, candidates, retain_task_context);
    let completed = if groups.len() <= 1 {
        build_group(groups.pop().unwrap_or_default())?
    } else {
        let mut completed = groups.into_par_iter().map(build_group).collect::<io::Result<Vec<_>>>()?
            .into_iter().flatten().collect::<Vec<_>>();
        completed.sort_unstable_by_key(|row| row.0);
        completed
    };
    drop(shared_roots);
    // Main resolves one combined table. Consume each scope as it merges;
    // Watch buckets keep their separate read boundaries.
    let combine_tables = request.watch_catalog.is_none();
    let mut tables = Vec::<NativeCandidateTable>::with_capacity(if combine_tables { completed.len().min(1) } else { completed.len() });
    for (_, ScopeDiscovery { table, passwords, retry, errors, scan_errors }) in completed {
        verified.extend(passwords);
        retry_scopes.extend(retry);
        result.errors.extend(errors);
        result.scan_errors.extend(scan_errors);
        match (combine_tables, tables.first_mut()) {
            (true, Some(combined)) => combined.extend(table),
            _ => tables.push(table),
        }
    }
    if !logical_scopes.is_empty() {
        retain_logical_retry_scopes(logical_scopes.into_values(), &mut retry_scopes);
    }
    let overlapping_views = tables.len() > 1 && request.config.filesystem.read_views.has_mapped_views();
    if tables.len() == 1 {
        let mut table = tables.pop().unwrap();
        let prepared = if let Some(emit) = ready.filter(|_| prepared_tasks.is_empty() && table.read_scopes.is_empty()) {
            let mut scope = Discovered::prepare(&mut table, &verified, request, Projection::Input)?;
            let mut tasks = scope.take_settled(&table);
            if !tasks.is_empty() {
                assign_retry_scopes(&mut tasks, &retry_scopes);
                emit(tasks);
            }
            Some(scope)
        } else { None };
        result.absorb(Discovered::project(table, candidates, &verified, request, Projection::Input, prepared)?);
    } else if !tables.is_empty() {
        // Only a single table can have streamed early tasks. Independent
        // tables share the scan budget and return in discovery order.
        let rows = crate::scan::dispatch::scan(tables, NativeCandidateTable::scan_bytes, &request.cancel,
            |table| Some(Discovered::project(table, candidates, &verified, request, Projection::Input, None)));
        request.cancel.check_io()?;
        for (_, scoped) in rows { result.absorb(scoped?); }
    }
    drop(verified);
    assign_retry_scopes(&mut result.tasks, &retry_scopes);
    drop(retry_scopes);
    let has_prepared = !prepared_tasks.is_empty();
    if has_prepared {
        suppress_prepared_continuations(&prepared_tasks, &mut result.tasks);
        // Preserve the prepared retry scopes, and coalesce a peer admitted in
        // the same batch through the existing shared-input projection.
        prepared_tasks.append(&mut result.tasks);
        result.tasks = prepared_tasks;
    }
    if (has_prepared || overlapping_views) && result.tasks.len()>1 {
        merge_shared_inputs(&mut result.tasks, &mut result.blocked_paths);
    }
    Ok(result)
}

fn suppress_prepared_continuations(prepared: &[Task], tasks: &mut Vec<Task>) {
    fn headless_missing(task: &Task) -> Option<&ArchiveInput> {
        let [logical] = task.inputs.as_slice() else { return None; };
        let input = &logical.input;
        (task.source == DiscoverySource::Relations
            && logical.failure.as_ref().is_some_and(|failure| matches!(
                failure.context.as_deref(),
                Some(super::FailureContext::Discovery { reason, .. }) if reason.as_ref() == "missing_volume"
            ))
            && input.volume_attempts.is_none()
            && !input.parts.is_empty()
            && input.parts.iter().all(|part| part.volume_number.is_some_and(|number| number > 1)))
            .then_some(input)
    }

    fn covers(claim: &InputExtent, member: &InputExtent) -> bool {
        claim.start <= member.start
            && claim.end.is_none_or(|end| member.end.is_some_and(|member_end| end >= member_end))
            && claim.view == member.view
    }

    if !tasks.iter().any(|task| headless_missing(task).is_some()) { return; }
    let mut claimed = HashMap::<_, Vec<_>>::new();
    for (plan, logical) in prepared.iter().flat_map(|task| &task.inputs).enumerate() {
        let input = &logical.input;
        if logical.failure.is_some() || !input.mode.structured()
            || input.analysis.volume_completeness != Some(VolumeCompleteness::Complete)
            || input.volume_attempts.is_some()
        {
            continue;
        }
        for extent in input.physical_extents() {
            claimed.entry(path_key(&extent.path)).or_default()
                .push((plan, input.format_hint.as_str(), extent));
        }
    }
    if claimed.is_empty() { return; }
    tasks.retain(|task| {
        let Some(input) = headless_missing(task) else { return true; };
        // A tail-only selection can project a missing-head proposal while
        // the real head's generation-checked plan bypasses this discovery.
        // Require one complete archive to cover every member's byte range.
        let first = &input.parts[0].extent;
        let Some(first_claims) = claimed.get(&path_key(&first.path)) else { return true; };
        let others: Vec<_> = input.parts[1..].iter().map(|part| {
            (claimed.get(&path_key(&part.extent.path)), &part.extent)
        }).collect();
        !first_claims.iter().any(|&(plan, format, claim)| {
            format == input.format_hint && covers(claim, first)
                && others.iter().all(|&(claims, extent)| {
                    claims.is_some_and(|claims| {
                        // The prepared pass appends all claims in plan order.
                        let start = claims.partition_point(|&(owner, _, _)| owner < plan);
                        claims[start..].iter()
                            .take_while(|&&(owner, _, _)| owner == plan)
                            .any(|&(_, _, claim)| covers(claim, extent))
                    })
                })
        })
    });
}

impl OutputSnapshot {
    fn authorize(root: String, raw: NativeDirectorySnapshot, request: &Request, result: &mut Discovered) {
        let policy = request.config.recursive_authorization;
        if policy.enabled && !result.tasks.is_empty() {
            let allowed = authorize_nested_candidates(
                &raw,
                Path::new(&root),
                result.tasks.iter().map(|task| {
                    (
                        task.entry().entry_path.as_str(),
                        task.inputs
                            .iter()
                            .flat_map(|logical| logical.input.physical_paths()),
                    )
                }),
                policy,
            );
            let mut allowed = allowed.into_iter();
            result.tasks.retain(|_| allowed.next() == Some(true));
        }
        assign_retry_scopes(
            &mut result.tasks,
            &[Arc::new(RetryScope {
                source: RetrySource {
                    scope: Arc::new(NativeDiscoveryScope::new(root, None, Vec::new())),
                    snapshot: Some(raw),
                },
                watch_peers: None,
                bucket: String::new(),
            })],
        );
    }

    pub(super) fn discover(self, candidates: &CandidateSet, request: &Request) -> io::Result<Discovered> {
        let Self { root, raw, filtered, unique_files } = self;
        let mut passwords = VerifiedPasswords::new();
        let table = directory_table(&root, &filtered, &raw, None, candidates, &mut passwords, request)?;
        drop(filtered);
        let mut result = Discovered::project(table, candidates, &passwords, request,
            Projection::Output { unique_files }, None)?;
        drop(passwords);
        Self::authorize(root, raw, request, &mut result);
        Ok(result)
    }
}

fn retain_logical_retry_scopes(
    logical_scopes: impl IntoIterator<Item = NativeDiscoveryScope>,
    scopes: &mut Vec<Arc<RetryScope>>,
) {
    let mut by_root: HashMap<_, _> = scopes
        .iter()
        .map(|scope| (scope.source.scope.key().to_owned(), Arc::clone(scope)))
        .collect();
    for scope in logical_scopes {
        if by_root.contains_key(scope.key()) {
            continue;
        }
        let Some(parent) = path_ancestors(scope.key()).find_map(|key| {
            by_root
                .get(key)
                .filter(|parent| parent.source.scope.contains_key(scope.key()))
        }) else {
            continue;
        };
        let retry = Arc::new(RetryScope {
            // Retry takes a fresh inventory within scope. It uses the old
            // snapshot only to reuse anchors for paths in that inventory.
            source: RetrySource { snapshot: parent.source.snapshot.clone(), scope: Arc::new(scope) },
            watch_peers: parent.watch_peers.clone(),
            bucket: parent.bucket.clone(),
        });
        by_root.insert(retry.source.scope.key().to_owned(), Arc::clone(&retry));
        scopes.push(retry);
    }
}

fn assign_retry_scopes(tasks: &mut [Task], scopes: &[Arc<RetryScope>]) {
    if scopes.is_empty() {
        return;
    }
    let has_buckets = scopes.iter().any(|scope| !scope.bucket.is_empty());
    let by_root = (!has_buckets && scopes.len() > 1).then(|| scopes.iter()
        .map(|scope| (scope.source.scope.key(), scope)).collect::<HashMap<_, _>>());
    // Catalog buckets already define membership, including generated files
    // outside the ordinary root. Physical ancestry only defines CLI scopes.
    let by_bucket = has_buckets.then(|| scopes.iter().map(|scope|
        (scope.bucket.as_str(), scope)).collect::<HashMap<_, _>>());
    for task in tasks.iter_mut() {
        let input = task.entry();
        let may_split = input.mode.structured()
            || matches!(input.format_hint.as_str(), "zip" | "rar" | "7z")
            || task.inputs[0]
                .failure
                .as_ref()
                .is_some_and(|failure| failure.kind == FailureKind::MissingVolume);
        let selected = if let Some(by_bucket) = &by_bucket {
            by_bucket.get(crate::scan::catalog::catalog_stem(&input.entry_path).as_str()).copied()
        } else {
            let key = path_key(&input.entry_path);
            if let Some(by_root) = &by_root {
                path_ancestors(&key).find_map(|root| {
                    by_root.get(root)
                        .filter(|scope| scope.source.scope.contains_key(&key))
                        .copied()
                })
            } else {
                let scope = &scopes[0];
                scope.source.scope.contains_key(&key).then_some(scope)
            }
        };
        task.context = selected.map(|scope| {
            if (task.inputs.len() == 1 && may_split) || scope.watch_peers.is_some() {
                TaskContext::Retry(Arc::clone(scope))
            } else {
                TaskContext::Report(Arc::clone(&scope.source.scope))
            }
        });
    }
}

pub(super) fn retry_volume(
    original: &ArchiveInput,
    result: &super::ArchiveResult,
    generations: &HashMap<String, PhysicalFileGeneration>,
    missing: &[PathBuf],
    context: &RetrySource,
    options: &NativeDirectoryScanOptions,
    candidates: &CandidateSet,
    request: &Request,
) -> io::Result<Option<Task>> {
    request.cancel.check_io()?;
    // Only admission can release a previously required name. Use the live
    // snapshot below to find replacements, without redefining the input group
    // from a second set of file existence checks.
    let missing: HashSet<_> = missing.iter().map(|path| path_key(&path.to_string_lossy())).collect();
    let mut surviving = result.source_paths.iter().filter_map(|path| {
        let key = path_key(&path.to_string_lossy());
        (!missing.contains(&key)).then_some((path, key))
    });
    let Some((seed, first)) = surviving.next() else {
        return Ok(None);
    };
    let required: HashSet<_> = std::iter::once(first).chain(surviving.map(|(_, key)| key)).collect();
    let seed = seed.to_string_lossy();
    let (filtered, raw) = options.refresh_relation_bucket(
        &context.scope,
        &seed,
        context.snapshot.as_ref(),
        retry_catalog(request, &context.scope),
        request.origin == Origin::Watch,
    )?;
    // A failed attempt tried the supplied compositions with this request's
    // password snapshot. Check live identities even for a Watch catalog hit.
    // No new member and no changed generation means no new evidence to scan.
    let exhausted = result.failure.as_ref().and_then(|f| f.evidence.as_deref())
        .and_then(|e| e.missing_volume_evidence.as_deref()) == Some("volume_attempts_exhausted")
        && result.source_paths.iter().all(|path| {
            generations.get(&path_key(&path.to_string_lossy())).is_some_and(|saved|
                crate::io::reader::capture_file_generation(path).is_ok_and(|current| current == *saved))
        });
    if exhausted && raw.rows().all(|row| required.contains(&path_key(&raw.table.paths[row]))) {
        return Ok(None);
    }
    let replacement = |mut task: Task| {
        task.context = raw.watch_peers.clone().map(TaskContext::Peers);
        Some(task)
    };
    let mut verified = HashMap::new();
    let targets = FileTargets::new(vec![(
        seed.into_owned(),
        filesystem_logical_name(&original.entry_path),
    )]);
    let table = directory_table(&context.scope.root, &filtered, &raw, Some(targets), candidates, &mut verified, request)?;
    // Deep scans produce only embedded rows. Mapped or offset members also
    // need the original projection to distinguish heads sharing one path.
    let needs_projection = request.deep || !table.read_scopes.is_empty()
        || original.source_extents().any(|extent| extent.start != 0 || extent.view.is_some());
    let original_key = path_key(&original.entry_path);
    let head_identity = |head: Option<&InputExtent>| {
        (head.map_or(0, |e| e.start), head.and_then(|e| e.view.as_ref()).map(|v| (v.method, v.depth)))
    };
    let first = |input: &ArchiveInput| head_identity(input.parts.first().map(|p| &p.extent));
    let saved_heads = std::cell::OnceCell::new();
    let matches = |logical: &LogicalInput| {
        let input = &logical.input;
        // An unrelated peer can leave the refreshed plan unchanged.
        if logical.failure.is_some() || !input.mode.structured()
            || (exhausted && logical.password == result.password && input == original)
            || !original.analysis.compatible_directory(&input.analysis)
            || (!original.format_hint.is_empty() && input.format_hint != original.format_hint) {
            return false;
        }
        // A surviving head can contain independent archives at different offsets
        // or in different views. A newly found first volume may have another path.
        if needs_projection && path_key(&input.entry_path) == original_key
            && first(input) != first(original) {
            let saved = saved_heads.get_or_init(|| std::iter::once(first(original)).chain(
                original.volume_attempts.iter().flat_map(|plan| plan.head_sources())
                    .map(|e| head_identity(Some(e)))
            ).collect::<HashSet<_>>());
            if !saved.contains(&first(input)) && !input.volume_attempts.iter()
                .flat_map(|plan| plan.head_sources()).any(|e| saved.contains(&head_identity(Some(e)))) {
                return false;
            }
        }
        if required.len() == 1 {
            return input.physical_paths().any(|path| required.contains(&path_key(path)));
        }
        let mut matched = HashSet::new();
        input.physical_paths().any(|path| {
            required.get(&path_key(path)).is_some_and(|key| {
                matched.insert(key) && matched.len() == required.len()
            })
        })
    };
    if needs_projection {
        let discovered = Discovered::project(table, candidates, &verified, request, Projection::Input, None)?;
        for mut task in discovered.tasks {
            if let Some(index) = task.inputs.iter().position(&matches) {
                if task.inputs.len() > 1 {
                    let selected = task.inputs.swap_remove(index);
                    let paths: HashSet<_> = selected.input.physical_paths().map(path_key).collect();
                    task.owned_paths.retain(|p| paths.contains(&path_key(p)));
                    task.inputs.clear();
                    task.inputs.push(selected);
                    task.primary = 0;
                    task.source = DiscoverySource::Relations;
                }
                return Ok(replacement(task));
            }
        }
        return Ok(None);
    }
    for index in table.resolve(false)?.resolved_relations() {
        let task = project_task(table.candidate(index)?, DiscoverySource::Relations, &verified);
        if matches(&task.inputs[0]) {
            return Ok(replacement(task));
        }
    }
    Ok(None)
}

pub(super) fn find_watch_volume(
    request: &Request, options: &NativeDirectoryScanOptions, candidates: &CandidateSet, retry_incomplete: bool,
) -> io::Result<Option<Arc<super::PreparedVolume>>> {
    let (Some(scope), Some(path)) = (&request.discovery_scope, request.inputs.first()) else {
        return Ok(None);
    };
    let path = path.to_string_lossy();
    let seed_key = path_key(&path);
    let is_target = |key: &str| key == seed_key;
    let (filtered, raw) = if let Some(catalog) = &request.watch_catalog {
        options.catalog_snapshot(catalog, scope, &crate::scan::catalog::catalog_stem(&path), is_target)?
    } else {
        options.scan_scope(scope, Some(&is_target), false)?
    };
    let mut verified = HashMap::new();
    let targets = FileTargets::new(vec![(path.to_string(), filesystem_logical_name(&path))]);
    let table = directory_table(&scope.root, &filtered, &raw, Some(targets), candidates, &mut verified, request)?;
    drop(filtered);
    // Reuse the complete projection, including embedded members and carriers.
    // This is a dependency lookup for an already admitted source; it neither
    // discovers unrelated arrivals nor traverses any output recursively.
    let mut discovered = Discovered::project(table, candidates, &verified, request, Projection::Input, None)?;
    drop(verified);
    if let Some(error) = discovered.errors.first() {
        if matches!(error.kind, InputErrorKind::WatchInputChanged(_)) {
            return Err(io::Error::other(InputChanged("volume lookup input changed")));
        }
        return Err(io::Error::other(error.message.clone()));
    }
    if discovered.tasks.is_empty() || (!retry_incomplete && !discovered.tasks.iter().flat_map(|task| &task.inputs).any(|logical|
        logical.failure.is_none() && (logical.input.mode.structured()
            || logical.input.parts.len() > 1 || logical.input.volume_attempts.is_some()))) {
        return Ok(None);
    }
    let context = Arc::new(RetryScope::new(
        scope.clone(), raw, crate::scan::catalog::catalog_stem(&path), request,
    ));
    let mut seen = HashSet::new();
    let mut generations = Vec::new();
    for task in &mut discovered.tasks {
        task.context = Some(if task.inputs.len() == 1 || context.watch_peers.is_some() {
            TaskContext::Retry(Arc::clone(&context))
        } else {
            TaskContext::Report(Arc::clone(&context.source.scope))
        });
        for path in &task.owned_paths {
            let key = path_key(path);
            if !seen.contains(&key) {
                generations.push((path.clone(), task.planned_generation(path, &key)?));
                seen.insert(key);
            }
        }
    }
    let plan = PreparedVolumePlan { path: seed_key, generations, tasks: discovered.tasks };
    Ok(Some(Arc::new(super::PreparedVolume(std::sync::Mutex::new(Some(plan))))))
}

fn watch_discovery_error(path: PathBuf, error: io::Error) -> InputError {
    if InputChanged::is(&error) { return InputError::changed_source(path); }
    InputError {
        path, message: error.to_string(), kind: InputErrorKind::WatchDiscoveryIo(error.kind()),
        failure: None, scan_operation: None,
    }
}

fn configured_table(
    root: &str,
    raw: &NativeDirectorySnapshot,
    filtered: &NativeDirectorySnapshot,
    targets: Option<&FileTargets>,
    request: &Request,
    reuse_zip: bool,
) -> NativeCandidateTable {
    let config = &request.config.filesystem.read_views;
    // A rejection is already attached to the cheap directory snapshot. Keep the
    // ordinary batch and its IOCP scan free of view evidence when all rows reject.
    let probes = config.probes();
    let mapped = probes.enabled() && raw.rows().any(|row| raw.table.could_derive_view(row, probes));
    let targets = targets.filter(|_| config.plain || mapped)
        .map(|targets| (targets, targets.selected_view(filtered)));
    let mut table = if config.plain {
        NativeCandidateTable::from_directory_with_shared_zip_scan(
            raw,
            filtered,
            targets.as_ref().map(|(targets, rows)| (*targets, rows)),
            request.deep,
            reuse_zip,
            mapped && (request.deep || request.config.embedded_scan.enabled),
        )
    } else {
        NativeCandidateTable::default()
    };
    if mapped {
        table.read_scopes.push(crate::scan::discovery::ReadScope::new(root, raw, filtered, targets, probes));
    }
    table
}

fn directory_table(
    root: &str,
    filtered: &NativeDirectorySnapshot,
    raw: &NativeDirectorySnapshot,
    targets: Option<FileTargets>,
    candidates: &CandidateSet,
    verified: &mut VerifiedPasswords,
    request: &Request,
) -> io::Result<NativeCandidateTable> {
    let mut table = configured_table(root, raw, filtered, targets.as_ref(), request, false);
    probe_relations(&mut table, filtered, raw, targets.as_ref(), candidates, verified, request)?;
    Ok(table)
}

fn probe_relations(
    table: &mut NativeCandidateTable,
    filtered: &NativeDirectorySnapshot,
    raw: &NativeDirectorySnapshot,
    targets: Option<&FileTargets>,
    candidates: &CandidateSet,
    verified: &mut VerifiedPasswords,
    request: &Request,
) -> io::Result<()> {
    use rayon::prelude::*;
    if request.deep { return Ok(()); }
    let pending = table.encrypted_rar_anchors();
    if pending.is_empty() { return Ok(()); }
    enum Change {
        Unchanged,
        Updated,
        Departed,
    }
    let mut resolved = pending.into_par_iter().map(|anchor| request.cancel.run(|| {
        // Open even without password candidates, so a departed member refreshes the family.
        let resolved = NativeArchiveSession::new(anchor.path.clone())
            .and_then(|session| candidates.resolve_relation(&anchor, &session, &request.cancel));
        match resolved {
            Ok((updated, password)) => {
                let change = if updated == anchor { Change::Unchanged } else { Change::Updated };
                Ok((updated, password, change))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((anchor, None, Change::Departed)),
            Err(error) => Err(error),
        }
    })).collect::<io::Result<Vec<_>>>()?;
    let mut changed = false;
    let mut departed = HashSet::new();
    for (anchor, password, change) in &mut resolved {
        if let Some(password) = password.take() {
            verified.insert((path_key(&anchor.path), anchor.structure_offset.unwrap_or(0), anchor.view.clone()), password);
        }
        match change {
            Change::Unchanged => {}
            Change::Updated => changed = true,
            // The probe may have raced consumption by another request. Drop
            // only proven departures, keeping the original snapshot for peers.
            Change::Departed => {
                if std::fs::metadata(&anchor.path)
                    .is_err_and(|error| error.kind() == io::ErrorKind::NotFound)
                {
                    departed.insert(path_key(&anchor.path));
                }
            }
        }
    }
    // Seeing an encrypted anchor is not evidence of a changed family.
    if changed || !departed.is_empty() {
        let anchors = resolved.into_iter().map(|(anchor, _, _)| anchor);
        table.retry_relations(raw, filtered, targets, anchors, &departed);
    }
    Ok(())
}

enum ProjectedRow { Task(Task), Error(InputError, HashSet<String>) }

#[derive(Clone, Copy)]
enum Projection { Input, Output { unique_files: bool } }

struct PreparedScope {
    discovered: Discovered,
    batch: NativeEmbeddedBatch,
    admission: EmbeddedAdmission,
    inventories: Vec<read_views::RecursiveViews>,
}

impl PreparedScope {
    fn take_settled(&mut self, table: &NativeCandidateTable) -> Vec<Task> {
        if self.batch.len() == 0 || self.discovered.tasks.is_empty() {
            return Vec::new();
        }
        let mut settled = self.batch.settled_paths(table);
        let mut seen = HashSet::new();
        for path in self.discovered.tasks.iter().flat_map(|task| &task.owned_paths) {
            if let Some(&key) = settled.get(path_key(path).as_str()) {
                if !seen.insert(key) { settled.remove(key); }
            }
        }
        // Both partitions retain discovery order. A preceding unresolved
        // family does not stall a standalone file with exclusive ownership.
        self.discovered.tasks.extract_if(.., |task| {
            matches!(task.owned_paths.as_slice(), [path] if settled.contains(path_key(path).as_str()))
                && task.inputs.len() == 1 && task.inputs[0].failure.is_none()
                && task.entry().volume_attempts.is_none()
        }).collect()
    }
}

impl Discovered {
    fn absorb(&mut self, scoped: Self) {
        if self.tasks.is_empty() { self.tasks = scoped.tasks; }
        else { self.tasks.extend(scoped.tasks); }
        if self.blocked_paths.is_empty() { self.blocked_paths = scoped.blocked_paths; }
        else { self.blocked_paths.extend(scoped.blocked_paths); }
        self.errors.extend(scoped.errors);
    }

    fn project(
        mut table: NativeCandidateTable,
        candidates: &CandidateSet,
        verified: &VerifiedPasswords,
        request: &Request,
        projection: Projection,
        prepared: Option<PreparedScope>,
    ) -> io::Result<Self> {
        let mut scope = match prepared {
            Some(prepared) => prepared,
            None => Self::prepare(&mut table, verified, request, projection)?,
        };
        let watch_input = matches!(projection, Projection::Input) && request.origin == Origin::Watch;
        let mut embedded_tasks = Vec::new();
        while scope.batch.len() > 0 {
            request.cancel.check_io()?;
            let rows = scope.batch.scan_frontier(&mut table, |path| request.completed_ranges(path, None),
                |table, row| Self::project_row(table, row, candidates, verified, watch_input))?;
            for row in rows {
                match row {
                    Some(ProjectedRow::Task(task)) => embedded_tasks.push(task),
                    Some(ProjectedRow::Error(error, paths)) => {
                        scope.discovered.errors.push(error);
                        scope.discovered.blocked_paths.extend(paths);
                    }
                    None => {}
                }
            }
        }
        let PreparedScope { discovered: mut scoped, batch, admission, inventories } = scope;
        let mut needs_merge = scoped.finish(&mut table, batch, embedded_tasks, candidates, verified)?;
        if !table.read_scopes.is_empty() {
            let mut masks = HashMap::new();
            let mut inventories = inventories.into_iter();
            let scopes = table.take_read_scopes();
            for scope in &scopes {
                needs_merge |= read_views::discover(scope, &table, candidates,
                    verified, request, admission, inventories.next(), &mut scoped, &mut masks)?;
            }
            read_views::refine_stream_masks(&mut scoped.tasks, request.deep, &masks)?;
        }
        drop(table);
        if needs_merge && scoped.tasks.len() > 1 {
            merge_shared_inputs(&mut scoped.tasks, &mut scoped.blocked_paths);
        }
        Ok(scoped)
    }

    fn prepare(
        table: &mut NativeCandidateTable,
        verified: &VerifiedPasswords,
        request: &Request,
        projection: Projection,
    ) -> io::Result<PreparedScope> {
        table.dedupe(matches!(projection, Projection::Output { unique_files: true }));
        let mut discovered = Self::default();
        let embedded = request.config.embedded_scan;
        let ratio = match projection {
            Projection::Input => 0.0,
            Projection::Output { .. } => embedded.recursive_candidate_ratio,
        };
        let embedded_disabled = (!embedded.enabled && !request.deep) || ratio >= 1.0;
        let mut routes = if !request.deep {
            table.resolve(!embedded_disabled)?
        } else if embedded_disabled {
            Default::default()
        } else {
            table.deep_routes()
        };
        let relations = routes.relations.iter().map(|&(index, _)| (index, DiscoverySource::Relations));
        let detected = routes.detected.iter().map(|&index| (index, DiscoverySource::Detection));
        let require_complete = request.config.extraction.content_requirement == ContentRequirement::Complete;
        for (index, source) in relations.chain(detected) {
            let mut task = project_task(table.candidate(index)?, source, verified);
            task.apply_content_requirement(require_complete);
            discovered.tasks.push(task);
        }
        let mut inventories = Vec::new();
        let admission = if embedded_disabled {
            EmbeddedAdmission::Disabled
        } else if ratio <= 0.0 {
            EmbeddedAdmission::All
        } else {
            // Root routing runs before the expensive Embedded scan. A physical file
            // contributes its size once, only while no enabled root has resolved it.
            if !request.deep || !request.config.filesystem.read_views.plain {
                inventories.extend(table.read_scopes.iter().map(|scope| read_views::RecursiveViews::prepare(scope, request)));
            }
            let mapped = inventories.iter().zip(&table.read_scopes).flat_map(|(inv, scope)| inv.files(scope));
            let total = if request.config.filesystem.read_views.plain {
                let resolved: HashSet<_> = mapped.filter_map(|(p, _, resolved)| resolved.then_some(p)).collect();
                table.residual_files(&routes).filter(|(p, _)| resolved.is_empty() || !resolved.contains(p))
                    .map(|(_, size)| size as f64).sum::<f64>()
            } else {
                mapped.filter(|(_, _, resolved)| !resolved).map(|(_, size, _)| size as f64).sum()
            };
            EmbeddedAdmission::MinimumBytes(total * ratio)
        };
        Ok(PreparedScope {
            discovered, batch: table.prepare_embedded(&mut routes, admission, request.deep),
            admission, inventories,
        })
    }

    fn project_row(table: &NativeCandidateTable, row: EmbeddedPageRow, candidates: &CandidateSet,
        verified: &VerifiedPasswords, watch: bool,
    ) -> io::Result<Option<ProjectedRow>> {
        let candidate = table.candidate(row.index)?;
        let scan = match row.result {
            Ok(scan) => scan,
            Err(error) => {
                let (path, format) = candidate.summary();
                let changed = watch && InputChanged::is(&error);
                if format.is_empty() || changed {
                    let mut paths = HashSet::new();
                    table.extend_path_keys(row.index, &mut paths, None);
                    if changed {
                        return Ok(Some(ProjectedRow::Error(InputError::changed_source(path.into()), paths)));
                    }
                    let failure = embedded_read_failure(path, error.to_string());
                    let error = InputError {
                        path: PathBuf::from(path), message: failure.message.clone(),
                        kind: InputErrorKind::EmbeddedDiscovery, failure: Some(Box::new(failure)), scan_operation: None,
                    };
                    return Ok(Some(ProjectedRow::Error(error, paths)));
                }
                let mut task = project_task(candidate, DiscoverySource::Embedded, verified);
                task.inputs[0].failure = Some(embedded_read_failure(path, error.to_string()));
                return Ok(Some(ProjectedRow::Task(task)));
            }
        };
        let task = project_task(candidate, DiscoverySource::Embedded, verified);
        Ok(project_segments(task, &scan, HashMap::new(), candidates, None)?.map(ProjectedRow::Task))
    }

    fn finish(
        &mut self,
        table: &mut NativeCandidateTable,
        batch: NativeEmbeddedBatch,
        mut embedded_tasks: Vec<Task>,
        candidates: &CandidateSet,
        verified: &VerifiedPasswords,
    ) -> io::Result<bool> {
        let volumes = batch.resolve_volumes(table, candidates.embedded_scope_passwords())?;
        let mut replaced = HashSet::new();
        let mut shared_inputs = false;
        // The volume pass can add logical inputs backed by sources that
        // Embedded already projected. Ordinary candidates have been deduped.
        for row in volumes {
            match row {
                EmbeddedVolumeOutcome::Embedded { index, scan } => {
                    let task = project_task(
                        table.candidate(index)?,
                        DiscoverySource::Embedded,
                        verified,
                    );
                    if let Some(task) =
                        project_segments(task, &scan.scan, scan.resolutions, candidates, None)?
                    {
                        embedded_tasks.push(task);
                    }
                }
                EmbeddedVolumeOutcome::Relation { index, password } => {
                    let mut task = project_task(
                        table.candidate(index)?,
                        DiscoverySource::Relations,
                        verified,
                    );
                    if let Some(password) = password {
                        task.inputs[0].password = Some(password);
                    }
                    for path in &task.owned_paths {
                        self.blocked_paths.remove(&path_key(path));
                    }
                    embedded_tasks.push(task);
                }
            }
        }
        for task in embedded_tasks.iter() {
            let blocked = task.inputs.len() == 1 && task.inputs[0].failure.is_some();
            for path in &task.owned_paths {
                let key = path_key(path);
                if blocked {
                    self.blocked_paths.insert(key.clone());
                }
                shared_inputs |= !replaced.insert(key);
            }
        }
        if !replaced.is_empty() || !self.blocked_paths.is_empty() {
            let is_replaced = |path: &str| {
                let key = path_key(path);
                replaced.contains(&key) || self.blocked_paths.contains(&key)
            };
            self.tasks.retain(|task| {
                if let Some(input) = task
                    .inputs
                    .iter()
                    .find(|input| input.input.volume_attempts.is_some())
                {
                    shared_inputs |= input.input.physical_paths().any(&is_replaced);
                    true
                } else {
                    !task.owned_paths.iter().any(|path| is_replaced(path))
                }
            });
            if self.tasks.is_empty() { self.tasks = embedded_tasks; }
            else { self.tasks.append(&mut embedded_tasks); }
        }
        Ok(shared_inputs)
    }
}

fn project_file(
    path: &str, format: &str, reader: Option<&ManagedReader>,
    truncated: bool, source: DiscoverySource,
) -> Task {
    let size = reader.map_or(0, |r| r.len());
    let view = reader.and_then(|r| r.read_view());
    let mut input = file_segment(path, filesystem_logical_name(path), format, view, 0, view.map(|_| size), size);
    input.analysis.standalone_truncated = truncated;
    Task::single(input, vec![path.to_owned()], source, None)
}

fn project_task(candidate: &Candidate, source: DiscoverySource, verified: &VerifiedPasswords) -> Task {
    match candidate {
        Candidate::File(table, index) => {
            let anchor = table.relation_anchors[*index].as_ref().and_then(|a| a.anchor());
            project_file(&table.paths[*index], anchor.map_or("", |a| a.format), None,
                anchor.is_some_and(|a| a.standalone_truncated()), source)
        }
        Candidate::Relation(group) => project_relation(group.project(), source, verified),
    }
}

fn project_relation(
    relation: crate::relations::RelationProjection,
    source: DiscoverySource,
    verified: &VerifiedPasswords,
) -> Task {
    let password = (!verified.is_empty())
        .then(|| verified.get(&input_head_key(&relation.input)).cloned())
        .flatten();
    let reason = relation.failure_reason;
    let failure = if relation.standalone && password.is_some() && reason == Some("needs_password") {
        None
    } else {
        reason.and_then(|reason| discovery_failure(reason, source, &relation.input.entry_path))
    };
    let mut task = Task::single(relation.input, relation.owned_paths, source, failure);
    task.inputs[0].password = password;
    task
}

pub(super) fn file_segment(
    path: &str, name: String, format: &str, view: Option<&Arc<crate::io::view::ReadView>>,
    start: u64, end: Option<u64>, size: u64,
) -> ArchiveInput {
    let mut input = ArchiveInput::file(path.to_owned(), format.to_owned(), name);
    if view.is_some() || start != 0 || end.is_some_and(|end| end < size) {
        input.mode = OpenMode::FileRange;
        input.parts = Box::new([InputPart::range(InputExtent { unconfirmed_volume: false,
            path: path.to_owned(), start, end, view: view.cloned(),
        })]);
    }
    input
}

pub(super) fn set_embedded_facts(input: &mut ArchiveInput, complete: bool, zip_eocd: Option<u64>, password_required: bool) {
    input.analysis.origin = AnalysisOrigin::Embedded;
    input.analysis.password_required = password_required;
    input.analysis.structure_complete = input.format_hint == "lz4" && complete;
    input.analysis.volume_completeness = Some(if complete { VolumeCompleteness::Complete } else { VolumeCompleteness::Unknown });
    input.analysis.zip_eocd_offset = zip_eocd;
}

fn project_segments(
    mut task: Task,
    scan: &NativeScanResult,
    mut resolutions: HashMap<u64, RarInputResolution>,
    candidates: &CandidateSet,
    reader: Option<&ManagedReader>,
) -> io::Result<Option<Task>> {
    let path = task.entry().entry_path.clone();
    let name = task.entry().logical_name.clone();
    let view = task.entry().parts.first().and_then(|p| p.extent.view.clone());
    let mut errors = HashMap::new();
    let unresolved: Vec<_> = scan
        .candidates()
        .iter()
        .filter_map(|item| {
            (item.is_logical_archive()
                && item.volume_anchor.is_none()
                && item.password_required()
                && item.end_offset.is_none()
                && !resolutions.contains_key(&item.offset))
            .then_some(item.offset)
        })
        .collect();
    if !unresolved.is_empty() {
        let passwords = candidates.for_embedded(&path);
        let open = || match reader {
            Some(reader) => Ok(reader.clone()),
            None => ManagedReader::open(&path).and_then(|reader| reader.with_view(view.as_ref())),
        };
        for result in resolve_embedded_rar_boundaries(open, unresolved, &passwords)? {
            let reason = match result.status {
                "ok" => None,
                "password_required" => Some("embedded_password_required"),
                "wrong_password" => Some("embedded_wrong_password"),
                "truncated" => Some("embedded_truncated"),
                _ => Some("embedded_scan_io_error"),
            };
            if let Some(error) = result.error {
                errors.insert(result.offset, error);
            }
            resolutions.insert(
                result.offset,
                RarInputResolution {
                    end_offset: result.end_offset,
                    password: result.password,
                    failure_reason: reason,
                },
            );
        }
    }
    // The seed plan is replaced by the discovered segments. Its existing
    // allocation already fits the common single-segment archive.
    let mut inputs = std::mem::take(&mut task.inputs);
    inputs.clear();
    for item in scan.candidates() {
        let resolution = resolutions.remove(&item.offset);
        let resolved_end = resolution.as_ref().and_then(|result| result.end_offset);
        let end = resolved_end.or(item.end_offset);
        let awaiting_zip_tail = item.awaits_zip_tail();
        let failure = resolution
            .as_ref()
            .and_then(|result| result.failure_reason)
            .or_else(|| awaiting_zip_tail.then_some("embedded_truncated"));
        // The validated ENC header admits decryption through EOF without
        // supplying an exact archive boundary.
        let confirmed = item.is_logical_archive()
            && (resolved_end.is_some() || (item.volume_anchor.is_none()
                && (item.end_offset.is_some() || crate::formats::StreamFormat::from_name(item.format)
                        .is_some_and(crate::formats::StreamFormat::uses_external_end))));
        if !confirmed && failure.is_none() {
            continue;
        }
        let mut input = file_segment(&path, name.clone(), item.format, view.as_ref(), item.offset, end, scan.file_size());
        set_embedded_facts(&mut input, end.is_some() && !awaiting_zip_tail,
            item.zip_eocd_offset.and_then(|offset| offset.checked_sub(item.offset)), item.password_required());
        let mut failure = failure.and_then(|reason| discovery_failure(reason, DiscoverySource::Embedded, &input.entry_path));
        if let (Some(failure), Some(error)) = (&mut failure, errors.remove(&item.offset)) {
            failure.message = error;
        }
        inputs.push(LogicalInput {
            input,
            password: resolution.and_then(|result| result.password),
            failure,
        });
    }
    if inputs.is_empty() {
        return Ok(None);
    }
    task.source = DiscoverySource::Embedded;
    task.primary = 0;
    task.inputs = inputs;
    Ok(Some(task))
}

fn embedded_read_failure(path: &str, error: String) -> Failure {
    Failure::new(FailureKind::FilesystemError, error).with_context(
        super::FailureContext::Discovery {
            discovery: DiscoverySource::Embedded,
            reason: "embedded_scan_io_error".into(),
            path: PathBuf::from(path),
        },
    )
}

pub(super) fn discovery_failure(reason: &'static str, source: DiscoverySource, path: &str) -> Option<Failure> {
    let (kind, message) = match reason {
        "needs_password" | "embedded_password_required" | "wrong_password" | "embedded_wrong_password" => (FailureKind::WrongPassword, "Password not found in the password list"),
        "missing_volume" | "ambiguous_volume_mapping" | "structural_conflict" => {
            (FailureKind::MissingVolume, "Missing volume")
        }
        "embedded_truncated" | "corrupt_archive" | "needs_volume_or_tail_damaged" => {
            (FailureKind::Damaged, "Damaged archive")
        }
        "unsupported" => (FailureKind::Unsupported, "Unsupported archive"),
        "embedded_scan_io_error" => (FailureKind::FilesystemError, "Unable to read archive input"),
        _ => return None,
    };
    Some(Failure::new(kind, message).with_context(super::FailureContext::Discovery {
        discovery: source, reason: reason.into(), path: PathBuf::from(path),
    }))
}

fn merge_duplicate(previous: &mut LogicalInput, next: &mut LogicalInput) {
    if previous.failure.is_some() && next.failure.is_none() {
        std::mem::swap(previous, next);
    }
    if previous.password.is_none() { previous.password = next.password.take(); }
}

fn dedup_shared_inputs(task: &mut Task) {
    let inputs = &mut task.inputs;
    let mapped = inputs.iter().any(|logical| logical.input.physical_extents().any(|e| e.view.is_some()));
    if !mapped {
        let primary = task.primary;
        let mut next_index = 0;
        inputs.dedup_by(|next, previous| {
            next_index += 1;
            let left = &next.input;
            let right = &previous.input;
            let same = left.mode == right.mode && left.format_hint == right.format_hint
                && left.parts == right.parts && left.volume_attempts == right.volume_attempts
                && (left.entry_path == right.entry_path || path_key(&left.entry_path) == path_key(&right.entry_path));
            if same {
                merge_duplicate(previous, next);
                if next_index <= primary { task.primary -= 1; }
            }
            same
        });
        // Sorting groups equal paths and starts, but distinct ends or volume
        // layouts can separate two identical inputs within a tie. A remaining
        // duplicate needs at least three entries in that group.
        let start = |logical: &LogicalInput| logical.input.parts.first().map_or(0, |part| part.extent.start);
        if !inputs.windows(3).any(|rows| {
            let left = &rows[0].input.entry_path;
            let right = &rows[2].input.entry_path;
            start(&rows[0]) == start(&rows[2]) && (left == right || path_key(left) == path_key(right))
        }) { return; }
    }
    // Different depths can expose the same subarchive via a reversed range,
    // even at different logical offsets. Compare mappings without reading payloads.
    let mut seen = HashMap::new();
    let mut duplicates = Vec::new();
    for (index, logical) in inputs.iter().enumerate() {
        let input = &logical.input;
        let parts: Vec<_> = input.parts.iter().map(|p| (
            p.extent.path.as_str(), p.extent.physical_ranges(), p.role, p.volume_number, p.canonical_name.as_str(),
            !mapped && p.extent.unconfirmed_volume,
        )).collect();
        let first = *seen.entry((path_key(&input.entry_path), input.format_hint.as_str(),
            input.mode, parts, &input.volume_attempts)).or_insert(index);
        if first != index { duplicates.push((first, index)); }
    }
    drop(seen);
    for &(first, index) in &duplicates {
        if task.primary == index { task.primary = first; }
        let (before, after) = inputs.split_at_mut(index);
        merge_duplicate(&mut before[first], &mut after[0]);
    }
    let mut remove = duplicates.into_iter().map(|(_, index)| index).peekable();
    let mut positions = 0..;
    task.retain_inputs(|_| remove.next_if_eq(&positions.next().unwrap()).is_none());
}

fn merge_shared_inputs(tasks: &mut Vec<Task>, blocked_paths: &mut HashSet<String>) {
    // A volume task can reserve peers solely for retries or cleanup. A
    // previous merge may have relabeled it Embedded, so use the physical
    // inputs of all its archives, independent of the discovery route.
    fn carrier_paths(task: &Task) -> impl Iterator<Item = &str> {
        if task.owned_paths.len() > 1 && task.inputs.iter().any(|item| item.input.mode.structured()) {
            rayon::iter::Either::Left(task.input_paths())
        } else {
            rayon::iter::Either::Right(task.owned_paths.iter().map(String::as_str))
        }
    }

    // A prepared Watch plan and a newly discovered peer can both mention
    // every opaque disk. Only a confirmed owner (e.g. an embedded input)
    // makes that overlap a shared carrier. Keep speculative paths for leases.
    let confirmed = std::cell::OnceCell::new();
    let (mut parents, _) = path_components(tasks.iter().map(|task| {
        let ordinary = task.ordinary_volume_plan();
        let owners = ordinary.then(|| confirmed.get_or_init(|| tasks.iter()
            .filter(|other| !other.ordinary_volume_plan())
            .flat_map(carrier_paths).map(path_key)
            .collect::<HashSet<_>>()));
        carrier_paths(task).filter(move |&path|
            owners.is_none_or(|paths| path == task.entry().entry_path
                || (!paths.is_empty() && paths.contains(&path_key(path)))))
    }));
    drop(confirmed);
    if parents.iter().enumerate().all(|(index, &parent)| index == parent) {
        return;
    }
    // Component roots are dense task indices. Keep the sole task for an
    // independent component in its existing slot, even if another overlaps.
    let mut groups: Vec<Option<(usize, bool)>> = vec![None; tasks.len()];
    for index in 0..tasks.len() {
        let root = component_root(&mut parents, index);
        let Some((first, shared)) = &mut groups[root] else {
            groups[root] = Some((index, false));
            continue;
        };
        *shared = true;
        let (previous, current) = tasks.split_at_mut(index);
        let combined = &mut previous[*first];
        let task = &mut current[0];
        if task.source == DiscoverySource::Relations && combined.source != DiscoverySource::Relations {
            combined.primary = combined.inputs.len() + task.primary;
            combined.source = DiscoverySource::Relations;
        }
        combined.inputs.extend(std::mem::take(&mut task.inputs));
        combined.owned_paths.extend(std::mem::take(&mut task.owned_paths));
        task.context = None;
    }
    for (root, group) in groups.iter().enumerate() {
        let Some((first, true)) = *group else { continue; };
        // Different components have disjoint slots. Moving the retained task
        // to its root preserves the previous root order after compaction.
        tasks.swap(root, first);
        let task = &mut tasks[root];
        let mut seen = HashSet::new();
        task.owned_paths.retain(|path| {
            let key = path_key(path);
            blocked_paths.remove(&key);
            seen.insert(key)
        });
        // Sorting moves the Strings, leaving each nonempty path's allocation
        // in place. Track the exact owner even when several views tie on path
        // and offset, without copying an entire volume plan.
        let primary = task.entry().entry_path.as_ptr();
        task.inputs.sort_by_cached_key(|logical| {
            (
                path_key(&logical.input.entry_path),
                logical
                    .input
                    .physical_extents()
                    .next()
                    .map_or(0, |extent| extent.start),
            )
        });
        task.primary = task.inputs.iter().position(|row| row.input.entry_path.as_ptr() == primary).unwrap();
        dedup_shared_inputs(task);
        if task.inputs.len() > 1 {
            task.source = DiscoverySource::Embedded;
        }
    }
    let mut groups = groups.into_iter();
    tasks.retain(|_| groups.next().unwrap().is_some());
    drop(groups);
    if tasks.capacity() > tasks.len().saturating_mul(2).max(16) {
        tasks.shrink_to_fit();
    }
}

#[cfg(test)]
#[path = "../../tests/unit/pipeline/discovery/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../../../../benchmarks/native/game_tree/probe.rs"]
mod game_tree_bench;
