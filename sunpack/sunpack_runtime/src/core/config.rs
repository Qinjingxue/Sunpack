use super::{i18n::Language, resources};
use crate::io::reader::{capture_file_generation, PhysicalFileGeneration};
use crate::scan::path_filter::{PathRule as CompiledPathRule, RuleEntry};
use serde_json::{Map, Value};
use std::{
    env, io,
    path::{Path, PathBuf},
    sync::{atomic::{AtomicU64, Ordering}, Arc, LazyLock, Mutex, OnceLock},
    time::Duration,
};

const SIMPLE: &str = "sunpack_config.json";
const ADVANCED: &str = "sunpack_advanced_config.json";
const OVERRIDES: &str = "SUNPACK_CONFIG_OVERRIDES";
const DEFAULTS: &str = include_str!("../../../../sunpack_advanced_config.json");

#[derive(Clone, PartialEq)]
pub struct Config {
    pub cli: CliConfig,
    pub runtime: RuntimeConfig,
    pub output: OutputConfig,
    pub watch: WatchConfig,
    pub passwords: PasswordConfig,
    pub recursive_extract: Recursion,
    pub recursive_authorization: AuthorizationConfig,
    pub embedded_scan: EmbeddedConfig,
    pub extraction: ExtractionConfig,
    pub post_extract: PostExtractConfig,
    pub filesystem: FilesystemConfig,
    pub performance: PerformanceConfig,
}

#[derive(Clone, PartialEq)]
pub struct OutputConfig {
    pub root: Option<std::path::PathBuf>,
    pub fixed_root: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub struct CliConfig {
    pub language: Language,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessMode {
    Background,
    Normal,
    High,
}

#[derive(Clone, Copy, PartialEq)]
pub struct RuntimeConfig {
    pub process_mode: ProcessMode,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchDeduplication {
    None,
    FileId,
    Hash,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WatchDeduplicationScope {
    Root,
    Global,
}

#[derive(Clone, Copy, PartialEq)]
pub struct WatchConfig {
    pub deduplication: WatchDeduplication,
    pub deduplication_scope: WatchDeduplicationScope,
    pub boundary_confirmation_seconds: f64,
    pub clipboard_monitor_enabled: bool,
    pub clipboard_builtin_max_entries: usize,
    pub tray_enabled: bool,
    pub toast_enabled: bool,
    pub toast_report_retention_days: u64,
    pub event_log_retention_days: u64,
}

#[derive(Clone, Copy, PartialEq)]
pub struct PasswordConfig {
    pub clipboard_passwords_enabled: bool,
    pub recent_success_enabled: bool,
    pub recent_success_max_entries: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recursion {
    Infinite,
    Prompt,
    Fixed(usize),
}

#[derive(Clone, Copy, PartialEq)]
pub struct AuthorizationConfig {
    pub enabled: bool,
    pub byte_ratio_exponent: f64,
    pub project_ratio_exponent: f64,
    pub minimum_authorization_score: f64,
}

#[derive(Clone, Copy, PartialEq)]
pub struct EmbeddedConfig {
    pub enabled: bool,
    pub recursive_candidate_ratio: f64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ContentRequirement {
    Complete,
    AllowPartial,
}

#[derive(Clone, Copy, PartialEq)]
pub struct ExtractionConfig {
    pub content_requirement: ContentRequirement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupMode {
    Delete,
    Recycle,
    Keep,
}

#[derive(Clone, Copy, PartialEq)]
pub struct PostExtractConfig {
    pub archive_cleanup_mode: CleanupMode,
    pub flatten_single_directory: bool,
    pub flatten_directory_name: FlattenDirectoryName,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FlattenDirectoryName {
    Outer,
    Inner,
}

#[derive(Clone, PartialEq)]
pub struct FilesystemConfig {
    pub(crate) read_views: crate::io::view::ConfiguredViews,
    pub scan_filters_enabled: bool,
    pub scan_filters: Arc<[ScanFilter]>,
}

/// Inclusive over the representable metadata domain. An inverted range matches nothing.
#[derive(Clone, Copy, PartialEq)]
pub struct NumericBounds {
    pub min: u64,
    pub max: u64,
}

impl NumericBounds {
    pub(crate) fn intersect(self, other: Self) -> Self {
        Self { min: self.min.max(other.min), max: self.max.min(other.max) }
    }

    pub(crate) fn contains(self, value: u64) -> bool {
        self.min <= value && value <= self.max
    }
}

#[derive(Clone, PartialEq)]
pub struct ScanFilter {
    pub enabled: bool,
    pub kind: ScanFilterKind,
}

#[derive(Clone, PartialEq)]
pub enum ScanFilterKind {
    Blacklist(PathRule),
    Whitelist(PathRule),
    SizeRange(NumericBounds),
    MtimeRange(NumericBounds),
    Unknown(Box<str>),
}

#[derive(Clone)]
pub struct PathRule {
    inner: Arc<PathRuleInner>,
}

struct PathRuleInner {
    entries: [Vec<RuleEntry>; 4],
    compiled: OnceLock<io::Result<Arc<CompiledPathRule>>>,
}

impl PartialEq for PathRule {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) || self.inner.entries == other.inner.entries
    }
}

#[derive(Clone, Copy, PartialEq)]
pub struct PerformanceConfig {
    pub(crate) idle: IdlePolicy,
    pub worker: WorkerConfig,
}

#[derive(Clone, Copy, PartialEq)]
pub struct WorkerConfig {
    pub space_poll_interval_ms: Option<u64>,
    pub space_status_report_interval_ms: Option<u64>,
}

enum Override {
    File(PathBuf),
    Inline(Box<str>),
}

// Resolve the process's configuration once, including missing files. An edit
// changes the current snapshot, never the set of directories we search.
#[derive(Default)]
pub(crate) struct ConfigSource {
    simple: Option<PathBuf>,
    advanced: Option<PathBuf>,
    overrides: Option<Override>,
    current: Mutex<Option<Arc<Generation>>>,
    revision: AtomicU64,
}

pub(crate) static SOURCE: LazyLock<ConfigSource> = LazyLock::new(|| {
    let overrides = env::var(OVERRIDES).ok().and_then(|text| {
        let text = text.trim();
        if text.is_empty() { return None; }
        if !text.starts_with(['{', '[']) {
            if let Ok(path) = std::path::absolute(text) {
                return Some(Override::File(path));
            }
        }
        Some(Override::Inline(text.into()))
    });
    ConfigSource {
        simple: resources::writable_data_dir().ok().map(|root| root.join(SIMPLE)),
        advanced: resources::application_root().ok().map(|root| root.join(ADVANCED)),
        overrides,
        ..Default::default()
    }
});

impl ConfigSource {
    fn override_file(&self) -> Option<&Path> {
        match &self.overrides {
            Some(Override::File(path)) => Some(path),
            _ => None,
        }
    }

    pub(crate) fn paths(&self) -> impl Iterator<Item = &Path> {
        self.advanced.as_deref().into_iter().chain(self.simple.as_deref()).chain(self.override_file())
    }

    fn stamp(&self) -> io::Result<[Option<PhysicalFileGeneration>; 3]> {
        Ok([
            optional_file(self.advanced.as_deref(), capture_file_generation)?,
            optional_file(self.simple.as_deref(), capture_file_generation)?,
            self.override_file().map(capture_file_generation).transpose()?,
        ])
    }
}

fn optional_file<T>(path: Option<&Path>, read: impl FnOnce(&Path) -> io::Result<T>) -> io::Result<Option<T>> {
    let Some(path) = path else { return Ok(None); };
    match read(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        result => result.map(Some),
    }
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub(crate) config: Arc<Config>,
    pub(crate) has_simple: bool,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn defaults() -> &'static Value {
    static DEFAULT: OnceLock<Value> = OnceLock::new();
    DEFAULT.get_or_init(|| serde_json::from_str(DEFAULTS).expect("valid built-in configuration"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdlePolicy {
    pub(crate) exit: Option<Duration>,
    pub(crate) caches: Duration,
}

impl IdlePolicy {
    fn parse(value: &Value) -> io::Result<Self> {
        let duration = |seconds: f64| Duration::try_from_secs_f64(seconds.max(0.0)).ok();
        // Only explicit null disables expiry. Missing or malformed optional
        // tuning must not keep the previous request's lifetime policy.
        let exit_key = &["performance", "persistent_server_idle_seconds"];
        let exit = match at(value, exit_key) {
            Some(Value::Null) => None,
            setting => Some(setting.and_then(Value::as_f64).and_then(duration)
                .unwrap_or_else(|| Duration::from_secs_f64(
                    at(defaults(), exit_key).and_then(Value::as_f64).expect("valid built-in idle timeout")
                ))),
        };
        let caches = duration(number_field(value, &["watch", "runtime_cache_cleanup_idle_seconds"])?)
            .ok_or_else(|| invalid("watch.runtime_cache_cleanup_idle_seconds is out of range"))?;
        Ok(Self { exit, caches })
    }
}

impl Default for IdlePolicy {
    fn default() -> Self {
        Self::parse(defaults()).expect("valid built-in idle policy")
    }
}

pub(crate) fn editable_path() -> io::Result<PathBuf> {
    let path = resources::writable_data_dir()?.join(SIMPLE);
    resources::ensure_editable_file(&path, include_str!("../../../../sunpack_config.json"))?;
    Ok(path)
}

fn parse_file_json(path: &Path) -> io::Result<Value> {
    let text = crate::io::resource_lifecycle::read_shared_utf8_text(path)?;
    if text.starts_with('\u{feff}') {
        return Err(invalid("Unexpected UTF-8 BOM (decode using utf-8-sig): line 1 column 1 (char 0)"));
    }
    serde_json::from_str(&text).map_err(|error| invalid(format!("{}: {error}", path.display())))
}

fn parse_config_file(path: &Path) -> io::Result<Value> {
    let value = parse_file_json(path)?;
    if !value.is_object() {
        return Err(invalid(format!(
            "Config file must contain a JSON object: {}",
            path.display()
        )));
    }
    Ok(value)
}

fn merge_named(base: &mut Vec<Value>, changes: Vec<Value>) {
    // Preserve the external layer's order for configured filters. A definition
    // omitted from the new layer retains its relative position.
    use std::collections::HashMap;

    let mut indices: HashMap<_, _> = base.iter().enumerate().filter_map(|(index, item)| {
        Some((item.get("name")?.as_str()?.to_owned(), index))
    }).collect();
    let mut order = Vec::with_capacity(changes.len());
    let mut occurrences = vec![0usize; base.len()];
    for entry in changes {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            base.push(entry);
            occurrences.push(0);
            continue;
        };
        let index = if let Some(&index) = indices.get(name) {
            merge(&mut base[index], entry, MergeScope::Other);
            index
        } else {
            let index = base.len();
            indices.insert(name.to_owned(), index);
            base.push(entry);
            occurrences.push(0);
            index
        };
        order.push(index);
        occurrences[index] += 1;
    }
    let mut ordered = Vec::with_capacity(base.len());
    for index in order {
        // Duplicate names repeat their final merged definition. Move each
        // unique value directly from the layer and clone only those duplicates.
        let entry = if occurrences[index] == 1 {
            base[index].take()
        } else {
            occurrences[index] -= 1;
            base[index].clone()
        };
        ordered.push(entry);
    }
    ordered.extend(base.drain(..).enumerate().filter_map(|(index, entry)| {
        let overridden = entry.get("name").and_then(Value::as_str)
            .is_some_and(|name| indices.get(name).is_some_and(|&last| occurrences[last] != 0));
        (occurrences[index] == 0 && !overridden).then_some(entry)
    }));
    *base = ordered;
}

#[derive(Clone, Copy)]
enum MergeScope {
    Root,
    Filesystem,
    Other,
}

fn merge(base: &mut Value, layer: Value, scope: MergeScope) {
    match (base, layer) {
        (Value::Object(base), Value::Object(layer)) => {
            for (key, new) in layer {
                if let Some(old) = base.get_mut(&key) {
                    match (old, new) {
                        (Value::Array(old), Value::Array(new))
                            if matches!(scope, MergeScope::Filesystem) && key == "scan_filters" =>
                        {
                            merge_named(old, new);
                        }
                        (old, new) => {
                            let scope = if matches!(scope, MergeScope::Root) && key == "filesystem" {
                                MergeScope::Filesystem
                            } else {
                                MergeScope::Other
                            };
                            merge(old, new, scope);
                        }
                    }
                } else {
                    base.insert(key, new);
                }
            }
        }
        (old, new) => *old = new,
    }
}

impl ConfigSource {
    fn load(&self) -> io::Result<(Value, bool)> {
        let advanced = optional_file(self.advanced.as_deref(), parse_config_file)?;
        let simple = optional_file(self.simple.as_deref(), parse_config_file)?;
        let has_simple = simple.is_some();
        let mut value = match (advanced, simple) {
            (Some(mut base), Some(user)) => {
                merge(&mut base, user, MergeScope::Root);
                base
            }
            (Some(value), None) | (None, Some(value)) => value,
            (None, None) => return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Missing required {SIMPLE} or {ADVANCED}. Searched: {}",
                    self.paths().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")),
            )),
        };
        let overrides = match &self.overrides {
            Some(Override::File(path)) => Some(parse_file_json(path)?),
            Some(Override::Inline(text)) => {
                let layer = serde_json::from_str::<Value>(text).map_err(|error| invalid(if text.starts_with(['{', '[']) {
                    format!("{OVERRIDES} contains invalid JSON: {error}")
                } else {
                    format!("{OVERRIDES} must be an inline JSON object or an existing JSON file: {text}")
                }))?;
                Some(layer)
            }
            None => None,
        };
        if let Some(layer) = overrides {
            let object = layer.as_object()
                .ok_or_else(|| invalid(format!("{OVERRIDES} must contain a JSON object")))?;
            let unknown: Vec<_> = object.keys()
                .filter(|key| defaults().get(*key).is_none()).map(String::as_str).collect();
            if !unknown.is_empty() {
                return Err(invalid(format!("{OVERRIDES} contains unknown config sections: {}", unknown.join(", "))));
            }
            merge(&mut value, layer, MergeScope::Root);
        }
        Ok((value, has_simple))
    }
}

struct Generation {
    stamp: Option<[Option<PhysicalFileGeneration>; 3]>,
    snapshot: Snapshot,
    revision: u64,
    language: Language,
    reload_error: Option<Arc<io::Error>>,
}

impl Generation {
    fn check_reload(&self) -> io::Result<()> {
        match &self.reload_error {
            Some(error) => Err(io::Error::new(error.kind(), Arc::clone(error))),
            None => Ok(()),
        }
    }
}

pub(crate) struct ConfigRead<'a> {
    source: &'a ConfigSource,
    observed: io::Result<Arc<Generation>>,
    language: Language,
    raw: Option<Value>,
}

pub(crate) struct Inspection {
    pub(crate) path: PathBuf,
    pub(crate) raw: Option<Value>,
    current: Arc<Generation>,
}

impl Inspection {
    pub(crate) fn config(&self) -> &Config {
        &self.current.snapshot.config
    }
}

fn inspection_path(path: &Path) -> PathBuf {
    std::fs::canonicalize(path)
        .map(|path| crate::path_keys::normalize_windows_extended_prefix(path.to_string_lossy().into_owned()).into())
        .unwrap_or_else(|_| path.to_path_buf())
}

impl ConfigRead<'_> {
    pub(crate) fn language(&self) -> Language {
        self.language
    }

    pub(crate) fn normalized(self, keep_previous: bool) -> io::Result<Arc<Config>> {
        let current = self.observed?;
        if !keep_previous {
            current.check_reload()?;
        }
        Ok(Arc::clone(&current.snapshot.config))
    }

    pub(crate) fn into_inspection(self) -> io::Result<Inspection> {
        let current = self.observed?;
        current.check_reload()?;
        let primary = if current.snapshot.has_simple { &self.source.simple } else { &self.source.advanced };
        Ok(Inspection {
            path: inspection_path(primary.as_deref().expect("loaded configuration has a source")),
            raw: self.raw,
            current,
        })
    }
}

#[derive(Clone, Copy)]
pub(crate) enum ReadMode {
    CheckStamp,
    Observe,
    Refresh,
    Inspect,
}

impl ConfigSource {
    pub(crate) fn invalidate(&self) {
        self.revision.fetch_add(1, Ordering::Release);
    }

    pub(crate) fn revision(&self) -> u64 {
        self.revision.load(Ordering::Acquire)
    }

    pub(crate) fn read(&self, mode: ReadMode) -> ConfigRead<'_> {
        let revision = self.revision();
        let previous = self.current.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let observed = matches!(mode, ReadMode::Observe);
        let stamp = if observed { None } else { self.stamp().ok() };
        match previous {
            Some(hit) if !matches!(mode, ReadMode::Refresh | ReadMode::Inspect)
                && hit.revision == revision && (observed || stamp.is_some() && hit.stamp == stamp) =>
            {
                return ConfigRead { source: self, language: hit.language, observed: Ok(hit), raw: None };
            }
            _ => {}
        }

        let mut language = default_language();
        let mut inspection = None;
        let read = self.load().and_then(|(raw, has_simple)| {
            language = raw_language(&raw);
            let parsed = Config::parse(&raw)?;
            // A no-op reload must keep the compiled rules shared with Watch.
            let config = match &previous {
                Some(hit) if *hit.snapshot.config == parsed => Arc::clone(&hit.snapshot.config),
                _ => Arc::new(parsed),
            };
            if matches!(mode, ReadMode::Inspect) {
                inspection = Some(raw);
            }
            Ok(Snapshot { config, has_simple })
        });
        let result = (|| {
            let (snapshot, stamp, reload_error) = match read {
                Ok(snapshot) => (snapshot, stamp, None),
                Err(error) if matches!(mode, ReadMode::Observe | ReadMode::CheckStamp) => {
                    let Some(previous) = previous.as_ref() else { return Err(error); };
                    (previous.snapshot.clone(), None, Some(Arc::new(error)))
                }
                Err(error) => return Err(error),
            };
            let current = Arc::new(Generation { stamp, snapshot, revision, language, reload_error });
            // Failed stamp checks must retry. A live observer will invalidate
            // the fallback when the editor publishes another change.
            if current.reload_error.is_none() || observed {
                let mut cache = self.current.lock().unwrap_or_else(|e| e.into_inner());
                // Parsing and file IO run outside the lock. Never overwrite a
                // newer snapshot published by a concurrent CLI or Watch read.
                if cache.as_ref().map(Arc::as_ptr) == previous.as_ref().map(Arc::as_ptr) {
                    *cache = Some(Arc::clone(&current));
                }
            }
            Ok(current)
        })();
        ConfigRead { source: self, observed: result, language, raw: inspection }
    }
}

pub fn load_language() -> Language {
    SOURCE.load().map_or_else(|_| default_language(), |(raw, _)| raw_language(&raw))
}

fn raw_language(raw: &Value) -> Language {
    let Some(cli) = raw.get("cli").and_then(Value::as_object) else {
        return default_language();
    };
    Language::parse(cli.get("language").and_then(Value::as_str).unwrap_or_default())
}

fn default_language() -> Language {
    Language::parse(defaults()["cli"]["language"].as_str().expect("valid built-in language"))
}

pub fn load_snapshot() -> io::Result<Snapshot> {
    snapshot(SOURCE.read(ReadMode::CheckStamp))
}

pub(crate) fn reload_snapshot() -> io::Result<Snapshot> {
    // File notifications are authoritative even on filesystems whose metadata
    // cannot distinguish two same-size writes within one timestamp tick.
    snapshot(SOURCE.read(ReadMode::Refresh))
}

fn snapshot(read: ConfigRead<'_>) -> io::Result<Snapshot> {
    let generation = read.observed?;
    generation.check_reload()?;
    Ok(generation.snapshot.clone())
}

pub fn load() -> io::Result<Arc<Config>> {
    SOURCE.read(ReadMode::CheckStamp).normalized(false)
}

fn field<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    let strict_nested = matches!(
        path,
        [
            "watch" | "passwords" | "recursive_authorization" | "embedded_scan",
            _,
            ..
        ]
    );
    at(value, path)
        .filter(|value| strict_nested || !value.is_null())
        .or_else(|| at(defaults(), path))
        .unwrap_or(&Value::Null)
}

fn at<'a>(value: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(value, |value, &key| value.get(key))
}

fn bool_field(value: &Value, path: &[&str]) -> io::Result<bool> {
    field(value, path)
        .as_bool()
        .ok_or_else(|| invalid(format!("{} must be boolean", path.join("."))))
}

fn string_field<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    field(value, path)
        .as_str()
        .unwrap_or_default()
        .trim()
}

fn number_field(value: &Value, path: &[&str]) -> io::Result<f64> {
    field(value, path)
        .as_f64()
        .ok_or_else(|| invalid(format!("{} must be a number", path.join("."))))
}

fn count_field(value: &Value, path: &[&str]) -> io::Result<u64> {
    field(value, path)
        .as_u64()
        .ok_or_else(|| invalid(format!("{} must be a nonnegative integer", path.join("."))))
}

fn check_section(value: &Value, section: &str, strict: bool) -> io::Result<()> {
    if value[section].is_null() {
        return Ok(());
    }
    let entries = value[section]
        .as_object()
        .ok_or_else(|| invalid(format!("{section} must be an object")))?;
    if strict {
        let unknown: Vec<_> = entries
            .keys()
            .filter(|key| defaults()[section].get(*key).is_none())
            .map(String::as_str)
            .collect();
        if !unknown.is_empty() {
            return Err(invalid(format!(
                "{section} has unknown fields: {}",
                unknown.join(", ")
            )));
        }
    }
    Ok(())
}

impl Config {
    /// Validate every saved path rule once, including disabled rules.
    pub fn validate_scan_filters(&self) -> Vec<String> {
        self.filesystem.scan_filters.iter().enumerate().filter_map(|(index, filter)| {
            let rule = match &filter.kind {
                ScanFilterKind::Blacklist(rule) | ScanFilterKind::Whitelist(rule) => rule,
                _ => return None,
            };
            rule.compile().err().map(|error| format!("filesystem.scan_filters[{index}]: {error}"))
        }).collect()
    }

    pub fn parse(value: &Value) -> io::Result<Self> {
        for section in ["runtime", "watch", "passwords", "extraction"] {
            check_section(value, section, false)?;
        }
        for section in ["recursive_authorization", "embedded_scan"] {
            check_section(value, section, true)?;
        }
        let watch = WatchConfig {
            deduplication: WatchDeduplication::parse(string_field(value, &["watch", "deduplication"]))?,
            deduplication_scope: WatchDeduplicationScope::parse(string_field(value, &["watch", "deduplication_scope"]))?,
            boundary_confirmation_seconds: number_field(
                value,
                &["watch", "boundary_confirmation_seconds"],
            )?
            .max(0.0),
            clipboard_monitor_enabled: bool_field(value, &["watch", "clipboard_monitor_enabled"])?,
            clipboard_builtin_max_entries: count_field(value, &["watch", "clipboard_builtin_max_entries"])? as usize,
            tray_enabled: bool_field(value, &["watch", "tray_enabled"])?,
            toast_enabled: bool_field(value, &["watch", "toast_enabled"])?,
            toast_report_retention_days: count_field(value, &["watch", "toast_report_retention_days"])?,
            event_log_retention_days: count_field(value, &["watch", "event_log_retention_days"])?,
        };
        let process_mode = ProcessMode::parse(string_field(value, &["runtime", "process_mode"]))?;
        let view_tags = field(value, &["filesystem", "read_views"]).as_array()
            .ok_or_else(|| invalid("filesystem.read_views must be an array"))?;
        let read_views = crate::io::view::ConfiguredViews::parse(view_tags.iter().map(Value::as_str))
            .map_err(invalid)?;
        let recursive_extract = match field(value, &["recursive_extract"]) {
            Value::String(value) => Recursion::parse(value)?,
            Value::Number(value) => value.as_u64().filter(|&count| count > 0)
                .map(|count| Recursion::Fixed(count as usize))
                .ok_or_else(invalid_recursion)?,
            _ => return Err(invalid_recursion()),
        };
        let authorization_number = |name| {
            number_field(value, &["recursive_authorization", name])
                .map_err(|_| invalid("recursive_authorization thresholds must be numeric"))
        };
        let recursive_authorization = AuthorizationConfig {
            enabled: bool_field(value, &["recursive_authorization", "enabled"])?,
            byte_ratio_exponent: authorization_number("byte_ratio_exponent")?,
            project_ratio_exponent: authorization_number("project_ratio_exponent")?,
            minimum_authorization_score: authorization_number("minimum_authorization_score")?,
        };
        if !recursive_authorization.byte_ratio_exponent.is_finite() || recursive_authorization.byte_ratio_exponent <= 0.0 {
            return Err(invalid(
                "recursive_authorization.byte_ratio_exponent must be positive",
            ));
        }
        if !recursive_authorization.project_ratio_exponent.is_finite() || recursive_authorization.project_ratio_exponent <= 0.0 {
            return Err(invalid(
                "recursive_authorization.project_ratio_exponent must be positive",
            ));
        }
        if !(0.0..=1.0).contains(&recursive_authorization.minimum_authorization_score) {
            return Err(invalid(
                "recursive_authorization.minimum_authorization_score must be between 0 and 1",
            ));
        }
        let recursive_candidate_ratio =
            field(value, &["embedded_scan", "recursive_candidate_ratio"])
                .as_f64()
                .filter(|ratio| (0.0..=1.0).contains(ratio))
                .ok_or_else(|| {
                    invalid("embedded_scan.recursive_candidate_ratio must be between 0 and 1")
                })?;
        let filters = field(value, &["filesystem", "scan_filters"])
            .as_array()
            .ok_or_else(|| invalid("filesystem.scan_filters must be a list"))?;
        let scan_filters_enabled = bool_field(value, &["filesystem", "scan_filters_enabled"])?;
        let scan_filters = filters
            .iter()
            .enumerate()
            .map(|(index, filter)| ScanFilter::parse(index, filter))
            .collect::<io::Result<Arc<[_]>>>()?;
        Ok(Self {
            cli: CliConfig {
                language: Language::parse(field(value, &["cli", "language"]).as_str().unwrap_or_default()),
            },
            runtime: RuntimeConfig { process_mode },
            output: OutputConfig {
                root: field(value, &["output", "root"]).as_str()
                    .filter(|root| !root.is_empty()).map(std::path::PathBuf::from),
                fixed_root: optional(
                    &value["output"]["fixed_root"], Value::as_bool, "output.fixed_root must be boolean",
                )?.unwrap_or(false),
            },
            watch,
            passwords: PasswordConfig {
                clipboard_passwords_enabled: bool_field(
                    value,
                    &["passwords", "clipboard_passwords_enabled"],
                )?,
                recent_success_enabled: bool_field(
                    value,
                    &["passwords", "recent_success_enabled"],
                )?,
                recent_success_max_entries: count_field(value, &["passwords", "recent_success_max_entries"])? as usize,
            },
            recursive_extract,
            recursive_authorization,
            embedded_scan: EmbeddedConfig {
                enabled: bool_field(value, &["embedded_scan", "enabled"])?,
                recursive_candidate_ratio,
            },
            extraction: ExtractionConfig {
                content_requirement: ContentRequirement::parse(string_field(value, &["extraction", "content_requirement"]))?,
            },
            post_extract: PostExtractConfig {
                archive_cleanup_mode: CleanupMode::parse(string_field(
                    value,
                    &["post_extract", "archive_cleanup_mode"],
                ))?,
                flatten_single_directory: bool_field(
                    value,
                    &["post_extract", "flatten_single_directory"],
                )?,
                flatten_directory_name: match string_field(value, &["post_extract", "flatten_directory_name"]) {
                    "outer" => FlattenDirectoryName::Outer,
                    "inner" => FlattenDirectoryName::Inner,
                    _ => return Err(invalid("post_extract.flatten_directory_name must be outer or inner")),
                },
            },
            filesystem: FilesystemConfig {
                read_views,
                scan_filters_enabled,
                scan_filters,
            },
            performance: PerformanceConfig {
                idle: IdlePolicy::parse(value)?,
                worker: WorkerConfig {
                    space_poll_interval_ms: at(
                        value,
                        &["performance", "worker", "space_poll_interval_ms"],
                    )
                    .and_then(Value::as_u64)
                    .filter(|&interval| interval >= 50),
                    space_status_report_interval_ms: at(
                        value,
                        &["performance", "worker", "space_status_report_interval_ms"],
                    )
                    .and_then(Value::as_u64)
                    .filter(|&interval| interval >= 1000),
                },
            },
        })
    }
}

#[cfg(test)]
impl Default for Config {
    fn default() -> Self {
        static CONFIG: OnceLock<Config> = OnceLock::new();
        CONFIG
            .get_or_init(|| Self::parse(defaults()).expect("valid built-in configuration"))
            .clone()
    }
}

impl Recursion {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value.trim() {
            "*" => Ok(Self::Infinite),
            "?" => Ok(Self::Prompt),
            count => positive_decimal(count).map(Self::Fixed).ok_or_else(invalid_recursion),
        }
    }
}

fn invalid_recursion() -> io::Error {
    invalid(Language::En.text("cli.parser.invalid_recursion"))
}

// Accept localized decimal digits in the CLI and in textual recursion limits.
// Saturate depths larger than any possible task.
fn positive_decimal(value: &str) -> Option<usize> {
    let value = value.strip_prefix('+').unwrap_or(value);
    let mut result = 0usize;
    let mut digit_before = false;
    for character in value.chars() {
        if character == '_' {
            if !digit_before { return None; }
            digit_before = false;
            continue;
        }
        let digit = decimal_digit(character)?;
        result = result.saturating_mul(10).saturating_add(digit as usize);
        digit_before = true;
    }
    (digit_before && result > 0).then_some(result)
}

// Also used for numeric volume suffixes and localized CLI arguments.
pub(crate) fn decimal_digit(character: char) -> Option<u32> {
    use regex_syntax::hir::{Class, HirKind};
    static DECIMAL_RANGES: OnceLock<Vec<(u32, u32)>> = OnceLock::new();
    if character.is_ascii_digit() { return Some(character as u32 - '0' as u32); }
    let ranges = DECIMAL_RANGES.get_or_init(|| {
        let hir = regex_syntax::Parser::new().parse(r"\p{Nd}").expect("Unicode decimal class");
        let HirKind::Class(Class::Unicode(class)) = hir.kind() else { unreachable!() };
        class.iter().map(|range| (range.start() as u32, range.end() as u32)).collect()
    });
    let code = character as u32;
    let &(start, _) = ranges.get(ranges.partition_point(|&(_, end)| end < code))?;
    Some(code.checked_sub(start)? % 10)
}

impl WatchDeduplicationScope {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            value if value.eq_ignore_ascii_case("root") => Ok(Self::Root),
            value if value.eq_ignore_ascii_case("global") => Ok(Self::Global),
            _ => Err(invalid("watch.deduplication_scope must be root or global")),
        }
    }
}

impl WatchDeduplication {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            value if value.eq_ignore_ascii_case("none") => Ok(Self::None),
            value if value.eq_ignore_ascii_case("file_id") => Ok(Self::FileId),
            value if value.eq_ignore_ascii_case("hash") => Ok(Self::Hash),
            _ => Err(invalid("watch.deduplication must be none, file_id, or hash")),
        }
    }
}

impl ProcessMode {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            value if value.eq_ignore_ascii_case("background") => Ok(Self::Background),
            value if value.eq_ignore_ascii_case("normal") => Ok(Self::Normal),
            value if value.eq_ignore_ascii_case("high") => Ok(Self::High),
            _ => Err(invalid(
                "runtime.process_mode must be background, normal, or high",
            )),
        }
    }
}

impl CleanupMode {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            "d" | "D" => Ok(Self::Delete),
            "r" | "R" => Ok(Self::Recycle),
            "k" | "K" => Ok(Self::Keep),
            _ => Err(invalid(Language::En.text("cli.parser.invalid_cleanup_mode"))),
        }
    }

    pub(crate) fn option(self) -> &'static str {
        match self {
            Self::Delete => "d",
            Self::Recycle => "r",
            Self::Keep => "k",
        }
    }
}

impl ContentRequirement {
    pub fn parse(value: &str) -> io::Result<Self> {
        match value {
            value if value.eq_ignore_ascii_case("complete") => Ok(Self::Complete),
            value if value.eq_ignore_ascii_case("allow_partial") => Ok(Self::AllowPartial),
            _ => Err(invalid(
                "extraction.content_requirement must be 'complete' or 'allow_partial'",
            )),
        }
    }
}

fn check_keys(value: &Map<String, Value>, allowed: &[&str], label: &str) -> io::Result<()> {
    let unknown: Vec<_> = value
        .keys()
        .filter(|key| !allowed.contains(&key.as_str()))
        .map(String::as_str)
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!("{label} fields: {}", unknown.join(", "))))
    }
}

impl PathRule {
    pub fn parse(value: &Value) -> io::Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| invalid("path rule must be an object"))?;
        check_keys(
            object,
            &[
                "name",
                "enabled",
                "paths",
                "files",
                "extensions",
                "full_names",
            ],
                &format!("Unsupported {}", object.get("name").and_then(Value::as_str).map(str::trim).unwrap_or("None")),
        )?;
        let parse = |key: &str| -> io::Result<Vec<RuleEntry>> {
            let Some(value) = object.get(key) else {
                return Ok(Vec::new());
            };
            let values = value.as_array()
                .ok_or_else(|| invalid(format!("{key} must be a list of rule objects")))?;
            let entries = values.iter().enumerate().map(|(index, value)| {
                value.as_object().filter(|entry| entry.len() == 2)
                    .and_then(|entry| {
                        let value = entry.get("value")?.as_str().filter(|value| !value.is_empty())?;
                        let regex = entry.get("regex")?.as_bool()?;
                        Some(RuleEntry { value: value.into(), regex })
                    })
                    .ok_or_else(|| invalid(format!(
                        "{key}[{index}] requires a nonempty value string and a regex boolean"
                    )))
            }).collect::<io::Result<Vec<_>>>()?;
            Ok(entries)
        };
        Ok(Self {
            inner: Arc::new(PathRuleInner {
                entries: [parse("paths")?, parse("files")?, parse("extensions")?, parse("full_names")?],
                compiled: OnceLock::new(),
            }),
        })
    }

    pub(crate) fn compile(&self) -> io::Result<Arc<CompiledPathRule>> {
        self.inner.compiled.get_or_init(|| {
            let [paths, files, extensions, full_names] = &self.inner.entries;
            CompiledPathRule::compile(paths, files, extensions, full_names).map(Arc::new)
        }).as_ref().cloned().map_err(|error| io::Error::new(error.kind(), error.to_string()))
    }
}

impl ScanFilter {
    fn parse(index: usize, value: &Value) -> io::Result<Self> {
        let object = value.as_object().ok_or_else(|| {
            invalid(format!(
                "filesystem.scan_filters[{index}] must be an object"
            ))
        })?;
        let name = value["name"]
            .as_str()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| {
                invalid(format!(
                    "filesystem.scan_filters[{index}].name must not be empty"
                ))
            })?;
        let enabled = match value.get("enabled") {
            Some(value) => value.as_bool().ok_or_else(|| {
                invalid(format!(
                    "filesystem.scan_filters[{index}].enabled must be boolean"
                ))
            })?,
            None => false,
        };
        let kind = match name {
            "blacklist" => {
                ScanFilterKind::Blacklist(PathRule::parse(value)?)
            }
            "whitelist" => {
                ScanFilterKind::Whitelist(PathRule::parse(value)?)
            }
            "size_range" => {
                check_keys(
                    object,
                    &["name", "enabled", "min_bytes", "max_bytes"],
                    "Unknown range filter",
                )?;
                let size = |key: &str| {
                    optional(
                        &value[key],
                        Value::as_u64,
                        "Size bounds must be null or uint64 integer bytes",
                    )
                };
                let (min, max) = (size("min_bytes")?, size("max_bytes")?);
                if min.zip(max).is_some_and(|(min, max)| min > max) {
                    return Err(invalid("min_bytes must not exceed max_bytes"));
                }
                ScanFilterKind::SizeRange(NumericBounds {
                    min: min.unwrap_or(0),
                    max: max.unwrap_or(u64::MAX),
                })
            }
            "mtime_range" => {
                check_keys(
                    object,
                    &["name", "enabled", "start_utc", "end_utc"],
                    "Unknown range filter",
                )?;
                let parse_time = |key: &str| {
                    optional(&value[key], |v| utc_minute(v.as_str()?), "Invalid UTC minute (expected YYYY-MM-DDTHH:mmZ)")
                };
                let (start, end) = (parse_time("start_utc")?, parse_time("end_utc")?);
                if start.zip(end).is_some_and(|(start, end)| start > end) {
                    return Err(invalid("start_utc must not be later than end_utc"));
                }
                // Clip both inclusive timestamps before narrowing to u64.
                let min = start.unwrap_or(0).max(0);
                let max = end.unwrap_or(i128::from(u64::MAX)).min(i128::from(u64::MAX));
                let bounds = if min > max {
                    NumericBounds { min: 1, max: 0 }
                } else {
                    NumericBounds { min: min as u64, max: max as u64 }
                };
                ScanFilterKind::MtimeRange(bounds)
            }
            _ => ScanFilterKind::Unknown(name.into()),
        };
        Ok(Self { enabled, kind })
    }
}

fn optional<T>(
    value: &Value,
    parse: impl FnOnce(&Value) -> Option<T>,
    error: &str,
) -> io::Result<Option<T>> {
    if value.is_null() {
        Ok(None)
    } else {
        parse(value).map(Some).ok_or_else(|| invalid(error))
    }
}

const NS_PER_MINUTE: i128 = 60_000_000_000;

fn utc_minute(value: &str) -> Option<i128> {
    let b = value.as_bytes();
    if b.len() != 17
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b'Z'
    {
        return None;
    }
    let digits = |start: usize, end: usize| {
        b[start..end].iter().try_fold(0_i64, |n, &digit| {
            digit
                .is_ascii_digit()
                .then(|| n * 10 + i64::from(digit - b'0'))
        })
    };
    let (year, month, day) = (digits(0, 4)?, digits(5, 7)?, digits(8, 10)?);
    let (hour, minute) = (digits(11, 13)?, digits(14, 16)?);
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let month_lengths = [
        31,
        if leap_year { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if year < 1
        || !(1..=12).contains(&month)
        || !(1..=month_lengths[month as usize - 1]).contains(&day)
        || hour > 23
        || minute > 59
    {
        return None;
    }
    let previous = year - 1;
    let days = previous * 365 + previous / 4 - previous / 100
        + previous / 400
        + month_lengths[..month as usize - 1].iter().sum::<i64>()
        + day
        - 1
        - 719_162;
    Some(i128::from(days * 1440 + hour * 60 + minute) * NS_PER_MINUTE)
}

#[cfg(test)]
#[path = "../../tests/unit/core/config/layer_merge_tests.rs"]
mod layer_merge_tests;

#[cfg(test)]
#[path = "../../tests/unit/core/config/filter_runtime_tests.rs"]
mod filter_runtime_tests;

#[cfg(test)]
#[path = "../../tests/unit/core/config/numeric_lexical_tests.rs"]
mod numeric_lexical_tests;
