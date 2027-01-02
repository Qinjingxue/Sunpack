//! One public envelope. Borrow the native receipts only while the session is writing.
use super::{ArchiveResult, ArchiveSummary, CommandResult, InputError, Language, PasswordSources, failure_message, password_failure, watch};
use serde::{Serialize, Serializer};
use serde::ser::{SerializeMap, SerializeSeq, SerializeStruct};
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Inputs {
    Empty {},
    Paths { paths: Arc<[PathBuf]> },
    Scan { paths: Arc<[PathBuf]>, deep_detect: bool },
    Extract(Box<ExtractInputs>),
    Action { action: &'static str },
    Startup { action: &'static str, startup_action: String },
    Add {
        action: &'static str, paths: Arc<[PathBuf]>, output_dir: Option<String>,
        deep_detect: bool, recursive: bool,
    },
    Remove { action: &'static str, paths: Arc<[PathBuf]> },
}

#[derive(Serialize)]
pub(super) struct ExtractInputs {
    pub paths: Arc<[PathBuf]>,
    pub common_root: Option<PathBuf>,
    pub verbose: bool,
    pub deep_detect: bool,
    pub config_overrides: Overrides,
}

impl Serialize for super::Recursion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Infinite => serializer.serialize_str("*"),
            Self::Prompt => serializer.serialize_str("?"),
            Self::Fixed(rounds) => serializer.collect_str(rounds),
        }
    }
}

#[derive(Serialize)]
pub(super) struct Overrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recursive_extract: Option<super::Recursion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_cleanup_mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub flatten_single_directory: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<PathBuf>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub(super) enum Summary {
    Empty {},
    Interrupted { interrupted: bool, cleanup_complete: bool },
    Busy { status: &'static str, conflicts: Vec<PathBuf> },
    Scan { archive_count: usize, failed_count: usize, scan_error_count: usize, input_error_count: usize },
    Edit { path: PathBuf, opened: bool },
    Saved { added: bool },
    Passwords {
        user_password_count: usize, recent_password_count: usize, clipboard_password_count: usize,
        builtin_password_count: usize, combined_password_count: usize,
    },
    Rule { valid: bool },
    Config { config_path: PathBuf },
    Doctor { checks: usize, ok: usize, warnings: usize, skipped: usize, failed: usize },
    Started { running: bool, started: bool, generation: u64 },
    Startup { enabled: bool, command: String },
    Disabled { enabled: bool, changed: bool },
    Status {
        #[serde(flatten)]
        status: Box<watch::Status>,
        #[serde(skip_serializing_if = "Option::is_none")]
        count: Option<usize>,
    },
    Reload(watch::Reload),
    Added(Box<watch::RootChange<watch::Added>>),
    Removed(Box<watch::RootChange<watch::Removed>>),
    Roots { roots_path: PathBuf, count: usize },
    Rebuild { rebuilt: bool },
}

pub(super) enum Items {
    Empty,
    Passwords(Box<PasswordSources>),
    Scan(Box<ScanReport>),
    Extract(Box<Extract>),
    Config(serde_json::Value),
    Validation(Vec<String>),
    Checks(Vec<super::super::doctor::Check>),
    Roots(Vec<PathBuf>),
}

pub(super) struct Extract {
    pub archives: Vec<ArchiveResult>,
    pub errors: Vec<InputError>,
    pub language: Language,
    pub cleanup_results: Vec<crate::pipeline::CleanupResult>,
    pub passwords: PasswordSources,
}

impl Serialize for CommandResult {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut result = serializer.serialize_struct("CliCommandResult", 7)?;
        result.serialize_field("command", &self.command)?;
        result.serialize_field("inputs", &self.inputs)?;
        if let Items::Extract(output) = &self.items {
            let mut counts = ArchiveSummary::collect(&output.archives, &output.errors, output.language, true);
            counts.totals.cleanup_results = &output.cleanup_results;
            result.serialize_field("summary", &counts.totals)?;
            result.serialize_field("errors", &counts.errors)?;
            result.serialize_field("items", &[output.passwords.item()])?;
            result.serialize_field("tasks", &[counts.task])?;
        } else {
            result.serialize_field("summary", &self.summary)?;
            result.serialize_field("errors", &self.errors)?;
            match &self.items {
                Items::Passwords(sources) => result.serialize_field("items", &[sources.item()])?,
                Items::Scan(report) => result.serialize_field("items", report)?,
                Items::Config(document) => result.serialize_field("items", std::slice::from_ref(document))?,
                Items::Validation(errors) => {
                    #[derive(Serialize)]
                    struct Validation<'a> { ok: bool, errors: &'a [String] }
                    result.serialize_field("items", &[Validation { ok: errors.is_empty(), errors }])?;
                }
                Items::Checks(checks) => result.serialize_field("items", checks)?,
                Items::Roots(roots) => result.serialize_field("items", roots)?,
                Items::Empty => result.serialize_field("items", &[(); 0])?,
                Items::Extract(_) => unreachable!(),
            }
            result.serialize_field("tasks", &[(); 0])?;
        }
        result.serialize_field("logs", &self.logs)?;
        result.end()
    }
}

pub(super) struct ScanReport {
    pub(super) archives: Vec<ArchiveResult>,
    pub(super) rows: Vec<(String, usize)>,
    pub(super) language: Language,
    pub(super) verbose: bool,
}

impl Serialize for ScanReport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut sequence = serializer.serialize_seq(Some(self.rows.len()))?;
        for (key, index) in &self.rows {
            sequence.serialize_element(&ScanItem {
                entry: &self.archives[*index], key, language: self.language, verbose: self.verbose,
            })?;
        }
        sequence.end()
    }
}

struct ScanItem<'a> {
    entry: &'a ArchiveResult,
    key: &'a str,
    language: Language,
    verbose: bool,
}

impl Serialize for ScanItem<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let entry = self.entry;
        let plain = crate::pipeline::ScanLayout::default();
        let layout = entry.scan_layout.as_deref().unwrap_or(&plain);
        let (show_parts, completeness) = layout.volumes(entry);
        let mut item = serializer.serialize_map(None)?;
        if !layout.views.is_empty() { item.serialize_entry("views", &layout.views)?; }
        if show_parts {
            item.serialize_entry("all_parts", &entry.source_paths)?;
        }
        if self.verbose {
            item.serialize_entry("discovery_source", &entry.discovery_source)?;
        }
        if layout.range {
            item.serialize_entry("end_offset", &entry.end_offset)?;
        }
        if let Some(failure) = &entry.failure {
            item.serialize_entry("error", &failure_message(failure, self.language))?;
            item.serialize_entry("error_kind", &failure.kind)?;
        }
        if !entry.format.is_empty() {
            item.serialize_entry("format", &entry.format)?;
        }
        item.serialize_entry("input_id", &crate::io::archive_state::logical_input_id(
            self.key, &entry.format, entry.offset, layout.head_view.as_ref(),
            layout.zip_directory_id.as_deref(),
            entry.end_offset.filter(|_| layout.distinguish_end),
        ))?;
        item.serialize_entry("main_path", &entry.path)?;
        if layout.range {
            item.serialize_entry("offset", &entry.offset)?;
        }
        if entry.encrypted == Some(true) || entry.password.is_some() || password_failure(entry) {
            item.serialize_entry("password_used", &entry.password)?;
        }
        if let Some(plan) = entry.volume_attempts.as_deref() {
            if layout.views.is_empty() {
                item.serialize_entry("volume_attempts", plan)?;
            } else {
                item.serialize_entry("volume_attempts", &crate::io::archive_state::AttemptReport(plan))?;
            }
        }
        if let Some(value) = completeness {
            item.serialize_entry("volume_completeness", value)?;
        }
        item.end()
    }
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/cli/json/tests.rs"]
mod tests;
