//! Public failure reports for CLI and Watch. Execution keeps native evidence; this projection
//! uses the recorded creation boundary, never a guessed native worker phase.
use crate::core::i18n::Language;
use crate::pipeline::{ArchiveResult, DiscoverySource, Failure, FailureContext, FailureKind, InputError};
use super::MessageParams;
use serde::Serialize;
use std::borrow::Cow;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
pub(crate) struct Report<'a> {
    kind: &'static str,
    stage: &'static str,
    message: Cow<'a, str>,
    message_key: Cow<'static, str>,
    message_params: MessageParams<'a>,
    user_action: &'static str,
    causes: Vec<Report<'a>>,
    details: Details<'a>,
}

#[derive(Serialize)]
struct Details<'a> {
    #[serde(flatten)]
    facts: Facts<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a Path>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    nested_input: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    discovery_scope: Option<&'a crate::scan::scope::ScopeRecord>,
    #[serde(flatten)]
    recovery: Option<Recovery<'a>>,
}

impl<'a> Details<'a> {
    fn new(facts: Facts<'a>, path: Option<&'a Path>) -> Self {
        Self { facts, path, nested_input: false, discovery_scope: None, recovery: None }
    }
}

#[derive(Clone, Copy)]
struct Recovery<'a>(&'a crate::pipeline::InputRecovery, Language);

impl Serialize for Recovery<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let output = self.0.retry_output();
        let mut map = serializer.serialize_map(Some(1 + usize::from(output.is_some())))?;
        map.serialize_entry("input_recovery", &self.0.report_view(|failure| Report::from_failure(failure, self.1)))?;
        if let Some(output) = output { map.serialize_entry("retry_output_dir", output)?; }
        map.end()
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Facts<'a> {
    Empty {},
    Discovery { reason: &'a str },
    Admission { missing_volume_confirmed: bool, missing_paths: &'a [PathBuf] },
    Password { diagnostic: &'a str, read_error: Option<ReadError<'a>> },
    Resource { failure_kind: &'static str, failure_stage: &'a str, hresult: Option<i64>, message: &'a str },
    Process { failure_kind: &'a str, failure_stage: &'a str, message: &'a str },
    Volume {
        missing_volume_confirmed: bool,
        evidence: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        missing_volume_name: Option<&'a str>,
    },
    Classification {
        #[serde(skip_serializing_if = "Option::is_none")]
        evidence: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        password_crc_proven_items: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        backend_operation_result: Option<&'a str>,
    },
    Scan { operation: &'a str, count: usize },
    Segments { segment_count: usize, failed_segment_count: usize },
    Warning { missing_volume_confirmed: bool, evidence: &'static str, partial_recovery: bool, original_failure_kind: &'static str },
}

impl<'a> Facts<'a> {
    fn extraction(failure: &'a Failure) -> Self {
        let evidence = failure.evidence.as_deref();
        let stage = evidence.and_then(|e| e.stage.as_deref());
        match failure.kind {
            FailureKind::ResourceUnavailable => Self::Resource {
                failure_kind: "resource_unavailable", failure_stage: stage.unwrap_or_default(),
                hresult: evidence.and_then(|e| e.hresult), message: &failure.message,
            },
            FailureKind::ProcessError => Self::Process {
                failure_kind: evidence.and_then(|e| e.native_kind.as_deref()).unwrap_or("process_error"),
                failure_stage: stage.unwrap_or("worker_process"), message: super::process_message(failure),
            },
            kind if kind == FailureKind::MissingVolume || evidence.is_some_and(|e| e.missing_volume_suspected) =>
                Self::Volume {
                    missing_volume_confirmed: kind == FailureKind::MissingVolume,
                    evidence: evidence.and_then(|e| e.missing_volume_evidence.as_deref()).unwrap_or("structured_worker_result"),
                    missing_volume_name: evidence.and_then(|e| e.missing_volume_name.as_deref()).filter(|name| !name.is_empty()),
                },
            FailureKind::PasswordInconclusive if failure.password_retry => Self::Classification {
                evidence: Some("password_or_volume_inconclusive"),
                password_crc_proven_items: None, backend_operation_result: None,
            },
            _ => Self::Classification {
                evidence: evidence.and_then(|e| e.classification_evidence.as_deref()),
                password_crc_proven_items: evidence.and_then(|e| e.password_crc_proven_items),
                backend_operation_result: evidence.and_then(|e| e.backend_operation_result.as_deref()),
            },
        }
    }
}

struct ReadError<'a>(&'a crate::pipeline::ArchiveReadFault);
impl Serialize for ReadError<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let fault = self.0;
        let mut row = serializer.serialize_struct("ReadError", 13)?;
        row.serialize_field("code", &fault.code)?;
        row.serialize_field("operation", &fault.operation)?;
        row.serialize_field("field", &fault.field)?;
        row.serialize_field("location", &fault.location)?;
        row.serialize_field("offset", &fault.offset)?;
        row.serialize_field("requested", &fault.requested)?;
        row.serialize_field("actual", &fault.actual)?;
        row.serialize_field("source_len", &fault.source_len)?;
        row.serialize_field("volume_number", &fault.volume_number)?;
        row.serialize_field("io_kind", &fault.io_kind.to_ascii_lowercase())?;
        row.serialize_field("os_error", &fault.os_error)?;
        row.serialize_field("detail", &fault.detail)?;
        row.serialize_field("possible_missing_volume", &fault.possible_missing_volume)?;
        row.end()
    }
}

impl<'a> Report<'a> {
    pub(in crate::runtime) fn partial_warning(&self) -> bool {
        matches!(self.details.facts, Facts::Warning { partial_recovery: true, .. })
    }

    pub(crate) fn from_failure(failure: &'a Failure, language: Language) -> Self {
        let mut user_action = if failure.is_password_retry() { "request_password" } else { "" };
        let mut path = None;
        let (stage, facts, message_language) = match failure.context.as_deref() {
            Some(FailureContext::Discovery { discovery, path: source, reason }) => {
                let stage = match discovery {
                    DiscoverySource::Embedded => "embedded_boundary",
                    DiscoverySource::Relations => "relations",
                    DiscoverySource::Detection => "detection",
                };
                path = Some(source.as_path());
                (stage, Facts::Discovery { reason }, language)
            }
            Some(FailureContext::InputAdmission { missing_paths }) => {
                user_action = "";
                ("input_admission", Facts::Admission { missing_volume_confirmed: true, missing_paths }, Language::En)
            }
            Some(FailureContext::PasswordResolution) => {
                if failure.kind == FailureKind::MissingVolume { user_action = "wait_for_volume"; }
                let evidence = failure.evidence.as_deref().filter(|e| e.stage.as_deref() == Some("password_preflight"));
                ("password_resolution", Facts::Password {
                    diagnostic: if evidence.is_some() { &failure.message } else { "" },
                    read_error: evidence.and_then(|e| e.archive_read_fault.as_deref()).map(ReadError),
                }, language)
            }
            Some(FailureContext::WorkerWarning) => ("extraction", Facts::Empty {}, Language::En),
            Some(FailureContext::Extraction) => ("extraction", Facts::extraction(failure), Language::En),
            Some(FailureContext::OutputCreate { .. }) => ("preflight", Facts::Empty {}, language),
            None => ("", Facts::Empty {}, language),
        };
        let spec = if matches!(failure.context.as_deref(), Some(FailureContext::InputAdmission { .. })) {
            super::Message::key("failure.missing_volume")
        } else {
            super::original_message_spec(failure, language)
        };
        Self {
            kind: failure.kind.as_str(), stage, message: spec.render(message_language),
            message_key: spec.key.into(), message_params: spec.params, user_action,
            causes: Vec::new(), details: Details::new(facts, path),
        }
    }

    pub(in crate::runtime) fn input_error(error: &'a InputError, language: Language) -> Self {
        if let Some(failure) = error.failure.as_deref() {
            return Self::from_failure(failure, language);
        }
        Self {
            kind: "invalid_input", stage: "input", message: invalid_input_message(error, language).into(),
            message_key: "failure.direct_file_required".into(),
            message_params: MessageParams::Input { path: &error.path, error: None },
            user_action: "", causes: vec![], details: Details::new(Facts::Empty {}, Some(&error.path)),
        }
    }

    pub(in crate::runtime) fn filesystem_scan(error: &'a InputError, language: Language) -> Self {
        let operation = error.scan_operation.as_deref().unwrap_or("");
        let key = format!("filesystem_scan.{operation}");
        let params = MessageParams::Input { path: &error.path, error: Some(&error.message) };
        Self {
            kind: "filesystem_error", stage: "filesystem_scan", message: params.render(&key, language),
            message_key: key.into(), message_params: params, user_action: "", causes: vec![],
            details: Details::new(Facts::Scan { operation, count: 1 }, Some(&error.path)),
        }
    }
}

pub(in crate::runtime) fn invalid_input_message(error: &InputError, language: Language) -> String {
    language.translate("failure.direct_file_required", &[("path", &error.path.to_string_lossy())])
}

fn aggregate_key(all_password: bool) -> &'static str {
    if all_password { "failure.password_not_in_list" } else { "failure.embedded_extract_failed" }
}

/// Summary text uses the same carrier decision without allocating JSON reports.
pub(in crate::runtime) fn carrier_message<'a>(entries: &[&'a ArchiveResult], language: Language) -> std::borrow::Cow<'a, str> {
    let failures = || entries.iter().filter_map(|entry| entry.failure.as_ref());
    if failures().any(|failure| failure.evidence.as_deref().is_some_and(|e| e.possible_missing_volume)) {
        return language.text("failure.possible_missing_volume").into();
    }
    scan_message(entries.iter().copied(), language)
}

pub(in crate::runtime) fn scan_message<'a>(entries: impl Iterator<Item = &'a ArchiveResult> + ExactSizeIterator, language: Language) -> std::borrow::Cow<'a, str> {
    let count = entries.len();
    let mut failures = entries.filter_map(|entry| entry.failure.as_ref());
    if count > 1 {
        let key = aggregate_key(failures.all(|failure| failure.kind == FailureKind::WrongPassword));
        return language.text(key).into();
    }
    failures.next().map_or_else(|| "".into(), |failure| super::original_message_spec(failure, language).render(language))
}

fn aggregate<'a>(causes: Vec<Report<'a>>, count: usize, language: Language) -> Report<'a> {
    let (key, params, message, action) = if count == 1 && causes.len() == 1 {
        let child = &causes[0];
        let rendered = if child.message_key.is_empty() { child.message.clone() } else {
            child.message_params.render(&child.message_key, language)
        };
        (child.message_key.clone(), child.message_params.clone(), rendered, child.user_action)
    } else {
        let key = aggregate_key(causes.iter().all(|cause| cause.kind == "wrong_password"));
        let action = if causes.iter().any(|cause| cause.user_action == "request_password") { "request_password" } else { "" };
        (key.into(), MessageParams::None {}, language.text(key).into(), action)
    };
    Report { kind: "inputs_failed", stage: "inputs", message, message_key: key,
        message_params: params, user_action: action,
        details: Details::new(Facts::Segments { segment_count: count, failed_segment_count: causes.len() }, None), causes }
}

pub(in crate::runtime) fn has_recovery_warning(entries: &[&ArchiveResult]) -> bool {
    let mut possible = false;
    for failure in entries.iter().filter_map(|entry| entry.failure.as_ref()) {
        if failure.kind == FailureKind::MissingVolume { return false; }
        possible |= failure.evidence.as_deref().is_some_and(|e| e.possible_missing_volume);
    }
    possible
}

pub(in crate::runtime) fn archive_report<'a>(entries: &[&'a ArchiveResult], language: Language) -> Option<Report<'a>> {
    let mut failures = entries.iter().filter_map(|entry| entry.failure.as_ref());
    let first = failures.next()?;
    let recovery = first.recovery.as_deref().or_else(|| failures.clone().find_map(|f| f.recovery.as_deref()));
    let report_count = recovery.map_or(entries.len(), |recovery| recovery.input_count());
    let aggregated = entries.len() > 1 || recovery.is_some_and(|recovery| recovery.aggregated());
    // Admission inspects the physical task before per-input execution.
    // Its repeated receipts are one task failure, not failed segments.
    let admission = entries.iter().all(|entry| entry.failure.as_ref().is_some_and(|failure|
        matches!(failure.context.as_deref(), Some(FailureContext::InputAdmission { .. }))));
    let mut report = if aggregated && !admission {
        let causes = std::iter::once(first).chain(failures)
            .map(|failure| Report::from_failure(failure, language)).collect();
        aggregate(causes, report_count, language)
    } else {
        Report::from_failure(first, language)
    };
    if let Some(recovery) = recovery { report.details.recovery = Some(Recovery(recovery, language)); }
    if has_recovery_warning(entries) {
        let partial = entries.iter().any(|entry| entry.partial)
            && entries.iter().all(|entry| entry.failure.is_none() || entry.partial);
        let key = "failure.possible_missing_volume";
        let mut details = Details::new(Facts::Warning {
            missing_volume_confirmed: false,
            evidence: if partial { "partial_recovery_on_split_input" } else { "backend_possible_missing_volume" },
            partial_recovery: partial, original_failure_kind: report.kind,
        }, None);
        details.recovery = report.details.recovery;
        report = Report { kind: "damaged", stage: "extraction_report",
            message: language.text(key).into(), message_key: key.into(),
            message_params: MessageParams::None {}, user_action: "", causes: vec![report], details };
    }
    if let Some(scope) = entries.iter().filter_map(|entry| entry.failure.as_ref())
        .find_map(|failure| failure.discovery_scope.as_deref())
    {
        report.details.discovery_scope = Some(scope);
    }
    if entries.iter().any(|entry| entry.depth > 1) {
        report.details.path = Some(&entries[0].path);
        report.details.nested_input = true;
    }
    Some(report)
}

#[cfg(test)]
#[path = "../../../tests/unit/runtime/failure/report/tests.rs"]
mod tests;
