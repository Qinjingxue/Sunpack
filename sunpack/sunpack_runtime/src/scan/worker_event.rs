//! Binary worker envelopes and typed manifest chunks.
use super::worker_wire::{frame_payload, protocol_error, Decoder};
use crate::io::archive_state::VolumeSelection;
use crate::scan::directory::{ManifestPage, ManifestRow, NativeWorkerManifest};
use serde::de::{self, Deserializer};
use serde::Deserialize;
use std::io;

// Progress, admission and control events are consumed synchronously. Only
// terminal results cross the mailbox, so queued jobs store a pointer to one.
pub(crate) enum WorkerFrame<'a> {
    Event(WorkerEvent<'a>),
    Result(Box<WorkerResult>),
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkerEvent<'a> {
    #[serde(rename = "type")]
    pub kind: &'a str,
    pub event: &'a str,
    pub job_id: &'a str,
    pub message: String,
    pub thread_capacity: usize,
    pub mode: &'a str,
    pub applied: bool,
    pub episode_id: u64,
    pub volume_query_error: u64,
    pub completed_bytes: u64,
    pub total_bytes: u64,
    seq: Option<usize>,
    rows: Option<ManifestPage>,
    #[serde(rename = "verified_manifest", deserialize_with = "unexpected_manifest")]
    _summary: (),
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkerResult {
    pub job_id: String,
    pub status: String,
    pub native_status: String,
    pub retryable: bool,
    pub archive_type: String,
    pub encrypted: Option<bool>,
    pub matched_index: Option<i64>,
    pub password_verified: bool,
    pub password_crc_proven_items: u64,
    pub password_candidates_all_rejected: bool,
    pub password_rejected: bool,
    pub wrong_password: bool,
    pub unsupported_method: bool,
    pub checksum_error: bool,
    pub damaged: bool,
    pub message: String,
    pub failure_kind: String,
    pub failure_stage: String,
    pub operation_result_name: String,
    pub hresult: Option<i64>,
    pub input_trace: Option<Box<WorkerInputTrace>>,
    pub recovered_complete_files: u64,
    pub missing_volume: bool,
    pub missing_volume_suspected: bool,
    pub missing_volume_name: String,
    pub missing_volume_evidence: String,
    pub volume_candidates_exhausted: bool,
    pub volume_selection: Option<VolumeSelection>,
    pub first_remaining_volume: Option<VolumeSelection>,
    pub discarded_volume_paths: Vec<VolumeSelection>,
    pub discarded_volume_prefixes: Vec<VolumeSelection>,
    pub discarded_volume_layouts: Vec<usize>,
    #[serde(rename = "verified_manifest")]
    manifest: Option<ManifestPayload>,
    #[serde(rename = "rows", deserialize_with = "unexpected_manifest")]
    _rows: (),
    #[cfg(debug_assertions)]
    pub resolution_scan_qpc: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_probe_qpc: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_member_qpc: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_decode_qpc: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_extract_calls: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_volume_compositions: Option<u64>,
    #[cfg(debug_assertions)]
    pub resolution_volume_probes: Option<u64>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkerInputTrace {
    pub read_error: bool,
    pub last_win32_error: i64,
    pub last_read: WorkerRead,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(crate) struct WorkerRead {
    pub source_path: String,
    pub source_offset: u64,
    pub virtual_offset: u64,
    pub requested: u64,
}

fn unexpected_manifest<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(de::Error::custom("unexpected manifest payload in worker event"))
}

#[derive(Deserialize)]
#[serde(from = "ManifestSummary")]
enum ManifestPayload {
    Summary(ManifestSummary),
    Verified(NativeWorkerManifest),
}

impl From<ManifestSummary> for ManifestPayload {
    fn from(summary: ManifestSummary) -> Self { Self::Summary(summary) }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestSummary {
    complete: bool,
    file_count: usize,
    total_size: u64,
    chunk_count: Option<usize>,
}

impl WorkerResult {
    pub(crate) fn take_manifest(&mut self) -> Option<NativeWorkerManifest> {
        match self.manifest.take()? {
            ManifestPayload::Verified(manifest) => Some(manifest),
            _ => None,
        }
    }
}

/// A valid frame boundary lets a bad job body fail only the affected job.
pub(crate) fn parse_worker_transport_event(frame: &[u8]) -> io::Result<WorkerFrame<'_>> {
    let data = frame_payload(frame)?;
    let mut decoder = Decoder::new(data);
    // The worker writes the routing tag first. Avoid a tagged-enum decoder
    // buffering the entire manifest or volume arrays before choosing a variant.
    let event = Decoder::new(data).routing_text("type").and_then(|kind| match kind {
        "result" => Box::<WorkerResult>::deserialize(&mut decoder).map(WorkerFrame::Result),
        _ => WorkerEvent::deserialize(&mut decoder).map(WorkerFrame::Event),
    }).map_err(io::Error::from).and_then(|event| {
        if !decoder.data.is_empty() { return Err(protocol_error("trailing worker value")); }
        Ok(event)
    });
    event.or_else(|error| {
        let job_id = Decoder::new(data).routing_text("job_id").ok()
            .filter(|id| !id.is_empty())
            .ok_or_else(|| protocol_error(format!("unattributable worker protocol error: {error}")))?;
        Ok(WorkerFrame::Event(WorkerEvent {
            kind: "protocol_error", job_id,
            message: format!("malformed worker event: {error}"),
            ..Default::default()
        }))
    })
}

#[derive(Default)]
pub(crate) struct NativeWorkerManifestChunks {
    files: Vec<ManifestPage>,
}

impl NativeWorkerManifestChunks {
    pub(crate) fn append(&mut self, frame: WorkerEvent<'_>) -> io::Result<()> {
        let seq = frame.seq.ok_or_else(|| protocol_error("missing worker field seq"))?;
        if seq != self.files.len() {
            return Err(protocol_error(format!(
                "manifest chunk sequence {seq}, expected {}", self.files.len()
            )));
        }
        self.files.push(frame.rows.ok_or_else(|| protocol_error("worker manifest rows missing"))?);
        Ok(())
    }

    pub(crate) fn finish(self, mut frame: Box<WorkerResult>) -> io::Result<Box<WorkerResult>> {
        let manifest = match frame.manifest.take() {
            Some(ManifestPayload::Summary(summary)) if summary.chunk_count == Some(self.files.len())
                && summary.file_count == self.files.iter().map(ManifestPage::len).sum::<usize>() => {
                NativeWorkerManifest::from_parts(
                    self.files, summary.complete, summary.total_size,
                )
            }
            Some(ManifestPayload::Summary(summary)) if summary.chunk_count.is_none() && self.files.is_empty() => {
                NativeWorkerManifest::summary(
                    summary.file_count, summary.complete, summary.total_size,
                )
            }
            None if self.files.is_empty() => return Ok(frame),
            _ => return Err(protocol_error("worker manifest chunk summary count mismatch")),
        };
        frame.manifest = Some(ManifestPayload::Verified(manifest));
        Ok(frame)
    }
}

impl<'de> Deserialize<'de> for ManifestPage {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let rows = Vec::<ManifestRow<'de>>::deserialize(deserializer)?;
        Ok(Self::new(&rows))
    }
}

#[cfg(test)]
#[path = "../../tests/unit/scan/worker_event/tests.rs"]
mod tests;
