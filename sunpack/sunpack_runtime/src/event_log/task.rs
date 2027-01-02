use crate::core::i18n::Language;
use crate::pipeline::{Failure, FailureKind};
use crate::watch_store::EntryStatus;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum TaskKind {
    ProcessingStarted,
    FailedPassword,
    SuspendedMissingVolume,
    Done,
    WatchDeduplicated,
    FailedTerminal,
    Interrupted,
    PipelineRequestInterrupted,
    NoTasksFound,
}

impl From<EntryStatus> for TaskKind {
    fn from(status: EntryStatus) -> Self {
        match status {
            EntryStatus::Done => Self::Done,
            EntryStatus::FailedPassword => Self::FailedPassword,
            EntryStatus::SuspendedMissingVolume => Self::SuspendedMissingVolume,
            EntryStatus::FailedTerminal => Self::FailedTerminal,
            EntryStatus::Interrupted => Self::Interrupted,
        }
    }
}

impl TaskKind {
    pub(crate) fn blocked(self) -> bool {
        matches!(self, Self::FailedPassword | Self::SuspendedMissingVolume)
    }

    pub(crate) fn terminal(self) -> bool {
        matches!(self, Self::Done | Self::WatchDeduplicated | Self::FailedTerminal)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct TaskGroup {
    pub path: String,
    pub members: Vec<String>,
    pub multipart: bool,
}

impl TaskGroup {
    pub(crate) fn retain_members(&mut self, mut present: impl FnMut(&str) -> bool) {
        self.members.retain(|member| present(member));
        crate::collections::trim_vec(&mut self.members);
    }

    pub(crate) fn from_paths(path: &Path, members: &[PathBuf], multipart: bool) -> Self {
        Self {
            path: path.to_string_lossy().into_owned(),
            members: members.iter().map(|path| path.to_string_lossy().into_owned()).collect(),
            multipart,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct TaskSegment {
    pub group: TaskGroup,
    // A segment without its own result inherits the carrier's status.
    pub event: Option<TaskKind>,
    pub output: Option<PathBuf>,
    pub error: Option<String>,
    pub error_kind: Option<FailureKind>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub(crate) struct CompletionSuccessCounts {
    pub success_count: usize,
    pub partial_success_count: usize,
}

// One native record for projection, recursive completion and writer snapshots.
// Only the writer expands a carrier into independently indexed display rows.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct TaskEvent {
    pub event: TaskKind,
    pub path: String,
    pub owner: Option<Arc<str>>,
    pub ts: f64,
    pub group: Option<Arc<TaskGroup>>,
    pub segments: Option<Arc<[TaskSegment]>>,
    pub error: Option<String>,
    pub error_kind: Option<FailureKind>,
    pub counts: Option<CompletionSuccessCounts>,
    pub output: Option<PathBuf>,
    pub failure: Option<Arc<(Failure, Language)>>,
}

impl TaskEvent {
    pub(crate) fn new(event: TaskKind, path: impl Into<String>) -> Self {
        Self {
            event, path: path.into(), owner: None, ts: 0.0, group: None, segments: None,
            error: None, error_kind: None, counts: None, output: None, failure: None,
        }
    }

    pub(crate) fn processing(group: Arc<TaskGroup>) -> Self {
        let mut event = Self::new(TaskKind::ProcessingStarted, &group.path);
        event.group = Some(group);
        event
    }

    pub(crate) fn timestamp(&self) -> i64 {
        (self.ts * 1_000_000.0) as i64
    }

    pub(crate) fn retain_waiting_members(&mut self, mut present: impl FnMut(&str) -> bool) {
        let Some(segments) = &mut self.segments else { return; };
        // A member of the whole group may belong only to a finished segment.
        // Avoid detaching a shared carrier until a waiting row actually changes.
        let Some(first) = segments.iter().position(|row| row.event.is_some_and(TaskKind::blocked)
            && row.group.members.iter().any(|member| !present(member))) else { return; };
        for row in &mut Arc::make_mut(segments)[first..] {
            if row.event.is_some_and(TaskKind::blocked) {
                row.group.retain_members(&mut present);
            }
        }
    }
}
