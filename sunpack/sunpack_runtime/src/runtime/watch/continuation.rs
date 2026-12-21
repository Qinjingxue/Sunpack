//! Durable completion of a Watch task whose recursive inputs are blocked.
use super::*;
use crate::watch_store::{continuation_output_key, NativeWatchOperations, CONTINUATION_PREFIX};
pub(super) use crate::watch_store::{ContinuationParent as Parent, runtime_records::Continuation};
use crate::watch_store::runtime_records::Directory;

impl Continuation {
    pub(super) fn id(batch: &str, owner: &str) -> String {
        format!("{CONTINUATION_PREFIX}{batch}|{owner}")
    }

    pub(super) fn load(journal: &journal::Journal, id: &str) -> io::Result<Option<Self>> {
        match journal.state().runtime_record(id) {
            Some(RuntimeRecord::Continuation(record)) if record.event.is_some() => Ok(Some(Arc::unwrap_or_clone(record))),
            None => Ok(None),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "missing continuation event")),
        }
    }

    pub(super) fn begin(&mut self, root: &str, event: TaskEvent) {
        self.root = root.to_owned();
        self.event = Some(Arc::new(event));
    }

    pub(super) fn block(&mut self, path: String) {
        self.remaining += 1;
        self.new_blockers.push(path);
    }

    pub(super) fn ready(&self) -> bool {
        self.remaining == 0
    }

    pub(super) fn defer(
        &mut self,
        journal: &journal::Journal,
        id: &str,
        paths: &std::collections::LinkedList<PathBuf>,
        operations: &mut NativeWatchOperations,
    ) {
        let added = std::mem::take(&mut self.new_blockers);
        if paths.is_empty() || added.is_empty() {
            return;
        }
        let blockers: HashSet<_> = added
            .iter()
            .flat_map(|path| crate::path_keys::path_ancestors(path).skip(1))
            .collect();
        for path in paths {
            let normalized = key(path);
            if !blockers.contains(normalized.as_str()) {
                continue;
            }
            let key = continuation_output_key(id, &normalized);
            if journal.state().runtime_record(&key).is_some() {
                continue;
            }
            if let Ok(identity) = output_identity(&path) {
                operations.set_runtime(
                    key,
                    Some(RuntimeRecord::Directory(Arc::new(Directory { path: path.clone(), identity }))),
                );
            }
        }
    }

    pub(super) fn settle(&mut self, event: TaskEvent) {
        self.remaining -= 1;
        let parent = Arc::make_mut(self.event.as_mut().expect("begun continuation"));
        if event.path == parent.path {
            if event.segments.is_some() {
                parent.segments = event.segments;
            }
        } else if event.event == TaskKind::FailedTerminal {
            if let Some(segments) = &mut parent.segments {
                let path = key(&event.path);
                let index = segments.iter().position(|segment| segment.event == Some(TaskKind::Done)
                    && segment.output.as_ref().is_some_and(|output| is_path_under(&path, &key(output))));
                if let Some(index) = index {
                    let segment = &mut Arc::make_mut(segments)[index];
                    segment.event = Some(TaskKind::FailedTerminal);
                    segment.error.clone_from(&event.error);
                    segment.error_kind = event.error_kind;
                }
            }
        }
        if event.event == TaskKind::Done {
            let added = event.counts.unwrap_or_default();
            let totals = parent.counts.get_or_insert_default();
            totals.success_count += added.success_count;
            totals.partial_success_count += added.partial_success_count;
        } else if event.event != TaskKind::WatchDeduplicated && parent.event != TaskKind::FailedTerminal {
            parent.event = TaskKind::FailedTerminal;
            parent.error = event.error;
            parent.error_kind = event.error_kind;
            if event.failure.is_some() { parent.failure = event.failure; }
        }
    }

    pub(super) fn store(self, id: String, operations: &mut NativeWatchOperations) {
        debug_assert!(self.new_blockers.is_empty());
        operations.set_runtime(id, Some(RuntimeRecord::Continuation(Arc::new(self))));
    }

    fn relocate(&mut self, from: &Path, to: Option<&Path>) {
        if to == Some(from) { return; }
        let event = self.event.as_mut().expect("begun continuation");
        let first = event.segments.as_ref()
            .and_then(|rows| rows.iter().position(|row| row.output.as_deref() == Some(from)));
        if first.is_none() && event.output.as_deref() != Some(from) { return; }
        let event = Arc::make_mut(event);
        if event.output.as_deref() == Some(from) {
            event.output = to.map(Path::to_owned);
        }
        if let Some(first) = first {
            for row in &mut Arc::make_mut(event.segments.as_mut().unwrap())[first..] {
                if row.output.as_deref() == Some(from) { row.output = to.map(Path::to_owned); }
            }
        }
    }
}

impl Scheduler {
    pub(super) fn finish_continuation(
        &mut self,
        id: &str,
        mut continuation: Continuation,
    ) -> io::Result<()> {
        debug_assert!(continuation.ready());
        self.journal.wait_before_mutation()?;
        let publish = !continuation.abandoned && self.roots.contains_key(&continuation.root);
        let event = continuation.event.as_ref().expect("begun continuation");
        if publish && event.event == TaskKind::Done
            && event.counts.is_none_or(|counts| counts.partial_success_count == 0)
            && self.settings.post_extract.flatten_single_directory
        {
            let mut directories = self.journal.state().project_runtime(
                &continuation_output_key(id, ""), |_, value| match value {
                    RuntimeRecord::Directory(directory) => Some(Arc::clone(directory)),
                    _ => None,
                });
            directories.sort_unstable_by_key(|directory| {
                std::cmp::Reverse(directory.path.components().count())
            });
            let publication = FlattenPublication {
                journal: &self.journal,
                continuation: id,
            };
            for directory in directories {
                let Directory { path, identity } = directory.as_ref();
                let current = identity_if_present(&path.to_string_lossy())?;
                if current.as_deref() != Some(identity) {
                    continuation.relocate(path, None);
                    continue;
                }
                let event = continuation.event.as_ref().unwrap();
                let source = Path::new(&event.path);
                let (output, cleanup) = self.engine.finalize_directory(
                    &publication,
                    source,
                    path.clone(),
                    self.settings.post_extract.flatten_directory_name,
                )?;
                for failure in cleanup {
                    self.journal.log(history!("pipeline_cleanup_failed", path: failure.path,
                        owner: event.owner, cleanup: failure));
                }
                continuation.relocate(path, output.as_deref());
            }
        }
        if publish {
            let event = Arc::unwrap_or_clone(continuation.event.unwrap());
            self.publish_recovered_outputs(event.output.as_slice(), OutputOrigin::Watch(&continuation.root))?;
            self.journal.task(event);
        }
        self.journal.commit(true, |_| {
            let mut operations = NativeWatchOperations::empty();
            operations.set_runtime(id.to_owned(), None);
            Ok(operations)
        })
    }

    pub(super) fn recover_continuations(
        &mut self,
        roots: Option<&HashSet<String>>,
    ) -> io::Result<()> {
        for id in self.journal.state().runtime_keys(CONTINUATION_PREFIX) {
            if let Some(continuation) = Continuation::load(&self.journal, &id)? {
                if continuation.ready()
                    && roots.is_none_or(|roots| roots.contains(&continuation.root))
                {
                    self.finish_continuation(&id, continuation)?;
                }
            }
        }
        Ok(())
    }
}

struct FlattenPublication<'a> {
    journal: &'a journal::Journal,
    continuation: &'a str,
}

impl Observer for FlattenPublication<'_> {
    fn notify(&self, _: Event) {}

    async fn before_flatten(&self, plan: crate::postprocess::Flatten<'_>, _: Option<CleanupReceipt<'_>>) -> io::Result<()> {
        FlattenPlan::new(plan)?.prepare(self.journal, "", Some(self.continuation), None)
    }

    async fn after_flatten(&self, _: crate::pipeline::TaskId, plan: crate::postprocess::Flatten<'_>) -> io::Result<()> {
        if plan.phase == crate::postprocess::FlattenPhase::Published {
            finish_flatten(self.journal, &plan.root.to_string_lossy())?;
        }
        Ok(())
    }
}

pub(super) fn relocate_output(
    state: &crate::watch_store::NativeWatchState,
    id: &str,
    from: &Path,
    to: &Path,
    operations: &mut NativeWatchOperations,
) -> io::Result<()> {
    if let Some(RuntimeRecord::Continuation(value)) = state.runtime_record(id) {
        let mut continuation = Arc::unwrap_or_clone(value);
        if continuation.event.is_none() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "missing continuation event"));
        }
        operations.set_runtime(continuation_output_key(id, &key(from)), None);
        continuation.relocate(from, Some(to));
        continuation.store(id.to_owned(), operations);
    }
    Ok(())
}
