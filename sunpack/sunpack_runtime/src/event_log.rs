//! Best-effort display history. Business state remains in the existing task store.
use crate::collections::SmallOrderedSet;
use crate::io::display_store::{utc_us, DisplayRecord, Store, DAY_US};
use crate::io::display_wake::Wake;
use crate::path_keys::path_key as key;
use crate::watch_store::NativeWatchState;
mod task;
pub(crate) use task::{CompletionSuccessCounts, TaskEvent, TaskGroup, TaskKind, TaskSegment};
use serde::ser::SerializeMap;
use std::collections::{HashMap, HashSet};

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::thread::JoinHandle;

/// Per-archive evidence never walks the shared carrier recovery receipts.
/// Complete recovery data retains its ordinary serializer for durable state/reports.
pub(crate) struct DiagnosticFailure<'a>(pub &'a crate::pipeline::Failure);
impl serde::Serialize for DiagnosticFailure<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let failure = self.0;
        let count = 2 + usize::from(failure.context.is_some())
            + usize::from(failure.discovery_scope.is_some())
            + usize::from(failure.evidence.is_some())
            + usize::from(failure.password_retry);
        let mut object = serializer.serialize_map(Some(count))?;
        object.serialize_entry("kind", &failure.kind)?;
        object.serialize_entry("message", &failure.message)?;
        if let Some(context) = &failure.context { object.serialize_entry("context", context)?; }
        if let Some(scope) = &failure.discovery_scope { object.serialize_entry("discovery_scope", scope)?; }
        if let Some(evidence) = &failure.evidence { object.serialize_entry("evidence", evidence)?; }
        if failure.password_retry { object.serialize_entry("password_retry", &true)?; }
        object.end()
    }
}
// Borrow fields only when the sink is enabled. The store serializes this
// record straight into the queue, with the timestamp assigned in queue order.
macro_rules! history {
    ($event:expr $(, $field:ident: $value:expr)* $(,)?) => {
        |stamp| $crate::io::display_store::DisplayRecord::diagnostic(
            stamp, $event, <[&str]>::len(&[$(stringify!($field)),*]), |_fields| {
                $(serde::ser::SerializeStruct::serialize_field(_fields, stringify!($field), &$value)?;)*
                Ok(())
            })
    };
}
pub(crate) use history;

const QUEUE_BYTES: usize = 4 * 1024 * 1024;
pub(crate) fn segment_id(id: &Arc<str>, index: usize) -> Arc<str> {
    // Keep the first slot on the physical ID so retention expires the group.
    if index == 0 { Arc::clone(id) } else { format!("{id}|segment:{index}").into() }
}

enum TaskStatus {
    Published(Arc<TaskEvent>),
    // Once expired, only the routing information can be needed by in-flight owners.
    Expired(Option<Arc<TaskGroup>>),
}

struct Task {
    members: HashSet<Arc<str>>,
    status: TaskStatus,
    blocked: bool,
    // The active submitter and the set of outstanding claims differ after a transfer.
    owner: Option<Arc<str>>,
    owners: SmallOrderedSet<Arc<str>>,
}

fn group_members(group: &TaskGroup) -> HashSet<Arc<str>> {
    group.members.iter().filter(|s| !s.is_empty()).map(|s| Arc::from(key(s))).collect()
}

impl Task {
    fn group(&self) -> Option<&Arc<TaskGroup>> {
        match &self.status {
            TaskStatus::Published(event) => event.group.as_ref(),
            TaskStatus::Expired(group) => group.as_ref(),
        }
    }

    fn addresses(&self, path: &str) -> bool {
        self.group().is_none_or(|group| key(&group.path) == path)
    }

    fn owner_name(&self) -> &str {
        self.owner.as_deref().unwrap_or_default()
    }

    fn additional_group_path(&self) -> Option<String> {
        let path = key(&self.group()?.path);
        (!self.members.contains(path.as_str())).then_some(path)
    }
}
struct Retiring {
    members: Box<[Arc<str>]>,
    owners: SmallOrderedSet<Arc<str>>,
}
#[derive(Default)]
struct Alias {
    current: Option<Arc<str>>,
    // A newly claimed group can replace the current alias while an older
    // owner still has a completion in flight for the same physical path.
    retiring: SmallOrderedSet<Arc<str>>,
}
#[derive(Default)]
struct Projection {
    // Routing indexes and the writer share each task ID's allocation.
    // Completion removes the live task; only routing metadata may retire later.
    tasks: HashMap<Arc<str>, Task>,
    retiring: HashMap<Arc<str>, Retiring>,
    owner_tasks: HashMap<Arc<str>, HashSet<Arc<str>>>,
    aliases: HashMap<Arc<str>, Alias>,
    order: u64,
    dirty: HashSet<Arc<str>>,
    dirty_bytes: usize,
    full_dirty: bool,
}
impl Projection {
    fn mark(&mut self, id: &Arc<str>) {
        if self.full_dirty {
            return;
        }
        if self.dirty.insert(Arc::clone(id)) {
            self.dirty_bytes += id.len();
        }
        if self.dirty_bytes > 1024 * 1024 {
            self.mark_all();
        }
    }
    fn mark_all(&mut self) {
        self.dirty = HashSet::new();
        self.dirty_bytes = 0;
        self.full_dirty = true;
    }
    fn changed(&self) -> bool {
        self.full_dirty || !self.dirty.is_empty()
    }
    fn unbind_owner(&mut self, id: &str, owner: &str) {
        if self.retiring.get(id).is_some_and(|task| task.owners.contains(owner)) {
            return;
        }
        if let Some(ids) = self.owner_tasks.get_mut(owner) {
            ids.remove(id);
            if ids.is_empty() {
                self.owner_tasks.remove(owner);
            } else {
                crate::collections::trim_set(ids);
            }
        }
    }
    fn release_owner(&mut self, owner: &str) {
        if let Some(ids) = self.owner_tasks.remove(owner) {
            for id in ids {
                self.release_task_owner(&id, owner, None);
            }
        }
    }
    fn release_task_owner(&mut self, id: &Arc<str>, owner: &str, path: Option<&str>) {
        if let Some(task) = self.tasks.get_mut(id) {
            if path.is_none_or(|path| task.group().is_some_and(|group| key(&group.path) == path))
                && task.owners.remove(owner)
            {
                if matches!(task.status, TaskStatus::Expired(_)) {
                    if task.owners.is_empty() {
                        self.drop_expired(id);
                    }
                } else if !task.blocked && task.owner_name() == owner {
                    self.remove(id);
                }
            }
        }
        if let Some(retiring) = self.retiring.get_mut(id) {
            if path.is_none_or(|path| retiring.members[0].as_ref() == path)
                && retiring.owners.remove(owner) && retiring.owners.is_empty()
            {
                let retiring = self.retiring.remove(id).unwrap();
                for member in retiring.members.iter() {
                    Self::unbind_alias(&mut self.aliases, member, id, true);
                }
            }
        }
        if path.is_some() && !self.tasks.get(id).is_some_and(|task| task.owners.contains(owner)) {
            self.unbind_owner(id, owner);
        }
    }
    fn alias_id(&self, path: &str) -> Option<&Arc<str>> {
        self.aliases.get(path)?.current.as_ref()
    }
    fn unbind_alias(aliases: &mut HashMap<Arc<str>, Alias>, path: &str, id: &Arc<str>, retiring: bool) {
        if let Some(alias) = aliases.get_mut(path) {
            if retiring {
                alias.retiring.remove(id);
            } else if alias.current.as_ref() == Some(id) {
                alias.current = None;
            }
            if alias.current.is_none() && alias.retiring.is_empty() {
                aliases.remove(path);
            }
        }
    }
    fn depart(&mut self, id: Arc<str>, path: &str, recursive: bool) {
        let task = self.tasks.get_mut(&id).unwrap();
        let present = |member: &str| member != path && !(recursive && crate::watch_store::is_path_under(member, path));
        // A different head may now own any surviving alias. Only unlink
        // departing members, keeping the canonical route until the last one.
        let primary = task.group().map(|group| key(&group.path));
        let mut unlink = |member: &str| {
            if primary.as_deref() != Some(member) {
                Self::unbind_alias(&mut self.aliases, member, &id, false);
            }
        };
        if recursive {
            task.members.retain(|member| {
                if present(member) { return true; }
                unlink(member);
                false
            });
        } else if task.members.remove(path) {
            unlink(path);
        } else if !task.members.is_empty() {
            return;
        }
        if task.members.is_empty() {
            self.remove(&id);
            return;
        }
        crate::collections::trim_set(&mut task.members);
        let mut normalized = String::new();
        let mut keep = |member: &str| {
            crate::path_keys::path_key_into(member, &mut normalized);
            present(&normalized)
        };
        let group = match &mut task.status {
            TaskStatus::Published(event) => {
                // Only clone data that an outstanding writer snapshot still owns.
                let event = Arc::make_mut(event);
                event.retain_waiting_members(&mut keep);
                event.group.as_mut()
            }
            TaskStatus::Expired(group) => group.as_mut(),
        };
        if let Some(group) = group {
            Arc::make_mut(group).retain_members(keep);
        }
        self.mark(&id);
    }
    fn drop_expired(&mut self, id: &str) {
        self.remove(id);
        if self.dirty.remove(id) {
            self.dirty_bytes = self.dirty_bytes.saturating_sub(id.len());
        }
    }
    fn expire_live(&mut self, ids: Vec<Arc<str>>, cutoff: i64) {
        for id in ids {
            if let Some(task) = self.tasks.get_mut(id.as_ref()) {
                if matches!(&task.status, TaskStatus::Published(event) if event.timestamp() > cutoff) {
                    continue;
                }
                task.status = TaskStatus::Expired(task.group().cloned());
                if task.owners.is_empty() {
                    self.drop_expired(&id);
                }
            }
        }
        self.trim();
    }
    fn take(&mut self, id: &str) -> Option<(Arc<str>, Task)> {
        let (id, task) = self.tasks.remove_entry(id)?;
        if !matches!(task.status, TaskStatus::Expired(_)) {
            self.mark(&id);
        }
        Some((id, task))
    }

    fn detach(&mut self, id: &Arc<str>, task: &Task) {
        for owner in task.owners.iter() {
            self.unbind_owner(id, owner);
        }
        for member in &task.members {
            Self::unbind_alias(&mut self.aliases, member, id, false);
        }
        if let Some(primary) = task.additional_group_path() {
            Self::unbind_alias(&mut self.aliases, &primary, id, false);
        }
    }

    fn remove(&mut self, id: &str) -> Option<Task> {
        let (id, task) = self.take(id)?;
        self.detach(&id, &task);
        Some(task)
    }
    fn bind_owners(&mut self, id: &Arc<str>, owners: &SmallOrderedSet<Arc<str>>) {
        for owner in owners.iter() {
            self.owner_tasks
                .entry(owner.clone())
                .or_default()
                .insert(id.clone());
        }
    }
    fn insert(&mut self, id: Arc<str>, task: Task) {
        self.mark(&id);
        self.bind_owners(&id, &task.owners);
        for member in &task.members {
            self.aliases.entry(member.clone()).or_default().current = Some(id.clone());
        }
        if let Some(primary) = task.additional_group_path() {
            self.aliases.entry(primary.into()).or_default().current = Some(id.clone());
        }
        self.tasks.insert(id, task);
    }
    fn trim(&mut self) {
        crate::collections::trim_map(&mut self.tasks);
        crate::collections::trim_map(&mut self.aliases);
        crate::collections::trim_map(&mut self.retiring);
        crate::collections::trim_map(&mut self.owner_tasks);
    }
    fn instance_id(&self, owner: &str, physical: &str) -> Arc<str> {
        // Watch supplies a UUID per submission. Ownerless recovery must also
        // avoid IDs already present in history from an earlier writer.
        if owner.is_empty() {
            let epoch = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            format!("@{epoch}:{}|{physical}", self.order).into()
        } else {
            format!("{owner}|{physical}").into()
        }
    }
    fn release(&mut self, owner: &str, path: Option<&str>) {
        let Some(path) = path else {
            self.release_owner(owner);
            return;
        };
        // Sibling roots may still own claims. Release only the canonical route.
        let physical = key(path);
        if let Some(alias) = self.aliases.get(physical.as_str()) {
            let current = alias.current.clone();
            let retired: Vec<_> = alias.retiring.iter()
                .filter(|id| current.as_ref() != Some(*id)).cloned().collect();
            for id in current.into_iter().chain(retired) {
                self.release_task_owner(&id, owner, Some(&physical));
            }
        }
    }

    fn clear_blocker(&mut self, path: &str) {
        let head = key(path);
        if let Some(id) = self.alias_id(&head).cloned() {
            if self.tasks.get(&id).is_some_and(|t| t.blocked && t.addresses(&head)) {
                self.remove(&id);
            }
        }
    }

    fn departed(&mut self, path: &str, recursive: bool) {
        // Source cleanup does not end an in-flight execution.
        let physical = key(path);
        if recursive {
            let affected: Vec<_> = self.tasks.iter()
                .filter(|(_, t)| t.blocked && t.members.iter().any(|m|
                    m.as_ref() == physical || crate::watch_store::is_path_under(m, &physical)))
                .map(|(id, _)| id.clone())
                .collect();
            for id in affected {
                self.depart(id, &physical, true);
            }
        } else if let Some(id) = self.alias_id(&physical).filter(|id| self.tasks.get(*id).is_some_and(|t| t.blocked)) {
            self.depart(id.clone(), &physical, false);
        }
    }

    fn claim(&mut self, event: TaskEvent) {
        let Some(group) = &event.group else { return; };
        let members = group_members(group);
        if group.path.is_empty() || members.is_empty() { return; }
        let owner = event.owner.clone();
        let mut owners = SmallOrderedSet::default();
        let mut previous = None;
        // A shared middle volume does not transfer ownership between two heads.
        for member in &members {
            let Some(id) = self.alias_id(member)
                .filter(|id| self.tasks.get(*id).is_some_and(|task| task.addresses(member)))
                .cloned() else { continue; };
            let task = self.remove(&id).unwrap();
            let candidate = (task.group().is_none(), id);
            for previous_owner in task.owners.iter() { owners.insert(previous_owner.clone()); }
            previous = Some(match previous { Some(old) => std::cmp::min(old, candidate), None => candidate });
        }
        let id = if let Some((_, id)) = previous {
            id
        } else {
            let id = self.instance_id(owner.as_deref().unwrap_or_default(), &key(&group.path));
            // A blocked peer can temporarily own this head as a middle volume.
            // Reclaiming the same ID must also unlink its old, now hidden aliases.
            if let Some(old) = self.remove(&id) { owners = old.owners; }
            id
        };
        if let Some(owner) = &owner { owners.insert(owner.clone()); }
        self.insert(id, Task {
            members, owner, owners, blocked: false, status: TaskStatus::Published(Arc::new(event)),
        });
    }

    fn retire(&mut self, id: &Arc<str>, mut task: Task, path: &str) {
        if task.owners.is_empty() {
            self.detach(id, &task);
            return;
        }
        if let Some(previous) = self.retiring.remove(id) {
            for owner in previous.owners.iter().filter(|owner| !task.owners.contains(*owner)) {
                self.unbind_owner(id, owner);
            }
            for path in previous.members.iter() {
                Self::unbind_alias(&mut self.aliases, path, id, true);
            }
        }
        let primary = key(path);
        let primary = task.members.take(primary.as_str()).unwrap_or_else(|| primary.into());
        // Store the canonical route first for a scoped release.
        let members: Box<[_]> = std::iter::once(primary).chain(task.members).collect();
        // Keep owner bindings and convert live aliases in place. A peer may
        // already have replaced the current route for a shared member.
        for member in members.iter() {
            let alias = self.aliases.entry(member.clone()).or_default();
            if alias.current.as_ref() == Some(id) { alias.current = None; }
            alias.retiring.insert(id.clone());
        }
        self.retiring.insert(id.clone(), Retiring { members, owners: task.owners });
    }

    /// Only terminal events leave the projection for the history queue.
    fn apply(&mut self, mut event: TaskEvent) -> Option<(Arc<str>, TaskEvent)> {
        self.order += 1;
        if event.event == TaskKind::ProcessingStarted {
            self.claim(event);
            return None;
        }
        let owner = event.owner.as_deref().unwrap_or_default();
        let physical = key(&event.path);
        if event.event == TaskKind::NoTasksFound {
            if let Some(id) = self.alias_id(&physical).cloned() {
                if self.tasks.get(&id).is_some_and(|t| !t.blocked && t.addresses(&physical)
                    && (owner.is_empty() || t.owner_name() == owner))
                {
                    self.remove(&id);
                }
            }
            return None;
        }
        let terminal = event.event.terminal();
        if !terminal && !event.event.blocked() {
            return Some((self.instance_id(owner, &physical), event));
        }
        if terminal && self.aliases.get(physical.as_str())
            .is_some_and(|alias| alias.retiring.iter().any(|id| self.retiring[id].owners.contains(owner)))
        {
            // The real owner may finish before a transferred request.
            return None;
        }
        let id = self.alias_id(&physical)
            .filter(|id| self.tasks.get(*id).is_some_and(|task|
                (terminal && event.group.is_none() && !task.blocked) || task.addresses(&physical)))
            .cloned()
            .unwrap_or_else(|| self.instance_id(owner, &physical));
        if let Some(current) = self.tasks.get_mut(&id).filter(|task| {
            !owner.is_empty() && task.owner.as_deref().is_some_and(|active| active != owner)
        }) {
            // Keep the previous owner's committed delivery exactly once, without
            // replacing a newer live claim on the same physical source.
            if event.event != TaskKind::Done || event.counts.is_none_or(|counts| counts.success_count == 0)
                || event.output.is_none() || !current.owners.remove(owner)
            {
                return None;
            }
            self.unbind_owner(&id, owner);
            return Some((format!("{owner}|{physical}|{}", self.order).into(), event));
        }
        if let Some(current) = self.tasks.get_mut(&id) {
            if let Some(group) = current.group() {
                if event.group.is_none() {
                    event.path.clone_from(&group.path);
                    if !terminal || event.segments.is_none() {
                        event.group = Some(Arc::clone(group));
                    }
                }
                // Keep the routes in place unless the group changed or another
                // head took one of its aliases while this claim was active.
                if !terminal && event.group.as_ref() == Some(group)
                    && current.members.iter().all(|member|
                        self.aliases.get(member).and_then(|alias| alias.current.as_ref()) == Some(&id))
                {
                    event.group = Some(Arc::clone(group));
                    if event.owner.is_some() { current.owner = event.owner.clone(); }
                    current.blocked = true;
                    current.status = TaskStatus::Published(Arc::new(event));
                    self.mark(&id);
                    return None;
                }
            }
        }
        if terminal {
            if let Some((_, task)) = self.take(&id) {
                if event.event == TaskKind::WatchDeduplicated {
                    if let TaskStatus::Published(processing) = &task.status {
                        if processing.event == TaskKind::ProcessingStarted && processing.segments.is_some() {
                            event.segments = processing.segments.clone();
                            event.group = None;
                        }
                    }
                }
                self.retire(&id, task, &event.path);
            }
            return Some((id, event));
        }
        let (mut members, owner, owners) = match self.remove(&id) {
            Some(task) => (task.members, task.owner, task.owners),
            None => (HashSet::new(), None, SmallOrderedSet::default()),
        };
        if let Some(group) = &event.group {
            members = group_members(group);
        } else {
            members.insert(physical.into());
        }
        self.insert(id, Task {
            members, owner: event.owner.clone().or(owner), owners, blocked: true,
            status: TaskStatus::Published(Arc::new(event)),
        });
        None
    }

    fn updates(&mut self) -> (Vec<(Arc<str>, Option<Arc<TaskEvent>>)>, bool) {
        let reset = std::mem::take(&mut self.full_dirty);
        self.dirty_bytes = 0;
        let project = |task: &Task| match &task.status {
            TaskStatus::Published(event) => Some(Arc::clone(event)),
            TaskStatus::Expired(_) => None,
        };
        let rows = if reset {
            self.tasks.iter().filter_map(|(id, task)| project(task).map(|row| (id.clone(), Some(row)))).collect()
        } else {
            std::mem::take(&mut self.dirty).into_iter().map(|id| {
                let row = self.tasks.get(&id).and_then(project);
                (id, row)
            }).collect()
        };
        (rows, reset)
    }
}

struct State {
    projection: Projection,
    queue: Vec<DisplayRecord>,
    queue_bytes: usize,
    rebuild: bool,
    revision: u64,
    published: u64,
    stopping: bool,
    working: bool,
    error: Option<String>,
    retention_days: u64,
}
pub(crate) struct Shared {
    state: Mutex<State>,
    wake: Wake,
    drained: Condvar,
    stateful: bool,
}
impl Shared {
    fn schedule(&self, state: &mut State) {
        let idle = !state.working && state.revision == state.published;
        state.revision += 1;
        if idle {
            self.wake.notify();
        }
    }

    fn configure_retention(&self, retention_days: u64) {
        let mut state = self.state.lock().unwrap();
        if state.retention_days != retention_days {
            state.retention_days = retention_days;
            self.schedule(&mut state);
        }
    }

    fn enqueue(&self, history: bool, apply: impl FnOnce(&mut State) -> std::io::Result<()>) -> std::io::Result<()> {
        let mut state = self.state.lock().unwrap();
        // Only rows going to history consume queue capacity. Control changes
        // and coalesced live updates need no writer round trip.
        while history && state.queue_bytes >= QUEUE_BYTES && !state.stopping {
            state = self.drained.wait(state).unwrap();
        }
        if state.stopping {
            return Err(std::io::Error::other("display writer stopped"));
        }
        let result = apply(&mut state);
        // A late completion may have been suppressed by the projection.
        // Do not rewrite the manifest for an empty history queue.
        if !state.queue.is_empty() || state.projection.changed() {
            self.schedule(&mut state);
        }
        result
    }

    fn update(&self, change: impl FnOnce(&mut Projection)) {
        let mut state = self.state.lock().unwrap();
        change(&mut state.projection);
        state.projection.trim();
        if state.projection.changed() {
            self.schedule(&mut state);
        }
    }

    pub(crate) fn release(&self, owner: &str, path: Option<&str>) {
        self.update(|projection| projection.release(owner, path));
    }

    pub(crate) fn departed(&self, path: &str, recursive: bool) {
        self.update(|projection| projection.departed(path, recursive));
    }

    pub(crate) fn clear_blocker(&self, path: &str) {
        self.update(|projection| projection.clear_blocker(path));
    }

    pub(crate) fn submit(&self, mut event: TaskEvent) -> std::io::Result<()> {
        let history = event.event.terminal()
            || matches!(event.event, TaskKind::Interrupted | TaskKind::PipelineRequestInterrupted);
        self.enqueue(history, |state| {
            if event.ts == 0.0 {
                event.ts = utc_us() as f64 / 1_000_000.0;
            }
            let row = state.projection.apply(event);
            state.projection.trim();
            if let Some((id, event)) = row {
                state.push_task(&id, &event)?;
            }
            Ok(())
        })
    }
}

impl State {
    fn push_history(&mut self, row: DisplayRecord) {
        self.queue_bytes += row.memory_bytes();
        self.queue.push(row);
    }

    fn push_task(&mut self, id: &Arc<str>, event: &TaskEvent) -> std::io::Result<()> {
        let summary = DisplayRecord::task(event, id, None)?;
        let Some(segments) = event.segments.as_deref() else {
            self.push_history(summary);
            return Ok(());
        };
        let (previous_len, previous_bytes) = (self.queue.len(), self.queue_bytes);
        self.queue.reserve(segments.len() + 1);
        self.push_history(summary);
        let result = segments.iter().enumerate().try_for_each(|(index, segment)| {
            self.push_history(DisplayRecord::task(event, &segment_id(id, index), Some(segment))?);
            Ok(())
        });
        if result.is_err() {
            self.queue.truncate(previous_len);
            self.queue_bytes = previous_bytes;
        }
        result
    }
}
struct Owner {
    key: String,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}
impl Drop for Owner {
    fn drop(&mut self) {
        {
            let mut state = self.shared.state.lock().unwrap();
            state.stopping = true;
            self.shared.wake.notify();
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let (owners, retired) = owners();
        {
            let mut owners = owners.lock().unwrap();
            owners.remove(&self.key);
            crate::collections::trim_map(&mut owners);
        }
        retired.notify_all();
    }
}
fn owners() -> &'static (Mutex<HashMap<String, Weak<Owner>>>, Condvar) {
    static OWNERS: OnceLock<(Mutex<HashMap<String, Weak<Owner>>>, Condvar)> = OnceLock::new();
    OWNERS.get_or_init(|| (Mutex::new(HashMap::new()), Condvar::new()))
}
fn writer(shared: Arc<Shared>, path: PathBuf) {
    let mut store = None;
    let mut deadline = None;
    loop {
        let now = utc_us();
        let (rows, live, days, revision, rebuild) = {
            let mut state = shared.state.lock().unwrap();
            let due = deadline.is_some_and(|time| time <= now);
            if state.published == state.revision && !due {
                if state.stopping {
                    break;
                }
                drop(state);
                if let Err(error) = shared.wake.wait(deadline) {
                    let mut state = shared.state.lock().unwrap();
                    state.error = Some(error.to_string());
                    // A broken OS wait is terminal; never turn it into polling.
                    state.stopping = true;
                    state.published = state.revision;
                    shared.drained.notify_all();
                    break;
                }
                continue;
            }
            state.working = true;
            let rebuild = std::mem::take(&mut state.rebuild);
            if rebuild && shared.stateful {
                // Recovery initializes the projection from WAL before work
                // starts. Online mutations already update this same projection
                // synchronously, including processing groups and owner routes.
                // Publish it at this queue boundary; never rescan/retry on traffic.
                state.projection.mark_all();
            }
            let live = state.projection.changed().then(|| state.projection.updates());
            if std::mem::take(&mut state.queue_bytes) >= QUEUE_BYTES {
                shared.drained.notify_all();
            }
            (
                std::mem::take(&mut state.queue),
                live,
                state.retention_days,
                state.revision,
                rebuild,
            )
        };
        let retention = i64::try_from(days).unwrap_or(i64::MAX).saturating_mul(DAY_US);
        let cutoff = (days != 0).then(|| now.saturating_sub(retention));
        let result = (|| -> std::io::Result<()> {
            if rebuild {
                store = None; // Release all handles before deleting the log.
                store = Some(Store::rebuild(path.clone())?);
            }
            if store.is_none() {
                store = Some(Store::open(path.clone())?);
            }
            let store = store.as_mut().unwrap();
            for row in rows {
                if cutoff.is_none_or(|ts| row.timestamp() > ts) {
                    store.append(&row)?;
                }
            }
            if let Some((live, reset)) = live {
                store.update_live(live, reset, cutoff)?;
            }
            deadline = match cutoff {
                Some(ts) => store.expire(ts)?.map(|first| first.saturating_add(retention)),
                None => None,
            };
            Ok(())
        })();
        // A failed manifest replacement or obsolete-run cleanup does not
        // invalidate appended rows. Publish them on the next event or flush.
        let records_written = result.is_ok();
        let result = result.and_then(|()| store.as_mut().unwrap().publish());
        let expired = store
            .as_mut()
            .map(|store| std::mem::take(&mut store.expired_live))
            .unwrap_or_default();
        let mut state = shared.state.lock().unwrap();
        if let Some(ts) = cutoff.filter(|_| records_written && !expired.is_empty()) {
            state.projection.expire_live(expired, ts);
        }
        state.working = false;
        state.error = result.err().map(|error| error.to_string());
        if !records_written {
            deadline = None;
            store = None;
            state.rebuild = true;
            // Try recovery once for this operation. A failed rebuild stays
            // pending until the next operation, never an idle retry loop.
            if !rebuild {
                state.revision += 1;
            }
        }
        state.published = revision;
        shared.drained.notify_all();
    }
}

pub(crate) struct NativeEventLog {
    owner: Arc<Owner>,
}
impl NativeEventLog {
    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.owner.shared
    }
    pub(crate) fn new(path: PathBuf, retention_days: u64, stateful: bool) -> std::io::Result<Self> {
        let path = std::path::absolute(path)?;
        let (registry, retired) = owners();
        let mut owners = registry.lock().unwrap();
        let id = key(&path.to_string_lossy());
        while let Some(owner) = owners.get(&id) {
            if let Some(owner) = owner.upgrade() {
                drop(owners);
                owner.shared.configure_retention(retention_days);
                return Ok(Self { owner });
            }
            owners = retired.wait(owners).unwrap();
        }
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                projection: Projection { full_dirty: stateful, ..Projection::default() },
                queue: Vec::new(),
                queue_bytes: 0,
                rebuild: false,
                revision: 1,
                published: 0,
                stopping: false,
                working: false,
                error: None,
                retention_days,
            }),
            wake: Wake::new()?,
            drained: Condvar::new(),
            stateful,
        });
        let worker = Arc::clone(&shared);
        let thread = std::thread::Builder::new()
            .name("sunpack-display".into())
            .spawn(move || writer(worker, path))?;
        let owner = Arc::new(Owner {
            key: id.clone(),
            shared,
            thread: Some(thread),
        });
        owners.insert(id, Arc::downgrade(&owner));
        Ok(Self { owner })
    }
    pub(crate) fn configure_retention(&self, retention_days: u64) {
        self.shared().configure_retention(retention_days);
    }
    pub(crate) fn record(&self, build: impl FnOnce(i64) -> std::io::Result<DisplayRecord>) -> std::io::Result<()> {
        self.shared().enqueue(true, |state| {
            state.push_history(build(utc_us())?);
            Ok(())
        })
    }

    pub(crate) fn recover(&self, watch: &NativeWatchState) {
        watch.with_event_projection(|rows| {
            let shared = self.shared();
            let mut state = shared.state.lock().unwrap();
            state.projection = Projection { full_dirty: true, ..Projection::default() };
            for event in rows {
                state.projection.apply(event);
            }
            shared.schedule(&mut state);
        });
    }
    pub(crate) fn rebuild(&self, watch: Option<&NativeWatchState>) {
        let shared = self.shared();
        let rebuild = |rows: Option<Vec<TaskEvent>>| {
            let mut state = shared.state.lock().unwrap();
            if let Some(rows) = rows {
                // The WAL owns settled blockers. In-flight claims and late
                // completion routes only exist in the live projection.
                let projection = &mut state.projection;
                projection.mark_all();
                let settled: Vec<_> = projection.tasks.iter()
                    .filter(|(_, task)| task.blocked && task.owners.is_empty())
                    .map(|(id, _)| Arc::clone(id)).collect();
                for id in settled { projection.remove(&id); }
                for row in rows {
                    let claimed = |path: &str| !path.is_empty() && projection.alias_id(&key(path))
                        .and_then(|id| projection.tasks.get(id))
                        .is_some_and(|task| !task.blocked || !task.owners.is_empty());
                    if !claimed(&row.path) && !row.group.as_ref().is_some_and(|group| claimed(&group.path)) {
                        projection.apply(row);
                    }
                }
            }
            state.rebuild = true;
            shared.schedule(&mut state);
        };
        match watch {
            Some(watch) => watch.with_event_projection(|rows| rebuild(Some(rows))),
            None => rebuild(None),
        }
    }
    pub(crate) fn flush(&self) -> std::io::Result<()> {
        let shared = self.shared();
        let mut state = shared.state.lock().unwrap();
        if state.error.is_some() && !state.stopping {
            shared.schedule(&mut state);
        }
        while state.working || state.published != state.revision {
            state = shared.drained.wait(state).unwrap();
        }
        match &state.error {
            Some(e) => Err(std::io::Error::other(e.clone())),
            None => Ok(()),
        }
    }
    pub(crate) fn error(&self) -> Option<String> {
        self.shared().state.lock().unwrap().error.clone()
    }
}

#[cfg(test)]
#[path = "../tests/unit/event_log/tests.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/event_log/gui_contract.rs"]
pub(crate) mod gui_contract;
