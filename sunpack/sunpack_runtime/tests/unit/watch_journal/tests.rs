use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_path(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("sunpack_watch_journal_{label}_{nonce}.wal"))
}

fn empty_operations() -> JournalPayload {
    JournalPayload::Task(Arc::new(NativeWatchOperations::empty()))
}

#[test]
fn journal_frontiers_do_not_revive_closed_streams() {
    let segment = Arc::new(JournalSegment { start: 2, path: unique_path("flush_retire") });
    let stream = segment.path.to_string_lossy().into_owned();
    let owner = NativeJournalStream::open(stream.clone(), 1).unwrap();
    let ticket = owner.submit_append(Arc::clone(&segment), 2, empty_operations(), false).unwrap();
    assert!(NativeJournalStream::open(stream.clone(), 3).is_err());
    owner.close().unwrap();

    assert!(!lock_state(&SHARED)
        .streams
        .contains_key(stream.as_str()));
    assert_eq!(ticket.stream.retired.get().unwrap().durable_seq, 2);
    ticket.wait().unwrap();
    fs::remove_file(&segment.path).unwrap();
}

#[test]
fn retired_flush_tickets_keep_the_original_outcome_after_reopen() {
    use std::future::Future;
    use std::task::{Context, Wake};
    struct Notify(mpsc::Sender<()>);
    impl Wake for Notify { fn wake(self: Arc<Self>) { self.0.send(()).unwrap(); } }
    for failed in [false, true] {
        let shared = &*SHARED;
        let key: Arc<str> = unique_path("retired").to_string_lossy().as_ref().into();
        let mut old = StreamState::new(Arc::clone(&key));
        let mut ticket = NativeJournalTicket { stream: Arc::clone(&old.id), seq: 1, goal: TicketGoal::Durable };
        old.frontier = StreamFrontier {
            written_seq: 1,
            written_bytes: 37,
            ..Default::default()
        };
        let mut abandoned = NativeJournalTicket { stream: Arc::clone(&old.id), seq: 2, goal: TicketGoal::Durable };
        let (tx, rx) = mpsc::channel();
        let wake = Waker::from(Arc::new(Notify(tx)));
        let mut cx = Context::from_waker(&wake);
        let mut state = lock_state(shared);
        state.streams.insert(Arc::clone(&key), old);
        drop(state);
        let mut pending = Box::pin(ticket.wait_durable_append());
        assert!(pending.as_mut().poll(&mut cx).is_pending());
        assert!(Box::pin(abandoned.wait_durable_append()).as_mut().poll(&mut cx).is_pending());
        let mut state = lock_state(shared);
        let old = state.streams.get_mut(&key).unwrap();
        assert_eq!(old.durable_waiters.len(), 1);
        old.frontier.durable_seq = u64::from(!failed);
        old.frontier.error = failed.then(|| "old stream failed".into());
        publish_frontier(state, &key);
        rx.try_recv().expect("flush or failure wakes its pending append");
        let mut state = lock_state(shared);
        let mut next = StreamState::new(Arc::clone(&key));
        next.frontier = StreamFrontier {
            written_seq: 1,
            written_bytes: 51,
            durable_seq: 1,
            error: (!failed).then(|| "new stream failed".into()),
            ..Default::default()
        };
        state.streams.insert(Arc::clone(&key), next);
        drop(state);
        assert_eq!(crate::pipeline::block_on(pending).map_err(|e| e.to_string()),
            if failed { Err("old stream failed".into()) } else { Ok(37) });
        lock_state(shared).streams.remove(&key);
        assert_eq!(ticket.wait().map_err(|error| error.to_string()),
            if failed { Err("old stream failed".into()) } else { Ok(37) });
    }
}

#[test]
fn clean_flush_does_not_issue_another_physical_sync() {
    let segment = Arc::new(JournalSegment { start: 1, path: unique_path("clean_flush") });
    let next_segment = Arc::new(JournalSegment { start: 2, path: unique_path("dirty_flush") });
    let stream = segment.path.to_string_lossy().to_string();
    let owner = NativeJournalStream::open(stream.clone(), 0).unwrap();
    let ticket = owner
        .submit_append(Arc::clone(&segment), 1, empty_operations(), false)
        .unwrap();
    ticket.wait().unwrap();
    owner
        .request_flush(1)
        .unwrap()
        .wait()
        .unwrap();
    let first = {
        let state = lock_state(&SHARED);
        state.streams.get(stream.as_str()).unwrap().flush_calls
    };
    owner
        .request_flush(1)
        .unwrap()
        .wait()
        .unwrap();
    let second = {
        let state = lock_state(&SHARED);
        state.streams.get(stream.as_str()).unwrap().flush_calls
    };
    assert_eq!(first, second);
    owner
        .submit_append(
            Arc::clone(&next_segment),
            2,
            empty_operations(),
            true,
        )
        .unwrap()
        .wait()
        .unwrap();
    let third = {
        let state = lock_state(&SHARED);
        state.streams.get(stream.as_str()).unwrap().flush_calls
    };
    assert_eq!(third, second + 1);
    owner.close().unwrap();
    let _ = fs::remove_file(&segment.path);
    let _ = fs::remove_file(&next_segment.path);
}

#[test]
fn seal_waits_for_durable_boundary_and_releases_segment() {
    let segment = Arc::new(JournalSegment { start: 1, path: unique_path("seal") });
    let stream = segment.path.to_string_lossy().to_string();
    let owner = NativeJournalStream::open(stream.clone(), 0).unwrap();
    let append = owner
        .submit_append(Arc::clone(&segment), 1, empty_operations(), false)
        .unwrap();
    append.wait().unwrap();
    let seal = owner.submit_seal(Arc::clone(&segment), 1).unwrap();
    seal.wait().unwrap();
    let state = lock_state(&SHARED);
    let stream_state = state.streams.get(stream.as_str()).unwrap();
    assert!(stream_state.frontier.durable_seq >= 1);
    assert!(stream_state.frontier.sealed_seq >= 1);
    assert!(!stream_state.segments.contains_key(&1));
    drop(state);
    owner.close().unwrap();
    let _ = fs::remove_file(&segment.path);
}

#[test]
fn queued_appends_batch_by_stream_and_share_flush_turns() {
    let shared = Shared::default();
    let (tx, rx) = mpsc::channel();
    let paths = [unique_path("writer_a"), unique_path("writer_b")];
    for path in &paths {
        let segment = Arc::new(JournalSegment { start: 1, path: path.clone() });
        let stream = StreamState::new(path.to_string_lossy().as_ref().into());
        for seq in 1..=32u64 {
            tx.send(WriterCommand::Append(AppendWorkItem {
                stream: stream.id.clone(),
                segment: Arc::clone(&segment),
                seq,
                operations: empty_operations(),
                durable: true,
            })).unwrap();
        }
        lock_state(&shared).streams.insert(stream.id.key.clone(), stream);
    }
    drop(tx);
    writer_loop(&shared, rx);

    let state = lock_state(&shared);
    for stream in state.streams.values() {
        assert_eq!(stream.frontier.written_seq, 32);
        assert_eq!(stream.frontier.written_bytes, fs::metadata(stream.id.key.as_ref()).unwrap().len() - wal::FILE_HEADER_BYTES);
        assert_eq!(stream.write_batches, 1);
        assert!(stream.flush_ready());
    }
    drop(state);
    // Both stay dirty, as when a new append overtakes an in-flight sync.
    let (first, _) = next_flush_work(&shared, &mut Vec::new());
    {
        let mut state = lock_state(&shared);
        let RuntimeState { streams, flush_queue } = &mut *state;
        let stream = streams.get_mut(&first.key).unwrap();
        stream.frontier.written_seq += 1;
        stream.request_flush(flush_queue, &shared, 33);
        stream.request_flush(flush_queue, &shared, 33);
        assert_eq!(flush_queue.len(), 2);
    }
    let (second, _) = next_flush_work(&shared, &mut Vec::new());
    assert!(!Arc::ptr_eq(&first, &second));
    drop(shared);
    for path in paths { fs::remove_file(path).unwrap(); }
}
