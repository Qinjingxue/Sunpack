use super::*;
use crate::scan::worker_wire::encode_worker_frame;
use serde_json::json;

fn manifest_frame(job: &str) -> Vec<u8> {
    let sentinel = "__binary_magic__";
    let mut bytes = encode_worker_frame(&json!({
        "type": "manifest_chunk", "job_id": job, "seq": 0,
        "rows": [[format!("{job}-renamed.txt"), 3, 1, 123, sentinel]],
    }))
    .unwrap();
    let body = bytes
        .windows(sentinel.len())
        .position(|part| part == sentinel.as_bytes())
        .unwrap();
    bytes.splice(
        body - 5..body + sentinel.len(),
        [8, 3, 0, 0, 0, b'a', b'b', b'c'],
    );
    let size = (bytes.len() - 8) as u32;
    bytes[4..8].copy_from_slice(&size.to_le_bytes());
    bytes
}

fn result_frame(job: &str, files: u64) -> Box<WorkerResult> {
    let bytes = encode_worker_frame(&json!({
        "type": "result", "job_id": job,
        "verified_manifest": {
            "file_count": files, "complete": true, "total_size": 3,
            "chunk_count": 1,
        },
    })).unwrap();
    let WorkerFrame::Result(result) = parse_worker_transport_event(&bytes).unwrap() else { panic!("expected result"); };
    result
}

#[test]
fn worker_manifest_preserves_binary_rows_and_validates_counts() {
    let bytes = manifest_frame("job");
    let chunk = || {
        let WorkerFrame::Event(event) = parse_worker_transport_event(&bytes).unwrap() else { panic!("expected chunk"); };
        event
    };
    let mut chunks = NativeWorkerManifestChunks::default();
    chunks.append(chunk()).unwrap();
    let manifest = chunks.finish(result_frame("job", 1)).unwrap().take_manifest().unwrap();
    assert!(manifest.complete());
    let (path, size, status, mtime, head) = manifest.records().unwrap()[0];
    assert_eq!(path, "job-renamed.txt");
    assert_eq!(head, b"abc");
    assert_eq!((size, status, mtime), (3, 1, Some(123)));

    let mut incomplete = NativeWorkerManifestChunks::default();
    incomplete.append(chunk()).unwrap();
    let Err(mismatch) = incomplete.finish(result_frame("job", 2)) else {
        panic!("bad count")
    };
    assert!(mismatch.to_string().contains("count mismatch"));

    let mut text_head = bytes;
    let tag = text_head.windows(8).position(|v| v == b"\x08\x03\0\0\0abc").unwrap();
    text_head[tag] = 7;
    assert!(matches!(parse_worker_transport_event(&text_head).unwrap(),
        WorkerFrame::Event(event) if event.kind == "protocol_error"));
}

#[test]
fn malformed_job_body_does_not_break_frame_routing() {
    let malformed = encode_worker_frame(&json!({
        "type": "result", "job_id": "malformed",
        "verified_manifest": {"file_count": 0},
    }))
    .unwrap();
    let WorkerFrame::Event(event) = parse_worker_transport_event(&malformed).unwrap() else { panic!("malformed result"); };
    assert_eq!(event.kind, "protocol_error");
    assert_eq!(event.job_id, "malformed");
    assert!(parse_worker_transport_event(b"broken stream").is_err());
}
