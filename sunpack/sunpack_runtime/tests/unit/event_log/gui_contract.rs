//! Actual Rust writer -> shipped C++ query boundary; no fixture decoder.
use super::*;
use serde_json::{json, Value};
use crate::test_support::Directory;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

fn query_output(binary: &Path, path: &Path, filters: [&str; 4]) -> Output {
    Command::new(binary).arg("--project").arg(path).args(filters).output().unwrap()
}
pub(crate) fn project(binary: &Path, path: &Path, query: &str, cursor: &str, root: &str, status: &str) -> Value {
    let output = query_output(binary, path, [query, cursor, root, status]);
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    serde_json::from_slice::<Value>(&output.stdout).unwrap()["tasks"].take()
}
fn rows(binary: &Path, path: &Path, query: &str, root: &str, status: &str) -> BTreeMap<String, Value> {
    let mut cursor = String::new();
    let mut result = BTreeMap::new();
    loop {
        let page = project(binary, path, query, &cursor, root, status);
        let values = page["rows"].as_array().unwrap();
        assert!(values.len() <= 100);
        for row in values {
            assert!(result.insert(row["id"].as_str().unwrap().to_owned(), row.clone()).is_none(),
                "duplicate task across GUI pages");
        }
        if page["hasMore"] == false { break; }
        assert!(!values.is_empty());
        let next = page["next"].as_str().unwrap();
        assert_ne!(next, cursor);
        cursor = next.to_owned();
    }
    result
}
fn manifest(path: &Path) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

pub(crate) fn gui_binary() -> PathBuf {
    let binary = PathBuf::from(std::env::var_os("SUNPACK_GUI_TEST_BINARY")
        .expect("set SUNPACK_GUI_TEST_BINARY to the real C++ GUI test executable"));
    assert!(binary.is_file());
    binary
}

#[test]
#[ignore = "requires the real sunpack_gui_tests.exe; run by GUI/runtime CI"]
fn rust_writer_cpp_query_preserves_oversized_diagnostics() {
    let binary = gui_binary();
    let root = Directory::new("gui_large_error");
    let path = root.0.join("events.json");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    let message = "读".repeat(crate::io::scratch::MEMORY_BYTES / 3 + 1) + " last error";
    let ts = utc_us() as f64 / 1_000_000.0;
    log.shared().submit(TaskEvent {
        ts, error_kind: Some(crate::pipeline::FailureKind::Damaged), error: Some(message.clone()),
        ..TaskEvent::fixture(TaskKind::FailedTerminal, "", root.0.join("large.zip"))
    }).unwrap();
    log.shared().submit(TaskEvent { ts, ..TaskEvent::fixture(TaskKind::Done, "", root.0.join("after.zip")) }).unwrap();
    log.flush().unwrap();
    let failed = project(&binary, &path, "large.zip", "", "", "");
    assert_eq!(failed["rows"][0]["error"].as_str(), Some(message.as_str()));
    assert_eq!(rows(&binary, &path, "after.zip", "", "").len(), 1);
}

#[test]
#[ignore = "requires the real sunpack_gui_tests.exe; run by GUI/runtime CI"]
fn rust_writer_cpp_query_publication_conflict() {
    let binary = gui_binary();
    let root = Directory::new("gui_publication");
    let path = root.0.join("events.json");
    let source = root.0.join("carrier.001");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    log.shared().submit(TaskEvent::claim("test", &source, &[&source])).unwrap();
    log.flush().unwrap();

    // A live GUI reader shares DELETE. Replacement must let its old handle
    // keep reading the previous manifest while new readers see the new one.
    let before = fs::read(&path).unwrap();
    let mut shared = OpenOptions::new().read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(&path).unwrap();
    log.shared().submit(TaskEvent::fixture(TaskKind::FailedPassword, "", &source)).unwrap();
    log.flush().unwrap();
    let mut old_manifest = Vec::new();
    shared.read_to_end(&mut old_manifest).unwrap();
    assert_eq!(old_manifest, before);
    drop(shared);
    let waiting = project(&binary, &path, "", "", "", "");
    assert_eq!(waiting["rows"][0]["statusText"], "等待密码");

    let held = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
    let before = fs::read(&path).unwrap();
    log.shared().submit(TaskEvent::fixture(TaskKind::SuspendedMissingVolume, "", &source)).unwrap();
    log.shared().submit(TaskEvent::fixture(TaskKind::Done, "", root.0.join("staged.zip"))).unwrap();
    std::thread::scope(|scope| {
        let (send, receive) = std::sync::mpsc::channel();
        let log = &log;
        scope.spawn(move || { let _ = send.send(log.flush()); });
        let flush = receive.recv_timeout(std::time::Duration::from_secs(10));
        if matches!(&flush, Ok(Err(_))) {
            assert_eq!(fs::read(&path).unwrap(), before);
            let pending = query_output(&binary, &path, [""; 4]);
            assert_eq!(pending.status.code(), Some(ERROR_SHARING_VIOLATION as i32),
                "{}", String::from_utf8_lossy(&pending.stdout));
        }
        drop(held);
        assert!(flush.expect("display flush waited for an external handle").is_err());
    });
    log.flush().unwrap();
    assert!(log.error().is_none());
    assert_eq!(rows(&binary, &path, "staged.zip", "", "").len(), 1);
    let healed = project(&binary, &path, "carrier.001", "", "", "");
    assert_eq!(healed["rows"][0]["statusText"], "等待分卷");
    assert_eq!(healed["rows"][0]["id"], waiting["rows"][0]["id"]);
    log.shared().submit(TaskEvent {
        output: Some("retained-output".into()),
        ..TaskEvent::fixture(TaskKind::Done, "test", &source)
    }).unwrap();
    log.flush().unwrap();
    drop(log);
    let offline = project(&binary, &path, "carrier.001", "", "", "");
    assert_eq!(offline["rows"][0]["statusText"], "成功");
    assert_eq!(offline["rows"][0]["outputs"], json!(["retained-output"]));
    assert!(!root.0.join("events.json.tmp").exists());
}

#[test]
#[ignore = "requires the real sunpack_gui_tests.exe; run by GUI/runtime CI"]
fn rust_writer_cpp_query_lifecycle() {
    let binary = gui_binary();
    let root = Directory::new("gui_writer");
    let path = root.0.join("events.json");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    let base = utc_us() as f64 / 1_000_000.0 - 2.0 * 86400.0;
    for index in 0..250 {
        let source = root.0.join(if index < 100 { "one" } else { "two" })
            .join(format!("载体-{index}.fake"));
        let source = if index == 0 {
            source.to_string_lossy().replace('\\', "/")
        } else {
            source.to_string_lossy().into_owned()
        };
        let suffix = if index == 42 { "-000000-卷卷卷📦" } else { "" };
        let member = root.0.join(format!("密钥_{index}%{suffix}.002"));
        let ts = base + f64::from(index / 100) * 86400.0 + f64::from(index) / 1000.0;
        let owner = index.to_string();
        log.shared().submit(TaskEvent {
            ts, ..TaskEvent::claim(&owner, &source, &[Path::new(&source), &member])
        }).unwrap();
        log.shared().submit(TaskEvent { ts, ..TaskEvent::fixture(TaskKind::Done, &owner, &member) }).unwrap();
    }
    log.flush().unwrap();
    let history = rows(&binary, &path, "", "", "");
    assert_eq!(history.len(), 250);
    for query in ["密", "密钥", "100%", ".FAKE"] {
        let selected = rows(&binary, &path, query, "", "");
        assert_eq!(selected.len(), if query == "100%" { 1 } else { 250 });
    }
    // Start inside a longer run. The index must not depend on the character
    // preceding the query, even inside a secondary volume's name.
    for query in ["00000-卷", "卷卷📦.002"] {
        assert_eq!(rows(&binary, &path, query, "", "").len(), 1);
    }
    assert!(rows(&binary, &path, "密匙", "", "").is_empty());
    assert_eq!(rows(&binary, &path, "/one/载体-0", "", "").len(), 1);
    let stamp = history.values().next().unwrap()["time"].as_str().unwrap();
    for query in [stamp, &stamp[..10], &stamp[11..16]] {
        let expected: BTreeMap<_, _> = history.iter().filter(|(_, row)|
            row["time"].as_str().unwrap().contains(query)).map(|(id, row)| (id.clone(), row.clone())).collect();
        assert_eq!(rows(&binary, &path, query, "", ""), expected);
    }
    assert_eq!(rows(&binary, &path, "", &root.0.join("one").to_string_lossy(), "taskSucceeded").len(), 100);
    assert!(rows(&binary, &path, "", "", "taskFailed").is_empty());

    let a = root.0.join("carrier.001");
    let b = root.0.join("other.bin");
    let c = root.0.join("retired.part");
    let active = TaskEvent::claim("active", &a, &[&a, &b, &c]);
    let mut waiting = TaskEvent::fixture(TaskKind::FailedPassword, "active", &a);
    // Keep one physical ID with three cards across compaction, then shrink
    // it to one. An orphaned secondary row would still be visible to C++.
    waiting.segments = Some([&a, &b, &c].map(|path| TaskSegment {
        group: TaskGroup::from_paths(path, std::slice::from_ref(path), false),
        event: Some(TaskKind::FailedPassword),
        ..Default::default()
    }).into());
    log.shared().submit(active).unwrap();
    log.shared().submit(waiting).unwrap();
    log.flush().unwrap();
    assert_eq!(rows(&binary, &path, "retired.part", "", "taskWaiting").len(), 1);

    // Force the real live-store compaction threshold via retired slots, not
    // by rewriting its manifest or constructing a parallel index implementation.
    for index in 0..260 {
        let source = root.0.join(format!("transient-{index}.zip"));
        log.shared().submit(TaskEvent::claim(&format!("transient-{index}"), &source, &[&source])).unwrap();
    }
    log.flush().unwrap();
    let before = manifest(&path)["live"]["name"].clone();
    assert!(before.is_string());
    for index in 0..260 {
        let path = root.0.join(format!("transient-{index}.zip"));
        log.shared().release(&format!("transient-{index}"), Some(&path.to_string_lossy()));
    }
    log.flush().unwrap();
    assert_ne!(manifest(&path)["live"]["name"], before, "live records were not compacted");
    assert_eq!(rows(&binary, &path, "", "", "taskWaiting").len(), 3);
    log.shared().submit(TaskEvent::fixture(TaskKind::FailedPassword, "active", &a)).unwrap();
    log.shared().departed(&c.to_string_lossy(), false);
    log.flush().unwrap();
    let waiting = rows(&binary, &path, "", "", "taskWaiting");
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting.values().next().unwrap()["parts"], json!(["carrier.001", "other.bin"]));
    assert!(rows(&binary, &path, "retired.part", "", "").is_empty());
    assert_eq!(rows(&binary, &path, "", "", "taskSucceeded"), history);

    log.shared().submit(TaskEvent::claim("active", &a, &[&a,&b])).unwrap();
    log.shared().submit(TaskEvent {
        output: Some("new-output".into()),
        ..TaskEvent::fixture(TaskKind::Done, "active", &b)
    }).unwrap();
    log.flush().unwrap();
    let completed = rows(&binary, &path, "", "", "");
    assert_eq!(completed.len(), 251);
    assert!(completed.values().all(|row| row["statusText"] == "成功"));
    drop(log);
    // Reopen the real producer, then close it before offline C++ reads.
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    log.flush().unwrap();
    drop(log);
    let bytes = std::fs::read(&path).unwrap();
    let folder = path.with_file_name("events.json.store");
    let files: BTreeMap<_, _> = std::fs::read_dir(folder).unwrap().map(|entry| {
        let entry = entry.unwrap();
        (entry.path(), entry.metadata().unwrap().modified().unwrap())
    }).collect();
    assert_eq!(rows(&binary, &path, "", "", ""), completed);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    for (file, modified) in files { assert_eq!(std::fs::metadata(file).unwrap().modified().unwrap(), modified); }
}

#[test]
#[ignore = "requires the real sunpack_gui_tests.exe; run by GUI/runtime CI"]
fn rust_writer_cpp_query_deduplicated_is_green_named_success_without_outputs() {
    let binary = gui_binary();
    let root = Directory::new("gui_deduplicated");
    let path = root.0.join("events.json");
    let log = NativeEventLog::new(path.clone(), 7, true).unwrap();
    let source = root.0.join("copy.zip");
    let member = root.0.join("extra.002");
    let ts = utc_us() as f64 / 1_000_000.0;
    let mut claim = TaskEvent::claim("dedup-run", &source, &[&source,&member]);
    claim.segments = Some([vec![source.clone()], vec![source.clone(), member.clone()]].iter()
        .map(|members| TaskSegment {
            group: TaskGroup::from_paths(&source, members, members.len() > 1),
            ..Default::default()
        }).collect());
    claim.ts = ts;
    log.shared().submit(claim).unwrap();
    log.shared().submit(TaskEvent { ts, ..TaskEvent::fixture(TaskKind::WatchDeduplicated, "dedup-run", &source) }).unwrap();
    log.shared().release("dedup-run", None);
    log.flush().unwrap();
    let result = project(&binary, &path, "copy.zip", "", "", "");
    let cards = result["rows"].as_array().unwrap();
    assert_eq!(cards.len(), 2);
    for row in cards {
        assert_eq!(row["statusText"], "去重跳过");
        assert_eq!(row["statusTone"], "success");
        assert!(row["outputs"].as_array().unwrap().is_empty());
    }
    assert_eq!(rows(&binary, &path, "extra.002", "", "").len(), 1);
    let filtered = project(&binary, &path, "copy.zip", "", "", "taskSucceeded");
    assert_eq!(filtered["rows"], result["rows"]);
}
