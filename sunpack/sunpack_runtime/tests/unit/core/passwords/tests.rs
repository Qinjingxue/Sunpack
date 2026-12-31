use super::{atomic_file, fs, io, resources, Document, History, PasswordSnapshot, Write};
use std::{path::Path, sync::Arc};

impl super::BuiltinStore {
    // shared() can resolve to the checkout even when the supplied directory
    // belongs to a test. Keep edits and published snapshots local to the fixture.
    pub(crate) fn fixture(directory: &Path) -> Arc<Self> {
        let store = Self::open(directory.join(super::FILENAME)).unwrap();
        store.reload().unwrap();
        Arc::new(store)
    }
}

#[test]
fn builtin_password_documents_require_objects() {
    assert!(Document::parse(r#"{"recent_success_history":[],"passwords":[{"value":"old-format"}]}"#).unwrap().read_passwords(None).is_err());
    assert!(Document::parse(r#"{"passwords":[]}"#).is_err());
    assert!(Document::parse(r#"[[{"enabled":true,"value":"secret"}]]"#).is_err());
    assert!(Document::parse(r#"{"recent_success_history":[],"passwords":[["secret"]]}"#)
        .unwrap().read_passwords(None).is_err());
    assert!(Document::parse(r#"{"recent_success_history":[],"passwords":[{"enabled":false,"value":"broken\u0000"}]}"#)
        .unwrap().read_passwords(None).is_err());
    assert!(Document::parse(r#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"secret"}]}"#)
        .unwrap().read_passwords(None).is_ok());
}

#[test]
fn password_notification_overrides_an_unchanged_request_stamp() {
    use super::{physical_file_generation, BuiltinStore, StoreState, TrackedFile};
    let path = crate::test_support::temp_file("builtin_password_notify", br#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"old"}]}"#);
    let store = BuiltinStore { path: path.clone(), state: std::sync::Mutex::new(StoreState::default()), dirty: Default::default() };
    assert_eq!(store.reload().unwrap().global().iter().next().unwrap().as_ref(), "old");

    fs::write(&path, br#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"new"}]}"#).unwrap();
    // Simulate an edit that leaves the cached generation unchanged.
    store.state.lock().unwrap().generation = physical_file_generation(&TrackedFile::open_reader(&path).unwrap()).ok();
    assert!(store.state.lock().unwrap().generation.is_some());
    store.invalidate();
    assert_eq!(store.snapshot_for_request().global().iter().next().unwrap().as_ref(), "new");
    assert_eq!(store.observed_snapshot().global().iter().next().unwrap().as_ref(), "new");
    fs::remove_file(path).unwrap();
}

#[test]
fn observed_password_refresh_survives_a_temporary_sharing_conflict() {
    use std::os::windows::fs::OpenOptionsExt;
    let path = crate::test_support::temp_file(
        "password_reload_conflict", br#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"old"}]}"#,
    );
    let store = super::BuiltinStore::open(path.clone()).unwrap();
    assert_eq!(store.observed_snapshot().global().iter().next().unwrap().as_ref(), "old");
    fs::write(&path, br#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"new"}]}"#).unwrap();
    let busy = fs::OpenOptions::new().write(true).share_mode(0).open(&path).unwrap();
    store.invalidate();
    assert_eq!(store.observed_snapshot().global().iter().next().unwrap().as_ref(), "old");
    drop(busy);
    assert_eq!(store.observed_snapshot().global().iter().next().unwrap().as_ref(), "new");
    fs::remove_file(path).unwrap();
}

#[test]
fn explicit_reload_keeps_rejecting_an_unchanged_malformed_history() {
    let valid = br#"{"recent_success_history":[],"passwords":[],"clipboard_history":["last-valid"]}"#;
    let path = crate::test_support::temp_file("invalid_password_history", valid);
    let store = super::BuiltinStore::open(path.clone()).unwrap();
    let snapshot = store.reload().unwrap();
    // An editor can unlink the old name before publishing an invalid replacement.
    fs::remove_file(&path).unwrap();
    assert!(store.snapshot_for_request().global().iter().next().is_none());
    assert!(Arc::ptr_eq(&snapshot, &store.snapshot()));
    assert!(Arc::ptr_eq(&snapshot, &store.validated_fallback().unwrap()));
    let invalid = br#"{"recent_success_history":[],"passwords":[],"clipboard_history":null}"#;
    fs::write(&path, invalid).unwrap();

    // A foreground fallback can keep using the last valid inputs. Watch
    // still needs to know that its explicit reload did not succeed.
    assert!(matches!(store.reload(), Err(error) if error.kind() == io::ErrorKind::InvalidData));
    assert!(Arc::ptr_eq(&snapshot, &store.observed_snapshot()));
    assert!(matches!(store.reload(), Err(error) if error.kind() == io::ErrorKind::InvalidData));
    assert_eq!(
        store.merge_history(History::RecentSuccess, &["extracted"], 30).unwrap_err().kind(),
        io::ErrorKind::InvalidData,
    );
    assert_eq!(fs::read(&path).unwrap(), invalid);
    fs::write(&path, valid).unwrap();
    assert!(Arc::ptr_eq(&snapshot, &store.reload().unwrap()));
    fs::remove_file(&path).unwrap();
    assert!(matches!(store.reload(), Err(error) if error.kind() == io::ErrorKind::NotFound));
    store.state.lock().unwrap().missing_since = Some(std::time::Instant::now() - resources::EDITABLE_FILE_RETRY);
    assert!(store.reload().unwrap().global().iter().next().is_none());
    assert_eq!(Arc::strong_count(&snapshot), 1);
}

#[test]
fn repeated_success_respects_a_new_file_generation_and_current_limit() {
    let path = crate::test_support::temp_file(
        "latest_password_generation", br#"{"passwords":[],"recent_success_history":["other","last"]}"#,
    );
    let store = super::BuiltinStore::open(path.clone()).unwrap();
    store.observed_snapshot();
    let added = [r"one\escaped", "last", "last"];
    assert!(store.merge_history(History::RecentSuccess, &added, 0).unwrap());
    assert!(store.observed_snapshot().recent_success().iter().map(AsRef::as_ref)
        .eq(["other", r"one\escaped", "last"]));
    assert!(!store.merge_history(History::RecentSuccess, &added[1..2], 0).unwrap());

    resources::publish_editable_file(&path, atomic_file::replace_once, |file| {
        file.write_all(br#"{"passwords":[],"recent_success_history":["last","other"]}"#)
    }).unwrap();
    // An external writer can replace the file before its notification arrives.
    assert!(store.merge_history(History::RecentSuccess, &["last"], 0).unwrap());
    store.observed_snapshot();
    assert!(store.merge_history(History::RecentSuccess, &["last"], 1).unwrap());
    assert_eq!(store.observed_snapshot().recent_success(), [Arc::<str>::from("last")]);

    // Even when the newest value and size already match, normalize duplicates.
    fs::write(&path, br#"{"passwords":[],"recent_success_history":["last","last"]}"#).unwrap();
    store.reload().unwrap();
    assert!(store.merge_history(History::RecentSuccess, &["last"], 2).unwrap());
    assert_eq!(store.observed_snapshot().recent_success(), [Arc::<str>::from("last")]);
    fs::remove_file(path).unwrap();
}

#[test]
fn concurrent_history_saves_recreate_deleted_password_file() {
    let path = crate::test_support::temp_file("recreate_password_file", br#"{"recent_success_history":[],"passwords":[]}"#);
    let store = super::BuiltinStore::open(path.clone()).unwrap();
    store.observed_snapshot();
    fs::remove_file(&path).unwrap();

    std::thread::scope(|threads| {
        let clipboard = threads.spawn(|| store.merge_history(History::Clipboard, &["copied"], 30));
        assert!(store.merge_history(History::RecentSuccess, &["extracted"], 30).unwrap());
        assert!(clipboard.join().unwrap().unwrap());
    });

    let snapshot = store.observed_snapshot();
    assert!(snapshot.global().iter().map(AsRef::as_ref).eq(["copied", "extracted"]));
    fs::remove_file(path).unwrap();
}

#[test]
fn history_reload_shares_records_until_the_configured_passwords_change() {

    let text = r#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"manual"},{"enabled":true,"value":"scoped","scopes":["C:\\Downloads"]}],"clipboard_history":["manual","copied"]}"#;
    let path = crate::test_support::temp_file("reuse_password_records", text.as_bytes());
    let store = super::BuiltinStore::open(path.clone()).unwrap();
    let old = store.observed_snapshot();
    assert!(store.merge_history(History::RecentSuccess, &["copied", "extracted"], 30).unwrap());

    let updated = store.observed_snapshot();
    assert!(updated.global().iter().map(AsRef::as_ref).eq(["manual", "copied", "extracted"]));
    assert!(Arc::ptr_eq(&old.manual, &updated.manual));
    assert!(Arc::ptr_eq(&old.scoped, &updated.scoped));
    assert_ne!(old.signature(), updated.signature());

    fs::write(&path, text.replace("\"scoped\"", "\"edited\"")).unwrap();
    let edited = store.reload().unwrap();
    let scope = edited.scoped_buckets(Path::new(r"C:\Downloads")).next().unwrap();
    assert_eq!(scope.values()[0].as_ref(), "edited");
    assert_ne!(updated.signature(), edited.signature());
    fs::remove_file(path).unwrap();
}

#[test]
fn clipboard_save_reports_share_conflict_without_waiting_for_reader() {
    use std::{os::windows::fs::OpenOptionsExt, sync::{mpsc, Mutex}, time::Duration};
    let path = crate::test_support::temp_file("clipboard_share_conflict", br#"{"recent_success_history":[],"passwords":[],"clipboard_history":[]}"#);
    let reader = fs::OpenOptions::new().read(true).share_mode(3).open(&path).unwrap();
    let store = super::BuiltinStore { path: path.clone(), state: Mutex::default(), dirty: Default::default() };
    let (send, receive) = mpsc::channel();
    let worker = std::thread::spawn(move || {
        send.send(store.merge_history(History::Clipboard, &["new-password"], 30)).unwrap();
    });
    let result = receive.recv_timeout(Duration::from_secs(5));
    // Release before asserting so the former retry loop cannot leak a
    // worker or keep the test process alive on a regression.
    drop(reader);
    worker.join().unwrap();
    let error = result.expect("clipboard save waited for an external reader").unwrap_err();
    assert!(matches!(error.raw_os_error(), Some(32 | 33)));
    assert_eq!(fs::read(&path).unwrap(), br#"{"recent_success_history":[],"passwords":[],"clipboard_history":[]}"#);
    fs::remove_file(path).unwrap();
}

#[test]
fn clipboard_merge_moves_repeated_values_to_the_end_in_copy_order() {
    use super::BuiltinStore;
    let path = crate::test_support::temp_file("clipboard_merge_order", br#"{"recent_success_history":[],"passwords":[{"enabled":true,"value":"configured"}],"clipboard_history":["old","copied","old","retained"]}"#);
    let store = BuiltinStore { path: path.clone(), state: Default::default(), dirty: Default::default() };
    let copied = ["copied".to_owned(), "new".to_owned(), "copied".to_owned()];
    assert!(store.merge_history(History::Clipboard, &copied, 0).unwrap());
    assert!(store.reload().unwrap().global().iter().map(AsRef::as_ref)
        .eq(["configured", "old", "retained", "copied", "new"]));
    assert!(store.merge_history(History::Clipboard, &copied, 3).unwrap());
    assert!(!store.merge_history(History::Clipboard, &copied, 3).unwrap());
    let snapshot = store.reload().unwrap();
    assert_eq!(snapshot.global().iter().map(AsRef::as_ref).collect::<Vec<_>>(),
        ["configured", "retained", "copied", "new"]);
    fs::remove_file(path).unwrap();
}

#[test]
fn first_clipboard_save_keeps_password_arrays_on_separate_lines() {
    use super::BuiltinStore;
    let path = crate::test_support::temp_file(
        "first_clipboard_save",
        b"{\n  \"passwords\": [{\"enabled\":true,\"value\":\"configured\"}],\n  \"recent_success_history\": []\n}\n",
    );
    let store = BuiltinStore { path: path.clone(), state: Default::default(), dirty: Default::default() };
    assert!(store.merge_history(History::Clipboard, &[" new password "], 3).unwrap());
    assert_eq!(fs::read_to_string(&path).unwrap(),
        "{\n  \"passwords\": [{\"enabled\":true,\"value\":\"configured\"}],\n  \"clipboard_history\": [\" new password \"],\n  \"recent_success_history\": []\n}\n");
    fs::remove_file(path).unwrap();
}

#[test]
fn default_password_publication_preserves_concurrent_edit() {
    let path = crate::test_support::temp_file("builtin_password_creation", b"");
    fs::remove_file(&path).unwrap();
    let result = resources::publish_editable_file(&path, atomic_file::rename_no_replace, |file| {
        file.write_all(b"default")?;
        fs::write(&path, b"user edit")
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&path).unwrap(), b"user edit");
    fs::remove_file(path).unwrap();
}

#[test]
fn recent_order_changes_preserve_watch_password_signatures() {
    let before = PasswordSnapshot::from_test_document(
        r#"{"passwords":[],"clipboard_history":["shared"],"recent_success_history":["last","shared","first"]}"#,
    );
    let reordered = PasswordSnapshot::from_test_document(
        r#"{"passwords":[],"clipboard_history":["shared"],"recent_success_history":["first","last","shared"]}"#,
    );
    let added = PasswordSnapshot::from_test_document(
        r#"{"passwords":[],"clipboard_history":["shared"],"recent_success_history":["first","last","new"]}"#,
    );
    assert!(before.global().iter().ne(reordered.global().iter()));
    let path = Path::new(r"C:\Downloads");
    assert_eq!(before.signature(), reordered.signature());
    assert_eq!(before.scope_signature(path), reordered.scope_signature(path));
    assert_ne!(before.scope_signature(path), added.scope_signature(path));
}

#[test]
fn password_signatures_follow_the_effective_directory_rules() {
    let text = r##"{
        "passwords": [
            {"enabled":false,"value":"disabled"},
            {"enabled":true,"value":"世界"},
            {"enabled":true,"value":"#literal"},
            {"enabled":true,"value":" secret ","scopes":["C:\\Downloads"]},
            {"enabled":true,"value":"child","scopes":["C:\\Downloads\\child"]}
        ],
        "recent_success_history": []
    }"##;
    let snapshot = PasswordSnapshot::from_test_document(text);
    // A scoped use can precede the global rule. Duplicates in a scope are
    // independent of the global list and of the opposite enabled state.
    let mixed = PasswordSnapshot::from_test_document(r#"{
        "passwords":[
            {"enabled":false,"value":"first","scopes":["C:\\A"]},
            {"enabled":true,"value":"first"},
            {"enabled":true,"value":"second","scopes":["C:\\A","c:\\a"]},
            {"enabled":true,"value":"second"},
            {"enabled":true,"value":"first","scopes":["C:\\A"]},
            {"enabled":true,"value":"first"},
            {"enabled":false,"value":"first","scopes":["c:\\a"]}
        ],"recent_success_history":[]
    }"#);
    assert!(mixed.global().iter().map(AsRef::as_ref).eq(["first", "second"]));
    let rules = mixed.scoped_buckets(Path::new(r"C:\A")).next().unwrap();
    assert!(rules.values().iter().map(AsRef::as_ref).eq(["second", "first"]));
    assert!(rules.disabled().iter().map(AsRef::as_ref).eq(["first"]));
    // Scope insertion order has no effect on either source or entry fingerprints.
    let mut reordered = serde_json::from_str::<serde_json::Value>(text).unwrap();
    reordered["passwords"].as_array_mut().unwrap().swap(3, 4);
    let reordered = PasswordSnapshot::from_test_document(&reordered.to_string());
    let child = Path::new(r"C:\Downloads\child\deep");
    assert_eq!(snapshot.signature(), reordered.signature());
    assert_eq!(snapshot.scope_signature(child), reordered.scope_signature(child));
    // A scoped edit changes only receipts that inherit that bucket, not
    // every password failure under an unrelated Watch root.
    let changed = PasswordSnapshot::from_test_document(
        &text.replace("\"value\":\"child\"", "\"value\":\"new child\""),
    );
    assert_ne!(snapshot.scope_signature(Path::new(r"C:\Downloads\child\deep")),
        changed.scope_signature(Path::new(r"C:\Downloads\child\deep")));
    assert_eq!(snapshot.scope_signature(Path::new(r"C:\different")),
        changed.scope_signature(Path::new(r"C:\different")));

    let disabled = PasswordSnapshot::from_test_document(&text.replace(
        r#"{"enabled":true,"value":"child""#,
        r#"{"enabled":false,"value":"child""#,
    ));
    let removed = PasswordSnapshot::from_test_document(&text.replace(
        r#"{"enabled":true,"value":"child","scopes":["C:\\Downloads\\child"]}"#,
        r#"{"enabled":false,"value":"child"}"#,
    ));
    assert_ne!(disabled.scope_signature(child), snapshot.scope_signature(child));
    assert_ne!(disabled.scope_signature(child), removed.scope_signature(child));
    assert_ne!(disabled.signature(), removed.signature());
    let other = Path::new(r"C:\different");
    assert_eq!(disabled.scope_signature(other), snapshot.scope_signature(other));
}
