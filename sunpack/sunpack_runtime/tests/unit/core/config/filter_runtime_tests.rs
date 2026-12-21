use super::*;

#[test]
fn observed_config_candidates_stop_at_selected_priority() {
    let roots = [PathBuf::from(r"C:\application"), PathBuf::from(r"C:\request")];
    let application = roots[0].join(ADVANCED);
    let request = roots[1].join(ADVANCED);
    assert_eq!(source_candidates(&roots, ADVANCED, Some(&application)), [application.clone()]);
    // Missing sources and a lower-priority selection retain the higher
    // candidate so its later creation can take precedence.
    assert_eq!(source_candidates(&roots, ADVANCED, None), [application.clone(), request.clone()]);
    assert_eq!(source_candidates(&roots, ADVANCED, Some(&request)), [application, request]);
}

#[test]
fn filter_validation_errors_match_public_main_messages() {
    let cases = [
        (serde_json::json!({"name":"mtime_range","start_utc":"2026-02-30T00:00Z"}), "Invalid UTC minute (expected YYYY-MM-DDTHH:mmZ)"),
        (serde_json::json!({"name":"mtime_range","start_utc":"2026-01-01T00:01Z","end_utc":"2026-01-01T00:00Z"}), "start_utc must not be later than end_utc"),
        (serde_json::json!({"name":"blacklist","unexpected":true}), "Unsupported blacklist fields: unexpected"),
        (serde_json::json!({"name":"blacklist","paths":[{"value":"a","regex":1}]}), "paths[0] requires a nonempty value string and a regex boolean"),
        (serde_json::json!({"name":"blacklist","paths":[["a",false]]}), "paths[0] requires a nonempty value string and a regex boolean"),
        (serde_json::json!({"name":"whitelist","paths":[{"value":"","regex":false}]}), "paths[0] requires a nonempty value string and a regex boolean"),
        (serde_json::json!({"name":"blacklist","paths":null}), "paths must be a list of rule objects"),
    ];
    for (value, expected) in cases {
        let error = match ScanFilter::parse(0, &value) {
            Ok(_) => panic!("invalid filter accepted"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn saved_output_mapping_participates_in_runtime_configuration() {
    let mut raw = serde_json::json!({"output":{"root":"Recovered","fixed_root":true}});
    let mapped = Config::parse(&raw).unwrap();
    assert_eq!(mapped.output.root.as_deref(), Some(std::path::Path::new("Recovered")));
    assert!(mapped.output.fixed_root);
    raw["output"]["root"] = Value::String(String::new());
    assert!(Config::parse(&raw).unwrap().output.root.is_none());
}

#[test]
fn normalized_configuration_equality_ignores_syntax_but_not_runtime_changes() {
    let mut raw = serde_json::json!({"runtime":{"process_mode":"normal"}});
    let before = Config::parse(&raw).unwrap();
    raw["runtime"]["process_mode"] = Value::String("NORMAL".into());
    let same = Config::parse(&raw).unwrap();
    assert!(before == same);
    raw["runtime"]["process_mode"] = Value::String("background".into());
    let changed = Config::parse(&raw).unwrap();
    assert!(before != changed);
    let omitted_rules = PathRule::parse(&serde_json::json!({"name":"blacklist","enabled":true})).unwrap();
    let empty_rules = PathRule::parse(&serde_json::json!({"paths":[],"files":[],"extensions":[],"full_names":[]})).unwrap();
    // The compiled matcher is shared, and does not affect settings equality.
    omitted_rules.compile().unwrap();
    let copied = omitted_rules.clone();
    assert!(Arc::ptr_eq(&omitted_rules.inner, &copied.inner));
    assert!(copied.inner.compiled.get().is_some());
    assert!(omitted_rules == empty_rules);
}

#[test]
fn disabled_rules_validate_shape_without_compiling_expressions() {
    let mut raw = defaults().clone();
    raw["filesystem"]["scan_filters"] = serde_json::json!([{
        "name": "blacklist", "enabled": false,
        "full_names": [{"value": "[", "regex": true}]
    }]);
    assert!(!Config::parse(&raw).unwrap().validate_scan_filters().is_empty());
    raw["filesystem"]["scan_filters"][0]["name"] = Value::String(" blacklist ".into());
    assert!(!Config::parse(&raw).unwrap().validate_scan_filters().is_empty());
    raw["filesystem"]["scan_filters"][0]["full_names"][0]["value"] = Value::String(String::new());
    assert!(Config::parse(&raw).is_err());
    raw["filesystem"]["scan_filters"][0]["full_names"][0]["value"] = Value::String("[".into());
    raw["filesystem"]["scan_filters"][0]["enabled"] = Value::Bool(true);
    raw["filesystem"]["read_views"] = serde_json::json!(["apate:1"]);
    let config = Config::parse(&raw).unwrap();
    assert!(crate::pipeline::scan_options(&config, false).is_err());
    let deep = crate::pipeline::scan_options(&config, true).unwrap();
    assert!(!deep.probe_plain && deep.probe_views.enabled());
    let second = raw["filesystem"]["scan_filters"][0].clone();
    raw["filesystem"]["scan_filters"].as_array_mut().unwrap().push(second);
    assert_eq!(Config::parse(&raw).unwrap().validate_scan_filters().len(), 2);
    raw["filesystem"]["scan_filters_enabled"] = Value::Bool(false);
    assert!(crate::pipeline::scan_options(&Config::parse(&raw).unwrap(), false).is_ok());
    raw["filesystem"]["scan_filters"][0]["full_names"][0]["regex"] = Value::String("bad".into());
    assert!(Config::parse(&raw).is_err());
}

#[test]
fn scan_filter_intersections_include_sizes_and_whole_utc_minutes() {
    let options = |start, end| {
        let config = Config::parse(&serde_json::json!({"filesystem":{
            "scan_filters_enabled":true, "scan_filters":[
                {"name":"size_range", "enabled":true, "min_bytes":10, "max_bytes":20},
                {"name":"size_range", "enabled":true, "min_bytes":15, "max_bytes":30},
                {"name":"mtime_range", "enabled":true, "start_utc":start, "end_utc":end}
            ]
        }})).unwrap();
        crate::pipeline::scan_options(&config, false).unwrap()
    };
    let scan = options("1970-01-01T00:01Z", "1970-01-01T00:02Z");
    let size = scan.size_range.unwrap();
    assert_eq!((size.min, size.max), (15, 20));
    let time = scan.mtime_range.unwrap();
    assert_eq!((time.min, time.max), (60_000_000_000, 179_999_999_999));
    let minute = options("1970-01-01T23:59Z", "1970-01-01T23:59Z").mtime_range.unwrap();
    assert!(minute.contains(86_340_000_000_000));
    assert!(minute.contains(86_399_999_999_999));
    assert!(!minute.contains(86_400_000_000_000));
    let epoch = options("1969-12-31T23:59Z", "1970-01-01T00:00Z").mtime_range.unwrap();
    assert_eq!((epoch.min, epoch.max), (0, 59_999_999_999));
    for (start, end) in [
        ("1969-12-31T00:00Z", "1969-12-31T23:59Z"),
        ("3000-01-01T00:00Z", "3001-01-01T00:00Z"),
    ] {
        let time = options(start, end).mtime_range.unwrap();
        assert!(time.min > time.max);
    }
}

#[test]
fn watch_deduplication_scope_changes_are_normalized_and_validated() {
    let mut raw = serde_json::json!({"watch":{"deduplication_scope":"root"}});
    let root = Config::parse(&raw).unwrap();
    assert_eq!(root.watch.deduplication_scope, WatchDeduplicationScope::Root);
    raw["watch"]["deduplication_scope"] = Value::String("GLOBAL".into());
    let global = Config::parse(&raw).unwrap();
    assert_eq!(global.watch.deduplication_scope, WatchDeduplicationScope::Global);
    assert!(global != root);
    for invalid in [Value::String("volume".into()), Value::from(42)] {
        raw["watch"]["deduplication_scope"] = invalid;
        assert!(Config::parse(&raw).is_err());
    }
}
