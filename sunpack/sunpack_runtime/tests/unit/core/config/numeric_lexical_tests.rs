use super::*;

#[test]
fn numeric_settings_require_numbers_and_preserve_integer_bounds() {
    let mut raw = serde_json::json!({"watch":{"event_log_retention_days":u64::MAX}});
    assert_eq!(Config::parse(&raw).unwrap().watch.event_log_retention_days, u64::MAX);
    raw["watch"] = serde_json::json!({
        "event_log_retention_days": 0, "toast_report_retention_days": 0, "clipboard_builtin_max_entries": 0,
    });
    raw["passwords"] = serde_json::json!({"recent_success_max_entries": 0});
    let config = Config::parse(&raw).unwrap();
    assert_eq!(config.watch.event_log_retention_days, 0);
    assert_eq!(config.watch.toast_report_retention_days, 0);
    assert_eq!(config.watch.clipboard_builtin_max_entries, 0);
    assert_eq!(config.passwords.recent_success_max_entries, 0);
    for bad in [
        serde_json::json!({"watch":{"event_log_retention_days":1.5}}),
        serde_json::json!({"passwords":{"recent_success_max_entries":-1}}),
        serde_json::json!({"watch":{"boundary_confirmation_seconds":"inf"}}),
        serde_json::json!({"recursive_authorization":{"byte_ratio_exponent":true}}),
        serde_json::json!({"output":{"fixed_root":"false"}}),
    ] {
        assert!(Config::parse(&bad).is_err(), "{bad}");
    }
}

#[test]
fn localized_recursion_depth() {
    for (input, expected) in [("1_0", 10), ("١", 1), ("+１２", 12), (" १_२ ", 12), ("𝟙𝟘", 10)] {
        assert!(matches!(Recursion::parse(input), Ok(Recursion::Fixed(value)) if value == expected));
    }
    for input in ["", "_1", "1_", "1__0", "0", "-1", "²", "1.0", "+_1"] {
        assert!(Recursion::parse(input).is_err(), "{input}");
    }
    assert!(matches!(Recursion::parse(&"9".repeat(100)), Ok(Recursion::Fixed(usize::MAX))));
}
