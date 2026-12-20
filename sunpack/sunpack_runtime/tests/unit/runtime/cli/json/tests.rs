use super::*;
use serde_json::{json, Value};
#[test]
fn config_items_preserve_all_values_without_parallel_order_metadata() {
    let mut result = CommandResult::new("config");
    result.inputs = json!({"action":"show"});
    let document = json!({"z": {"details": {"unfamiliar": 1, "reason": "opaque"}},
        "filesystem": {"scan_filters": [{"name":"b"}, {"name":"a"}]},
        "user_passwords": ["second", "first"]});
    result.items.push(document.clone());
    let encoded = serde_json::to_value(result).unwrap();
    assert_eq!(encoded["items"], json!([document]));
    assert_eq!(encoded["tasks"], json!([]));
}

#[test]
fn open_diagnostics_preserve_values_without_shape_based_ordering() {
    let details = json!({
        "reason": "missing_volume", "operation": "read", "count": 1,
        "partial_recovery": true, "path": "x", "future_field": [null, true, 7],
        "input_recovery": {"inputs": [{"new_member": "kept"}]},
        "warning": {"stage": "opaque", "kind": "not_a_report"},
        "nested": {"details": {"z": 0, "reason": "opaque", "a": 1}}
    });
    let params = json!({"field": "header", "kind": "pipe_closed", "path": "x", "extra": {"start": {"z": 1, "running": true}}});
    let failure = json!({
        "kind": "damaged", "stage": "extraction", "message": "bad",
        "message_key": "failure.damaged", "message_params": params,
        "user_action": "", "causes": [], "details": details,
        "new_report_field": {"value": 42}
    });
    let mut result = CommandResult::new("extract");
    let warning = std::sync::Arc::new(failure);
    result.extract = Some(Box::new(super::super::ExtractReport {
        totals: super::super::ExtractTotals {
            partial_success_count: 1, processed_count: 1,
            recovered_outputs: vec![super::super::RecoveredOutput {
                archive: "input".into(), out_dir: "out".into(), complete_files: 7,
                warning: Some(warning.clone()),
            }],
            ..Default::default()
        },
        failures: vec![warning.clone()], wrong_password_failure: false,
        ..Default::default()
    }));
    let text = serde_json::to_string(&result).unwrap();
    let parsed = serde_json::from_str::<Value>(&text).unwrap();
    let task = &parsed["tasks"][0];
    assert_eq!(task["failures"][0], *warning);
    assert_eq!(task["recovered_outputs"][0]["warning"], *warning);
    for key in ["success_count", "failed_count", "scan_error_count", "input_error_count",
        "partial_success_count", "processed_count", "recovered_outputs"] {
        assert_eq!(task.get(key).unwrap(), &parsed["summary"][key]);
    }
    assert!(task.get("cleanup_results").is_none());
    assert!(parsed["summary"].get("failures").is_none());
}
