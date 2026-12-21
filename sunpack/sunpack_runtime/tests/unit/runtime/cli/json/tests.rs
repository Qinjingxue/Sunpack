use super::*;
use serde_json::json;
#[test]
fn config_items_preserve_all_values_without_parallel_order_metadata() {
    let mut result = CommandResult::new("config");
    result.inputs = Inputs::Action { action: "show" };
    let document = json!({"z": {"details": {"unfamiliar": 1, "reason": "opaque"}},
        "filesystem": {"scan_filters": [{"name":"b"}, {"name":"a"}]},
        "user_passwords": ["second", "first"]});
    result.items = Items::Config(document.clone());
    let encoded = serde_json::to_value(result).unwrap();
    assert_eq!(encoded["items"], json!([document]));
    assert_eq!(encoded["tasks"], json!([]));
}
