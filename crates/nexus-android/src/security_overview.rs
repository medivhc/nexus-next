//! Metadata-only presentation for the private Android security overview.
use jni::objects::{JClass, JString};
use jni::sys::jstring;
use jni::JNIEnv;
use nexus_wire::{CtlRequest, CtlResponse, VaultEntryInfo};

fn vault_summary(entries: &[VaultEntryInfo]) -> serde_json::Value {
    serde_json::json!({
        "ok": true,
        "count": entries.len(),
        "latest_update_ms": entries.iter().map(|item| item.updated_at.0).max(),
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_SecurityOverviewActivity_nativeVaultSummary(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jstring {
    let dir = super::string(&mut env, &data_dir);
    let response = super::ctl_request_timeout(
        std::path::Path::new(&dir),
        CtlRequest::VaultList,
        std::time::Duration::from_secs(3),
    );
    let output = match response {
        Ok(CtlResponse::VaultList(rows)) => vault_summary(&rows),
        _ => serde_json::json!({ "ok": false }),
    };
    env.new_string(output.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::Timestamp;

    #[test]
    fn vault_summary_is_a_fixed_shape_and_drops_names_and_devices() {
        let entries = [
            VaultEntryInfo {
                name: "sensitive-label".into(),
                version: 3,
                updated_at: Timestamp(900),
                devices: vec!["sensitive-device".into()],
            },
            VaultEntryInfo {
                name: "another-label".into(),
                version: 5,
                updated_at: Timestamp(1000),
                devices: vec![],
            },
        ];
        assert_eq!(
            vault_summary(&entries),
            serde_json::json!({ "ok": true, "count": 2, "latest_update_ms": 1000 })
        );
        assert_eq!(
            vault_summary(&[]),
            serde_json::json!({ "ok": true, "count": 0, "latest_update_ms": null })
        );
    }
}
