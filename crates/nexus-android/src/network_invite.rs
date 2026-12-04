//! Bounded, side-effect-free inspection of a signed R122 invite before opening a profile.
use jni::{objects::{JClass, JString}, sys::jstring, JNIEnv};
use nexus_core_proto::{enrollment::SignedNetworkInvite, NodeId, Timestamp};
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

fn preview(raw: &str, now: Timestamp) -> Result<Value, &'static str> {
    let code = raw.trim();
    if raw.len() > 2048 || !code.starts_with("nxi1-") || !code.is_ascii() {
        return Err("请输入有效的原始 Nexus 入网邀请码");
    }
    let signed = SignedNetworkInvite::decode(code).map_err(|_| "邀请码格式无效")?;
    signed.verify(now).map_err(|_| "邀请码无法验证或已过期")?;
    Ok(json!({
        "network_id": NodeId(signed.invite.network_id.0).to_string(),
        "expires_at": signed.invite.expires_at.0,
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePreviewNetworkInvite(
    mut env: JNIEnv,
    _class: JClass,
    invite: JString,
) -> jstring {
    let result = (|| {
        let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "设备时间不正确")?;
        let now = Timestamp(u64::try_from(time.as_millis()).map_err(|_| "设备时间不正确")?);
        let raw: String = env.get_string(&invite).map_err(|_| "邀请码格式无效")?.into();
        preview(&raw, now)
    })();
    let output = match result {
        Ok(data) => json!({"ok": true, "data": data}),
        Err(message) => json!({"ok": false, "error": message}),
    };
    env.new_string(output.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::{enrollment::NetworkInvite, SecretKey};

    #[test]
    fn invite_preview_reads_only_verified_key_and_expiry() {
        let root = SecretKey::from_seed([7; 32]);
        let mut signed = NetworkInvite {
            network_id: root.public(), invite_id: [1; 16], admin_node_id: NodeId([2; 32]),
            admin_addr_hint: "secret-fixture".into(), discovery_url: None,
            created_at: Timestamp(1), expires_at: Timestamp(800),
        }.sign(&root);
        let code = signed.encode();
        let value = preview(&code, Timestamp(5)).unwrap();
        assert_eq!(value["network_id"], NodeId(root.public().0).to_string());
        assert_eq!(value["expires_at"], 800);
        assert!(!value.to_string().contains("secret-fixture"));
        assert!(preview(&code, Timestamp(800)).is_err());
        assert!(preview(&format!("https://wrong.test/?invite={code}"), Timestamp(5)).is_err());
        signed.invite.expires_at = Timestamp(900);
        assert!(preview(&signed.encode(), Timestamp(5)).is_err());
    }
}
