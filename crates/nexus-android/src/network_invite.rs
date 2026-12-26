//! Bounded, side-effect-free inspection of a signed R122 invite before opening a profile.
use jni::{objects::{JClass, JObject, JString}, sys::jstring, JNIEnv};
use nexus_core_proto::{
    enrollment::{split_discovery_pin, valid_discovery_url, EnrollmentStatus, SignedNetworkInvite},
    NodeId, PublicKey, Timestamp,
};
use nexus_fabric_iroh::{Config, IrohTransport};
use nexus_runtime::{load_or_create_device_key, Node};
use nexus_sys_real::RealSystem;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) static ENROLLMENT: Mutex<()> = Mutex::new(());

fn now() -> Result<Timestamp, &'static str> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| "设备时间不正确")?;
    u64::try_from(time.as_millis()).map(Timestamp).map_err(|_| "设备时间不正确")
}

fn provider_origin(provider: &str) -> Option<String> {
    if !valid_discovery_url(provider) || !provider.is_ascii() {
        return None;
    }
    let (scheme, rest) = split_discovery_pin(provider).0.split_once("://")?;
    let authority = rest.split('/').next()?;
    // Display only the authority, not user-controlled paths or the pin.
    if !authority.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']')) {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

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
        "provider_origin": signed.invite.discovery_url.as_deref().and_then(provider_origin),
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativePreviewNetworkInvite(
    mut env: JNIEnv,
    _class: JClass,
    invite: JString,
) -> jstring {
    let result = (|| {
        let time = now()?;
        let raw: String = env.get_string(&invite).map_err(|_| "邀请码格式无效")?.into();
        preview(&raw, time)
    })();
    let output = match result {
        Ok(data) => json!({"ok": true, "data": data}),
        Err(message) => json!({"ok": false, "error": message}),
    };
    env.new_string(output.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

fn stage_directory(dir: &Path) -> bool {
    let Some(parent) = dir.parent() else { return false };
    let has_uuid = dir.file_name().and_then(|name| name.to_str()).is_some_and(|name| {
        name.len() == 36 && name.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() && !b.is_ascii_uppercase() }
        })
    });
    dir.is_absolute() && has_uuid && parent.file_name().is_some_and(|name| name == "network-profiles")
        && [dir, parent].iter().all(|path| std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()))
}

// This only runs one enrollment operation. It never opens the daemon, a UNIX
// control socket, a TUN interface, public relay discovery, or the VPN singleton.
fn staged_enrollment(dir: &Path, root: &str, name: String, raw: String,
    env: &mut JNIEnv, network: &JObject,
) -> Result<Value, &'static str> {
    let _guard = ENROLLMENT.try_lock().map_err(|_| "已有入网操作正在进行")?;
    if crate::STOP.lock().map_err(|_| "无法确认 VPN 状态")?.is_some() {
        return Err("请先断开 VPN");
    }
    #[cfg(target_os = "android")]
    let provider = std::sync::Arc::new(crate::egress::android_jni::StagedNetwork::new(env, network)
        .map_err(|_| "没有可用的非 VPN 网络")?);
    #[cfg(not(target_os = "android"))]
    let _ = (env, network);
    if !stage_directory(dir) {
        return Err("待入网档案目录无效");
    }
    let root: NodeId = root.parse().map_err(|_| "已核对的网络标识无效")?;
    let submit = !raw.is_empty();
    if submit {
        if !nexus_core_proto::path::valid_segment(&name) {
            return Err("设备名只可使用英文字母、数字、连字符和下划线");
        }
        let reviewed = preview(&raw, now()?)?;
        if reviewed["network_id"].as_str() != Some(root.to_string().as_str())
            || reviewed["provider_origin"].as_str().is_none()
        {
            return Err("邀请与已核对网络不符，或未附受支持的发现服务地址");
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
        .map_err(|_| "无法启动入网请求")?;
    let operation = async {
        tokio::time::timeout(Duration::from_secs(25), async {
            let system = RealSystem::new(dir).map_err(|_| "无法读取待入网身份")?;
            let key = load_or_create_device_key(&system).map_err(|_| "无法读取待入网身份")?;
            let transport = IrohTransport::bind(key.to_seed(), Config::local_only()).await
                .map_err(|_| "无法启动本地入网客户端")?;
            let node = Node::new(transport, system, &name).map_err(|_| "无法读取待入网状态")?;
            let expected = PublicKey(root.0);
            let report = if submit {
                node.staged_enrollment_request(raw.trim(), name, expected).await
            } else {
                node.staged_enrollment_status(expected).await
            }.map_err(|_| "入网请求未能确认，请核对邀请、发现服务或审批状态")?;
            let pending = report.record.status == EnrollmentStatus::Pending;
            Ok(json!({
                "status": report.record.status,
                "expires_at": report.record.expires_at.0,
                "network_id": root.to_string(),
                "verified_joined_network_id": report.joined.then(|| root.to_string()),
                "confirmation_code": pending.then_some(report.record.challenge_sas),
            }))
        }).await.map_err(|_| "入网响应超时，可再次检查此档案")?
    };
    #[cfg(target_os = "android")]
    return runtime.block_on(nexus_fabric_iroh::egress_guard::with_scoped_egress(
        provider.clone(), provider, operation));
    #[cfg(not(target_os = "android"))]
    runtime.block_on(operation)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeStagedNetworkEnrollment(
    mut env: JNIEnv,
    _class: JClass,
    directory: JString,
    expected_network: JString,
    device_name: JString,
    invite: JString,
    network: JObject,
) -> jstring {
    let result = (|| {
        let mut read = |value: &JString| -> Result<String, &'static str> {
            Ok(env.get_string(value).map_err(|_| "入网输入格式无效")?.into())
        };
        let directory = read(&directory)?;
        let expected = read(&expected_network)?;
        let name = read(&device_name)?;
        let invite = read(&invite)?;
        staged_enrollment(Path::new(&directory), &expected, name, invite, &mut env, &network)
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
    fn invite_preview_shows_only_signed_provider_origin() {
        assert_eq!(provider_origin("https://host.test:8443/private/path").as_deref(), Some("https://host.test:8443"));
        assert_eq!(provider_origin("https://user@host.test"), None);
        assert_eq!(provider_origin("https://host.test/?token=secret"), None);
    }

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
