//! 手机作为签名审批设备（R137、R138）：核心只准备要签名的字节、转交签好的裁决和登记；
//! 密钥在 Android Keystore 里生成、不可导出，每次签名都要强生物识别（见 `SignedApprovalActivity.java`）。
//!
//! 这些 JNI 入口只给 Java 外壳调用，不在管理页的白名单 `management::Request` 里：页面不能自己塞公钥或签名进来。

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jlong, jstring};
use jni::JNIEnv;
use nexus_core_proto::signed_approval::{SignerEnrollment, SignerKind};
use nexus_core_proto::webauthn::P256Key;
use nexus_core_proto::Timestamp;
use nexus_wire::{hex_decode, hex_encode, CtlRequest, CtlResponse, SignerEnrollResult};
use serde_json::{json, Value};
use std::path::Path;

fn error(e: impl Into<String>) -> Value {
    json!({ "ok": false, "error": e.into() })
}

fn results_json(results: &[SignerEnrollResult]) -> Value {
    let list: Vec<Value> = results
        .iter()
        .map(|r| json!({ "node": r.node, "ok": r.error.is_none(), "error": r.error.as_ref().map(|e| e.message.clone()) }))
        .collect();
    let done = results.iter().filter(|r| r.error.is_none()).count();
    json!({ "ok": done > 0, "results": list, "enrolled": done, "error": if done == 0 { Some("没有设备接受登记") } else { None } })
}

/// 登记：`spki_hex` 是 `PublicKey.getEncoded()`（X.509 SubjectPublicKeyInfo）的十六进制。外壳只在
/// `BiometricManager.canAuthenticate(BIOMETRIC_STRONG)` 成功、密钥设为每次使用都要强生物识别并在
/// 生物识别变化后失效时才调用它，所以 `strong_biometric` 与 `invalidated_by_enrollment` 都为真。
pub(crate) fn enroll_json(data_dir: &Path, spki_hex: &str, strongbox: bool, label: &str) -> Value {
    let Some(spki) = hex_decode(spki_hex) else { return error("公钥编码不对") };
    let key = match P256Key::from_spki(&spki) {
        Ok(k) => k,
        Err(_) => return error("不是 P-256 公钥"),
    };
    let enrollment = SignerEnrollment {
        key,
        kind: SignerKind::AndroidKeystore { strongbox },
        strong_biometric: true,
        invalidated_by_enrollment: true,
        label: label.chars().take(64).collect(),
    };
    match super::ctl_request_timeout(data_dir, CtlRequest::SignerEnroll { enrollment, nodes: vec![] }, std::time::Duration::from_secs(30)) {
        Ok(CtlResponse::SignerEnrolled(results)) => results_json(&results),
        Ok(CtlResponse::Error(e)) => error(e.message),
        Ok(other) => error(format!("未预期的回应：{other:?}")),
        Err(e) => error(e),
    }
}

pub(crate) fn unenroll_json(data_dir: &Path) -> Value {
    match super::ctl_request_timeout(data_dir, CtlRequest::SignerUnenroll { nodes: vec![] }, std::time::Duration::from_secs(30)) {
        Ok(CtlResponse::SignerEnrolled(results)) => results_json(&results),
        Ok(CtlResponse::Error(e)) => error(e.message),
        Ok(other) => error(format!("未预期的回应：{other:?}")),
        Err(e) => error(e),
    }
}

/// 准备一份签名裁决：返回要签名的字节（十六进制）和给生物识别对话框看的说明。
pub(crate) fn prepare_json(data_dir: &Path, node: &str, id: &str, kind: &str, ttl_ms: u64, note: &str) -> Value {
    let decision = match super::approval_decision(kind, ttl_ms, note) {
        Ok(d) => d,
        Err(e) => return error(e),
    };
    let req = CtlRequest::ApprovalSignPrepare { node: Some(node.to_string()), id: id.to_string(), decision };
    match super::ctl_request_sync(data_dir, req) {
        Ok(CtlResponse::ApprovalSignPayload { node, approval, decision, signed_at, not_after, message }) => {
            let a = &approval.info;
            let outcome = match &decision {
                nexus_core_proto::approval::Decision::Once => "放行一次".to_string(),
                nexus_core_proto::approval::Decision::Ttl { ttl_ms } => format!("放行 {} 分钟", ttl_ms / 60_000),
                _ => "拒绝".to_string(),
            };
            json!({
                "ok": true,
                "node": node,
                "id": a.id,
                "message_hex": hex_encode(&message),
                "signed_at": signed_at.0,
                "not_after": not_after.0,
                "title": format!("确认{outcome}"),
                "subtitle": format!("{} · {} · {}", a.agent_label, a.capability, a.resource),
                "description": "签名覆盖审批单、agent、能力、资源、结局、有效期和时间",
                "signature_required": approval.signature.is_some(),
            })
        }
        Ok(CtlResponse::Error(e)) => error(e.message),
        Ok(other) => error(format!("未预期的回应：{other:?}")),
        Err(e) => error(e),
    }
}

/// 提交签好的裁决。`signature_hex` 是 `Signature.sign()`（SHA256withECDSA，DER）的十六进制。
#[allow(clippy::too_many_arguments)]
pub(crate) fn submit_json(
    data_dir: &Path,
    node: &str,
    id: &str,
    kind: &str,
    ttl_ms: u64,
    note: &str,
    signed_at: u64,
    not_after: u64,
    signature_hex: &str,
) -> Value {
    let decision = match super::approval_decision(kind, ttl_ms, note) {
        Ok(d) => d,
        Err(e) => return error(e),
    };
    let Some(signature) = hex_decode(signature_hex) else { return error("签名编码不对") };
    let req = CtlRequest::ApprovalDecideSigned {
        node: node.to_string(),
        id: id.to_string(),
        decision,
        signed_at: Timestamp(signed_at),
        not_after: Timestamp(not_after),
        signature,
    };
    match super::ctl_request_sync(data_dir, req) {
        Ok(CtlResponse::ApprovalDecided { outcome, .. }) => json!({ "ok": true, "outcome": outcome.kind() }),
        Ok(CtlResponse::Error(e)) => error(e.message),
        Ok(other) => error(format!("未预期的回应：{other:?}")),
        Err(e) => error(e),
    }
}

fn reply(env: &mut JNIEnv, v: Value) -> jstring {
    env.new_string(v.to_string()).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSignerEnroll(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    spki_hex: JString,
    strongbox: jboolean,
    label: JString,
) -> jstring {
    let (dir, spki, label) = (super::string(&mut env, &data_dir), super::string(&mut env, &spki_hex), super::string(&mut env, &label));
    let v = enroll_json(Path::new(&dir), &spki, strongbox != 0, &label);
    reply(&mut env, v)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSignerUnenroll(mut env: JNIEnv, _class: JClass, data_dir: JString) -> jstring {
    let dir = super::string(&mut env, &data_dir);
    let v = unenroll_json(Path::new(&dir));
    reply(&mut env, v)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSignedPrepare(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    node: JString,
    id: JString,
    kind: JString,
    ttl_ms: jlong,
    note: JString,
) -> jstring {
    let dir = super::string(&mut env, &data_dir);
    let (node, id, kind, note) = (super::string(&mut env, &node), super::string(&mut env, &id), super::string(&mut env, &kind), super::string(&mut env, &note));
    let v = prepare_json(Path::new(&dir), &node, &id, &kind, ttl_ms.max(0) as u64, &note);
    reply(&mut env, v)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_link_bewith_nexus_NexusCore_nativeSignedSubmit(
    mut env: JNIEnv,
    _class: JClass,
    data_dir: JString,
    node: JString,
    id: JString,
    kind: JString,
    ttl_ms: jlong,
    note: JString,
    signed_at: jlong,
    not_after: jlong,
    signature_hex: JString,
) -> jstring {
    let dir = super::string(&mut env, &data_dir);
    let (node, id, kind, note, sig) = (
        super::string(&mut env, &node),
        super::string(&mut env, &id),
        super::string(&mut env, &kind),
        super::string(&mut env, &note),
        super::string(&mut env, &signature_hex),
    );
    let v = submit_json(Path::new(&dir), &node, &id, &kind, ttl_ms.max(0) as u64, &note, signed_at.max(0) as u64, not_after.max(0) as u64, &sig);
    reply(&mut env, v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_inputs_are_reported_without_touching_the_core() {
        // covers: R137
        let dir = std::env::temp_dir().join(format!("nexus-android-signed-{}", std::process::id()));
        assert_eq!(enroll_json(&dir, "zz", false, "x")["error"], "公钥编码不对");
        assert_eq!(enroll_json(&dir, "3059", false, "x")["error"], "不是 P-256 公钥");
        assert_eq!(prepare_json(&dir, "home", "a1", "maybe", 0, "")["error"], "不认识的裁决 maybe");
        assert_eq!(submit_json(&dir, "home", "a1", "once", 0, "", 1, 2, "zz")["error"], "签名编码不对");
        // 核心没起来时如实报错，不崩溃。
        let signer = nexus_core_proto::signed_approval::soft::SoftSigner::new([7; 32]);
        let v = enroll_json(&dir, &hex_encode(&signer.public().to_spki()), true, "pixel");
        assert_eq!(v["ok"], false, "{v}");
    }
}
