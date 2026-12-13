//! 隔离的假授权服务器：只有测试用的不透明标记，不对外监听、签发令牌或读真实凭据。
use super::gateway::*;
use hyper::{header::AUTHORIZATION, HeaderMap};
use nexus_core_proto::{authz::AgentCert, NodeId, SecretKey, Timestamp};
use nexus_wire::AgentCredential;
use serde_json::{json, Value};
use std::future::{ready, Ready};

pub const CLIENT: Client<'static> = Client {
    vendor: "vendor-a",
    issuer: "https://owner.example",
    resource: "https://owner.example/mcp",
    client_id: "reader-app",
    subject: "account-1",
};

const NOW: Timestamp = Timestamp(150_000);
const MARKER: &str = "test-only.opaque+value=";

pub fn headers(marker: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, format!("Bearer {marker}").parse().unwrap());
    headers
}

pub fn grant(agent: &AgentCredential) -> Value {
    let iat = agent.cert.cert.not_before.0 / 1000;
    json!({
        "active":true, "token_type":"Bearer", "token_use":"access_token",
        "iss":CLIENT.issuer, "aud":CLIENT.resource, "client_id":CLIENT.client_id, "sub":CLIENT.subject,
        "nexus_vendor":CLIENT.vendor, "nexus_agent":NodeId(agent.cert.cert.agent.0).to_string(),
        "scope":"nexus.services.read", "iat":iat, "nbf":iat, "exp":iat+3600,
    })
}

fn inspect(token: &str, agent: &AgentCredential) -> Ready<Option<Vec<u8>>> {
    ready((token == MARKER).then(|| grant(agent).to_string().into_bytes()))
}

fn fixture() -> AgentCredential {
    let key = SecretKey::from_seed([7; 32]);
    let cert = AgentCert {
        agent: key.public(),
        label: "reader".into(),
        not_before: Timestamp(100_000),
        not_after: Timestamp(200_000),
        grants: vec![], // 入口不自行授权；目标端的实际判定另跑三节点仿真。
    }
    .issue(&SecretKey::from_seed([8; 32]));
    AgentCredential { cert, secret: key.to_seed() }
}

pub const REQUEST: &[u8] = br#"{"jsonrpc":"2.0","id":"private-id","method":"tools/call","params":{"name":"nexus_services","arguments":{"node":"home"}}}"#;

async fn blocked(binding: Option<Binding<'_>>, reply: Option<Vec<u8>>, body: &[u8], expected: Error) {
    let mut audit = Vec::new();
    let result = call(binding, &headers(MARKER), |_| ready(reply), || NOW, body, |e| audit.push(e), |_, _| async {
        panic!("拒绝的请求不应分发");
    })
    .await;
    assert_eq!(result, Err(expected));
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].outcome, Err(expected));
    if matches!(expected, Error::Unauthenticated | Error::Forbidden) {
        assert_eq!((audit[0].client_id, audit[0].agent_id), (None, None));
    }
}

// covers: R11, R16, R17
#[tokio::test]
async fn require_one_bearer_header_before_introspection_or_parsing() {
    let agent = fixture();
    let binding = Some(Binding { client: CLIENT, agent: &agent });
    let mut duplicate = headers(MARKER);
    duplicate.append(AUTHORIZATION, "Bearer second".parse().unwrap());
    let mut cases = vec![HeaderMap::new(), duplicate];
    for value in ["Basic test", "Bearer ", "Bearer =", "Bearer a=b", "Bearer one, Bearer two", "Bearer a b", &format!("Bearer {}", "a".repeat(4097))] {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, value.parse().unwrap());
        cases.push(h);
    }
    for h in cases {
        let mut events = Vec::new();
        let result = call(
            binding, &h, |_| -> Ready<Option<Vec<u8>>> { panic!("无效头不能送去内省") },
            || NOW, b"not JSON", |event| events.push(event), |_, _| async { panic!("不可用本人身份分发") },
        ).await;
        assert_eq!(result, Err(Error::Unauthenticated));
        assert_eq!(events, [Audit { agent_id: None, client_id: None, outcome: Err(Error::Unauthenticated) }]);
    }
}

#[tokio::test]
async fn no_identity_never_falls_back_to_owner() {
    let agent = fixture();
    let binding = Some(Binding { client: CLIENT, agent: &agent });
    let good = grant(&agent).to_string();
    for reply in [
        None, Some(b"not JSON".to_vec()), Some(br#"{"active":false}"#.to_vec()), Some(br#"{"active":true}"#.to_vec()),
        Some(good.replacen('{', r#"{"active":false,"#, 1).into_bytes()),
        Some(format!("{good}{}", " ".repeat(16 * 1024)).into_bytes()),
    ] {
        blocked(binding, reply, REQUEST, Error::Unauthenticated).await;
    }
    blocked(binding, None, b"not JSON", Error::Unauthenticated).await;
    blocked(None, Some(good.into_bytes()), REQUEST, Error::Forbidden).await;
    let empty = Client { client_id: "", ..CLIENT };
    let mut missing = grant(&agent);
    missing["client_id"] = json!("");
    blocked(Some(Binding { client: empty, agent: &agent }), Some(missing.to_string().into_bytes()), REQUEST, Error::Unauthenticated).await;
}

// covers: R11, R13, R16
#[tokio::test]
async fn require_exact_client_subject_issuer_audience_agent_scope_and_lifetime() {
    let agent = fixture();
    let binding = Some(Binding { client: CLIENT, agent: &agent });
    for (field, value) in [
        ("nexus_vendor", "vendor-b"), ("client_id", "other"), ("sub", "other"),
        ("iss", "https://other.example"), ("aud", "https://owner.example/mcp/other"),
        ("nexus_agent", &NodeId([1; 32]).to_string()), ("scope", "nexus.services.reader"),
        ("scope", "nexus.services.read nexus.exec"),
    ] {
        let mut other = grant(&agent);
        other[field] = json!(value);
        blocked(binding, Some(other.to_string().into_bytes()), REQUEST, Error::Forbidden).await;
    }
    for (field, value) in [
        ("active", json!(false)), ("token_type", json!("DPoP")), ("token_use", json!("refresh_token")),
        ("cnf", json!({"jkt":"proof-required"})), ("aud", json!([CLIENT.resource, "elsewhere"])),
        ("iat", json!(151)), ("nbf", json!(151)), ("exp", json!(150)), ("exp", json!(3701)), ("exp", json!(u64::MAX)),
    ] {
        let mut invalid = grant(&agent);
        invalid[field] = value;
        blocked(binding, Some(invalid.to_string().into_bytes()), REQUEST, Error::Unauthenticated).await;
    }
    let mut expired = fixture();
    expired.cert.cert.not_after = NOW;
    let mut early = fixture();
    early.cert.cert.not_before = Timestamp(NOW.0 + 1);
    for invalid in [&expired, &early] {
        blocked(Some(Binding { client: CLIENT, agent: invalid }), Some(grant(&agent).to_string().into_bytes()), REQUEST, Error::Forbidden).await;
    }
}

// covers: R13, R16, R17
#[tokio::test]
async fn same_bearer_is_rechecked_after_revocation_or_expiry_during_introspection() {
    let agent = fixture();
    let h = headers(MARKER);
    let now = std::cell::Cell::new(NOW);
    let mut calls = 0;
    let mut events = Vec::new();
    for round in 0..3 {
        let result = call(
            Some(Binding { client: CLIENT, agent: &agent }), &h,
            |token| {
                assert!(token == MARKER);
                calls += 1;
                let mut reply = grant(&agent);
                if round == 1 {
                    reply["active"] = json!(false);
                } else if round == 2 {
                    reply["exp"] = json!(151);
                    now.set(Timestamp(151_000));
                }
                ready(Some(reply.to_string().into_bytes()))
            },
            || now.get(), REQUEST, |e| events.push(e),
            |_, request| async move {
                assert_eq!(round, 0, "不能缓存上次通过的身份");
                Some(json!({"jsonrpc":"2.0","id":request["id"],"result":{"isError":false,"structuredContent":{"node":"home","services":[]}}}))
            },
        ).await;
        if round == 0 {
            assert!(result.is_ok());
        } else {
            assert_eq!(result, Err(Error::Unauthenticated));
        }
    }
    assert_eq!(calls, 3);
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].client_id, Some(CLIENT.client_id));
    assert!(events[1..].iter().all(|e| e.client_id.is_none() && e.agent_id.is_none() && e.outcome == Err(Error::Unauthenticated)));
}

#[tokio::test]
async fn only_one_strict_read_can_reach_the_dispatcher() {
    let agent = fixture();
    let rpc: Value = serde_json::from_slice(REQUEST).unwrap();
    let mut notification = rpc.clone();
    notification.as_object_mut().unwrap().remove("id");
    let mut cases = vec![json!([rpc]), json!(null), notification];
    for name in ["nexus_exec", "nexus_drive_write", "nexus_vault_read", "nexus_status", "unregistered"] {
        let mut other = rpc.clone();
        other["params"]["name"] = json!(name);
        cases.push(other);
    }
    for (path, replacement) in [
        ("/jsonrpc", json!("1.0")),
        ("/method", json!("tools/list")),
        ("/id", Value::Null),
        ("/params/arguments", json!({"node":"home","agent":"owner"})),
        ("/params/arguments", json!({"node":"home","socket":"ctl.sock"})),
        ("/params/arguments", json!(["home"])),
        ("/params/arguments/node", json!("../home")),
    ] {
        let mut other = rpc.clone();
        *other.pointer_mut(path).unwrap() = replacement;
        cases.push(other);
    }
    let mut inputs: Vec<_> = cases.iter().map(|v| serde_json::to_vec(v).unwrap()).collect();
    inputs.push(br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"nexus_exec","name":"nexus_services","arguments":{"node":"home"}}}"#.to_vec());
    inputs.push([REQUEST, b"\n", REQUEST].concat());
    inputs.push([REQUEST, &vec![b' '; 16384]].concat());
    for input in inputs {
        blocked(Some(Binding { client: CLIENT, agent: &agent }), Some(grant(&agent).to_string().into_bytes()), &input, Error::InvalidRequest).await;
    }
}

#[tokio::test]
async fn dispatch_binds_the_agent_and_minimizes_response_and_audit() {
    let agent = fixture();
    let mut events = vec![];
    let expected_agent = &agent;
    let reply = call(
        Some(Binding { client: CLIENT, agent: &agent }),
        &headers(MARKER),
        |token| inspect(token, &agent),
        || NOW,
        REQUEST,
        |e| events.push(e),
        |bound, rpc| async move {
            assert!(std::ptr::eq(bound, expected_agent));
            assert_eq!(rpc, serde_json::from_slice::<Value>(REQUEST).unwrap());
            Some(json!({"jsonrpc":"2.0", "id":rpc["id"],"result":{
                "isError":false,"content":[{"type":"text","text":"sensitive"}],
                "structuredContent":{"node":"home","services":[{"name":"web","env":{"TOKEN":"sensitive"}}]}
            }}))
        },
    )
    .await
    .unwrap();
    assert_eq!(reply["result"]["structuredContent"], json!({"node":"home","services":[{"name":"web"}]}));
    assert_eq!(reply["id"], "private-id");
    assert!(!reply.to_string().contains("sensitive"));
    assert!(!reply.to_string().contains(MARKER));
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].client_id, Some(CLIENT.client_id));
    assert_eq!(events[0].agent_id, Some(agent.cert.cert.agent));
    assert_eq!(events[0].outcome, Ok(()));
    let trace = format!("{events:?}");
    for private in [MARKER, "home", "private-id", "sensitive", "account-1", "nxa1-"] {
        assert!(!trace.contains(private));
    }
}

#[tokio::test]
async fn target_denial_failure_and_misrouted_results_do_not_trigger_retry() {
    let agent = fixture();
    for (response, expected) in [
        (None, Error::TargetFailure),
        (Some(json!({"jsonrpc":"2.0","id":"private-id","result":{"isError":true,"structuredContent":{"code":"denied","message":"private"}}})), Error::TargetDenied),
        (Some(json!({"jsonrpc":"2.0","id":"another","result":{"isError":false,"structuredContent":{"node":"home","services":[]}}})), Error::TargetFailure),
        (Some(json!({"jsonrpc":"2.0","id":"private-id","result":{"isError":false,"structuredContent":{"node":"elsewhere","services":[]}}})), Error::TargetFailure),
    ] {
        let result = call(
            Some(Binding { client: CLIENT, agent: &agent }),
            &headers(MARKER),
            |token| inspect(token, &agent),
            || NOW,
            REQUEST,
            |event| assert_eq!(event.outcome, Err(expected)),
            |_, _| async move { response },
        )
        .await;
        assert_eq!(result, Err(expected));
    }
}
