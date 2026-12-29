//! 新旧版本互通（M7.1，FP-7.1-01、03）：已有消息的编码永远不变。
//!
//! `fixtures/<主版本>.<次版本>.txt` 每行是「样例名 十六进制编码」。测试检查：
//! - 每个样例现在的编码和它第一次出现的那个次版本里存着的逐字节相同；
//! - 存着的每一条都能解码成同一个样例。
//!
//! 加了新的请求、回应或错误码：把 `WIRE_MINOR` 加一，在下面的样例表里加样例（穷举匹配会提醒），
//! 然后 `NEXUS_BLESS=1 cargo test -p nexus-wire --test compat` 生成新次版本的 fixtures 文件并提交。
//! 已有样例的编码变了不能 bless：那是不兼容的改动，要升主版本。

use nexus_core_proto::authz::{
    Action, AgentCert, Assertion, Grant, Principal, PrincipalRef, SignedWebSession, WebSession,
};
use nexus_core_proto::approval::{Decision, Resolution};
use nexus_core_proto::crypto::SecretKey;
use nexus_core_proto::path::{Capability, CapabilityPattern, ResourcePath, ResourcePattern};
use nexus_core_proto::roster::{Device, DeviceRole, Roster, SignedRoster};
use nexus_core_proto::webauthn::WebAuthnAssertion;
use nexus_core_proto::{NodeId, NodeInfo, Timestamp};
use nexus_wire::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

fn key(n: u8) -> SecretKey {
    SecretKey::from_seed([n; 32])
}

fn node(n: u8) -> NodeId {
    NodeId(key(n).public().0)
}

fn roster() -> SignedRoster {
    Roster {
        root: key(1).public(),
        version: 7,
        devices: vec![
            Device { node_id: node(2), name: "laptop".into(), role: DeviceRole::Admin, added_at: Timestamp(1_000) },
            Device { node_id: node(3), name: "home".into(), role: DeviceRole::Member, added_at: Timestamp(2_000) },
        ],
        revoked_agents: vec![],
        web_keys: vec![],
        anchor: Some("https://bewith.link".into()),
    }
    .sign(&key(1))
}

fn web_session() -> SignedWebSession {
    WebSession {
        credential_id: vec![1, 2, 3],
        browser: node(9),
        label: "phone".into(),
        issuer: node(3),
        issued_at: Timestamp(5_000),
        not_after: Timestamp(6_000),
    }
    .sign(&key(3))
}

fn agent_principal() -> Principal {
    let cert = AgentCert {
        agent: key(8).public(),
        label: "ci".into(),
        not_before: Timestamp(1_000),
        not_after: Timestamp(9_000),
        grants: vec![Grant {
            capability: CapabilityPattern::parse("term.exec").unwrap(),
            resource: ResourcePattern::parse("home").unwrap(),
        }],
    }
    .issue(&key(1));
    let assertion = Assertion {
        target: node(3),
        action: Action { capability: Capability::parse("term.exec").unwrap(), resource: ResourcePath::parse("home").unwrap() },
        issued_at: Timestamp(4_000),
        nonce: [4; 16],
    };
    let signature = assertion.sign(&key(8));
    Principal::Agent { cert, assertion, signature }
}

fn size() -> Size {
    Size { cols: 80, rows: 24 }
}

fn job_sample() -> nexus_core_proto::job::Job {
    nexus_core_proto::job::Job::new(
        "0102".into(),
        "cartoon".into(),
        "device:laptop".into(),
        b"input".to_vec(),
        Some("req-1".into()),
        Timestamp(100),
        60_000,
    )
    .unwrap()
}

/// 每种请求一个样例，名字和种类一一对应（穷举匹配：加了新请求不加样例就编译不过）。
fn request_samples() -> Vec<(&'static str, Request)> {
    let all = vec![
        Request::NodeInfo,
        Request::RosterSync,
        Request::RosterPush { roster: roster(), addrs: vec![(node(2), "hint".into())] },
        Request::JoinOffer { nonce: [5; 16], roster: roster(), addrs: vec![] },
        Request::Exec(ExecSpec {
            program: "uname".into(),
            args: vec!["-a".into()],
            cwd: Some("/tmp".into()),
            env: vec![("K".into(), "V".into())],
            timeout_ms: Some(60_000),
            max_output: 1 << 20,
        }),
        Request::WebEnroll {
            token: [6; 16],
            credential: NewCredential { credential_id: vec![1], spki: vec![2, 3], rp_id: "bewith.link".into() },
        },
        Request::WebLogin {
            issued_at: Timestamp(3_000),
            assertion: WebAuthnAssertion {
                credential_id: vec![1],
                client_data_json: b"{}".to_vec(),
                authenticator_data: vec![0; 37],
                signature: vec![7; 8],
            },
        },
        Request::SessionAttach { name: "main".into(), create: true, size: size() },
        Request::SessionList,
        Request::SessionKill { name: "build".into() },
        Request::SvcConnect { name: "web".into() },
        Request::WorkspaceHttpConnect { name: "web".into() },
        Request::SvcList,
        Request::ExitConnect { target: "example.com:443".into() },
        Request::DriveInfo,
        Request::DriveRegister { ws: "work".into() },
        Request::DriveGet { ws: "work".into(), hashes: vec![[1; 32]] },
        Request::DriveHave { ws: "work".into(), hashes: vec![[2; 32], [3; 32]] },
        Request::DrivePush { ws: "work".into(), head: [4; 32], count: 3 },
        Request::DriveProfilePut { ws: "work".into(), name: "build".into(), files: vec!["/a".into()] },
        Request::DriveProfileGet { ws: "work".into(), name: "build".into() },
        Request::HardwareList,
        Request::HardwareCapture { kind: HardwareKind::Location },
        Request::ShareOpen { token: [8; 16] },
        Request::ShareDriveList { token: [8; 16], path: "/sub".into() },
        Request::ShareDriveRead { token: [8; 16], path: "/a.txt".into(), max: 1024 },
        Request::ShareServiceConnect { token: [8; 16] },
        Request::ShareSessionWatch { token: [8; 16], size: Size { cols: 80, rows: 24 } },
        Request::VaultPush {
            name: "api_key".into(),
            entry: Some(VaultCipherEntry {
                name: "api_key".into(),
                version: 1,
                updated_at: Timestamp(100),
                devices: vec!["home".into()],
                sealed: vec![1, 2, 3],
            }),
        },
        Request::VaultPull,
        Request::RootRotate {
            rotation: nexus_core_proto::roster::RootRotation {
                old_root: SecretKey::from_seed([1; 32]).public(),
                new_root: SecretKey::from_seed([2; 32]).public(),
                version: 8,
            }
            .sign(&SecretKey::from_seed([1; 32])),
            roster: roster(),
            addrs: vec![(node(3), "hint".into())],
        },
        Request::SvcDatagram { name: "dns".into() },
        Request::ExitDatagram { target: "203.0.113.7:3478".into() },
        Request::ApprovalList,
        Request::ApprovalDecide { id: "0a1b2c3d".into(), decision: Decision::Ttl { ttl_ms: 600_000 } },
        Request::ApprovalRevokeGrants { agent: Some(key(8).public()) },
        Request::ExecWithReason {
            spec: ExecSpec {
                program: "echo".into(),
                args: vec!["ok".into()],
                cwd: None,
                env: vec![],
                timeout_ms: None,
                max_output: 1 << 20,
            },
            reason: "检查版本".into(),
        },
        Request::WithReason { reason: "清理卡住的构建".into(), body: Box::new(Request::SessionKill { name: "build".into() }) },
        Request::ApprovalRules,
        Request::SvcHealth { name: "web".into(), probe: false },
        Request::Managed(management::ManagedRequest::GetCapabilities),
        Request::Connectivity(connectivity::ConnectivityRequest::TransitDial { target: node(3), ttl_ms: 60_000 }),
        Request::NodeProfile,
        Request::EnrollmentApproverInbox,
        Request::EnrollmentApproverDecide(Box::new(
            nexus_core_proto::enrollment_approver::SignedEnrollmentApproverVote {
                vote: nexus_core_proto::enrollment_approver::EnrollmentApproverVote {
                    network: nexus_core_proto::crypto::PublicKey([1; 32]),
                    grant: nexus_core_proto::enrollment::GrantId([2; 16]),
                    request: nexus_core_proto::enrollment::RequestId([3; 16]),
                    applicant: NodeId([4; 32]),
                    action: nexus_core_proto::enrollment_approver::EnrollmentApproverAction::Reject,
                    expires_at: Timestamp(100),
                    confirmation: None,
                },
                signature: postcard::from_bytes(&[0; 64]).unwrap(),
            },
        )),

        Request::SvcGroups,
        Request::SvcGroupConnect { name: "moonlight".into(), port: 47984 },
        Request::SvcGroupDatagram { name: "moonlight".into(), port: 47998 },

        Request::RecoveryShareStore(Box::new(nexus_wire::recovery_shares::RecoveryShareParcel {
            manifest: share_manifest(),
            index: 1,
            share: nexus_core_proto::recovery_share::SealedShare { ephemeral: key(5).public(), sealed: vec![1, 2, 3] },
        })),
        Request::RecoveryShareDrop { set_id: [6; 16] },
        Request::RecoveryShareRequest { request_id: [7; 16] },

        Request::SessionAttachVerified { name: "main".into(), create: false, size: size(),
            expected: Some(SessionIncarnation { boot: [7; 16], generation: 9 }) },
        Request::QuestionList,
        Request::QuestionAnswer {
            id: "0a0b0c0d".into(),
            reply: nexus_core_proto::question::Reply::Answer(nexus_core_proto::question::Answer::Multi(vec![0, 2])),
        },
        Request::Inbox,
        Request::ApprovalListV2,
        Request::ApprovalDecideSigned {
            id: "0a0b0c0d".into(),
            decision: nexus_core_proto::approval::Decision::Ttl { ttl_ms: 600_000 },
            signed_at: Timestamp(1_000),
            not_after: Timestamp(61_000),
            signature: vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02],
        },
        Request::ApprovalSignerEnroll(nexus_core_proto::signed_approval::SignerEnrollment {
            key: nexus_core_proto::webauthn::P256Key(vec![4; 65]),
            kind: nexus_core_proto::signed_approval::SignerKind::AndroidKeystore { strongbox: true },
            strong_biometric: true,
            invalidated_by_enrollment: true,
            label: "pixel".into(),
        }),
        Request::ApprovalSignerRemove,
        Request::VaultPushV2 {
            name: "openai_key".into(),
            entry: Some(VaultCipherEntry { name: "openai_key".into(), version: 3, updated_at: Timestamp(5), devices: vec!["home".into()], sealed: vec![1, 2, 3] }),
            policy: nexus_core_proto::vault::ReleasePolicy { signed: true, max_ttl_ms: 600_000 },
        },
        Request::VaultPullV2,
        Request::SensorCapture { kind: HardwareKind::Microphone, max_ms: 10_000 },
        Request::PushWakeRegister { endpoint: "https://push.example.org/up/abc".into(), handle: "ab".repeat(32) },
        Request::PushWakeUnregister,
        Request::WebSignerStatus,
        Request::WebSignPrepare(WebSignPurpose::Enroll),
        Request::WebSignPrepare(WebSignPurpose::Verdict { id: "0a0b0c0d".into(), decision: Decision::Ttl { ttl_ms: 600_000 } }),
        Request::WebSignerEnroll {
            signed_at: Timestamp(1),
            not_after: Timestamp(120_001),
            assertion: WebAuthnAssertion { credential_id: vec![1, 2], client_data_json: b"{}".to_vec(), authenticator_data: vec![3; 37], signature: vec![4, 5] },
        },
        Request::WebSignerRemove,
        Request::ApprovalDecideWebSigned {
            id: "0a0b0c0d".into(),
            decision: Decision::Once,
            signed_at: Timestamp(1),
            not_after: Timestamp(120_001),
            assertion: WebAuthnAssertion { credential_id: vec![1, 2], client_data_json: b"{}".to_vec(), authenticator_data: vec![3; 37], signature: vec![4, 5] },
        },
        Request::WebPushRegister {
            endpoint: "https://push.example.org/wpush/abc".into(),
            p256dh: "BCVxsr7N".into(),
            auth: "BTBZMqHH".into(),
            vapid_key: "yfWPiYE-".into(),
            handle: "cd".repeat(32),
        },
        Request::WebPushUnregister { endpoint: "https://push.example.org/wpush/abc".into() },
        Request::SpeedTest { duration_ms: 4_000 },
        Request::JobSubmit {
            capability: "cartoon".into(),
            input: b"input".to_vec(),
            idempotency_key: Some("req-1".into()),
            ttl_ms: 60_000,
        },
        Request::JobStatus { job_id: "0102".into() },
        Request::JobResult { job_id: "0102".into() },
        Request::JobCancel { job_id: "0102".into() },
        Request::JobList { capability: Some("cartoon".into()) },
        Request::JobListPage { capability: None, limit: 2, cursor: None },
        Request::TaskAuthorityOwner(nexus_core_proto::task_authority::OwnerRequest::Status { id: "0102".into() }),
        Request::TaskAuthorityTarget { root: nexus_core_proto::PublicKey([1;32]), authority: NodeId([2;32]), request: nexus_core_proto::task_authority::TargetRequest::ClaimNext { capability: "echo".into(), worker: "w".into(), lease_ms: 1000 } },
        Request::TaskAuthorityOwnerV2 { root: nexus_core_proto::PublicKey([1;32]), authority: NodeId([2;32]), request: nexus_core_proto::task_authority::OwnerRequest::Status { id: "0102".into() } },
    ];
    all.into_iter()
        .map(|r| {
            let name = match &r {
                Request::NodeInfo => "request.node_info",
                Request::RosterSync => "request.roster_sync",
                Request::RosterPush { .. } => "request.roster_push",
                Request::JoinOffer { .. } => "request.join_offer",
                Request::Exec(_) => "request.exec",
                Request::WebEnroll { .. } => "request.web_enroll",
                Request::WebLogin { .. } => "request.web_login",
                Request::SessionAttach { .. } => "request.session_attach",
                Request::SessionList => "request.session_list",
                Request::SessionKill { .. } => "request.session_kill",
                Request::SvcConnect { .. } => "request.svc_connect",
                Request::WorkspaceHttpConnect { .. } => "request.workspace_http_connect",
                Request::SvcList => "request.svc_list",
                Request::ExitConnect { .. } => "request.exit_connect",
                Request::DriveInfo => "request.drive_info",
                Request::DriveRegister { .. } => "request.drive_register",
                Request::DriveGet { .. } => "request.drive_get",
                Request::DriveHave { .. } => "request.drive_have",
                Request::DrivePush { .. } => "request.drive_push",
                Request::DriveProfilePut { .. } => "request.drive_profile_put",
                Request::DriveProfileGet { .. } => "request.drive_profile_get",
                Request::HardwareList => "request.hardware_list",
                Request::HardwareCapture { .. } => "request.hardware_capture",
                Request::ShareOpen { .. } => "request.share_open",
                Request::ShareDriveList { .. } => "request.share_drive_list",
                Request::ShareDriveRead { .. } => "request.share_drive_read",
                Request::ShareServiceConnect { .. } => "request.share_service_connect",
                Request::ShareSessionWatch { .. } => "request.share_session_watch",
                Request::VaultPush { .. } => "request.vault_push",
                Request::VaultPull => "request.vault_pull",
                Request::RootRotate { .. } => "request.root_rotate",
                Request::SvcDatagram { .. } => "request.svc_datagram",
                Request::ExitDatagram { .. } => "request.exit_datagram",
                Request::ApprovalList => "request.approval_list",
                Request::ApprovalDecide { .. } => "request.approval_decide",
                Request::ApprovalRevokeGrants { .. } => "request.approval_revoke_grants",
                Request::ExecWithReason { .. } => "request.exec_with_reason",
                Request::WithReason { .. } => "request.with_reason",
                Request::ApprovalRules => "request.approval_rules",
                Request::SvcHealth { .. } => "request.svc_health",
                Request::Managed(_) => "request.managed",
                Request::Connectivity(_) => "request.connectivity",
                Request::NodeProfile => "request.node_profile",
                Request::EnrollmentApproverInbox => "request.enrollment_approver_inbox",
                Request::EnrollmentApproverDecide(_) => "request.enrollment_approver_decide",
                Request::SvcGroups => "request.svc_groups",
                Request::SvcGroupConnect { .. } => "request.svc_group_connect",
                Request::SvcGroupDatagram { .. } => "request.svc_group_datagram",
                Request::RecoveryShareStore(_) => "request.recovery_share_store",
                Request::RecoveryShareDrop { .. } => "request.recovery_share_drop",
                Request::RecoveryShareRequest { .. } => "request.recovery_share_request",
                Request::SessionAttachVerified { .. } => "request.session_attach_verified",
                Request::QuestionList => "request.question_list",
                Request::QuestionAnswer { .. } => "request.question_answer",
                Request::Inbox => "request.inbox",
                Request::ApprovalListV2 => "request.approval_list_v2",
                Request::ApprovalDecideSigned { .. } => "request.approval_decide_signed",
                Request::ApprovalSignerEnroll(_) => "request.approval_signer_enroll",
                Request::ApprovalSignerRemove => "request.approval_signer_remove",
                Request::VaultPushV2 { .. } => "request.vault_push_v2",
                Request::VaultPullV2 => "request.vault_pull_v2",
                Request::SensorCapture { .. } => "request.sensor_capture",
                Request::PushWakeRegister { .. } => "request.push_wake_register",
                Request::PushWakeUnregister => "request.push_wake_unregister",
                Request::WebSignerStatus => "request.web_signer_status",
                Request::WebSignPrepare(WebSignPurpose::Enroll) => "request.web_sign_prepare_enroll",
                Request::WebSignPrepare(WebSignPurpose::Verdict { .. }) => "request.web_sign_prepare_verdict",
                Request::WebSignerEnroll { .. } => "request.web_signer_enroll",
                Request::WebSignerRemove => "request.web_signer_remove",
                Request::ApprovalDecideWebSigned { .. } => "request.approval_decide_web_signed",
                Request::WebPushRegister { .. } => "request.web_push_register",
                Request::WebPushUnregister { .. } => "request.web_push_unregister",
                Request::SpeedTest { .. } => "request.speed_test",
                Request::JobSubmit { .. } => "request.job_submit",
                Request::JobStatus { .. } => "request.job_status",
                Request::JobResult { .. } => "request.job_result",
                Request::JobCancel { .. } => "request.job_cancel",
                Request::JobList { .. } => "request.job_list",
                Request::JobListPage { .. } => "request.job_list_page",
                Request::TaskAuthorityOwner(_) => "request.task_authority_owner",
                Request::TaskAuthorityTarget { .. } => "request.task_authority_target",
                Request::TaskAuthorityOwnerV2 { .. } => "request.task_authority_owner_v2",
            };
            (name, r)
        })
        .collect()
}

fn share_manifest() -> nexus_core_proto::recovery_share::SignedShareManifest {
    nexus_core_proto::recovery_share::ShareManifest {
        set_id: [6; 16],
        root: key(1).public(),
        threshold: 2,
        holders: vec![NodeId([2; 32]), NodeId([3; 32]), NodeId([4; 32])],
        created_at: Timestamp(9),
    }
    .sign(&key(1))
}

fn service_health() -> ServiceHealth {
    ServiceHealth {
        device: "home".into(), service: "web".into(), protocol: Some("http".into()),
        probe_type: Some(ServiceProbeType::HttpHead), reachable: Some(true),
        connect_ms: Some(9), ttfb_ms: Some(99), total_ms: Some(107), http_status: Some(200),
        observed_at: Some(Timestamp(123)), state: ServiceHealthState::Observed,
        error: None, source: "laptop".into(), revision: Some([7; 16]),
    }
}

fn response_samples() -> Vec<(&'static str, Response)> {
    let all = vec![
        Response::NodeInfo(NodeInfo {
            node_id: node(3),
            name: "home".into(),
            version: "0.1.0".into(),
            started_at: Timestamp(100),
            now: Timestamp(200),
            roster_version: Some(7),
        }),
        Response::Roster { roster: Some(roster()), addrs: vec![(node(3), "hint".into())] },
        Response::Ok,
        Response::Sessions(vec![SessionInfo { name: "main".into(), clients: 2, created_at: Timestamp(10), size: size() }]),
        Response::Services(vec![ServiceInfo {
            name: "llm".into(),
            proto: "http".into(),
            env: vec![("OPENAI_BASE_URL".into(), "http://{addr}/v1".into())],
        }]),
        Response::WebEnrolled { label: "phone".into() },
        Response::WebLoggedIn {
            session: web_session(),
            devices: vec![WebDevice { name: "home".into(), node_id: node(3), hint: "hint".into() }],
        },
        Response::DriveInfo { serving: true, workspaces: vec![("work".into(), Some([5; 32])), ("new".into(), None)] },
        Response::DriveMissing(vec![[6; 32]]),
        Response::DrivePushed { accepted: false, head: Some([7; 32]) },
        Response::DriveProfile(Some(vec!["/a".into()])),
        Response::Error(WireError::new(ErrorCode::Denied, "不行")),
        Response::HardwareList(vec![HardwareKind::Camera, HardwareKind::Location]),
        Response::HardwareCapture(HardwareCapture::Location { lat_e7: 312_304_000, lon_e7: 1_214_737_000, accuracy_cm: 1250, timestamp_ms: 100 }),
        Response::ShareOpened(ShareInfo {
            id: "01020304".into(),
            device: "home".into(),
            target: ShareTarget::Service { name: "web".into() },
            expires_at: Timestamp(500),
            remaining_uses: Some(3),
        }),
        Response::ShareDriveEntries(vec![ShareDriveEntry { name: "a.txt".into(), kind: "file".into(), size: 5, target: None }]),
        Response::ShareDriveFile { size: 5, bytes: b"hello".to_vec(), truncated: false },
        Response::VaultEntries(vec![VaultCipherEntry {
            name: "api_key".into(),
            version: 1,
            updated_at: Timestamp(100),
            devices: vec!["home".into()],
            sealed: vec![1, 2, 3],
        }]),
        Response::Approvals(vec![ApprovalInfo {
            id: "0a1b2c3d".into(),
            node: "home".into(),
            agent_label: "ci".into(),
            agent_id: key(8).public(),
            via: "laptop".into(),
            capability: "term.exec".into(),
            resource: "home".into(),
            detail: "echo ok".into(),
            reason: Some("检查版本".into()),
            created_at: Timestamp(100),
            deadline: Timestamp(45_100),
        }]),
        Response::ApprovalDecided { id: "0a1b2c3d".into(), outcome: Resolution::Denied { note: "先跑单测".into() } },
        Response::ApprovalGrantsRevoked { count: 2 },
        Response::ApprovalRules(vec![nexus_wire::ApprovalRuleInfo {
            allow: false,
            agent_label: "ci".into(),
            agent_id: key(8).public(),
            capability: "term.exec".into(),
            resource: "home".into(),
            note: "今天别动 home".into(),
            until: Timestamp(600_100),
        }]),
        Response::ServiceHealth(service_health()),
        Response::ServiceHealthStarted(service_health()),
        Response::Managed(management::ManagedResponse::Ok),
        Response::Connectivity(connectivity::ConnectivityResponse::ProbeAdmitted { until: Timestamp(9_000) }),
        Response::NodeProfile(NodeProfile {
            node_id: node(3),
            host: nexus_core_proto::host::HostAffinity::Manual("rack1".into()),
            capabilities: vec!["exit".into(), "storage".into()],
            observed_at: Timestamp(9_500),
        }),
        Response::EnrollmentApproverInbox(EnrollmentApproverInbox {
            grant_id: nexus_core_proto::enrollment::GrantId([5; 16]),
            grant_expires_at: Timestamp(100),
            pending: Vec::new(),
        }),
        Response::EnrollmentApproverDecided {
            request_id: nexus_core_proto::enrollment::RequestId([3; 16]),
            roster_version: Some(3),
            delivered: true,
        },

        Response::SvcGroups(vec![ServiceGroupInfo {
            name: "moonlight".into(),
            ports: nexus_net_core::port_group::parse_ports(["47984/tcp,47998-48000/udp"]).unwrap(),
        }]),

        Response::RecoveryShare(nexus_wire::recovery_shares::RecoveryShareReply::Released {
            manifest: share_manifest(),
            index: 2,
            share: nexus_core_proto::recovery_share::SealedShare { ephemeral: key(5).public(), sealed: vec![4, 5] },
        }),

        Response::SessionAttachedVerified(SessionIncarnation { boot: [7; 16], generation: 9 }),
        Response::Questions(vec![QuestionInfo {
            id: "0a0b0c0d".into(),
            node: "home".into(),
            agent_label: "ci".into(),
            agent_id: key(8).public(),
            spec: nexus_core_proto::question::QuestionSpec {
                kind: nexus_core_proto::question::QuestionKind::Single,
                prompt: "部署到哪里？".into(),
                options: vec!["staging".into(), "prod".into()],
            },
            reason: Some("发版前确认".into()),
            created_at: Timestamp(1),
            deadline: Timestamp(120_001),
        }]),
        Response::QuestionAnswered {
            id: "0a0b0c0d".into(),
            outcome: nexus_core_proto::question::QuestionOutcome::Answered(nexus_core_proto::question::Answer::Single(1)),
        },
        Response::Inbox(InboxDigest {
            approver: Some(InboxApproverView {
                approvals: Vec::new(),
                questions: Vec::new(),
                recent: vec![InboxOutcome {
                    kind: "approval".into(),
                    id: "0a0b0c0d".into(),
                    node: "home".into(),
                    agent_label: "ci".into(),
                    agent_id: key(8).public(),
                    summary: "cargo publish".into(),
                    outcome: "approved_once".into(),
                    at: Timestamp(5),
                }],
            }),
            sessions: vec![AgentSessionInfo {
                node: "home".into(),
                name: "deploy".into(),
                agent_label: "ci".into(),
                agent_id: key(8).public(),
                clients: 1,
                created_at: Timestamp(3),
                size: size(),
            }],
        }),
        Response::ApprovalsV2(vec![ApprovalInfoV2 {
            info: ApprovalInfo {
                id: "0a0b0c0d".into(),
                node: "home".into(),
                agent_label: "ci".into(),
                agent_id: key(8).public(),
                via: "home".into(),
                capability: "vault.read".into(),
                resource: "home/vault/openai_key".into(),
                detail: "读取 Vault 条目 openai_key".into(),
                reason: None,
                created_at: Timestamp(1),
                deadline: Timestamp(45_001),
            },
            signature: Some(nexus_core_proto::approval::SignRequirement { max_ttl_ms: 600_000 }),
        }]),
        Response::VaultEntriesV2(vec![VaultCipherEntryV2 {
            entry: VaultCipherEntry { name: "openai_key".into(), version: 3, updated_at: Timestamp(5), devices: vec!["home".into()], sealed: vec![1, 2, 3] },
            policy: nexus_core_proto::vault::ReleasePolicy { signed: true, max_ttl_ms: 0 },
        }]),
        Response::WebSigner { enrolled: true },
        Response::WebSignChallenge { signed_at: Timestamp(1), not_after: Timestamp(120_001), challenge: vec![7; 32] },
        Response::SpeedTestReceived { bytes: 5_000_000, elapsed_us: 4_000_123 },
        Response::Job(job_sample()),
        Response::JobResult { job: job_sample(), result: Some(b"ok".to_vec()) },
        Response::Jobs(vec![job_sample()]),
        Response::JobListPage(nexus_wire::JobPage { jobs: vec![], next_cursor: None }),
        Response::TaskAuthorityOwner(nexus_core_proto::task_authority::OwnerReply::Canceled),
        Response::TaskAuthorityTarget(nexus_core_proto::task_authority::TargetReply::Accepted),
        Response::TaskAuthorityOwnerV2 { root: nexus_core_proto::PublicKey([1;32]), authority: NodeId([2;32]), reply: nexus_core_proto::task_authority::OwnerReply::Canceled },
    ];
    all.into_iter()
        .map(|r| {
            let name = match &r {
                Response::NodeInfo(_) => "response.node_info",
                Response::Roster { .. } => "response.roster",
                Response::Ok => "response.ok",
                Response::Sessions(_) => "response.sessions",
                Response::Services(_) => "response.services",
                Response::WebEnrolled { .. } => "response.web_enrolled",
                Response::WebLoggedIn { .. } => "response.web_logged_in",
                Response::DriveInfo { .. } => "response.drive_info",
                Response::DriveMissing(_) => "response.drive_missing",
                Response::DrivePushed { .. } => "response.drive_pushed",
                Response::DriveProfile(_) => "response.drive_profile",
                Response::Error(_) => "response.error",
                Response::HardwareList(_) => "response.hardware_list",
                Response::HardwareCapture(_) => "response.hardware_capture",
                Response::ShareOpened(_) => "response.share_opened",
                Response::ShareDriveEntries(_) => "response.share_drive_entries",
                Response::ShareDriveFile { .. } => "response.share_drive_file",
                Response::VaultEntries(_) => "response.vault_entries",
                Response::Approvals(_) => "response.approvals",
                Response::ApprovalDecided { .. } => "response.approval_decided",
                Response::ApprovalGrantsRevoked { .. } => "response.approval_grants_revoked",
                Response::ApprovalRules(_) => "response.approval_rules",
                Response::ServiceHealth(_) => "response.service_health",
                Response::ServiceHealthStarted(_) => "response.service_health_started",
                Response::Managed(_) => "response.managed",
                Response::Connectivity(_) => "response.connectivity",
                Response::NodeProfile(_) => "response.node_profile",
                Response::EnrollmentApproverInbox(_) => "response.enrollment_approver_inbox",
                Response::EnrollmentApproverDecided { .. } => "response.enrollment_approver_decided",
                Response::SvcGroups(_) => "response.svc_groups",
                Response::RecoveryShare(_) => "response.recovery_share",
                Response::SessionAttachedVerified(_) => "response.session_attached_verified",
                Response::Questions(_) => "response.questions",
                Response::QuestionAnswered { .. } => "response.question_answered",
                Response::Inbox(_) => "response.inbox",
                Response::ApprovalsV2(_) => "response.approvals_v2",
                Response::VaultEntriesV2(_) => "response.vault_entries_v2",
                Response::WebSigner { .. } => "response.web_signer",
                Response::WebSignChallenge { .. } => "response.web_sign_challenge",
                Response::SpeedTestReceived { .. } => "response.speed_test_received",
                Response::Job(_) => "response.job",
                Response::JobResult { .. } => "response.job_result",
                Response::Jobs(_) => "response.jobs",
                Response::JobListPage(_) => "response.job_list_page",
                Response::TaskAuthorityOwner(_) => "response.task_authority_owner",
                Response::TaskAuthorityTarget(_) => "response.task_authority_target",
                Response::TaskAuthorityOwnerV2 { .. } => "response.task_authority_owner_v2",
            };
            (name, r)
        })
        .collect()
}

fn error_code_samples() -> Vec<(&'static str, ErrorCode)> {
    let all = [
        ErrorCode::UnsupportedVersion,
        ErrorCode::UnknownNode,
        ErrorCode::Unreachable,
        ErrorCode::Internal,
        ErrorCode::Denied,
        ErrorCode::StaleRoster,
        ErrorCode::InvalidState,
        ErrorCode::InvalidInput,
        ErrorCode::SpawnFailed,
        ErrorCode::NotFound,
        ErrorCode::ApprovalDenied,
        ErrorCode::ApprovalTimeout,
        ErrorCode::ConnectTimeout,
    ];
    all.into_iter()
        .filter_map(|c| {
            let name = match c {
                ErrorCode::UnsupportedVersion => "error.unsupported_version",
                ErrorCode::UnknownNode => "error.unknown_node",
                ErrorCode::Unreachable => "error.unreachable",
                ErrorCode::Internal => "error.internal",
                ErrorCode::Denied => "error.denied",
                ErrorCode::StaleRoster => "error.stale_roster",
                ErrorCode::InvalidState => "error.invalid_state",
                ErrorCode::InvalidInput => "error.invalid_input",
                ErrorCode::SpawnFailed => "error.spawn_failed",
                ErrorCode::NotFound => "error.not_found",
                ErrorCode::ApprovalDenied => "error.approval_denied",
                ErrorCode::ApprovalTimeout => "error.approval_timeout",
                ErrorCode::ConnectTimeout => "error.connect_timeout",
                // 只在解码时出现，从不发出去。
                ErrorCode::Unknown => return None,
            };
            Some((name, c))
        })
        .collect()
}

/// 所有样例的编码（名字 → 字节）。名字带种类前缀，解码时据此选类型。
fn encoded_samples() -> BTreeMap<&'static str, Vec<u8>> {
    let mut out = BTreeMap::new();
    for (n, r) in request_samples() {
        out.insert(n, postcard::to_allocvec(&r).unwrap());
    }
    // 19.8（M12.4）：裁决多了「记住拒绝」。
    let deny_for = Request::ApprovalDecide { id: "0a1b2c3d".into(), decision: Decision::DenyFor { note: "今天别动 home".into(), ttl_ms: 600_000 } };
    out.insert("request.approval_decide_deny_for", postcard::to_allocvec(&deny_for).unwrap());
    // 19.13（R150）：联网策略里的应用 × 域名交叉规则（编码见 management.rs 的 PolicyConfig），以及对应的能力声明。
    let candidate = management::PolicyConfig {
        routes: vec![nexus_net_core::route::Rule {
            matcher: nexus_net_core::route::Matcher::Domain("ads.test".into()),
            outbound: nexus_net_core::route::Outbound::Reject,
        }],
        app_routes: Some(vec![management::ManagedAppRule {
            selector: management::AppSelector::AndroidPackage("com.android.chrome".into()),
            action: management::AppAction::Route(nexus_net_core::route::Outbound::Direct),
        }]),
        app_domain_routes: vec![management::AppDomainRule {
            selector: management::AppSelector::AndroidPackage("com.android.chrome".into()),
            matcher: nexus_net_core::route::Matcher::Domain("example.com".into()),
            outbound: nexus_net_core::route::Outbound::Exit("home".into()),
        }],
        ..Default::default()
    };
    let preview = Request::Managed(management::ManagedRequest::PreviewPolicy { expected_revision: 3, candidate });
    out.insert("request.managed_preview_app_domain", postcard::to_allocvec(&preview).unwrap());
    let capabilities = Response::Managed(management::ManagedResponse::Capabilities(management::ManagedCapabilities {
        schema_version: management::SCHEMA_VERSION,
        platform: management::Platform::Android,
        node: node(3),
        scopes: vec![management::ManagementScope::WritePolicy],
        app_routing: management::ApplicationCapability {
            readiness: management::Readiness::Ready,
            selectors: vec![management::AppSelectorKind::AndroidPackage],
            capture_scope: "full".into(),
            tcp: true,
            udp: true,
            activation: vec![management::Activation::HotUpdate],
        },
        active_revision: 3,
        policy_fields: vec![management::PolicyField::ApplicationRoutes, management::PolicyField::AppDomainRoutes],
        route_actions: vec![management::RouteAction::Exit],
    }));
    out.insert("response.managed_capabilities_app_domain", postcard::to_allocvec(&capabilities).unwrap());
    // 19.14（R154）：R124 只读状态的启动参数视图，嵌套在 `Managed` 里，追加在 `StateView`/`ManagedState` 末尾。
    let runtime = Request::Managed(management::ManagedRequest::GetState {
        view: management::StateView::Runtime,
        limit: 50,
        flow_cursor: None,
    });
    out.insert("request.managed_state_runtime", postcard::to_allocvec(&runtime).unwrap());
    let runtime = Response::Managed(management::ManagedResponse::State(management::ManagedState::Runtime {
        observed_at: Timestamp(5_000),
        launch: Some(management::DaemonLaunch {
            started_at: Timestamp(4_000),
            version: "0.5.0".into(),
            supervisor: "systemd-user".into(),
            params: vec![management::LaunchParam { key: "relay".into(), value: "https://relay.example/".into() }],
            pending_restart: vec![management::PendingRestart {
                kind: "supervisor_args".into(),
                detail: "relay".into(),
                next_step: Some("systemctl --user restart nexus.service".into()),
            }],
        }),
        unavailable: None,
    }));
    out.insert("response.managed_state_runtime", postcard::to_allocvec(&runtime).unwrap());
    let unavailable = Response::Managed(management::ManagedResponse::State(management::ManagedState::Runtime {
        observed_at: Timestamp(5_000),
        launch: None,
        unavailable: Some("android".into()),
    }));
    out.insert("response.managed_state_runtime_unavailable", postcard::to_allocvec(&unavailable).unwrap());
    // 19.29（R190）：订阅命中可观测性，ManagedRequest/ManagedResponse 末尾追加变体。
    let hits_req = Request::Managed(management::ManagedRequest::GetSubscriptionHits { limit: 50 });
    out.insert("request.managed_subscription_hits", postcard::to_allocvec(&hits_req).unwrap());
    let hits_resp = Response::Managed(management::ManagedResponse::SubscriptionHits(management::SubscriptionHits {
        engine_enabled: true,
        engine_running: true,
        recording: true,
        total: 3,
        direct: 1,
        proxy: 2,
        reject: 0,
        upload: 30,
        download: 60,
        rules: vec![management::SubscriptionRuleHits {
            rule_type: "DOMAIN-SUFFIX".into(),
            payload: "example.com".into(),
            count: 2,
            upload: 20,
            download: 40,
            last_at_ms: 5_000,
            recent_hosts: vec!["www.example.com".into()],
        }],
        hosts: vec![management::SubscriptionNameHits {
            name: "www.example.com".into(), count: 2, upload: 20, download: 40, last_at_ms: 5_000,
        }],
        groups: vec![management::SubscriptionNameHits {
            name: "节点选择".into(), count: 2, upload: 20, download: 40, last_at_ms: 5_000,
        }],
        nodes: vec![management::SubscriptionNameHits {
            name: "香港 01".into(), count: 2, upload: 20, download: 40, last_at_ms: 5_000,
        }],
        recent: vec![management::SubscriptionFlow {
            at_ms: 5_000,
            host: "www.example.com".into(),
            port: 443,
            network: "tcp".into(),
            rule_type: "DOMAIN-SUFFIX".into(),
            rule_payload: "example.com".into(),
            chain: vec!["节点选择".into(), "香港 01".into()],
            upload: 10,
            download: 20,
            closed: true,
        }],
    }));
    out.insert("response.managed_subscription_hits", postcard::to_allocvec(&hits_resp).unwrap());
    // 19.32（R273/F22③）：代理引擎状态视图，StateView/ManagedState 末尾追加变体。
    let proxy_req = Request::Managed(management::ManagedRequest::GetState {
        view: management::StateView::Proxy,
        limit: 50,
        flow_cursor: None,
    });
    out.insert("request.managed_state_proxy", postcard::to_allocvec(&proxy_req).unwrap());
    let proxy_resp = Response::Managed(management::ManagedResponse::State(
        management::ManagedState::Proxy {
            observed_at: Timestamp(5_000),
            proxy: Some(management::ProxyEngineObservation {
                enabled: true,
                running: true,
                state: "running".into(),
                mode: Some("global".into()),
                has_rules: false,
                rule_count: 0,
                subscription_name: Some("demo".into()),
                selections: vec![management::ProxySelection {
                    group: "GLOBAL".into(),
                    node: "hk-01".into(),
                    kind: "Selector".into(),
                }],
                selections_source: "controller".into(),
                restart_count: 1,
                started_at_ms: Some(4_000),
                updated_at_ms: Some(3_000),
                last_error: None,
            }),
            unavailable: None,
        },
    ));
    out.insert("response.managed_state_proxy", postcard::to_allocvec(&proxy_resp).unwrap());
    let proxy_unavailable = Response::Managed(management::ManagedResponse::State(
        management::ManagedState::Proxy {
            observed_at: Timestamp(5_000),
            proxy: None,
            unavailable: Some("android".into()),
        },
    ));
    out.insert(
        "response.managed_state_proxy_unavailable",
        postcard::to_allocvec(&proxy_unavailable).unwrap(),
    );
    // 19.18（R160、R161）：原始 TCP 服务的临时分享，`ShareTarget::Tcp` 追加在末尾。
    let tcp_share = Response::ShareOpened(ShareInfo {
        id: "05060708".into(),
        device: "home".into(),
        target: ShareTarget::Tcp { name: "desktop".into(), proto: "vnc".into(), view_only: true },
        expires_at: Timestamp(500),
        remaining_uses: Some(1),
    });
    out.insert("response.share_opened_tcp", postcard::to_allocvec(&tcp_share).unwrap());
    for (n, r) in response_samples() {
        out.insert(n, postcard::to_allocvec(&r).unwrap());
    }
    for (n, c) in error_code_samples() {
        out.insert(n, postcard::to_allocvec(&c).unwrap());
    }
    let principals = [
        ("principal.device", Principal::Device),
        ("principal.agent", agent_principal()),
        ("principal.web", Principal::Web { session: web_session() }),
    ];
    for (n, p) in principals {
        // 请求头的形状不变；次版本取固定值，样例才不随 WIRE_MINOR 变。
        let mut header = RequestHeader::new(7, p, &Request::NodeInfo);
        header.minor = 0;
        out.insert(n, postcard::to_allocvec(&header).unwrap());
    }
    // 信封的形状不变；次版本取固定值，样例才不随 WIRE_MINOR 变。
    let mut envelope = ResponseEnvelope::new(&Response::Ok);
    envelope.minor = 0;
    out.insert("envelope.response", postcard::to_allocvec(&envelope).unwrap());
    out.insert("frame.input_resize", postcard::to_allocvec(&Input::Resize(size())).unwrap());
    for (name, event) in [
        ("health.first_byte", ServiceHealthEvent::FirstByte),
        ("health.success", ServiceHealthEvent::Finished(Ok(204))),
        ("health.failure", ServiceHealthEvent::Finished(Err(ServiceHealthError::ResponseTimeout))),
    ] {
        out.insert(name, postcard::to_allocvec(&event).unwrap());
    }
    let audit = PrincipalRef::Agent { id: key(8).public(), label: "ci".into() };
    out.insert("audit.principal_agent", postcard::to_allocvec(&audit).unwrap());
    out
}

/// 按名字解码再编码：能解码并且得到同样的字节。
fn round_trips(name: &str, bytes: &[u8]) -> bool {
    fn rt<T: serde::Serialize + serde::de::DeserializeOwned>(bytes: &[u8]) -> bool {
        postcard::from_bytes::<T>(bytes).ok().and_then(|v| postcard::to_allocvec(&v).ok()).as_deref() == Some(bytes)
    }
    match name.split('.').next().unwrap() {
        "request" => rt::<Request>(bytes),
        "response" => rt::<Response>(bytes),
        "error" => rt::<ErrorCode>(bytes),
        "principal" => rt::<RequestHeader>(bytes),
        "envelope" => rt::<ResponseEnvelope>(bytes),
        "frame" => rt::<Input>(bytes),
        "health" => rt::<ServiceHealthEvent>(bytes),
        "audit" => rt::<PrincipalRef>(bytes),
        other => panic!("fixtures 里有不认识的种类 {other}"),
    }
}

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// (次版本, 名字, 字节)，按次版本从小到大。
fn load_fixtures() -> Vec<(u16, String, Vec<u8>)> {
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir(fixtures_dir()) else { return out };
    for entry in dir {
        let path = entry.unwrap().path();
        let file = path.file_name().unwrap().to_str().unwrap().to_string();
        let Some(ver) = file.strip_suffix(".txt") else { continue };
        let (major, minor) = ver.split_once('.').expect("文件名是 主版本.次版本.txt");
        assert_eq!(major.parse::<u16>().unwrap(), WIRE_VERSION, "fixtures 里有别的主版本的文件 {file}：升主版本时删掉旧的");
        let minor: u16 = minor.parse().unwrap();
        for line in std::fs::read_to_string(&path).unwrap().lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
            let (name, hex) = line.split_once(' ').expect("每行是 名字 十六进制");
            out.push((minor, name.to_string(), hex_decode(hex.trim()).expect("十六进制")));
        }
    }
    out.sort_by_key(|(m, _, _)| *m);
    out
}

/// FP-7.1-01：已有消息的编码不变，存着的都能解码。
#[test]
fn existing_messages_keep_their_encoding() {
    let fixtures = load_fixtures();
    let samples = encoded_samples();
    let bless = std::env::var("NEXUS_BLESS").is_ok_and(|v| v == "1");
    for (minor, name, bytes) in &fixtures {
        let ok = *minor <= WIRE_MINOR;
        assert!(ok, "fixtures 里有比当前次版本 {WIRE_MINOR} 新的文件");
        assert!(round_trips(name, bytes), "{WIRE_VERSION}.{minor} 的 {name} 解码不了或者再编码不一样");
        if let Some(now) = samples.get(name.as_str()) {
            assert_eq!(
                hex_encode(now),
                hex_encode(bytes),
                "{name} 的编码和 {WIRE_VERSION}.{minor} 里存着的不同：这是不兼容的改动（见 docs/protocol.md）"
            );
        }
    }
    let known: std::collections::BTreeSet<&str> = fixtures.iter().map(|(_, n, _)| n.as_str()).collect();
    let new: Vec<(&str, &Vec<u8>)> = samples.iter().filter(|(n, _)| !known.contains(*n)).map(|(n, b)| (*n, b)).collect();
    if new.is_empty() {
        return;
    }
    let file = fixtures_dir().join(format!("{WIRE_VERSION}.{WIRE_MINOR}.txt"));
    if bless {
        std::fs::create_dir_all(fixtures_dir()).unwrap();
        let mut text = std::fs::read_to_string(&file).unwrap_or_else(|_| {
            format!("# 协议 {WIRE_VERSION}.{WIRE_MINOR} 新增的消息的编码（tests/compat.rs 生成，不要手改）\n")
        });
        for (n, b) in &new {
            text.push_str(&format!("{n} {}\n", hex_encode(b)));
        }
        std::fs::write(&file, text).unwrap();
    } else {
        let names: Vec<&str> = new.iter().map(|(n, _)| *n).collect();
        panic!(
            "这些消息还没有 fixtures：{names:?}。如果是这个次版本新加的，用 NEXUS_BLESS=1 生成 {}",
            file.display()
        );
    }
}

/// FP-7.1-02、03：不认识的请求体、回应体、错误码。
#[test]
fn unknown_messages_are_reported_not_fatal() {
    // 一个「以后」的请求：种类编号超出现在的范围。
    let mut header = RequestHeader::new(3, Principal::Device, &Request::NodeInfo);
    let bytes = postcard::to_allocvec(&header).unwrap();
    // 请求体是最后一个字段：长度 1、内容是种类编号。换成一个很大的编号。
    let mut future = bytes.clone();
    let last = future.len() - 1;
    future[last] = 120;
    header = postcard::from_bytes(&future).expect("请求头本身照样能读");
    let e = header.request("home（Nexus 0.1.0）").unwrap_err();
    assert_eq!(e.code, ErrorCode::UnsupportedVersion);
    assert!(e.message.contains("home（Nexus 0.1.0）") && e.message.contains("升级"), "{}", e.message);

    let env = ResponseEnvelope::new(&Response::Ok);
    let mut b = postcard::to_allocvec(&env).unwrap();
    let last = b.len() - 1;
    b[last] = 120;
    let opened = postcard::from_bytes::<ResponseEnvelope>(&b).unwrap().open();
    match opened {
        Response::Error(e) => {
            assert_eq!(e.code, ErrorCode::UnsupportedVersion);
            assert!(e.message.contains("较新"), "{}", e.message);
        }
        other => panic!("{other:?}"),
    }

    // 以后的错误码：当作未知错误，说明保留。
    let mut err = postcard::to_allocvec(&WireError::new(ErrorCode::Denied, "说明")).unwrap();
    err[0] = 60;
    let decoded: WireError = postcard::from_bytes(&err).unwrap();
    assert_eq!(decoded.code, ErrorCode::Unknown);
    assert_eq!(decoded.message, "说明");
}
