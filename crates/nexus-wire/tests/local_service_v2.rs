// covers: R300 F300-3
use nexus_core_proto::NodeId;
use nexus_wire::{CtlRequest, CtlResponse, LocalServiceRegistrationV2, WIRE_MINOR};

#[test]
fn wire_minor_is_37_and_v2_ctl_variants_roundtrip() {
    assert_eq!(WIRE_MINOR, 37);
    let req = CtlRequest::LocalServiceRegistrationsV2;
    let bytes = postcard::to_allocvec(&req).unwrap();
    assert_eq!(bytes, [0xb0, 0x01]); // stable 19.36 control variant index
    assert_eq!(postcard::from_bytes::<CtlRequest>(&bytes).unwrap(), req);
    // 旧请求/回应仍可编码解码
    let old_req = CtlRequest::LocalServiceRegistrations;
    let old_bytes = postcard::to_allocvec(&old_req).unwrap();
    assert_eq!(old_bytes, [0x79]);
    assert_eq!(postcard::from_bytes::<CtlRequest>(&old_bytes).unwrap(), old_req);
    let row = LocalServiceRegistrationV2 {
        name: "adb-pair".into(),
        protocol: "tcp".into(),
        host: "192.168.1.23".parse().unwrap(),
        port: 37099,
        revision: NodeId([7u8; 32]),
    };
    let resp = CtlResponse::LocalServiceRegistrationsV2(vec![row.clone()]);
    let bytes = postcard::to_allocvec(&resp).unwrap();
    assert_eq!(bytes[0], 0x6d); // stable 19.36 control variant index
    assert_eq!(postcard::from_bytes::<CtlResponse>(&bytes).unwrap(), resp);
    let old_resp = CtlResponse::LocalServiceRegistrations(vec![]);
    let old_bytes = postcard::to_allocvec(&old_resp).unwrap();
    assert_eq!(old_bytes, [0x52, 0x00]);
    assert_eq!(postcard::from_bytes::<CtlResponse>(&old_bytes).unwrap(), old_resp);
}

// covers: R261
#[test]
fn task_authority_owner_ctl_variants_roundtrip() {
    use nexus_core_proto::job::Job;
    use nexus_core_proto::task_authority::{OwnerReply, OwnerRequest, Receipt};
    use nexus_core_proto::Timestamp;

    let authority = NodeId([1u8; 32]);
    let target = NodeId([2u8; 32]);
    let requests = [
        OwnerRequest::Submit {
            target,
            capability: "echo".into(),
            input: vec![1, 2, 3],
            key: "retry-key".into(),
            ttl_ms: 5_000,
        },
        OwnerRequest::Status { id: "0102".into() },
        OwnerRequest::Cancel { id: "0102".into() },
    ];
    for request in requests {
        let req = CtlRequest::TaskAuthorityOwner { authority, request };
        let bytes = postcard::to_allocvec(&req).unwrap();
        assert_eq!(postcard::from_bytes::<CtlRequest>(&bytes).unwrap(), req);
    }

    let job = Job::new(
        "0102".into(), "echo".into(), "owner".into(), vec![1, 2, 3],
        Some("retry-key".into()), Timestamp(1), 5_000,
    ).unwrap();
    let replies = [
        OwnerReply::Receipt(Box::new(Receipt { authority, target, job })),
        OwnerReply::Canceled,
    ];
    for reply in replies {
        let resp = CtlResponse::TaskAuthorityOwner(reply);
        let bytes = postcard::to_allocvec(&resp).unwrap();
        assert_eq!(postcard::from_bytes::<CtlResponse>(&bytes).unwrap(), resp);
    }
}

#[test]
fn authority_target_wire_and_ctl_roundtrip_redacts_tokens() {
    use nexus_core_proto::{PublicKey, task_authority::{TargetFence, TargetRequest, TargetReply}};
    let request = TargetRequest::Renew { fence: TargetFence { job_id: "job".into(), worker: "worker".into(), attempt: 1, token: [99; 32] }, lease_ms: 1000 };
    let ctl = CtlRequest::TaskAuthorityTarget { root: PublicKey([1;32]), authority: NodeId([2;32]), request: request.clone() };
    assert_eq!(postcard::from_bytes::<CtlRequest>(&postcard::to_allocvec(&ctl).unwrap()).unwrap(), ctl);
    let rpc = nexus_wire::Request::TaskAuthorityTarget { root: PublicKey([1;32]), authority: NodeId([2;32]), request };
    assert_eq!(postcard::from_bytes::<nexus_wire::Request>(&postcard::to_allocvec(&rpc).unwrap()).unwrap(), rpc);
    assert!(format!("{rpc:?}").contains("Renew(redacted)"));
    assert!(!format!("{rpc:?}").contains("token"));
    let reply = CtlResponse::TaskAuthorityTarget(TargetReply::Accepted);
    assert_eq!(postcard::from_bytes::<CtlResponse>(&postcard::to_allocvec(&reply).unwrap()).unwrap(), reply);
}

#[test]
fn task_authority_owner_bound_v2_context_and_status_roundtrip() {
    use nexus_core_proto::{
        task_authority::{OwnerReply, OwnerRequest},
        PublicKey,
    };

    let root = PublicKey([1; 32]);
    let owner = NodeId([2; 32]);
    let boot = [3; 16];
    let roster_generation = 4;
    let authority = NodeId([5; 32]);
    let request = OwnerRequest::Status { id: "0102".into() };
    let cases = [
        (CtlRequest::TaskAuthorityOwnerV2 { root, authority, request: request.clone() }, [0xb3, 0x01]),
        (CtlRequest::TaskAuthorityOwnerContext, [0xb4, 0x01]),
        (CtlRequest::TaskAuthorityOwnerBoundV2 { root, owner, boot, roster_generation, authority, request }, [0xb5, 0x01]),
    ];
    for (req, prefix) in cases {
        let bytes = postcard::to_allocvec(&req).unwrap();
        assert_eq!(&bytes[..2], &prefix);
        assert_eq!(postcard::from_bytes::<CtlRequest>(&bytes).unwrap(), req);
    }

    let replies = [
        (CtlResponse::TaskAuthorityOwnerV2 { root, authority, reply: OwnerReply::Canceled }, 0x70),
        (CtlResponse::TaskAuthorityOwnerContext { root, owner, boot, roster_generation }, 0x71),
    ];
    for (reply, prefix) in replies {
        let bytes = postcard::to_allocvec(&reply).unwrap();
        assert_eq!(bytes[0], prefix);
        assert_eq!(postcard::from_bytes::<CtlResponse>(&bytes).unwrap(), reply);
    }
}
