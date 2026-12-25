//! TestSystem tests of the experimental authority store; no live serving path.
use super::*;
use crate::task_authority_store::{AuthorityStore, StoreError, KEY_AUTHORITY, MAX_SNAPSHOT_BYTES};
use nexus_core_proto::job::JobStatus;
use nexus_core_proto::task_authority::{Grant, Receipt, Fence, View};
use std::collections::BTreeSet;

const A: NodeId = NodeId([1; 32]);
const S: NodeId = NodeId([2; 32]);
const T: NodeId = NodeId([3; 32]);
const X: NodeId = NodeId([4; 32]);

fn grant() -> Grant {
    Grant { submitter: S, target: T, capability: "echo".into() }
}

fn view<'a>(members: &'a BTreeSet<NodeId>, grants: &'a BTreeSet<Grant>, version: u64) -> View<'a> {
    View { root: PublicKey([9; 32]), authority: A, members, grants,
        policy_revision: 1, roster_version: version, roster_digest: [version as u8; 32] }
}

fn submit(store: &mut AuthorityStore, sys: &TestSystem, v: &View<'_>, id: &str, now: Timestamp)
    -> Result<Receipt, StoreError> {
    store.apply(sys, v, now, |s|
        s.submit(v, S, T, "echo".into(), b"payload".to_vec(), "key".into(), id.into(), 0, now))
}

// covers: R261
#[test]
fn restart_preserves_receipt_and_fenced_claim_without_direct_store_touch() {
    let sys = TestSystem(Rc::new(TestState::default()));
    sys.store_put("jobs-v1", b"legacy sentinel").unwrap();
    let members = BTreeSet::from([A, S, T, X]);
    let grants = BTreeSet::from([grant()]);
    let v = view(&members, &grants, 1);
    assert!(matches!(AuthorityStore::open(&sys, &v, Timestamp(0)), Err(StoreError::Missing)));
    let mut store = AuthorityStore::create(&sys, &v).unwrap();
    let accepted = submit(&mut store, &sys, &v, "job", Timestamp(1)).unwrap();
    assert_eq!(accepted.job.status, JobStatus::Queued);
    drop(store);
    let mut store = AuthorityStore::open(&sys, &v, Timestamp(2)).unwrap();
    assert_eq!(submit(&mut store, &sys, &v, "other", Timestamp(2)).unwrap(), accepted);
    let claimed = store.apply(&sys, &v, Timestamp(3), |s|
        s.claim(&v, T, "job", "worker".into(), [7; 32], Timestamp(3), 1000)).unwrap();
    drop(store);
    let mut store = AuthorityStore::open(&sys, &v, Timestamp(4)).unwrap();
    let bad = Fence { job_id: "job", worker: "worker", attempt: 1, token: [8; 32] };
    assert!(matches!(store.apply(&sys, &v, Timestamp(4), |s|
        s.complete(&v, T, &bad, b"bad".to_vec(), Timestamp(4))), Err(StoreError::Rejected(_))));
    let good = Fence { token: claimed.token, ..bad };
    store.apply(&sys, &v, Timestamp(5), |s|
        s.complete(&v, T, &good, b"ok".to_vec(), Timestamp(5))).unwrap();
    drop(store);
    let mut store = AuthorityStore::open(&sys, &v, Timestamp(6)).unwrap();
    let receipt = store.apply(&sys, &v, Timestamp(6), |s| s.status(&v, S, "job", Timestamp(6))).unwrap();
    assert_eq!(receipt.job.result, Some(b"ok".to_vec()));
    assert_eq!(sys.store_get("jobs-v1").unwrap(), Some(b"legacy sentinel".to_vec()));
}

// covers: R261
#[test]
fn ambiguous_submit_and_claim_failures_poison_until_reopen() {
    let members = BTreeSet::from([A, S, T]);
    let grants = BTreeSet::from([grant()]);
    let v = view(&members, &grants, 1);
    for mode in [1, 2] {
        let sys = TestSystem(Rc::new(TestState::default()));
        let mut store = AuthorityStore::create(&sys, &v).unwrap();
        sys.0.fail_authority_write.set(mode);
        assert_eq!(submit(&mut store, &sys, &v, "first", Timestamp(1)), Err(StoreError::WriteUncertain));
        sys.0.fail_authority_write.set(0);
        assert_eq!(submit(&mut store, &sys, &v, "retry", Timestamp(2)), Err(StoreError::WriteUncertain));
        drop(store);
        let mut store = AuthorityStore::open(&sys, &v, Timestamp(2)).unwrap();
        let retry = submit(&mut store, &sys, &v, "retry", Timestamp(2)).unwrap();
        assert_eq!(retry.job.id, if mode == 1 { "retry" } else { "first" });
        sys.0.fail_authority_write.set(mode);
        assert!(matches!(store.apply(&sys, &v, Timestamp(3), |s|
            s.claim(&v, T, &retry.job.id, "worker".into(), [7; 32], Timestamp(3), 1000)),
            Err(StoreError::WriteUncertain)));
        sys.0.fail_authority_write.set(0);
        assert!(matches!(store.apply(&sys, &v, Timestamp(4), |s|
            s.status(&v, S, &retry.job.id, Timestamp(4))), Err(StoreError::WriteUncertain)));
        drop(store);
        let mut store = AuthorityStore::open(&sys, &v, Timestamp(1003)).unwrap();
        let receipt = store.apply(&sys, &v, Timestamp(1003), |s|
            s.status(&v, S, &retry.job.id, Timestamp(1003))).unwrap();
        if mode == 1 {
            assert_eq!(receipt.job.status, JobStatus::Queued);
            assert_eq!(receipt.job.attempts, 0);
        } else {
            assert_eq!(receipt.job.status, JobStatus::Failed);
            assert_eq!(receipt.job.attempts, 1);
            assert_eq!(receipt.job.error.unwrap().code, "outcome_unknown");
            assert!(matches!(store.apply(&sys, &v, Timestamp(1004), |s|
                s.claim(&v, T, &retry.job.id, "worker".into(), [8; 32], Timestamp(1004), 1000)),
                Err(StoreError::Rejected(_))));
        }
    }
}

// covers: R261
#[test]
fn rejected_operation_persists_verified_revocation_and_prevents_old_roster() {
    let sys = TestSystem(Rc::new(TestState::default()));
    let members = BTreeSet::from([A, S, T]);
    let revoked = BTreeSet::from([A, S]);
    let grants = BTreeSet::from([grant()]);
    let v = view(&members, &grants, 1);
    let newer = view(&revoked, &grants, 2);
    let mut store = AuthorityStore::create(&sys, &v).unwrap();
    submit(&mut store, &sys, &v, "job", Timestamp(1)).unwrap();
    assert!(matches!(store.apply(&sys, &newer, Timestamp(2), |s|
        s.claim(&newer, T, "job", "worker".into(), [7; 32], Timestamp(2), 1000)),
        Err(StoreError::Rejected(_))));
    drop(store);
    assert!(matches!(AuthorityStore::open(&sys, &v, Timestamp(3)), Err(StoreError::Rejected(_))));
    let mut store = AuthorityStore::open(&sys, &newer, Timestamp(3)).unwrap();
    let receipt = store.apply(&sys, &newer, Timestamp(3), |s| s.status(&newer, S, "job", Timestamp(3))).unwrap();
    assert_eq!(receipt.job.attempts, 0);
    assert_eq!(receipt.job.error.unwrap().code, "grant_unverified");
}

// covers: R261
#[test]
fn malformed_oversized_or_wrong_identity_never_reinitialize() {
    let sys = TestSystem(Rc::new(TestState::default()));
    let members = BTreeSet::from([A, S, T]);
    let grants = BTreeSet::from([grant()]);
    let v = view(&members, &grants, 1);
    assert!(matches!(AuthorityStore::decode(&vec![0; MAX_SNAPSHOT_BYTES + 1], &v), Err(StoreError::TooLarge)));
    sys.store_put(KEY_AUTHORITY, b"not postcard").unwrap();
    assert!(matches!(AuthorityStore::open(&sys, &v, Timestamp(0)), Err(StoreError::InvalidSnapshot)));
    assert!(matches!(AuthorityStore::create(&sys, &v), Err(StoreError::AlreadyExists)));
    assert_eq!(sys.store_get(KEY_AUTHORITY).unwrap(), Some(b"not postcard".to_vec()));
    sys.0.store.borrow_mut().remove(KEY_AUTHORITY);
    AuthorityStore::create(&sys, &v).unwrap();
    let wrong = View { root: PublicKey([8; 32]), ..view(&members, &grants, 1) };
    assert!(matches!(AuthorityStore::open(&sys, &wrong, Timestamp(0)), Err(StoreError::InvalidSnapshot)));
    let mut trailing = sys.store_get(KEY_AUTHORITY).unwrap().unwrap();
    trailing.push(0);
    assert!(matches!(AuthorityStore::decode(&trailing, &v), Err(StoreError::InvalidSnapshot)));
}

// covers: R261
#[test]
fn typed_owner_uses_signed_roster_and_local_policy_not_reachability() {
    use crate::task_authority::{AuthorityError, AuthorityPolicy, AuthorityService, OpenMode, OwnerReply, OwnerRequest};
    use nexus_core_proto::roster::{Device, DeviceRole, Roster};
    let sys = TestSystem(Rc::new(TestState::default()));
    let root = SecretKey::from_seed([19; 32]);
    let make_roster = |version, devices: Vec<NodeId>| Roster {
        root: root.public(), version, devices: devices.into_iter().enumerate().map(|(i, node_id)| Device {
            node_id, name: format!("node-{i}"), role: DeviceRole::Admin, added_at: Timestamp(0),
        }).collect(), revoked_agents: vec![], web_keys: vec![], anchor: None,
    }.sign(&root);
    let signed = make_roster(1, vec![A, S, T, X]);
    let policy = || AuthorityPolicy { root: root.public(), authority: A, revision: 1,
        grants: BTreeSet::from([grant()]) };
    let submit = || OwnerRequest::Submit { target: T, capability: "echo".into(),
        input: b"payload".to_vec(), key: "key".into(), ttl_ms: 0 };
    let mut service = AuthorityService::open(&sys, policy(), root.public(), A, &signed, OpenMode::Initialize).unwrap();
    let web = Principal::Web { session: WebSession {
        credential_id: vec![1], browser: S, label: "browser".into(), issuer: A,
        issued_at: Timestamp(0), not_after: Timestamp(1000),
    }.sign(&root) };
    assert_eq!(service.owner(&sys, root.public(), A, &signed, S, &web, submit()),
        Err(AuthorityError::Denied));
    // Roster member X is an administrator, but does not have this exact task grant.
    assert_eq!(service.owner(&sys, root.public(), A, &signed, X, &Principal::Device, submit()),
        Err(AuthorityError::Rejected));
    assert_eq!(service.owner(&sys, PublicKey([0; 32]), A, &signed, S, &Principal::Device, submit()),
        Err(AuthorityError::Denied));
    sys.0.fail_authority_write.set(2);
    assert_eq!(service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, submit()),
        Err(AuthorityError::WriteUncertain));
    sys.0.fail_authority_write.set(0);
    assert_eq!(service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, submit()),
        Err(AuthorityError::WriteUncertain));
    drop(service);
    let mut service = AuthorityService::open(&sys, policy(), root.public(), A, &signed, OpenMode::Resume).unwrap();
    let OwnerReply::Receipt(receipt) = service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, submit()).unwrap() else {
        panic!("expected receipt")
    };
    assert_eq!(receipt.job.status, JobStatus::Queued);
    assert_eq!(receipt.target, T);
    let status = || OwnerRequest::Status { id: receipt.job.id.clone() };
    assert_eq!(service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, status()),
        Ok(OwnerReply::Receipt(receipt.clone())));
    assert_eq!(service.owner(&sys, root.public(), A, &signed, X, &Principal::Device, status()),
        Err(AuthorityError::Rejected));
    let revoked = make_roster(2, vec![A, S, X]);
    let OwnerReply::Receipt(rejected) = service.owner(&sys, root.public(), A, &revoked, S, &Principal::Device, status()).unwrap() else {
        panic!("expected receipt")
    };
    assert_eq!(rejected.job.error.unwrap().code, "grant_unverified");
    assert_eq!(service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, status()),
        Err(AuthorityError::Rejected));
}

// covers: R261
#[test]
fn node_owner_rpc_startup_disable_and_reenable_fence_old_queue() {
    use crate::task_authority::{AuthorityPolicy, StartupConfig, OpenMode, OwnerReply, OwnerRequest};
    use nexus_core_proto::roster::{Device, DeviceRole, Roster};
    let sys = TestSystem(Rc::new(TestState::default()));
    let root = SecretKey::from_seed([23; 32]);
    let signed = Roster { root: root.public(), version: 1,
        devices: [A, S, T, X].into_iter().enumerate().map(|(i, node_id)| Device {
            node_id, name: format!("node-{i}"), role: DeviceRole::Admin, added_at: Timestamp(0),
        }).collect(), revoked_agents: vec![], web_keys: vec![], anchor: None,
    }.sign(&root);
    save(&sys, KEY_ROOT_PUB, &root.public()).unwrap();
    save(&sys, KEY_ROSTER, &signed).unwrap();
    let policy = |revision, mode| StartupConfig { policy: AuthorityPolicy {
        root: root.public(), authority: A, revision, grants: BTreeSet::from([grant()]),
    }, mode };
    let transport = || TestTransport { id: 1, network: None };
    let submit = || OwnerRequest::Submit { target: T, capability: "echo".into(),
        input: b"payload".to_vec(), key: "key".into(), ttl_ms: 0 };
    let rpc = |node: &Node<TestTransport, TestSystem>, peer, request| {
        let body = Request::TaskAuthorityOwner(request);
        node.handle_rpc(peer, RequestHeader::new(1, Principal::Device, &body), body)
    };
    let node = Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(policy(1, OpenMode::Initialize))).unwrap();
    assert!(matches!(rpc(&node, X, submit()), Dispatch::Reply(Response::Error(_))));
    let Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(receipt))) = rpc(&node, S, submit()) else {
        panic!("expected queued owner receipt")
    };
    assert_eq!(receipt.job.status, JobStatus::Queued);
    drop(node);
    let node = Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(policy(1, OpenMode::Resume))).unwrap();
    assert!(matches!(rpc(&node, S, submit()), Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(ref r))) if r == &receipt));
    drop(node);
    let node = Node::new(transport(), sys.clone(), "authority").unwrap();
    assert!(matches!(rpc(&node, S, submit()), Dispatch::Reply(Response::Error(_))));
    drop(node);
    assert!(Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(policy(1, OpenMode::Resume))).is_err());
    assert!(Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(policy(2, OpenMode::Resume))).is_err());
    let node = Node::new_with_task_authority(transport(), sys, "authority", false,
        Some(policy(3, OpenMode::Resume))).unwrap();
    let Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(rejected))) = rpc(&node, S,
        OwnerRequest::Status { id: receipt.job.id.clone() }) else { panic!("expected terminal receipt") };
    assert_eq!(rejected.job.status, JobStatus::Failed);
    assert_eq!(rejected.job.error.unwrap().code, "grant_unverified");
}

// covers: R261
#[test]
fn typed_target_claim_next_restart_and_echo_settlement() {
    use crate::task_authority::{AuthorityError, AuthorityPolicy, AuthorityService, OpenMode,
        OwnerRequest, OwnerReply, TargetFence, TargetReply, TargetRequest};
    use nexus_core_proto::roster::{Device, DeviceRole, Roster};
    let sys = TestSystem(Rc::new(TestState::default()));
    let root = SecretKey::from_seed([29; 32]);
    let signed = Roster { root: root.public(), version: 1,
        devices: [A, S, T, X].into_iter().enumerate().map(|(i, node_id)|
            Device { node_id, name: format!("node-{i}"), role: DeviceRole::Admin, added_at: Timestamp(0) }).collect(),
        revoked_agents: vec![], web_keys: vec![], anchor: None,
    }.sign(&root);
    let policy = || AuthorityPolicy { root: root.public(), authority: A, revision: 1,
        grants: BTreeSet::from([grant()]) };
    let next = || TargetRequest::ClaimNext { capability: "echo".into(), worker: "local-echo".into(), lease_ms: 1000 };
    let mut service = AuthorityService::open(&sys, policy(), root.public(), A, &signed, OpenMode::Initialize).unwrap();
    let submit = OwnerRequest::Submit { target: T, capability: "echo".into(), input: b"payload".to_vec(), key: "key".into(), ttl_ms: 0 };
    let OwnerReply::Receipt(receipt) = service.owner(&sys, root.public(), A, &signed, S, &Principal::Device, submit).unwrap() else { panic!("receipt") };
    assert!(matches!(service.target(&sys, root.public(), A, &signed, X, &Principal::Device, next()), Err(AuthorityError::Rejected)));
    let web = Principal::Web { session: WebSession { credential_id: vec![1], browser: T, label: "browser".into(),
        issuer: A, issued_at: Timestamp(0), not_after: Timestamp(1000) }.sign(&root) };
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &web, next()), Err(AuthorityError::Denied)));
    sys.0.now_ms.set(1);
    let TargetReply::Claimed(Some(claim)) = service.target(&sys, root.public(), A, &signed, T, &Principal::Device, next()).unwrap() else { panic!("claim") };
    assert_eq!(claim.receipt.target, T);
    assert_eq!(claim.receipt.job.id, receipt.job.id);
    assert_eq!(claim.receipt.job.attempts, 1);
    assert_eq!(claim.receipt.job.capability, "echo");
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, next()), Ok(TargetReply::Claimed(None))));
    drop(service);
    sys.0.now_ms.set(2);
    let mut service = AuthorityService::open(&sys, policy(), root.public(), A, &signed, OpenMode::Resume).unwrap();
    let fence = |token, attempt| TargetFence { job_id: receipt.job.id.clone(), worker: "local-echo".into(), attempt, token };
    let complete = |token, attempt| TargetRequest::Complete { fence: fence(token, attempt), result: claim.receipt.job.input.clone() };
    assert!(matches!(service.target(&sys, root.public(), A, &signed, X, &Principal::Device, complete(claim.token, 1)), Err(AuthorityError::Rejected)));
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, complete([7;32], 1)), Err(AuthorityError::Rejected)));
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, complete(claim.token, 2)), Err(AuthorityError::Rejected)));
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device,
        TargetRequest::Renew { fence: fence(claim.token, 1), lease_ms: 1000 }), Ok(TargetReply::Accepted)));
    // Pure echo: no filesystem or command execution; only the fixed capability.
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, complete(claim.token, 1)), Ok(TargetReply::Accepted)));
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, complete(claim.token, 1)), Err(AuthorityError::Rejected)));
    let OwnerReply::Receipt(done) = service.owner(&sys, root.public(), A, &signed, S, &Principal::Device,
        OwnerRequest::Status { id: receipt.job.id.clone() }).unwrap() else { panic!("receipt") };
    assert_eq!(done.job.result, Some(b"payload".to_vec()));
    assert_eq!(done.job.attempts, 1);
    assert!(matches!(service.target(&sys, root.public(), A, &signed, T, &Principal::Device, next()), Ok(TargetReply::Claimed(None))));
}

 // covers: R261
#[test]
fn node_target_rpc_only_authenticated_device_can_claim_and_settle() {
    use crate::task_authority::{AuthorityPolicy, StartupConfig, OpenMode, OwnerReply, OwnerRequest, TargetFence, TargetReply, TargetRequest};
    use nexus_core_proto::roster::{Device, DeviceRole, Roster};
    let sys = TestSystem(Rc::new(TestState::default()));
    let root = SecretKey::from_seed([27;32]);
    let signed = Roster { root: root.public(), version: 1,
        devices: [A,S,T,X].into_iter().enumerate().map(|(i,node_id)| Device {
            node_id, name: format!("node-{i}"), role: DeviceRole::Admin, added_at: Timestamp(0),
        }).collect(), revoked_agents: vec![], web_keys: vec![], anchor: None,
    }.sign(&root);
    save(&sys, KEY_ROOT_PUB, &root.public()).unwrap();
    save(&sys, KEY_ROSTER, &signed).unwrap();
    let config = |mode| StartupConfig { policy: AuthorityPolicy {
        root: root.public(), authority: A, revision: 1, grants: BTreeSet::from([grant()]),
    }, mode };
    let transport = || TestTransport { id: 1, network: None };
    let rpc = |node: &Node<TestTransport, TestSystem>, peer, principal, body: Request| {
        node.handle_rpc(peer, RequestHeader::new(1, principal, &body), body)
    };
    let node = Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(config(OpenMode::Initialize))).unwrap();
    // No target Node exists during submission.
    let submit = || Request::TaskAuthorityOwner(OwnerRequest::Submit { target: T, capability: "echo".into(),
        input: b"payload".to_vec(), key: "rpc-key".into(), ttl_ms: 0 });
    let Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(receipt))) =
        rpc(&node,S,Principal::Device,submit()) else { panic!("owner receipt") };
    assert_eq!(receipt.job.status, JobStatus::Queued);
    drop(node);
    let node = Node::new_with_task_authority(transport(), sys.clone(), "authority", false,
        Some(config(OpenMode::Resume))).unwrap();
    assert!(matches!(rpc(&node,S,Principal::Device,submit()), Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(ref r))) if r == &receipt));
    let next = || Request::TaskAuthorityTarget { root: root.public(), authority: A, request: TargetRequest::ClaimNext { capability: "echo".into(), worker: "w".into(), lease_ms: 1000 } };
    let wrong_pin = Request::TaskAuthorityTarget { root: root.public(), authority: X, request: TargetRequest::ClaimNext { capability: "echo".into(), worker: "w".into(), lease_ms: 1000 } };
    assert!(matches!(rpc(&node,T,Principal::Device,wrong_pin), Dispatch::Reply(Response::Error(_))));
    assert!(matches!(rpc(&node,X,Principal::Device,next()), Dispatch::Reply(Response::Error(_))));
    let web = Principal::Web { session: WebSession { credential_id: vec![1], browser: T, label: "browser".into(),
        issuer: A, issued_at: Timestamp(0), not_after: Timestamp(1000) }.sign(&root) };
    assert!(matches!(rpc(&node,T,web,next()), Dispatch::Reply(Response::Error(_))));
    let Dispatch::Reply(Response::TaskAuthorityTarget(TargetReply::Claimed(Some(claim)))) =
        rpc(&node,T,Principal::Device,next()) else { panic!("claim") };
    assert_eq!(claim.receipt.target,T);
    assert_eq!(claim.receipt.job.id,receipt.job.id);
    let complete = || Request::TaskAuthorityTarget { root: root.public(), authority: A, request: TargetRequest::Complete { fence: TargetFence {
        job_id: receipt.job.id.clone(), worker: "w".into(), attempt: 1, token: claim.token
    }, result: claim.receipt.job.input.clone() } };
    assert!(matches!(rpc(&node,X,Principal::Device,complete()), Dispatch::Reply(Response::Error(_))));
    assert!(matches!(rpc(&node,T,Principal::Device,complete()), Dispatch::Reply(Response::TaskAuthorityTarget(TargetReply::Accepted))));
    assert!(matches!(rpc(&node,T,Principal::Device,complete()), Dispatch::Reply(Response::Error(_))));
    let Dispatch::Reply(Response::TaskAuthorityOwner(OwnerReply::Receipt(done))) =
        rpc(&node,S,Principal::Device,Request::TaskAuthorityOwner(OwnerRequest::Status { id: receipt.job.id.clone() })) else { panic!("done receipt") };
    assert_eq!(done.job.result,Some(b"payload".to_vec()));
    assert_eq!(done.job.attempts,1);
}
