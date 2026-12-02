// covers: R125
use super::*;
use crate::node_management::{AndroidCapture, AndroidCaptureObservation, ManagedPlatform};
use nexus_wire::management::{
    Activation, AppAction, AppSelector, ManagedAppRule, ManagementScope, PolicyConfig,
    PolicyOperationStatus, PolicyPublication, SignedPolicyPublication,
};
use std::sync::{Arc, Mutex};

const TARGET: NodeId = NodeId([1; 32]);
const OPERATION: [u8; 16] = [5; 16];
const CAPTURED: &str = "com.example.capture";
const BYPASSED: &str = "com.example.local";

struct CaptureAdapter {
    scope: AndroidCapture,
    protected: bool,
    activating: bool,
    rebuild: Option<AndroidCapture>,
}

impl CaptureAdapter {
    fn starting() -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            scope: AndroidCapture {
                full: false,
                bypass: [CAPTURED.into(), BYPASSED.into()].into_iter().collect(),
            },
            protected: true,
            activating: false,
            rebuild: None,
        }))
    }

    fn platform(state: &Arc<Mutex<Self>>) -> ManagedPlatform {
        let validate = state.clone();
        let observe = state.clone();
        let rebuild = state.clone();
        ManagedPlatform::new(Default::default, move |rule| {
            let AppSelector::AndroidPackage(name) = &rule.selector else {
                panic!("expected Android package");
            };
            let current = validate.lock().unwrap();
            if current.scope.full && !current.scope.bypass.contains(name) {
                Ok(Activation::HotUpdate)
            } else {
                Ok(Activation::VpnRebuild)
            }
        })
        .with_android_capture(
            move || {
                let current = observe.lock().unwrap();
                Some(AndroidCaptureObservation {
                    scope: current.scope.clone(),
                    protected: current.protected,
                    activating: current.activating,
                })
            },
            move |previous, desired| {
                let mut state = rebuild.lock().unwrap();
                assert_eq!(previous, &state.scope);
                assert!(state.rebuild.replace(desired.clone()).is_none());
                Ok(())
            },
        )
    }
}

fn load_target(
    system: TestSystem,
    platform: &Arc<Mutex<CaptureAdapter>>,
) -> Node<TestTransport, TestSystem> {
    let node = Node::new(
        TestTransport {
            id: 1,
            network: None,
        },
        system,
        "phone",
    )
    .unwrap();
    node.set_managed_platform(CaptureAdapter::platform(platform));
    node
}

fn setup() -> (
    Node<TestTransport, TestSystem>,
    SecretKey,
    Arc<Mutex<CaptureAdapter>>,
) {
    let system = TestSystem(Rc::default());
    let root = SecretKey::from_seed([2; 32]);
    let publisher = SecretKey::from_seed([3; 32]);
    let publisher_id = NodeId(publisher.public().0);
    let roster = Roster {
        root: root.public(),
        version: 1,
        devices: vec![
            Device {
                node_id: TARGET,
                name: "phone".into(),
                role: DeviceRole::Member,
                added_at: Timestamp(1),
            },
            Device {
                node_id: publisher_id,
                name: "publisher".into(),
                role: DeviceRole::Admin,
                added_at: Timestamp(2),
            },
        ],
        web_keys: Vec::new(),
        anchor: None,
        revoked_agents: Vec::new(),
    }
    .sign(&root);
    save(&system, KEY_ROOT_PUB, &root.public()).unwrap();
    save(&system, KEY_ROSTER, &roster).unwrap();
    let platform = CaptureAdapter::starting();
    let node = load_target(system, &platform);
    node.ctl_managed_grant_set("publisher", vec![ManagementScope::WritePolicy])
        .unwrap();
    (node, publisher, platform)
}

fn publish_capture(
    node: &Node<TestTransport, TestSystem>,
    publisher: &SecretKey,
) -> SignedPolicyPublication {
    let peer = NodeId(publisher.public().0);
    let grant = node
        .require_management_scope(peer, ManagementScope::WritePolicy)
        .unwrap();
    let candidate = PolicyConfig {
        app_routes: Some(vec![ManagedAppRule {
            selector: AppSelector::AndroidPackage(CAPTURED.into()),
            action: AppAction::Route(Outbound::Reject),
        }]),
        ..PolicyConfig::default()
    };
    let preview = node
        .managed_policy_preview(peer, grant.revision, 0, &candidate)
        .unwrap();
    assert_eq!(preview.activation, Activation::VpnRebuild);
    PolicyPublication {
        network: node.trust.borrow().root.unwrap(),
        publisher: peer,
        target: TARGET,
        operation_id: OPERATION,
        preview,
        candidate,
    }
    .sign(publisher)
    .unwrap()
}

#[test]
fn capture_confirmation_is_bound_to_publication_and_restart() {
    let (node, publisher, platform) = setup();
    let signed = publish_capture(&node, &publisher);
    let original = &signed.publication;
    let peer = original.publisher;
    let grant_revision = original.preview.grant_revision;
    assert_eq!(
        node.managed_policy_apply(peer, grant_revision, &signed)
            .unwrap()
            .status,
        PolicyOperationStatus::AwaitingLocalConfirmation
    );
    let mut conflicting = original.clone();
    conflicting.candidate.app_routes.as_mut().unwrap()[0].action =
        AppAction::Route(Outbound::Direct);
    conflicting.preview.config_digest =
        nexus_drive_core::Hash::of(&postcard::to_allocvec(&conflicting.candidate).unwrap()).0;
    let conflicting = conflicting.sign(&publisher).unwrap();
    assert_eq!(
        node.managed_policy_apply(peer, grant_revision, &conflicting)
            .unwrap_err()
            .code,
        ErrorCode::InvalidState
    );
    let system = node.system.clone();
    drop(node);
    assert!(managed_android_capture_plan(&system, true)
        .unwrap()
        .is_none());

    let node = load_target(system.clone(), &platform);
    node.reconcile_managed_capture_startup().unwrap();
    let pending = node.managed_policy_pending().unwrap().unwrap();
    assert_eq!(&pending.publication, original);
    assert!(!pending.confirmed);
    assert!(platform.lock().unwrap().rebuild.is_none());
    assert_eq!(
        node.managed_policy_confirm(peer, OPERATION, true)
            .unwrap()
            .status,
        PolicyOperationStatus::AwaitingLocalConfirmation
    );
    assert_eq!(node.managed_policy_revision(), 0);
    assert!(node.managed_policy_pending().unwrap().unwrap().confirmed);

    let plan = managed_android_capture_plan(&system, true)
        .unwrap()
        .unwrap();
    assert!(plan.activating && plan.scope.full);
    assert_eq!(plan.scope.bypass, [BYPASSED.into()].into_iter().collect());
    let fallback = managed_android_capture_plan(&system, false)
        .unwrap()
        .unwrap();
    assert!(!fallback.activating && !fallback.scope.full);
    {
        let mut android = platform.lock().unwrap();
        assert_eq!(android.rebuild.as_ref(), Some(&plan.scope));
        android.scope = plan.scope;
        android.activating = true;
    }
    drop(node);
    let node = load_target(system.clone(), &platform);
    node.reconcile_managed_capture_startup().unwrap();
    assert_eq!(node.managed_policy_revision(), 1);
    assert!(node.managed_policy_pending().unwrap().is_none());
    assert_eq!(managed_android_capture(&system).unwrap(), [CAPTURED]);
    let applied = node
        .managed_policy_apply(peer, grant_revision, &signed)
        .unwrap();
    assert_eq!(applied.status, PolicyOperationStatus::Applied);
    assert_eq!(applied.active_revision, 1);
    assert_eq!(
        node.managed_policy_get(false).unwrap().config,
        original.candidate
    );
    assert!(reset_managed_android_capture(&system).is_err());

    let clear = PolicyConfig::default();
    let preview = node
        .managed_policy_preview(peer, grant_revision, 1, &clear)
        .unwrap();
    let remove_assignments = PolicyPublication {
        operation_id: [6; 16],
        preview,
        candidate: clear,
        ..original.clone()
    }
    .sign(&publisher)
    .unwrap();
    let receipt = node
        .managed_policy_apply(peer, grant_revision, &remove_assignments)
        .unwrap();
    assert_eq!(receipt.status, PolicyOperationStatus::Applied);
    assert!(managed_android_capture(&system).unwrap().is_empty());
    assert!(
        managed_android_capture_plan(&system, false)
            .unwrap()
            .unwrap()
            .scope
            .full
    );
    drop(node);
    reset_managed_android_capture(&system).unwrap();
    assert!(managed_android_capture_plan(&system, false)
        .unwrap()
        .is_none());
}

#[test]
fn revoked_grant_after_confirmation_restores_original_capture() {
    let (node, publisher, platform) = setup();
    let signed = publish_capture(&node, &publisher);
    let peer = signed.publication.publisher;
    node.managed_policy_apply(peer, signed.publication.preview.grant_revision, &signed)
        .unwrap();
    node.managed_policy_confirm(peer, OPERATION, true).unwrap();
    let system = node.system.clone();
    let original = platform.lock().unwrap().scope.clone();
    let requested = managed_android_capture_plan(&system, true)
        .unwrap()
        .unwrap();
    node.ctl_managed_grant_set("publisher", vec![]).unwrap();
    {
        let mut android = platform.lock().unwrap();
        android.scope = requested.scope;
        android.activating = true;
    }
    drop(node);
    let node = load_target(system.clone(), &platform);
    assert!(node.reconcile_managed_capture_startup().is_err());
    assert_eq!(node.managed_policy_revision(), 0);
    assert!(node.managed_policy_pending().unwrap().is_none());
    let rejected = node.managed_policy_operation(OPERATION, peer).unwrap();
    assert_eq!(rejected.status, PolicyOperationStatus::Rejected);
    assert_eq!(rejected.error.unwrap().code, ErrorCode::Denied);
    let recovery = managed_android_capture_plan(&system, true)
        .unwrap()
        .unwrap();
    assert!(!recovery.activating);
    assert_eq!(recovery.scope, original);
    {
        let mut android = platform.lock().unwrap();
        android.scope = recovery.scope;
        android.activating = false;
    }
    node.reconcile_managed_capture_startup().unwrap();
    assert!(managed_android_capture_plan(&system, true)
        .unwrap()
        .is_none());
}

#[test]
fn approval_requires_durable_write_and_current_protection() {
    let (node, publisher, platform) = setup();
    let signed = publish_capture(&node, &publisher);
    let peer = signed.publication.publisher;
    node.managed_policy_apply(peer, signed.publication.preview.grant_revision, &signed)
        .unwrap();
    node.system.0.fail_route_write.set(true);
    assert!(node.managed_policy_confirm(peer, OPERATION, true).is_err());
    assert!(!node.managed_policy_pending().unwrap().unwrap().confirmed);
    assert!(platform.lock().unwrap().rebuild.is_none());

    node.system.0.fail_route_write.set(false);
    platform.lock().unwrap().protected = false;
    let rejected = node.managed_policy_confirm(peer, OPERATION, true).unwrap();
    assert_eq!(rejected.status, PolicyOperationStatus::Rejected);
    assert!(platform.lock().unwrap().rebuild.is_none());
    assert!(node.managed_policy_pending().unwrap().is_none());
    assert_eq!(node.managed_policy_revision(), 0);
}

#[test]
fn owner_must_preview_again_if_the_current_exclusions_change() {
    let (node, publisher, platform) = setup();
    let signed = publish_capture(&node, &publisher);
    let peer = signed.publication.publisher;
    let grant_revision = signed.publication.preview.grant_revision;
    node.managed_policy_apply(peer, grant_revision, &signed)
        .unwrap();
    platform
        .lock()
        .unwrap()
        .scope
        .bypass
        .insert("com.example.added".into());
    let rejected = node.managed_policy_confirm(peer, OPERATION, true).unwrap();
    assert_eq!(rejected.status, PolicyOperationStatus::Rejected);
    assert!(platform.lock().unwrap().rebuild.is_none());
    assert_eq!(node.managed_policy_revision(), 0);
}

#[test]
fn managed_assignments_preserve_other_identified_legacy_routes() {
    let (node, publisher, platform) = setup();
    let signed = publish_capture(&node, &publisher);
    let peer = signed.publication.publisher;
    let grant_revision = signed.publication.preview.grant_revision;
    node.managed_policy_apply(peer, grant_revision, &signed)
        .unwrap();
    node.managed_policy_confirm(peer, OPERATION, true).unwrap();
    {
        let mut android = platform.lock().unwrap();
        android.scope = android.rebuild.take().unwrap();
        android.activating = true;
    }
    node.reconcile_managed_capture_startup().unwrap();
    let target = Target::parse("192.0.2.1:443").unwrap();
    let legacy = Outbound::Socks5("127.0.0.1:10080".into());
    let known = TunRouting::Application {
        outbound: Some(legacy.clone()),
        app_id: Some("other.app".into()),
    };
    assert_eq!(
        node.managed_route_decision(&target, &known),
        (route::Decision::Default(legacy.clone()), true)
    );
    let unknown = TunRouting::Application {
        outbound: Some(legacy),
        app_id: None,
    };
    assert_eq!(
        node.managed_route_decision(&target, &unknown),
        (route::Decision::Default(Outbound::Reject), true)
    );
}
