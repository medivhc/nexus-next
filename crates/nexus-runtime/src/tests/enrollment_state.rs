// covers: R122, R123
use super::*;
use nexus_fabric::enrollment::{
    EnrollmentError, EnrollmentOperation, EnrollmentReply, EnrollmentStore,
};
use nexus_sys::NoProc;
use nexus_wire::enrollment::{
    EnrollmentCommand as Cmd, EnrollmentReport as Report, EnrollmentState as State, ProviderSource,
};
use std::net::{IpAddr, SocketAddr};

#[derive(Default)]
struct Discovery {
    now: Cell<u64>,
    disabled: Cell<bool>,
    stores: RefCell<BTreeMap<String, EnrollmentStore>>,
}

struct EnrollmentTransport {
    identity: NodeId,
    discovery: Rc<Discovery>,
}

impl Transport for EnrollmentTransport {
    type Conn = TestConnection;

    fn node_id(&self) -> NodeId {
        self.identity
    }
    fn local_hint(&self) -> String {
        format!("fixture-hint-{}", self.identity.short())
    }
    fn add_hint(&self, _: NodeId, _: &str) {}
    async fn connect(&self, _: NodeId, _: Proto) -> io::Result<Self::Conn> {
        unreachable!()
    }
    async fn accept(&self) -> io::Result<(Self::Conn, Proto)> {
        unreachable!()
    }

    async fn enrollment_exchange(
        &self,
        base: &str,
        request: EnrollmentOperation,
    ) -> Result<EnrollmentReply, EnrollmentError> {
        if self.discovery.disabled.get() {
            return Err(EnrollmentError::Unavailable);
        }
        self.discovery
            .stores
            .borrow_mut()
            .entry(base.into())
            .or_default()
            .exchange(self.discovery.now.get(), request)
    }
}

struct EnrollmentSystem {
    time: Rc<Discovery>,
    counter: Cell<u8>,
    saved: RefCell<BTreeMap<String, Vec<u8>>>,
    audit: RefCell<Vec<u8>>,
}

impl System for EnrollmentSystem {
    type Proc = NoProc;
    type Pty = TestPty;
    type Tcp = DuplexStream;

    fn now(&self) -> Timestamp {
        Timestamp(self.time.now.get())
    }
    fn random(&self, bytes: &mut [u8]) {
        let seed = self
            .counter
            .get()
            .checked_add(1)
            .expect("unique fixture seed");
        self.counter.set(seed);
        bytes.fill(seed);
    }
    fn store_get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.saved.borrow().get(key).cloned())
    }
    fn store_put(&self, key: &str, value: &[u8]) -> io::Result<()> {
        self.saved.borrow_mut().insert(key.into(), value.to_vec());
        Ok(())
    }
    fn store_delete(&self, key: &str) -> io::Result<()> {
        self.saved.borrow_mut().remove(key);
        Ok(())
    }
    fn append_log(&self, _: &str, record: &[u8], _: u64) -> io::Result<()> {
        self.audit.borrow_mut().extend_from_slice(record);
        Ok(())
    }
    fn read_log(&self, _: &str) -> io::Result<Vec<u8>> {
        Ok(self.audit.borrow().clone())
    }
    fn spawn(&self, _: nexus_sys::Cmd) -> io::Result<Self::Proc> {
        unreachable!()
    }
    fn spawn_pty(&self, _: &str, _: Size, _: Timestamp) -> io::Result<Self::Pty> {
        unreachable!()
    }
    async fn tcp_connect(&self, _: SocketAddr) -> io::Result<Self::Tcp> {
        unreachable!()
    }
    fn cas_get(&self, _: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
        Ok(None)
    }
    fn cas_put(&self, _: &[u8; 32], _: &[u8]) -> io::Result<()> {
        Ok(())
    }
    fn cas_has(&self, _: &[u8; 32]) -> io::Result<bool> {
        Ok(false)
    }
    async fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
        unreachable!()
    }
}

struct Fixture {
    identity: NodeId,
    system: Rc<EnrollmentSystem>,
    name: &'static str,
}

impl Fixture {
    fn new(time: &Rc<Discovery>, seed: u8, name: &'static str) -> Self {
        let system = Rc::new(EnrollmentSystem {
            time: time.clone(),
            counter: Cell::new(seed),
            saved: RefCell::default(),
            audit: RefCell::default(),
        });
        let identity = NodeId(
            load_or_create_device_key(system.as_ref())
                .unwrap()
                .public()
                .0,
        );
        Self {
            identity,
            system,
            name,
        }
    }

    fn node(&self) -> Node<EnrollmentTransport, Rc<EnrollmentSystem>> {
        let transport = EnrollmentTransport {
            identity: self.identity,
            discovery: self.system.time.clone(),
        };
        Node::new(transport, self.system.clone(), self.name).unwrap()
    }
}

const SELF_HOSTED: &str = "https://self-hosted.example";
const SECOND_PROVIDER: &str = "https://migrated.example";

async fn invitation(node: &Node<EnrollmentTransport, Rc<EnrollmentSystem>>, ttl_ms: u64) -> String {
    let Report::Invitation { invitation, .. } = node
        .ctl_enrollment(Cmd::Invite {
            provider: None,
            ttl_ms,
        })
        .await
        .unwrap()
    else {
        panic!("expected a private invitation");
    };
    assert!(invitation.starts_with("nexus-enroll:"));
    invitation
}

async fn apply(
    node: &Node<EnrollmentTransport, Rc<EnrollmentSystem>>,
    invitation: &str,
) -> nexus_wire::enrollment::EnrollmentRequest {
    let Report::Request(request) = node
        .ctl_enrollment(Cmd::Request {
            invitation: invitation.into(),
            name: None,
            platform: "android".into(),
        })
        .await
        .unwrap()
    else {
        panic!("expected an enrollment request");
    };
    request
}

async fn configure(node: &Node<EnrollmentTransport, Rc<EnrollmentSystem>>, provider: &str) {
    let configured = node
        .ctl_enrollment(Cmd::Configure {
            provider: Some(provider.into()),
        })
        .await
        .unwrap();
    assert_eq!(
        configured,
        Report::Provider {
            url: Some(provider.into()),
            source: ProviderSource::Custom
        }
    );
}

#[tokio::test]
async fn private_device_enrollment_recovers_offline_delivery_without_reissuing_membership() {
    let discovery = Rc::new(Discovery::default());
    discovery.now.set(1_000);
    let admin_fixture = Fixture::new(&discovery, 10, "home");
    let app_fixture = Fixture::new(&discovery, 80, "phone");
    let admin = admin_fixture.node();
    let applicant = app_fixture.node();
    let root = admin.init(None).unwrap().root;
    configure(&admin, SELF_HOSTED).await;

    let invite = invitation(&admin, 30_000).await;
    let requested = apply(&applicant, &invite).await;
    let repeated = apply(&applicant, &invite).await;
    assert_eq!(requested.id, repeated.id);
    assert_eq!(requested.state, State::Pending);
    assert_eq!(
        applicant.join_start().await.unwrap_err().code,
        ErrorCode::InvalidState
    );
    let unauthorized = Cmd::Decide {
        id: requested.id.clone(),
        approve: true,
    };
    assert_eq!(
        applicant
            .ctl_enrollment(unauthorized)
            .await
            .unwrap_err()
            .code,
        ErrorCode::Denied
    );

    let Report::Requests { requests } = admin.ctl_enrollment(Cmd::List).await.unwrap() else {
        panic!("expected pending requests");
    };
    assert_eq!(requests, [requested.clone()]);
    discovery.disabled.set(true);
    let decide = Cmd::Decide {
        id: requested.id.clone(),
        approve: true,
    };
    assert_eq!(
        admin.ctl_enrollment(decide.clone()).await.unwrap_err().code,
        ErrorCode::Unreachable
    );
    let version = admin.roster_version();
    assert!(admin.roster().unwrap().device(applicant.me()).is_some());
    assert!(applicant.roster().is_none());
    let Report::Status {
        joined,
        provider_unavailable,
        request: Some(cached),
        ..
    } = applicant.ctl_enrollment(Cmd::Status).await.unwrap()
    else {
        panic!("provider outage discarded a pending request");
    };
    assert!(!joined && provider_unavailable);
    assert_eq!(cached.id, requested.id);
    assert_eq!(cached.state, State::Pending);

    // Restart both processes and the provider. Restore from authenticated durable state.
    drop(admin);
    drop(applicant);
    discovery.stores.borrow_mut().clear();
    let admin = admin_fixture.node();
    let applicant = app_fixture.node();
    discovery.disabled.set(false);
    let Report::Request(approved) = admin.ctl_enrollment(decide.clone()).await.unwrap() else {
        panic!("missing approved request");
    };
    assert_eq!(approved.state, State::Approved);
    assert_eq!(
        admin.roster_version(),
        version,
        "retry must not add a second member"
    );
    assert_eq!(
        admin.ctl_enrollment(decide.clone()).await.unwrap(),
        Report::Request(approved)
    );

    // An acknowledged outcome can be lost on the provider before the device
    // polls it. The same serialized proof restores its decision, not another vote.
    discovery.stores.borrow_mut().clear();
    admin.ctl_enrollment(Cmd::List).await.unwrap();
    let restored = applicant.ctl_enrollment(Cmd::Status).await.unwrap();
    assert!(matches!(
        restored,
        Report::Status {
            provider_unavailable: true,
            ..
        }
    ));
    applicant.ctl_enrollment(Cmd::Status).await.unwrap();
    admin.ctl_enrollment(Cmd::List).await.unwrap();
    admin.ctl_enrollment(decide).await.unwrap();
    assert_eq!(admin.roster_version(), version);
    let Report::Status {
        joined,
        request: Some(status),
        ..
    } = applicant.ctl_enrollment(Cmd::Status).await.unwrap()
    else {
        panic!("missing applicant status");
    };
    assert!(joined);
    assert_eq!(status.state, State::Approved);
    assert_eq!(applicant.roster().unwrap().root, root);
    assert!(applicant.trust.borrow().addrs.contains_key(&admin.me()));

    configure(&admin, SECOND_PROVIDER).await;
    let second = invitation(&admin, 30_000).await;
    let pinned =
        nexus_core_proto::enrollment::SignedInvite::parse(&second, Timestamp(discovery.now.get()))
            .unwrap();
    assert_eq!(pinned.invite.root, root);
    assert!(discovery.stores.borrow().contains_key(SELF_HOSTED));

    admin
        .ctl_enrollment(Cmd::Revoke {
            name: "phone".into(),
        })
        .await
        .unwrap();
    let current = admin.trust.borrow().roster.clone().unwrap();
    applicant.adopt_roster(&current).unwrap();
    let Report::Status {
        joined,
        request: Some(status),
        ..
    } = applicant.ctl_enrollment(Cmd::Status).await.unwrap()
    else {
        panic!("missing revoked status");
    };
    assert!(!joined);
    assert_eq!(status.state, State::Revoked);
    let Report::Requests { requests } = admin.ctl_enrollment(Cmd::List).await.unwrap() else {
        panic!("missing admin history");
    };
    assert_eq!(requests[0].state, State::Revoked);
}

#[tokio::test]
async fn rejection_and_expiry_are_terminal_without_membership() {
    let discovery = Rc::new(Discovery::default());
    discovery.now.set(1_000);
    let admin = Fixture::new(&discovery, 20, "home").node();
    let denied = Fixture::new(&discovery, 90, "denied").node();
    let late = Fixture::new(&discovery, 140, "late").node();
    admin.init(None).unwrap();
    configure(&admin, SELF_HOSTED).await;
    let invite = invitation(&admin, 10_000).await;
    let first = apply(&denied, &invite).await;
    let waiting = apply(&late, &invite).await;
    let no = Cmd::Decide {
        id: first.id.clone(),
        approve: false,
    };
    admin.ctl_enrollment(no.clone()).await.unwrap();
    admin.ctl_enrollment(no).await.unwrap();
    let invalid = Cmd::Decide {
        id: first.id,
        approve: true,
    };
    assert_eq!(
        admin.ctl_enrollment(invalid).await.unwrap_err().code,
        ErrorCode::InvalidState
    );
    let Report::Status {
        joined,
        request: Some(status),
        ..
    } = denied.ctl_enrollment(Cmd::Status).await.unwrap()
    else {
        panic!("expected rejection");
    };
    assert!(!joined);
    assert_eq!(status.state, State::Rejected);

    // Cache the pending request before expiry, preserving its original identity.
    let _ = admin.ctl_enrollment(Cmd::List).await.unwrap();
    discovery.now.set(11_001);
    let Report::Status {
        joined,
        request: Some(status),
        ..
    } = late.ctl_enrollment(Cmd::Status).await.unwrap()
    else {
        panic!("expected expiry");
    };
    assert!(!joined);
    assert_eq!(
        (status.id, status.state),
        (waiting.id.clone(), State::Expired)
    );
    assert_eq!(
        admin
            .ctl_enrollment(Cmd::Decide {
                id: waiting.id,
                approve: true
            })
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidState
    );
    assert_eq!(admin.roster().unwrap().devices.len(), 1);
}
