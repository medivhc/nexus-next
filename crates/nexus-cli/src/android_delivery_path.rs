//! Experimental task-local Android path admission contract.
//! No Android API, socket implementation, DNS or transfer call site yet.
//! A backend must prove scoped operations; a synthetic backend is not radio evidence.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkKey {
    /// Opaque Android Network handle, never a name or source IP.
    pub handle: u64,
    /// Fresh generation on availability/reclassification; never reuse on loss.
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metering {
    Unknown,
    Metered,
    Unmetered,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub key: NetworkKey,
    pub metering: Metering,
    pub validated: bool,
    pub non_vpn: bool,
    /// Explicit cellular classification; unknown is ineligible.
    pub cellular: Option<bool>,
}

/// Immutable, task-scoped permission for a single exact path.
/// This is not a physical byte quota or a bearer credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AllowedPath {
    pub task: [u8; 32],
    pub key: NetworkKey,
    pub allow_metered: bool,
    pub allow_cellular: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    InvalidIdentity,
    MissingOrChanged,
    UnknownClass,
    NotValidated,
    Vpn,
    Metered,
    Cellular,
    ProtectionOrBinding,
    ScopedDns,
    Connect,
}

impl AllowedPath {
    pub fn check(&self, observation: Option<Observation>) -> Result<(), Denied> {
        if self.task == [0; 32] || self.key.handle == 0 || self.key.generation == 0 {
            return Err(Denied::InvalidIdentity);
        }
        let observation = observation.ok_or(Denied::MissingOrChanged)?;
        if observation.key != self.key {
            return Err(Denied::MissingOrChanged);
        }
        if !observation.non_vpn {
            return Err(Denied::Vpn);
        }
        if !observation.validated {
            return Err(Denied::NotValidated);
        }
        let cellular = observation.cellular.ok_or(Denied::UnknownClass)?;
        match observation.metering {
            Metering::Unknown => return Err(Denied::UnknownClass),
            Metering::Metered if !self.allow_metered => return Err(Denied::Metered),
            _ => {}
        }
        if cellular && !self.allow_cellular {
            return Err(Denied::Cellular);
        }
        Ok(())
    }
}

/// Future platform adapter contract, exercised with a synthetic backend only.
/// There is deliberately no default-network operation. All methods must be
/// scoped to the exact handle/generation; errors must never cause fallback.
/// Socket creation must be unconnected, protect then bind before any connect.
/// Scoped DNS must use the same Network, not process-default DNS.
pub trait ScopedBackend {
    type Socket;
    type Resolved;

    fn observe(&mut self, key: NetworkKey) -> Option<Observation>;
    fn protected_bound_socket(&mut self, key: NetworkKey) -> Result<Self::Socket, Denied>;
    fn resolve_on(&mut self, key: NetworkKey, host: &str) -> Result<Self::Resolved, Denied>;
    fn connect_on(
        &mut self,
        key: NetworkKey,
        socket: &mut Self::Socket,
        resolved: Self::Resolved,
        port: u16,
    ) -> Result<(), Denied>;
}

/// Stages a connection with fresh checks at each boundary. Dropping a socket
/// on any error is required of the backend. This does not grant downstream
/// writes, enforce transport bytes, or prove Android has actually bound a path.
/// The eventual transfer owner must revalidate before writes and on callbacks;
/// callbacks may race these synchronous checks.
pub fn prepare_scoped<B: ScopedBackend>(
    backend: &mut B,
    grant: AllowedPath,
    host: &str,
    port: u16,
) -> Result<B::Socket, Denied> {
    grant.check(backend.observe(grant.key))?;
    let mut socket = backend.protected_bound_socket(grant.key)?;
    grant.check(backend.observe(grant.key))?;
    let resolved = backend.resolve_on(grant.key, host)?;
    grant.check(backend.observe(grant.key))?;
    backend.connect_on(grant.key, &mut socket, resolved, port)?;
    grant.check(backend.observe(grant.key))?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: NetworkKey = NetworkKey { handle: 42, generation: 7 };
    const GRANT: AllowedPath = AllowedPath {
        task: [1; 32], key: KEY, allow_metered: false, allow_cellular: false,
    };
    const WIFI: Observation = Observation {
        key: KEY, metering: Metering::Unmetered,
        validated: true, non_vpn: true, cellular: Some(false),
    };

    struct Fake {
        observation: Option<Observation>,
        fail: Option<Denied>,
        change_after: Option<usize>,
        calls: Vec<&'static str>,
    }
    impl Fake {
        fn new() -> Self {
            Self { observation: Some(WIFI), fail: None, change_after: None, calls: vec![] }
        }
        fn operation(&mut self, name: &'static str, denial: Denied) -> Result<(), Denied> {
            self.calls.push(name);
            if self.change_after == Some(self.calls.len()) {
                self.observation = None;
            }
            if self.fail == Some(denial) { Err(denial) } else { Ok(()) }
        }
    }
    impl ScopedBackend for Fake {
        type Socket = NetworkKey;
        type Resolved = NetworkKey;
        fn observe(&mut self, key: NetworkKey) -> Option<Observation> {
            assert_eq!(key, KEY);
            self.observation
        }
        fn protected_bound_socket(&mut self, key: NetworkKey) -> Result<Self::Socket, Denied> {
            assert_eq!(key, KEY);
            self.operation("protect-bind", Denied::ProtectionOrBinding)?;
            Ok(key)
        }
        fn resolve_on(&mut self, key: NetworkKey, host: &str) -> Result<Self::Resolved, Denied> {
            assert_eq!(key, KEY);
            assert_eq!(host, "fixture.invalid");
            self.operation("scoped-dns", Denied::ScopedDns)?;
            Ok(key)
        }
        fn connect_on(&mut self, key: NetworkKey, socket: &mut Self::Socket, resolved: Self::Resolved, port: u16) -> Result<(), Denied> {
            assert_eq!(key, KEY);
            assert_eq!(*socket, key);
            assert_eq!(resolved, key);
            assert_eq!(port, 443);
            self.operation("connect", Denied::Connect)
        }
    }

    #[test]
    fn no_implicit_admission_for_unknown_or_wrong_generation() {
        for (observation, expected) in [
            (None, Denied::MissingOrChanged),
            (Some(Observation { key: NetworkKey { generation: 8, ..KEY }, ..WIFI }), Denied::MissingOrChanged),
            (Some(Observation { metering: Metering::Unknown, ..WIFI }), Denied::UnknownClass),
            (Some(Observation { cellular: None, ..WIFI }), Denied::UnknownClass),
            (Some(Observation { validated: false, ..WIFI }), Denied::NotValidated),
            (Some(Observation { non_vpn: false, ..WIFI }), Denied::Vpn),
            (Some(Observation { metering: Metering::Metered, ..WIFI }), Denied::Metered),
            (Some(Observation { cellular: Some(true), ..WIFI }), Denied::Cellular),
        ] {
            let mut fake = Fake::new();
            fake.observation = observation;
            assert_eq!(prepare_scoped(&mut fake, GRANT, "fixture.invalid", 443), Err(expected));
            assert!(fake.calls.is_empty());
        }
        assert_eq!(AllowedPath { task: [0; 32], ..GRANT }.check(Some(WIFI)), Err(Denied::InvalidIdentity));
    }

    #[test]
    fn explicit_cellular_and_metered_permissions_are_independent() {
        let cell = Observation { cellular: Some(true), metering: Metering::Metered, ..WIFI };
        assert_eq!(AllowedPath { allow_metered: true, ..GRANT }.check(Some(cell)), Err(Denied::Cellular));
        assert_eq!(AllowedPath { allow_cellular: true, ..GRANT }.check(Some(cell)), Err(Denied::Metered));
        assert!(AllowedPath { allow_metered: true, allow_cellular: true, ..GRANT }.check(Some(cell)).is_ok());
    }

    #[test]
    fn path_operations_never_retry_through_another_network() {
        let expected = ["protect-bind", "scoped-dns", "connect"];
        let mut good = Fake::new();
        assert_eq!(prepare_scoped(&mut good, GRANT, "fixture.invalid", 443), Ok(KEY));
        assert_eq!(good.calls, expected);
        for (i, denial) in [Denied::ProtectionOrBinding, Denied::ScopedDns, Denied::Connect].into_iter().enumerate() {
            let mut fake = Fake::new();
            fake.fail = Some(denial);
            assert_eq!(prepare_scoped(&mut fake, GRANT, "fixture.invalid", 443), Err(denial));
            assert_eq!(fake.calls, expected[..=i]);
        }
    }

    #[test]
    fn network_loss_after_any_boundary_rejects_before_return() {
        let expected = ["protect-bind", "scoped-dns", "connect"];
        for boundary in 1..=expected.len() {
            let mut fake = Fake::new();
            fake.change_after = Some(boundary);
            assert_eq!(prepare_scoped(&mut fake, GRANT, "fixture.invalid", 443), Err(Denied::MissingOrChanged));
            assert_eq!(fake.calls, expected[..boundary]);
        }
    }
}
