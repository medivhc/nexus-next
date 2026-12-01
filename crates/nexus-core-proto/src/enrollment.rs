//! Private enrollment messages. The provider relays opaque ciphertext; only a verified
//! network root decides admission and each applicant proves ownership of its existing key.

use crate::crypto::{canonical, PublicKey, Purpose, SecretKey, Signature};
use crate::joincode::{self, RendezvousKeys};
use crate::{NodeId, Timestamp};
use serde::{Deserialize, Serialize};

const INVITE_PREFIX: &str = "nexus-enroll:";
const MAX_INVITE_TEXT: usize = 4096;
const MAX_ENVELOPE: usize = 256 * 1024;
const CLOCK_SKEW_MS: u64 = 60_000;
pub const MAX_INVITE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
pub const REQUEST_TTL_MS: u64 = 10 * 60 * 1000;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    pub root: PublicKey,
    pub provider: String,
    pub mailbox: String,
    pub client_token: String,
    /// Separate mailbox encryption capability, which is never sent to the provider.
    pub private_channel: [u8; 32],
    pub expires_at: Timestamp,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedInvite {
    pub invite: Invite,
    signature: Signature,
}

impl Invite {
    pub fn sign(self, root: &SecretKey) -> SignedInvite {
        let signature = root.sign(Purpose::EnrollmentInvite, &canonical(&self));
        SignedInvite {
            invite: self,
            signature,
        }
    }
}

impl SignedInvite {
    pub fn encode(&self) -> String {
        format!(
            "{INVITE_PREFIX}{}",
            joincode::base32_encode(&canonical(self))
        )
    }

    pub fn parse(value: &str, now: Timestamp) -> Option<Self> {
        let value = value.trim();
        if value.len() > MAX_INVITE_TEXT {
            return None;
        }
        let bytes = joincode::base32_decode(value.strip_prefix(INVITE_PREFIX)?)?;
        let invite: Self = decode(&bytes)?;
        let body = &invite.invite;
        (body.expires_at > now
            && body.expires_at.0 <= now.0.saturating_add(MAX_INVITE_TTL_MS + CLOCK_SKEW_MS)
            && !body.provider.is_empty()
            && body.provider.len() <= 512
            && valid_token(&body.mailbox)
            && valid_token(&body.client_token)
            && body.root.verify(
                Purpose::EnrollmentInvite,
                &canonical(body),
                &invite.signature,
            ))
        .then_some(invite)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub root: PublicKey,
    pub mailbox: String,
    pub id: String,
    pub watch_token: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Application {
    pub binding: Binding,
    pub node: NodeId,
    pub nonce: [u8; 16],
    pub platform: String,
    pub join_code: Vec<u8>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedApplication {
    pub application: Application,
    signature: Signature,
}

#[derive(Serialize, Deserialize)]
struct SealedApplication {
    ephemeral: PublicKey,
    ciphertext: Vec<u8>,
}

impl Application {
    pub fn sign(self, device: &SecretKey) -> SignedApplication {
        let signature = device.sign(Purpose::EnrollmentApplication, &canonical(&self));
        SignedApplication {
            application: self,
            signature,
        }
    }

    pub fn verification(&self) -> String {
        let hash = blake3::derive_key("nexus/enrollment/v1/verification", &canonical(self));
        let number = u32::from_le_bytes(hash[..4].try_into().expect("four bytes")) % 1_000_000;
        format!("{number:06}")
    }

    fn valid_at(&self, invite: &Invite, id: &str, now: Timestamp) -> bool {
        self.binding.root == invite.root
            && self.binding.mailbox == invite.mailbox
            && self.binding.id == id
            && valid_token(&self.binding.id)
            && valid_token(&self.binding.watch_token)
            && self.created_at.0 <= now.0.saturating_add(CLOCK_SKEW_MS)
            && self.expires_at > now
            && self.expires_at > self.created_at
            && self.expires_at.0 <= self.created_at.0.saturating_add(REQUEST_TTL_MS)
            && self.expires_at <= invite.expires_at
            && !self.platform.is_empty()
            && self.platform.len() <= 32
            && self
                .platform
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !self.join_code.is_empty()
            && self.join_code.len() <= 32 * 1024
    }
}

impl SignedApplication {
    pub fn seal(&self, invite: &Invite, ephemeral: &SecretKey, salt: [u8; 16]) -> Option<Vec<u8>> {
        let shared = ephemeral.diffie_hellman(&invite.root)?;
        let keys = channel_keys(
            invite,
            &self.application.binding.id,
            shared,
            "nexus/enrollment/v1/request",
        );
        Some(canonical(&SealedApplication {
            ephemeral: ephemeral.public(),
            ciphertext: joincode::seal(&keys, salt, &canonical(self)),
        }))
    }

    pub fn open(
        invite: &Invite,
        id: &str,
        root: &SecretKey,
        sealed: &[u8],
        now: Timestamp,
    ) -> Option<Self> {
        if sealed.len() > MAX_ENVELOPE || root.public() != invite.root {
            return None;
        }
        let envelope: SealedApplication = decode(sealed)?;
        let shared = root.diffie_hellman(&envelope.ephemeral)?;
        let keys = channel_keys(invite, id, shared, "nexus/enrollment/v1/request");
        let signed: Self = decode(&joincode::open(&keys, &envelope.ciphertext)?)?;
        let app = &signed.application;
        (app.valid_at(invite, id, now)
            && app.node.public_key().verify(
                Purpose::EnrollmentApplication,
                &canonical(app),
                &signed.signature,
            ))
        .then_some(signed)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    /// Runtime-encoded signed membership and authenticated address hints.
    Approved(Vec<u8>),
    Rejected,
}

#[derive(Serialize, Deserialize)]
struct Outcome {
    binding: Binding,
    node: NodeId,
    nonce: [u8; 16],
    expires_at: Timestamp,
    decision: Decision,
}

#[derive(Serialize, Deserialize)]
struct SignedOutcome {
    outcome: Outcome,
    signature: Signature,
}

pub fn seal_decision(
    invite: &Invite,
    applicant: &Application,
    root: &SecretKey,
    salt: [u8; 16],
    decision: Decision,
) -> Option<Vec<u8>> {
    if root.public() != applicant.binding.root || root.public() != invite.root {
        return None;
    }
    let outcome = Outcome {
        binding: applicant.binding.clone(),
        node: applicant.node,
        nonce: applicant.nonce,
        expires_at: applicant.expires_at,
        decision,
    };
    let signature = root.sign(Purpose::EnrollmentOutcome, &canonical(&outcome));
    let shared = root.diffie_hellman(&applicant.node.public_key())?;
    let keys = channel_keys(
        invite,
        &applicant.binding.id,
        shared,
        "nexus/enrollment/v1/outcome",
    );
    let sealed = joincode::seal(
        &keys,
        salt,
        &canonical(&SignedOutcome { outcome, signature }),
    );
    (sealed.len() <= MAX_ENVELOPE).then_some(sealed)
}

pub fn open_decision(
    invite: &Invite,
    applicant: &Application,
    device: &SecretKey,
    sealed: &[u8],
    now: Timestamp,
) -> Option<Decision> {
    if sealed.len() > MAX_ENVELOPE
        || device.public() != applicant.node.public_key()
        || !applicant.valid_at(invite, &applicant.binding.id, now)
    {
        return None;
    }
    let shared = device.diffie_hellman(&invite.root)?;
    let keys = channel_keys(
        invite,
        &applicant.binding.id,
        shared,
        "nexus/enrollment/v1/outcome",
    );
    let signed: SignedOutcome = decode(&joincode::open(&keys, sealed)?)?;
    let outcome = &signed.outcome;
    (outcome.binding == applicant.binding
        && outcome.node == applicant.node
        && outcome.nonce == applicant.nonce
        && outcome.expires_at == applicant.expires_at
        && invite.root.verify(
            Purpose::EnrollmentOutcome,
            &canonical(outcome),
            &signed.signature,
        ))
    .then_some(signed.outcome.decision)
}

fn channel_keys(
    invite: &Invite,
    id: &str,
    shared: [u8; 32],
    purpose: &'static str,
) -> RendezvousKeys {
    let key = blake3::derive_key(
        purpose,
        &canonical(&(
            invite.root,
            &invite.mailbox,
            id,
            shared,
            invite.private_channel,
        )),
    );
    RendezvousKeys {
        seed: [0; 32],
        enc: key,
    }
}

fn valid_token(value: &str) -> bool {
    (32..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Option<T> {
    let (value, rest) = postcard::take_from_bytes(bytes).ok()?;
    rest.is_empty().then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R122, R123
    #[test]
    fn admission_messages_bind_network_device_expiry_and_private_channel() {
        let root = SecretKey::from_seed([1; 32]);
        let device = SecretKey::from_seed([2; 32]);
        let hostile = SecretKey::from_seed([3; 32]);
        let ephemeral = SecretKey::from_seed([4; 32]);
        let invite = Invite {
            root: root.public(),
            provider: "https://discovery.example".into(),
            mailbox: "12".repeat(16),
            client_token: "34".repeat(32),
            private_channel: [5; 32],
            expires_at: Timestamp(600),
        };
        let signed_invite = invite.clone().sign(&root);
        let mut unsigned = signed_invite.clone();
        unsigned.invite.provider = "https://other.example".into();
        assert!(SignedInvite::parse(&unsigned.encode(), Timestamp(1)).is_none());
        assert!(SignedInvite::parse(&signed_invite.encode(), Timestamp(1)).is_some());
        assert!(SignedInvite::parse(&signed_invite.encode(), Timestamp(600)).is_none());

        let binding = Binding {
            root: invite.root,
            mailbox: invite.mailbox.clone(),
            id: "56".repeat(16),
            watch_token: "78".repeat(32),
        };
        let app = Application {
            binding,
            node: NodeId(device.public().0),
            nonce: [6; 16],
            platform: "android".into(),
            join_code: b"private-device-address".to_vec(),
            created_at: Timestamp(1),
            expires_at: Timestamp(600),
        };
        let request = app.clone().sign(&device);
        let sealed = request.seal(&invite, &ephemeral, [7; 16]).unwrap();
        assert!(
            SignedApplication::open(&invite, &app.binding.id, &root, &sealed, Timestamp(1))
                .is_some()
        );
        assert!(
            SignedApplication::open(&invite, &app.binding.id, &hostile, &sealed, Timestamp(1))
                .is_none()
        );
        assert!(
            SignedApplication::open(&invite, &"aa".repeat(16), &root, &sealed, Timestamp(1))
                .is_none()
        );
        assert!(
            SignedApplication::open(&invite, &app.binding.id, &root, &sealed, Timestamp(600))
                .is_none()
        );
        assert!(!sealed
            .windows(app.join_code.len())
            .any(|w| w == app.join_code));
        let impersonation = app
            .clone()
            .sign(&hostile)
            .seal(&invite, &ephemeral, [8; 16])
            .unwrap();
        assert!(SignedApplication::open(
            &invite,
            &app.binding.id,
            &root,
            &impersonation,
            Timestamp(1)
        )
        .is_none());
        let mut no_channel = invite.clone();
        no_channel.private_channel = [0; 32];
        assert!(SignedApplication::open(
            &no_channel,
            &app.binding.id,
            &root,
            &sealed,
            Timestamp(1)
        )
        .is_none());

        let outcome = seal_decision(&invite, &app, &root, [9; 16], Decision::Rejected).unwrap();
        assert!(
            seal_decision(&invite, &app, &hostile, [9; 16], Decision::Approved(vec![])).is_none()
        );
        assert!(matches!(
            open_decision(&invite, &app, &device, &outcome, Timestamp(1)),
            Some(Decision::Rejected)
        ));
        assert!(open_decision(&invite, &app, &device, &outcome, Timestamp(600)).is_none());
        let mut changed = app.clone();
        changed.binding.watch_token = "aa".repeat(32);
        assert!(open_decision(&invite, &changed, &device, &outcome, Timestamp(1)).is_none());
        changed = app;
        changed.nonce[0] ^= 1;
        assert!(open_decision(&invite, &changed, &device, &outcome, Timestamp(1)).is_none());
    }
}
