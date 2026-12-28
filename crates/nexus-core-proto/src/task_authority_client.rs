//! Experimental own-Device Task Authority client intent codec and admission seam.
//! Pure state only: no transport, files, dispatch or new authority permissions.
//! The caller must provide the current authenticated profile/session and persist
//! the Unconfirmed snapshot before releasing its request to a future owner V2
//! root-pinned transport. Owner V1 is NOT a substitute for that transport.

use crate::{job::{MAX_IDEMPOTENCY_KEY_CHARS, MAX_INPUT_BYTES, MAX_TTL_MS, MIN_TTL_MS},
    task_authority::{OwnerReply, OwnerRequest, Receipt}, NodeId, PublicKey};
use serde::{Deserialize, Serialize};

const VERSION: u16 = 1;
// JSON byte arrays encode a byte with at most 4 bytes including comma.
pub const MAX_INTENT_BYTES: usize = MAX_INPUT_BYTES * 4 + 4096;

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    // Opaque stable, nonzero ID minted by the trusted local profile manager.
    // Root/owner checks remain necessary even if this ID is accidentally reused.
    pub id: [u8; 32],
    pub root: PublicKey,
    pub owner: NodeId,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Session {
    pub profile: Profile,
    // Trusted profile activation generation; increments on switch/reopen.
    pub generation: u64,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum State {
    Draft,
    Unconfirmed,
    Confirmed { job_id: String },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentRecord {
    version: u16,
    profile: Profile,
    authority: NodeId,
    target: NodeId,
    key: String,
    input: Vec<u8>,
    ttl_ms: u64,
    state: State,
}

/// Only the validated constructor/codec creates a public intent; the persisted
/// record does not expose generic serde deserialization to other callers.
pub struct Intent { record: IntentRecord }

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntentError {
    InvalidIntent,
    InvalidEncoding,
    WrongProfile,
    ConfirmationRequired,
    AlreadyConfirmed,
    UnexpectedReceipt,
    Unconfirmed,
}

/// Private, nonserializable attempt. It carries no authority grant or credential.
/// Only the future trusted transport adapter may bind a reply to this session.
pub struct Attempt {
    session: Session,
    authority: NodeId,
    target: NodeId,
    key: String,
    input: Vec<u8>,
    ttl_ms: u64,
}

impl Attempt {
    pub fn root(&self) -> PublicKey { self.session.profile.root }
    pub fn authority(&self) -> NodeId { self.authority }
    /// Use only after persisting the intent's Unconfirmed snapshot. State codec
    /// cannot prove an external fsync; the adapter must enforce that ordering.
    pub fn request(&self) -> OwnerRequest {
        OwnerRequest::Submit { target: self.target, capability: "echo".into(),
            input: self.input.clone(), key: self.key.clone(), ttl_ms: self.ttl_ms }
    }
}

fn valid_job_id(id: &str) -> bool {
    // The actual authority generates a 32-byte lowercase hex job ID.
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl Intent {
    pub fn new(profile: Profile, authority: NodeId, target: NodeId, key: String,
        input: Vec<u8>, ttl_ms: u64) -> Result<Self, IntentError> {
        let intent = Self { record: IntentRecord { version: VERSION, profile, authority, target, key, input, ttl_ms, state: State::Draft } };
        intent.validate()?;
        Ok(intent)
    }

    fn validate(&self) -> Result<(), IntentError> {
        if self.record.version != VERSION || self.record.profile.id == [0; 32] || self.record.profile.root.0 == [0; 32]
            || self.record.profile.owner.0 == [0; 32] || self.record.authority.0 == [0; 32] || self.record.target.0 == [0; 32]
            || self.record.key.is_empty() || self.record.key.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS
            || self.record.input.len() > MAX_INPUT_BYTES || !(MIN_TTL_MS..=MAX_TTL_MS).contains(&self.record.ttl_ms)
            || matches!(&self.record.state, State::Confirmed { job_id } if !valid_job_id(job_id)) {
            return Err(IntentError::InvalidIntent);
        }
        Ok(())
    }

    /// Local persisted format is structurally validated, bounded and versioned;
    /// it is not authenticated storage. Restrict files to the owner/profile.
    pub fn encode(&self) -> Result<Vec<u8>, IntentError> {
        self.validate()?;
        let bytes = serde_json::to_vec(&self.record).map_err(|_| IntentError::InvalidEncoding)?;
        if bytes.len() > MAX_INTENT_BYTES { return Err(IntentError::InvalidEncoding); }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, IntentError> {
        if bytes.len() > MAX_INTENT_BYTES { return Err(IntentError::InvalidEncoding); }
        let record: IntentRecord = serde_json::from_slice(bytes).map_err(|_| IntentError::InvalidEncoding)?;
        let value = Self { record };
        value.validate()?;
        Ok(value)
    }

    pub fn pins(&self) -> (Profile, NodeId, NodeId) {
        (self.record.profile, self.record.authority, self.record.target)
    }

    /// Exact frozen payload for a trusted owner confirmation view. Not a grant.
    pub fn input(&self) -> &[u8] { &self.record.input }
    pub fn ttl_ms(&self) -> u64 { self.record.ttl_ms }

    pub fn confirmed_id(&self) -> Option<&str> {
        if let State::Confirmed { job_id } = &self.record.state { Some(job_id) } else { None }
    }
    pub fn is_unconfirmed(&self) -> bool { self.record.state == State::Unconfirmed }

    /// Deliberate submit/retry action. The same tuple is frozen for every retry,
    /// even after caller restart. A different active profile cannot adopt it.
    /// Persist the returned state before using Attempt::request().
    pub fn begin(&mut self, current: Session, confirmed: bool) -> Result<Attempt, IntentError> {
        self.validate()?;
        if current.generation == 0 || current.profile != self.record.profile { return Err(IntentError::WrongProfile); }
        if !confirmed { return Err(IntentError::ConfirmationRequired); }
        if self.confirmed_id().is_some() { return Err(IntentError::AlreadyConfirmed); }
        self.record.state = State::Unconfirmed;
        Ok(Attempt { session: current, authority: self.record.authority, target: self.record.target,
            key: self.record.key.clone(), input: self.record.input.clone(), ttl_ms: self.record.ttl_ms })
    }

    fn matches_receipt(&self, receipt: &Receipt) -> bool {
        receipt.authority == self.record.authority && receipt.target == self.record.target
            && valid_job_id(&receipt.job.id) && receipt.job.owner == self.record.profile.owner.to_string()
            && receipt.job.capability == "echo" && receipt.job.input == self.record.input
            && receipt.job.idempotency_key.as_deref() == Some(self.record.key.as_str())
            && receipt.job.expires_at.0 == receipt.job.created_at.0.saturating_add(self.record.ttl_ms)
            && receipt.job.updated_at >= receipt.job.created_at && receipt.job.attempts <= 1
    }

    /// Only a root-pinned, authenticated reply supplied by the trusted native
    /// adapter may reach this seam. `None` includes timeout/unreachable/lost ACK,
    /// which can never manufacture a confirmed receipt. Changed generation
    /// invalidates the old attempt; retry needs the original profile explicitly.
    /// Persist the confirmed state before displaying durable local confirmation.
    /// A failed local write is reconciled with the same original key, not a new task.
    pub fn accept_reply(&mut self, attempt: Attempt, current: Session,
        authenticated_root: PublicKey, authenticated_authority: NodeId,
        reply: Option<OwnerReply>) -> Result<&str, IntentError> {
        self.validate()?;
        if self.record.state != State::Unconfirmed { return Err(IntentError::UnexpectedReceipt); }
        if current != attempt.session || current.profile != self.record.profile
            || authenticated_root != self.record.profile.root || authenticated_authority != self.record.authority {
            return Err(IntentError::WrongProfile);
        }
        if attempt.authority != self.record.authority || attempt.target != self.record.target
            || attempt.key != self.record.key || attempt.input != self.record.input || attempt.ttl_ms != self.record.ttl_ms {
            return Err(IntentError::UnexpectedReceipt);
        }
        let receipt = match reply {
            Some(OwnerReply::Receipt(receipt)) => receipt,
            None => return Err(IntentError::Unconfirmed),
            _ => return Err(IntentError::UnexpectedReceipt),
        };
        if !self.matches_receipt(&receipt) { return Err(IntentError::UnexpectedReceipt); }
        self.record.state = State::Confirmed { job_id: receipt.job.id.clone() };
        self.confirmed_id().ok_or(IntentError::UnexpectedReceipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{job::{Job, DEFAULT_TTL_MS}, Timestamp};

    fn profile() -> Profile {
        Profile { id: [1; 32], root: PublicKey([2; 32]), owner: NodeId([3; 32]) }
    }
    fn session(generation: u64) -> Session { Session { profile: profile(), generation } }
    fn intent() -> Intent {
        Intent::new(profile(), NodeId([4; 32]), NodeId([5; 32]), "caller-key".into(),
            b"echo".to_vec(), DEFAULT_TTL_MS).unwrap()
    }
    fn receipt() -> Receipt {
        Receipt { authority: NodeId([4; 32]), target: NodeId([5; 32]),
            job: Job::new("a".repeat(64), "echo".into(), profile().owner.to_string(), b"echo".to_vec(),
                Some("caller-key".into()), Timestamp(1000), DEFAULT_TTL_MS).unwrap() }
    }
    fn reply(r: Receipt) -> Option<OwnerReply> { Some(OwnerReply::Receipt(Box::new(r))) }

    #[test]
    fn authority_offline_never_confirms_and_retry_reuses_frozen_request() {
        let mut x = intent();
        let a = x.begin(session(1), true).unwrap();
        let req = a.request();
        let encoded = x.encode().unwrap();
        assert_eq!(x.accept_reply(a, session(1), profile().root, NodeId([4; 32]), None), Err(IntentError::Unconfirmed));
        assert_eq!(x.confirmed_id(), None);
        assert!(x.is_unconfirmed());
        let mut restarted = Intent::decode(&encoded).unwrap();
        let retry = restarted.begin(session(2), true).unwrap();
        assert_eq!(retry.request(), req);
        assert_eq!(restarted.accept_reply(retry, session(2), profile().root, NodeId([4; 32]), reply(receipt())).unwrap(), "a".repeat(64));
        let confirmed = Intent::decode(&restarted.encode().unwrap()).unwrap();
        assert_eq!(confirmed.confirmed_id(), Some("a".repeat(64).as_str()));
        assert!(matches!(restarted.begin(session(2), true), Err(IntentError::AlreadyConfirmed)));
    }

    #[test]
    fn profile_switch_drops_late_receipt_without_rebinding() {
        let mut x = intent();
        let attempt = x.begin(session(1), true).unwrap();
        let frozen = attempt.request();
        let mut other = session(2);
        other.profile.root = PublicKey([9; 32]);
        assert_eq!(x.accept_reply(attempt, other, profile().root, NodeId([4; 32]), reply(receipt())), Err(IntentError::WrongProfile));
        assert!(x.is_unconfirmed());
        assert!(matches!(x.begin(other, true), Err(IntentError::WrongProfile)));
        let retry = x.begin(session(3), true).unwrap();
        assert_eq!(retry.request(), frozen);
        let old_generation = session(4); // same root/owner, changed activation still invalidates reply
        assert_eq!(x.accept_reply(retry, old_generation, profile().root, NodeId([4; 32]), reply(receipt())), Err(IntentError::WrongProfile));
        assert!(x.is_unconfirmed());
    }

    #[test]
    fn mismatched_transport_or_receipt_identity_cannot_accept() {
        for case in 0..10 {
            let mut x = intent();
            let a = x.begin(session(1), true).unwrap();
            let mut root = profile().root;
            let mut auth = NodeId([4; 32]);
            let mut r = receipt();
            match case {
                0 => root = PublicKey([9; 32]),
                1 => auth = NodeId([9; 32]),
                2 => r.authority = NodeId([9; 32]),
                3 => r.target = NodeId([9; 32]),
                4 => r.job.owner = NodeId([9; 32]).to_string(),
                5 => r.job.idempotency_key = Some("other".into()),
                6 => r.job.input = b"other".to_vec(),
                7 => r.job.expires_at = Timestamp(333),
                8 => r.job.capability = "shell".into(),
                _ => r.job.id = "invalid".into(),
            }
            assert!(x.accept_reply(a, session(1), root, auth, reply(r)).is_err());
            assert!(x.is_unconfirmed());
            assert_eq!(x.confirmed_id(), None);
        }
    }

    #[test]
    fn wrong_attempt_or_canceled_reply_is_not_a_submit_receipt() {
        let mut x = intent();
        let mut another = Intent::new(profile(), NodeId([4; 32]), NodeId([5; 32]),
            "different-key".into(), b"echo".to_vec(), DEFAULT_TTL_MS).unwrap();
        let unrelated = another.begin(session(1), true).unwrap();
        let _ = x.begin(session(1), true).unwrap();
        assert_eq!(x.accept_reply(unrelated, session(1), profile().root, NodeId([4; 32]), reply(receipt())), Err(IntentError::UnexpectedReceipt));
        let retry = x.begin(session(1), true).unwrap();
        assert_eq!(x.accept_reply(retry, session(1), profile().root, NodeId([4; 32]), Some(OwnerReply::Canceled)), Err(IntentError::UnexpectedReceipt));
        assert!(x.is_unconfirmed());
    }

    #[test]
    fn codec_is_bounded_and_draft_cannot_dispatch_without_confirmation() {
        let mut x = intent();
        assert!(matches!(x.begin(session(1), false), Err(IntentError::ConfirmationRequired)));
        assert!(!x.is_unconfirmed());
        let mut value: serde_json::Value = serde_json::from_slice(&x.encode().unwrap()).unwrap();
        value["version"] = serde_json::json!(2);
        assert!(matches!(Intent::decode(&serde_json::to_vec(&value).unwrap()), Err(IntentError::InvalidIntent)));
        assert!(matches!(Intent::decode(&vec![0; MAX_INTENT_BYTES+1]), Err(IntentError::InvalidEncoding)));
        let mut bad = x;
        bad.record.state = State::Confirmed { job_id: "invalid".into() };
        assert!(matches!(bad.encode(), Err(IntentError::InvalidIntent)));
        let largest = Intent::new(profile(), NodeId([4;32]), NodeId([5;32]), "k".repeat(MAX_IDEMPOTENCY_KEY_CHARS), vec![255;MAX_INPUT_BYTES], DEFAULT_TTL_MS).unwrap();
        assert!(Intent::decode(&largest.encode().unwrap()).is_ok());
    }
}
