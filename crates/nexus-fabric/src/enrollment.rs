//! Transport-independent enrollment discovery messages.
//!
//! The provider validates capabilities and stores opaque, encrypted signaling only.
//! Membership approval is verified by Nexus using its existing network authority.
use serde::{Deserialize, Serialize};

pub const ENROLLMENT_PATH: &str = "/v1/enrollment";

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnrollmentOperation {
    Create { mailbox: String, admin_token: String, client_token: String, expires_at: u64 },
    Submit { mailbox: String, client_token: String, id: String, watch_token: String, expires_at: u64, body: String },
    Pending { mailbox: String, admin_token: String },
    Decide { mailbox: String, admin_token: String, id: String, body: String },
    Outcome { mailbox: String, id: String, watch_token: String },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingEnrollment {
    pub id: String,
    pub expires_at: u64,
    pub body: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case", deny_unknown_fields)]
pub enum EnrollmentReply {
    Created,
    Submitted,
    Pending { requests: Vec<PendingEnrollment> },
    Decided,
    Outcome { body: Option<String> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentError {
    Invalid,
    Unauthorized,
    NotFound,
    Full,
    Expired,
    Conflict,
    Unavailable,
    Unsupported,
}

use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use subtle::ConstantTimeEq;

pub const MAX_OPAQUE_BYTES: usize = 512 * 1024;
pub const MAX_PENDING: usize = 8;
pub const MAX_HTTP_REQUEST_BYTES: usize = 2 * MAX_OPAQUE_BYTES + 2_048;
pub const MAX_HTTP_REPLY_BYTES: usize = MAX_PENDING * MAX_HTTP_REQUEST_BYTES + 2_048;
const MAX_MAILBOXES: usize = 128;
const MAX_REQUESTS_PER_MAILBOX: usize = 64;
const MAX_TOTAL_OPAQUE_BYTES: usize = 32 * 1024 * 1024;
const MAX_MAILBOX_MS: u64 = 24 * 60 * 60 * 1_000 + 60_000;
const MAX_REQUEST_MS: u64 = 11 * 60 * 1_000;

type TokenHash = [u8; 32];

struct Request {
    watch: TokenHash,
    submitted: TokenHash,
    expires_at: u64,
    body: Option<String>,
    outcome: Option<String>,
}

impl Request {
    fn retained_bytes(&self) -> usize {
        self.body.as_ref().map_or(0, String::len) + self.outcome.as_ref().map_or(0, String::len)
    }
}

struct Mailbox {
    admin: TokenHash,
    client: TokenHash,
    expires_at: u64,
    requests: BTreeMap<String, Request>,
}

/// Bounded volatile storage shared by a hosted deployment, a self-hosted server and simulation.
/// The caller supplies time so expiry and replay behavior can be tested without sleeping.
#[derive(Default)]
pub struct EnrollmentStore {
    mailboxes: BTreeMap<String, Mailbox>,
}

impl EnrollmentStore {
    pub fn exchange(&mut self, now: u64, operation: EnrollmentOperation) -> Result<EnrollmentReply, EnrollmentError> {
        use EnrollmentError as E;
        match operation {
            EnrollmentOperation::Create { mailbox, admin_token, client_token, expires_at } => {
                validate_id(&mailbox, false)?;
                let admin = hash_token(&admin_token)?;
                let client = hash_token(&client_token)?;
                if admin == client || admin_token == mailbox || client_token == mailbox {
                    return Err(E::Invalid);
                }
                validate_expiry(now, expires_at, MAX_MAILBOX_MS)?;
                self.prune(now);
                if let Some(previous) = self.mailboxes.get(&mailbox) {
                    return if previous.admin.ct_eq(&admin).into()
                        && previous.client.ct_eq(&client).into()
                        && previous.expires_at == expires_at
                    {
                        Ok(EnrollmentReply::Created)
                    } else {
                        Err(E::Conflict)
                    };
                }
                if self.mailboxes.len() >= MAX_MAILBOXES {
                    return Err(E::Full);
                }
                self.mailboxes.insert(mailbox, Mailbox { admin, client, expires_at, requests: BTreeMap::new() });
                Ok(EnrollmentReply::Created)
            }
            EnrollmentOperation::Submit { mailbox, client_token, id, watch_token, expires_at, body } => {
                self.submit(now, mailbox, client_token, id, watch_token, expires_at, body)
            }
            EnrollmentOperation::Pending { mailbox, admin_token } => {
                let mailbox = self.get_mailbox(&mailbox, now)?;
                authorize(&admin_token, &mailbox.admin)?;
                let requests = mailbox.requests.iter().filter_map(|(id, request)| {
                    if request.expires_at <= now {
                        return None;
                    }
                    request.body.as_ref().map(|body| PendingEnrollment {
                        id: id.clone(), expires_at: request.expires_at, body: body.clone(),
                    })
                }).collect();
                Ok(EnrollmentReply::Pending { requests })
            }
            EnrollmentOperation::Decide { mailbox, admin_token, id, body } => {
                validate_id(&id, true)?;
                validate_body(&body)?;
                let entry = self.get_mailbox(&mailbox, now)?;
                authorize(&admin_token, &entry.admin)?;
                let request = get_request(entry, &id, now)?;
                if let Some(existing) = &request.outcome {
                    return if existing == &body { Ok(EnrollmentReply::Decided) } else { Err(E::Conflict) };
                }
                let body_bytes = request.retained_bytes();
                self.prune(now);
                // Deciding consumes the pending payload and retains only its digest for retry checks.
                if self.used_bytes().saturating_sub(body_bytes) + body.len() > MAX_TOTAL_OPAQUE_BYTES {
                    return Err(E::Full);
                }
                let request = self.mailboxes.get_mut(&mailbox).expect("live mailbox")
                    .requests.get_mut(&id).expect("live request");
                request.body = None;
                request.outcome = Some(body);
                Ok(EnrollmentReply::Decided)
            }
            EnrollmentOperation::Outcome { mailbox, id, watch_token } => {
                validate_id(&id, true)?;
                let entry = self.get_mailbox(&mailbox, now)?;
                let request = get_request(entry, &id, now)?;
                authorize(&watch_token, &request.watch)?;
                Ok(EnrollmentReply::Outcome { body: request.outcome.clone() })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn submit(
        &mut self, now: u64, mailbox: String, client_token: String, id: String,
        watch_token: String, expires_at: u64, body: String,
    ) -> Result<EnrollmentReply, EnrollmentError> {
        use EnrollmentError as E;
        validate_id(&id, true)?;
        validate_body(&body)?;
        let entry = self.get_mailbox(&mailbox, now)?;
        authorize(&client_token, &entry.client)?;
        let watch = hash_token(&watch_token)?;
        if watch == entry.client || watch == entry.admin || watch_token == mailbox {
            return Err(E::Invalid);
        }
        let submitted = hash(body.as_bytes());
        if let Some(request) = entry.requests.get(&id) {
            if request.expires_at <= now {
                return Err(E::Expired);
            }
            return if request.watch.ct_eq(&watch).into() && request.submitted == submitted && request.expires_at == expires_at {
                Ok(EnrollmentReply::Submitted)
            } else {
                Err(E::Conflict)
            };
        }
        validate_expiry(now, expires_at, MAX_REQUEST_MS)?;
        if expires_at > entry.expires_at {
            return Err(E::Invalid);
        }
        let pending = entry.requests.values().filter(|r| r.expires_at > now && r.body.is_some()).count();
        if pending >= MAX_PENDING || entry.requests.len() >= MAX_REQUESTS_PER_MAILBOX {
            return Err(E::Full);
        }
        self.prune(now);
        if self.used_bytes() + body.len() > MAX_TOTAL_OPAQUE_BYTES {
            return Err(E::Full);
        }
        self.mailboxes.get_mut(&mailbox).expect("live mailbox")
            .requests.insert(id, Request { watch, submitted, expires_at, body: Some(body), outcome: None });
        Ok(EnrollmentReply::Submitted)
    }

    fn get_mailbox(&self, mailbox: &str, now: u64) -> Result<&Mailbox, EnrollmentError> {
        validate_id(mailbox, false)?;
        let entry = self.mailboxes.get(mailbox).ok_or(EnrollmentError::NotFound)?;
        if entry.expires_at <= now {
            return Err(EnrollmentError::Expired);
        }
        Ok(entry)
    }

    /// Discard expired payloads independently of incoming requests.
    pub fn expire(&mut self, now: u64) {
        self.prune(now);
    }

    fn prune(&mut self, now: u64) {
        self.mailboxes.retain(|_, mailbox| mailbox.expires_at > now);
        for mailbox in self.mailboxes.values_mut() {
            for request in mailbox.requests.values_mut().filter(|r| r.expires_at <= now) {
                // Keep only the bounded replay record until this invitation expires.
                request.body = None;
                request.outcome = None;
            }
        }
    }

    fn used_bytes(&self) -> usize {
        self.mailboxes.values().flat_map(|m| m.requests.values()).map(Request::retained_bytes).sum()
    }
}

fn get_request<'a>(mailbox: &'a Mailbox, id: &str, now: u64) -> Result<&'a Request, EnrollmentError> {
    let request = mailbox.requests.get(id).ok_or(EnrollmentError::NotFound)?;
    if request.expires_at <= now {
        return Err(EnrollmentError::Expired);
    }
    Ok(request)
}

fn validate_id(id: &str, short_allowed: bool) -> Result<(), EnrollmentError> {
    let valid_size = id.len() == 64 || (short_allowed && id.len() == 32);
    if valid_size && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Ok(());
    }
    Err(EnrollmentError::Invalid)
}

fn validate_expiry(now: u64, expires_at: u64, max_ms: u64) -> Result<(), EnrollmentError> {
    if expires_at <= now {
        return Err(EnrollmentError::Expired);
    }
    if expires_at - now > max_ms {
        return Err(EnrollmentError::Invalid);
    }
    Ok(())
}

fn validate_body(body: &str) -> Result<(), EnrollmentError> {
    if !body.is_empty() && body.len() <= MAX_OPAQUE_BYTES && body.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Ok(());
    }
    Err(EnrollmentError::Invalid)
}

fn hash(bytes: &[u8]) -> TokenHash {
    Sha256::digest(bytes).into()
}

fn hash_token(token: &str) -> Result<TokenHash, EnrollmentError> {
    validate_id(token, false)?;
    Ok(hash(token.as_bytes()))
}

fn authorize(token: &str, expected: &TokenHash) -> Result<(), EnrollmentError> {
    if hash_token(token).is_ok_and(|candidate| candidate.ct_eq(expected).into()) {
        return Ok(());
    }
    Err(EnrollmentError::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capability(value: u8) -> String {
        format!("{value:02x}").repeat(32)
    }

    fn create() -> EnrollmentOperation {
        EnrollmentOperation::Create { mailbox: capability(1), admin_token: capability(2), client_token: capability(3), expires_at: 1_000 }
    }

    fn submit(id: u8, body: &str) -> EnrollmentOperation {
        EnrollmentOperation::Submit { mailbox: capability(1), client_token: capability(3), id: format!("{id:02x}").repeat(16),
            watch_token: capability(4), expires_at: 501, body: body.to_string() }
    }

    fn pending(admin: u8) -> EnrollmentOperation {
        EnrollmentOperation::Pending { mailbox: capability(1), admin_token: capability(admin) }
    }

    fn outcome(id: u8, watch: u8) -> EnrollmentOperation {
        EnrollmentOperation::Outcome { mailbox: capability(1), id: format!("{id:02x}").repeat(16), watch_token: capability(watch) }
    }

    fn decide(id: u8, admin: u8, body: &str) -> EnrollmentOperation {
        EnrollmentOperation::Decide { mailbox: capability(1), admin_token: capability(admin),
            id: format!("{id:02x}").repeat(16), body: body.to_string() }
    }

    #[test]
    // covers: R123
    fn independent_roles_and_idempotent_state_transitions() {
        use EnrollmentError as E;
        use EnrollmentReply as R;
        let mut store = EnrollmentStore::default();
        assert!(matches!(store.exchange(100, create()), Ok(R::Created)));
        assert!(matches!(store.exchange(100, create()), Ok(R::Created)));
        assert!(matches!(store.exchange(100, submit(8, "ciphertext")), Ok(R::Submitted)));
        assert!(matches!(store.exchange(100, submit(8, "ciphertext")), Ok(R::Submitted)));
        assert!(matches!(store.exchange(100, submit(8, "replacement")), Err(E::Conflict)));
        assert!(matches!(store.exchange(100, pending(3)), Err(E::Unauthorized)));
        assert!(matches!(store.exchange(100, decide(8, 3, "response")), Err(E::Unauthorized)));
        assert!(matches!(store.exchange(100, outcome(8, 2)), Err(E::Unauthorized)));
        assert!(matches!(store.exchange(100, outcome(8, 4)), Ok(R::Outcome { body: None })));
        let Ok(R::Pending { requests }) = store.exchange(100, pending(2)) else { panic!("pending response expected") };
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].body, "ciphertext");
        assert!(matches!(store.exchange(100, decide(8, 2, "response")), Ok(R::Decided)));
        assert!(matches!(store.exchange(100, submit(8, "ciphertext")), Ok(R::Submitted)));
        assert!(matches!(store.exchange(100, decide(8, 2, "response")), Ok(R::Decided)));
        assert!(matches!(store.exchange(100, decide(8, 2, "replacement")), Err(E::Conflict)));
        assert!(matches!(store.exchange(100, pending(2)), Ok(R::Pending { requests }) if requests.is_empty()));
        assert!(matches!(store.exchange(100, outcome(8, 4)), Ok(R::Outcome { body: Some(body) }) if body == "response"));
    }

    #[test]
    // covers: R123
    fn expiry_prunes_payloads_without_allowing_a_replayed_request() {
        use EnrollmentError as E;
        use EnrollmentReply as R;
        let mut store = EnrollmentStore::default();
        assert!(matches!(store.exchange(100, create()), Ok(R::Created)));
        for id in 0..MAX_PENDING as u8 {
            assert!(matches!(store.exchange(100, submit(id, "ciphertext")), Ok(R::Submitted)));
        }
        assert!(matches!(store.exchange(100, submit(255, "ciphertext")), Err(E::Full)));
        assert!(matches!(store.exchange(100, submit(255, &"x".repeat(MAX_OPAQUE_BYTES + 1))), Err(E::Invalid)));
        store.expire(501);
        assert_eq!(store.used_bytes(), 0);
        assert!(matches!(store.exchange(501, outcome(0, 4)), Err(E::Expired)));
        assert!(matches!(store.exchange(501, pending(2)), Ok(R::Pending { requests }) if requests.is_empty()));
        let mut replay = submit(0, "ciphertext");
        if let EnrollmentOperation::Submit { expires_at, .. } = &mut replay {
            *expires_at = 900;
        }
        assert!(matches!(store.exchange(501, replay), Err(E::Expired)));
        assert!(matches!(store.exchange(1_001, pending(2)), Err(E::Expired)));
        store.expire(1_001);
        assert!(matches!(store.exchange(1_001, pending(2)), Err(E::NotFound)));
    }
}
