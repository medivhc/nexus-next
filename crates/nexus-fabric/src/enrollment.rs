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
