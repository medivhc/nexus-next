//! Local control messages for approval-based enrollment. Stored invitations stay out of logs.

use nexus_core_proto::Timestamp;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentCommand {
    Provider,
    Configure { provider: Option<String> },
    Invite { provider: Option<String>, ttl_ms: u64 },
    Request { invitation: String, name: Option<String>, platform: String },
    Status,
    List,
    Decide { id: String, approve: bool },
    Revoke { name: String },
}

impl fmt::Debug for EnrollmentCommand {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Provider => "Provider",
            Self::Configure { .. } => "Configure",
            Self::Invite { .. } => "Invite",
            Self::Request { .. } => "Request",
            Self::Status => "Status",
            Self::List => "List",
            Self::Decide { .. } => "Decide",
            Self::Revoke { .. } => "Revoke",
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentState {
    Pending,
    Approved,
    Rejected,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderSource {
    Official,
    Custom,
    Unconfigured,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub fingerprint: String,
    pub verification: String,
    pub provider: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub state: EnrollmentState,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentReport {
    Provider { url: Option<String>, source: ProviderSource },
    Invitation { invitation: String, provider: String, expires_at: Timestamp },
    Status {
        joined: bool,
        can_manage: bool,
        request: Option<EnrollmentRequest>,
        /// The locally cached request is still available during provider interruptions.
        provider_unavailable: bool,
    },
    Requests { requests: Vec<EnrollmentRequest> },
    Request(EnrollmentRequest),
    Revoked { name: String },
}

impl fmt::Debug for EnrollmentReport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Provider { .. } => "Provider",
            Self::Invitation { .. } => "Invitation",
            Self::Status { .. } => "Status",
            Self::Requests { .. } => "Requests",
            Self::Request(_) => "Request",
            Self::Revoked { .. } => "Revoked",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CtlRequest, CtlResponse};

    // covers: R122, R123
    #[test]
    fn enrollment_round_trips_with_redacted_debug() {
        let request = CtlRequest::Enrollment(EnrollmentCommand::Request {
            invitation: "private-invitation".into(), name: None, platform: "android".into(),
        });
        let report = CtlResponse::Enrollment(EnrollmentReport::Invitation {
            invitation: "private-invitation".into(), provider: "https://discovery.example".into(), expires_at: Timestamp(30),
        });
        for debug in [format!("{request:?}"), format!("{report:?}")] {
            assert!(!debug.contains("private-invitation"));
        }
        let bytes = postcard::to_allocvec(&request).unwrap();
        assert_eq!(postcard::from_bytes::<CtlRequest>(&bytes).unwrap(), request);
        let bytes = postcard::to_allocvec(&report).unwrap();
        assert_eq!(postcard::from_bytes::<CtlResponse>(&bytes).unwrap(), report);
    }
}
