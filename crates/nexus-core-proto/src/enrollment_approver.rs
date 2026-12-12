//! Device-bound delegation for ordinary-member enrollment only.
//! The signer still owns the live grant registry, request state and roster write.

use crate::crypto::{canonical, PublicKey, Purpose, SecretKey, Signature};
use crate::enrollment::{GrantId, RequestId};
use crate::{NodeId, Timestamp};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverGrant {
    pub network: PublicKey,
    pub issuer: NodeId,
    pub approver: NodeId,
    pub approver_added_at: Timestamp,
    pub id: GrantId,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnrollmentApproverGrant {
    pub grant: EnrollmentApproverGrant,
    pub signature: Signature,
}

impl EnrollmentApproverGrant {
    /// Caller must first verify its administrator role and the approver's current membership.
    pub fn sign(self, root: &SecretKey) -> SignedEnrollmentApproverGrant {
        let signature = root.sign(Purpose::EnrollmentApproverGrant, &canonical(&self));
        SignedEnrollmentApproverGrant { grant: self, signature }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentApproverAction {
    ApproveOrdinaryMember,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverVote {
    pub network: PublicKey,
    pub grant: GrantId,
    pub request: RequestId,
    pub applicant: NodeId,
    pub action: EnrollmentApproverAction,
    pub expires_at: Timestamp,
    pub confirmation: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnrollmentApproverVote {
    pub vote: EnrollmentApproverVote,
    pub signature: Signature,
}

impl EnrollmentApproverVote {
    /// Approver enters the full code obtained from the requesting device, not the inbox.
    pub fn confirm_sas(mut self, sas: &str) -> Self {
        self.confirmation = Some(*self.sas_proof(sas.trim().to_ascii_uppercase().as_bytes()).as_bytes());
        self
    }

    fn sas_proof(&self, sas: &[u8]) -> blake3::Hash {
        let mut hasher = blake3::Hasher::new_derive_key("nexus/v1/enrollment-approver-sas");
        hasher.update(&canonical(&(self.network, self.grant, self.request, self.applicant)));
        hasher.update(sas);
        hasher.finalize()
    }

    pub fn sign(self, phone: &SecretKey) -> SignedEnrollmentApproverVote {
        let signature = phone.sign(Purpose::EnrollmentApproverVote, &canonical(&self));
        SignedEnrollmentApproverVote { vote: self, signature }
    }
}

/// All fields must come from the signer's trusted state, not the RPC payload.
/// The caller must load `active_grant` from its current registry and check/consume
/// the pending request under the same write lock as the enrollment decision.
pub struct EnrollmentApproverContext<'a> {
    pub network: PublicKey,
    pub signer: NodeId,
    pub authenticated_member: NodeId,
    pub authenticated_member_added_at: Timestamp,
    pub active_grant: Option<&'a SignedEnrollmentApproverGrant>,
    pub pending_request: Option<(RequestId, NodeId, Timestamp)>,
    pub now: Timestamp,
    pub expected_sas: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentApproverError {
    NoActiveGrant,
    WrongIdentity,
    InvalidSignature,
    RequestMismatch,
    Expired,
    ConfirmationRequired,
}

impl SignedEnrollmentApproverVote {
    pub fn verify(
        &self,
        context: &EnrollmentApproverContext<'_>,
    ) -> Result<EnrollmentApproverAction, EnrollmentApproverError> {
        use EnrollmentApproverError::*;
        let signed = context.active_grant.ok_or(NoActiveGrant)?;
        let grant = &signed.grant;
        if grant.network != context.network || self.vote.network != context.network
            || grant.issuer != context.signer || grant.approver != context.authenticated_member
            || grant.approver_added_at != context.authenticated_member_added_at
            || self.vote.grant != grant.id || self.vote.applicant == grant.approver
        {
            return Err(WrongIdentity);
        }
        let (id, applicant, request_expiry) = context.pending_request.ok_or(RequestMismatch)?;
        if (self.vote.request, self.vote.applicant) != (id, applicant) {
            return Err(RequestMismatch);
        }
        if context.now >= grant.expires_at || context.now >= request_expiry
            || context.now >= self.vote.expires_at || self.vote.expires_at > request_expiry
            || self.vote.expires_at > grant.expires_at
        {
            return Err(Expired);
        }
        if !context.network.verify(Purpose::EnrollmentApproverGrant, &canonical(grant), &signed.signature)
            || !PublicKey(grant.approver.0).verify(
                Purpose::EnrollmentApproverVote, &canonical(&self.vote), &self.signature,
            )
        {
            return Err(InvalidSignature);
        }
        if self.vote.action == EnrollmentApproverAction::ApproveOrdinaryMember {
            let expected = context.expected_sas.ok_or(ConfirmationRequired)?;
            let supplied = self.vote.confirmation.ok_or(ConfirmationRequired)?;
            if blake3::Hash::from_bytes(supplied) != self.vote.sas_proof(expected.as_bytes()) {
                return Err(ConfirmationRequired);
            }
        }
        Ok(self.vote.action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R188
    #[test]
    fn vote_requires_current_grant_member_pending_request_and_intact_signature() {
        let root = SecretKey::from_seed([1; 32]);
        let phone = SecretKey::from_seed([2; 32]);
        let issuer = NodeId([3; 32]);
        let applicant = NodeId([4; 32]);
        let approver = NodeId(phone.public().0);
        let grant_id = GrantId([5; 16]);
        let request = RequestId([6; 16]);
        let grant = EnrollmentApproverGrant {
            network: root.public(), issuer, approver, approver_added_at: Timestamp(10),
            id: grant_id, expires_at: Timestamp(100),
        }.sign(&root);
        let vote = EnrollmentApproverVote {
            network: root.public(), grant: grant_id, request, applicant,
            action: EnrollmentApproverAction::ApproveOrdinaryMember, expires_at: Timestamp(80),
            confirmation: None,
        }.confirm_sas("ABCD-1234").sign(&phone);
        let context = EnrollmentApproverContext {
            network: root.public(), signer: issuer, authenticated_member: approver,
            authenticated_member_added_at: Timestamp(10),
            active_grant: Some(&grant), pending_request: Some((request, applicant, Timestamp(90))),
            now: Timestamp(70), expected_sas: Some("ABCD-1234"),
        };
        assert_eq!(vote.verify(&context), Ok(EnrollmentApproverAction::ApproveOrdinaryMember));
        assert_eq!(vote.verify(&EnrollmentApproverContext { active_grant: None, ..context }),
            Err(EnrollmentApproverError::NoActiveGrant));
        assert_eq!(vote.verify(&EnrollmentApproverContext { pending_request: None, ..context }),
            Err(EnrollmentApproverError::RequestMismatch));
        assert_eq!(vote.verify(&EnrollmentApproverContext { now: Timestamp(80), ..context }),
            Err(EnrollmentApproverError::Expired));
        assert_eq!(vote.verify(&EnrollmentApproverContext { authenticated_member: applicant, ..context }),
            Err(EnrollmentApproverError::WrongIdentity));
        assert_eq!(vote.verify(&EnrollmentApproverContext {
            pending_request: Some((request, NodeId([7; 32]), Timestamp(90))), ..context
        }), Err(EnrollmentApproverError::RequestMismatch));
        assert_eq!(vote.verify(&EnrollmentApproverContext {
            authenticated_member_added_at: Timestamp(20), ..context
        }), Err(EnrollmentApproverError::WrongIdentity));
        assert_eq!(vote.verify(&EnrollmentApproverContext { expected_sas: Some("ABCD-9999"), ..context }),
            Err(EnrollmentApproverError::ConfirmationRequired));
        let four_digit = vote.vote.clone().confirm_sas("1234").sign(&phone);
        assert_eq!(four_digit.verify(&context), Err(EnrollmentApproverError::ConfirmationRequired));
        let mut rejected = vote.vote.clone();
        rejected.confirmation = None;
        assert_eq!(rejected.clone().sign(&phone).verify(&context),
            Err(EnrollmentApproverError::ConfirmationRequired));
        rejected.action = EnrollmentApproverAction::Reject;
        assert_eq!(rejected.sign(&phone).verify(&context), Ok(EnrollmentApproverAction::Reject));
        let mut tampered = vote;
        tampered.vote.action = EnrollmentApproverAction::Reject;
        assert_eq!(tampered.verify(&context), Err(EnrollmentApproverError::InvalidSignature));
    }
}
