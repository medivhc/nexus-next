//! Experimental Task Authority persistence seam, compiled for the typed owner adapter.
//! The caller owns verified View construction, authentication, and a single
//! writer per data directory. No listener/CLI or legacy jobs-v1 integration.
//! System::store_put has ambiguous failure; success is process-restart
//! persistence, not a power-loss/fsync guarantee.

use nexus_core_proto::Timestamp;
use nexus_core_proto::task_authority::{AuthorityState, View};
use nexus_sys::System;

pub(super) const KEY_AUTHORITY: &str = "authority-jobs-v1";
// Bounded serialized snapshots: core has <=64 records, each max 256 KiB
// input + result, bounded metadata and <=4096 roster members. This leaves
// headroom for any state currently admitted by the pure core.
pub(super) const MAX_SNAPSHOT_BYTES: usize = 40 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum StoreError {
    Missing,
    AlreadyExists,
    ReadFailed,
    InvalidSnapshot,
    TooLarge,
    Rejected(String),
    WriteUncertain,
}

pub(super) struct AuthorityStore {
    state: AuthorityState,
    poisoned: bool,
}

impl AuthorityStore {
    /// Explicit initialization only. An existing key, even corrupt, prevents
    /// creation; a lost initialization ACK must be reconciled via open().
    pub(super) fn create<S: System>(system: &S, view: &View<'_>) -> Result<Self, StoreError> {
        if system.store_get(KEY_AUTHORITY).map_err(|_| StoreError::ReadFailed)?.is_some() {
            return Err(StoreError::AlreadyExists);
        }
        let state = AuthorityState::new(view).map_err(StoreError::Rejected)?;
        let bytes = Self::encode(&state)?;
        system.store_put(KEY_AUTHORITY, &bytes).map_err(|_| StoreError::WriteUncertain)?;
        Ok(Self { state, poisoned: false })
    }

    /// Reopen a previously initialized store. Never treat missing, corrupt,
    /// trailing bytes, or different identity as an empty queue.
    pub(super) fn open<S: System>(system: &S, view: &View<'_>, now: Timestamp) -> Result<Self, StoreError> {
        let bytes = system.store_get(KEY_AUTHORITY).map_err(|_| StoreError::ReadFailed)?
            .ok_or(StoreError::Missing)?;
        let state = Self::decode(&bytes, view)?;
        let mut store = Self { state, poisoned: false };
        // Apply a newer verified view before returning, including transitions
        // quarantining records whose owner/target/grant no longer matches.
        store.apply(system, view, now, |_| Ok(()))?;
        Ok(store)
    }

    pub(super) fn disabled_revision(bytes: &[u8], root: nexus_core_proto::PublicKey, authority: nexus_core_proto::NodeId) -> Result<u64, StoreError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES { return Err(StoreError::TooLarge); }
        let (state, rest) = postcard::take_from_bytes::<AuthorityState>(bytes).map_err(|_| StoreError::InvalidSnapshot)?;
        if !rest.is_empty() { return Err(StoreError::InvalidSnapshot); }
        state.validate_decoded_state(root, authority).map_err(|_| StoreError::InvalidSnapshot)?;
        state.disabled_revision().ok_or(StoreError::InvalidSnapshot)
    }

    pub(super) fn decode(bytes: &[u8], view: &View<'_>) -> Result<AuthorityState, StoreError> {
        if bytes.len() > MAX_SNAPSHOT_BYTES {
            return Err(StoreError::TooLarge);
        }
        let (state, rest) = postcard::take_from_bytes::<AuthorityState>(bytes)
            .map_err(|_| StoreError::InvalidSnapshot)?;
        if !rest.is_empty() {
            return Err(StoreError::InvalidSnapshot);
        }
        state.validate_decoded_state(view.root, view.authority)
            .map_err(|_| StoreError::InvalidSnapshot)?;
        Ok(state)
    }

    fn encode(state: &AuthorityState) -> Result<Vec<u8>, StoreError> {
        let size = postcard::experimental::serialized_size(state)
            .map_err(|_| StoreError::InvalidSnapshot)?;
        if size > MAX_SNAPSHOT_BYTES {
            return Err(StoreError::TooLarge);
        }
        postcard::to_allocvec(state).map_err(|_| StoreError::InvalidSnapshot)
    }

    /// Prepare on a clone and persist the whole state (including claim token)
    /// with one store_put before exposing a receipt. Even a rejected operation
    /// may have changed state due to refresh: commit those transitions first.
    /// A write error poisons this instance permanently; no read/renew/receipt
    /// is trustworthy until the caller opens the persisted key afresh.
    ///
    /// Trusted internal operation closure; serving code must expose
    /// typed methods, authenticate principals and pass exactly the same View
    /// to the inner core operation. Never expose this as a generic RPC.
    pub(super) fn apply<S: System, R>(
        &mut self, system: &S, view: &View<'_>, now: Timestamp,
        action: impl FnOnce(&mut AuthorityState) -> Result<R, String>,
    ) -> Result<R, StoreError> {
        if self.poisoned {
            return Err(StoreError::WriteUncertain);
        }
        let mut candidate = self.state.clone();
        candidate.refresh(view, now).map_err(StoreError::Rejected)?;
        let result = action(&mut candidate);
        candidate.validate_decoded_state(view.root, view.authority)
            .map_err(|_| StoreError::InvalidSnapshot)?;
        if candidate != self.state {
            let bytes = Self::encode(&candidate)?;
            if system.store_put(KEY_AUTHORITY, &bytes).is_err() {
                self.poisoned = true;
                return Err(StoreError::WriteUncertain);
            }
            self.state = candidate;
        }
        result.map_err(StoreError::Rejected)
    }
}
