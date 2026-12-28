//! Read-only prerequisite for trusted local Task Authority profile binding.
//! Not a transport or dispatch entry: an app activation manager must pin its
//! own stable identity and invalidate leases on every switch before using this.
use crate::{Ctl, UnixCtl};
use nexus_core_proto::{NodeId, PublicKey};
use nexus_wire::{CtlRequest, CtlResponse};
use std::{fs, io, os::{fd::AsRawFd, unix::fs::{MetadataExt, PermissionsExt}}, path::PathBuf};

fn denied() -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, "owner context denied") }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerContext {
    root: PublicKey,
    owner: NodeId,
    boot: [u8; 16],
    roster_generation: u64,
}
impl OwnerContext {
    fn parse(response: CtlResponse) -> io::Result<Self> {
        if let CtlResponse::TaskAuthorityOwnerContext { root, owner, boot, roster_generation } = response {
            if root.0 != [0; 32] && owner.0 != [0; 32] && boot != [0; 16] {
                return Ok(Self { root, owner, boot, roster_generation });
            }
        }
        Err(denied())
    }
    pub fn root(&self) -> PublicKey { self.root }
    pub fn owner(&self) -> NodeId { self.owner }
    pub(crate) fn bound_request(&self, authority: NodeId, request: nexus_core_proto::task_authority::OwnerRequest) -> CtlRequest {
        CtlRequest::TaskAuthorityOwnerBoundV2 { root:self.root, owner:self.owner, boot:self.boot,
            roster_generation:self.roster_generation, authority, request }
    }
}

/// The private profile descriptor must originate in the trusted local manager.
/// Never reopen a path supplied in an intent; never accept Agent credentials.
pub struct PinnedOwnerContext {
    _profile: fs::File,
    ctl: UnixCtl,
    initial: OwnerContext,
}
impl PinnedOwnerContext {
    pub async fn open(profile: fs::File) -> io::Result<Self> {
        let m = profile.metadata()?;
        if !m.is_dir() || m.uid() != rustix::process::geteuid().as_raw()
            || m.permissions().mode() & 0o7777 != 0o700 { return Err(denied()); }
        let path = PathBuf::from(format!("/proc/self/fd/{}/ctl.sock", profile.as_raw_fd()));
        let ctl = UnixCtl::at_socket(path, None);
        let initial = Self::read(&ctl).await?;
        Ok(Self { _profile: profile, ctl, initial })
    }
    async fn read(ctl: &UnixCtl) -> io::Result<OwnerContext> {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            let mut s = ctl.open(CtlRequest::TaskAuthorityOwnerContext).await?;
            OwnerContext::parse(s.rx.recv().await.ok_or_else(denied)?)
        }).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Task Authority owner context unavailable"))?
    }
    pub fn initial(&self) -> OwnerContext { self.initial }
    // Only a trusted local activation adapter may connect this private socket.
    pub(crate) async fn connect_bound(&self) -> io::Result<tokio::net::UnixStream> {
        let path=PathBuf::from(format!("/proc/self/fd/{}/ctl.sock",self._profile.as_raw_fd()));
        tokio::net::UnixStream::connect(path).await
    }
    /// Reopen the exact pinned socket, rejecting root, owner, boot or roster
    /// revision change. Not sufficient alone to detect app switch-away/back.
    pub async fn current(&self) -> io::Result<()> {
        if Self::read(&self.ctl).await? != self.initial { return Err(denied()); }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn context_requires_exact_native_response_and_nonzero_identity() {
        let context = |root, owner, boot, roster_generation| CtlResponse::TaskAuthorityOwnerContext {
            root: PublicKey(root), owner: NodeId(owner), boot, roster_generation
        };
        let a = OwnerContext::parse(context([1;32],[2;32],[3;16],0)).unwrap();
        assert_eq!(a.root(), PublicKey([1;32])); assert_eq!(a.owner(),NodeId([2;32]));
        assert!(OwnerContext::parse(CtlResponse::Ok).is_err());
        assert!(OwnerContext::parse(context([0;32],[2;32],[3;16],0)).is_err());
        assert!(OwnerContext::parse(context([1;32],[0;32],[3;16],0)).is_err());
        assert!(OwnerContext::parse(context([1;32],[2;32],[0;16],0)).is_err());
        for b in [context([9;32],[2;32],[3;16],0), context([1;32],[9;32],[3;16],0),
            context([1;32],[2;32],[9;16],0), context([1;32],[2;32],[3;16],1)] {
            assert_ne!(a,OwnerContext::parse(b).unwrap());
        }
    }
}
