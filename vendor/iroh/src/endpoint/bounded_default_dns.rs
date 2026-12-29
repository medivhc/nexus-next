//! Nexus default resolver admission control. No change to resolver protocols,
//! cache, CA roots or public fallback configuration.
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, OnceLock},
    time::Duration,
};

use iroh_dns::dns::{BoxIter, Builder, DnsError, DnsResolver, Resolver, TxtRecordData};
use n0_error::e;
use n0_future::boxed::BoxFuture;
use tokio::sync::Semaphore;

// n0-dns-resolver 0.1.0 races at most 3 nameservers with 6 fresh UDP
// datagram sockets per nameserver. 8 admitted logical lookups limit that
// part of the descriptor load to 144 UDP sockets (plus TCP fallback).
// This is a process-wide budget, shared by every default endpoint and reset.
// Do not change random source-port use or security checks in the resolver.
const DEFAULT_LOOKUP_BUDGET: usize = 8;
static DEFAULT_GATE: OnceLock<Arc<Semaphore>> = OnceLock::new();

// The OUTER iroh DnsResolver::op owns the caller's timeout and network-reset
// cancellation. The inner default resolver has no independent early deadline.
// Tokio 1.53.1 and 1.54.1 both clamp Duration::MAX to a far-future timer.
// Each admitted future is dropped by the outer timeout/reset, releasing its
// permit and sockets.
const INNER_TIMEOUT: Duration = Duration::MAX;

pub(super) fn build(builder: Builder) -> DnsResolver {
    let gate = DEFAULT_GATE
        .get_or_init(|| Arc::new(Semaphore::new(DEFAULT_LOOKUP_BUDGET)))
        .clone();
    with_gate(builder, gate)
}

fn with_gate(builder: Builder, gate: Arc<Semaphore>) -> DnsResolver {
    let resolver = builder.clone().build();
    DnsResolver::custom(BoundedDefaultResolver {
        builder,
        resolver,
        gate,
    })
}

#[derive(Debug)]
struct BoundedDefaultResolver {
    builder: Builder,
    resolver: DnsResolver,
    gate: Arc<Semaphore>,
}

impl Resolver for BoundedDefaultResolver {
    fn lookup_ipv4(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv4Addr>, DnsError>> {
        let gate = self.gate.clone();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let _permit = gate
                .acquire_owned()
                .await
                .map_err(|_| e!(DnsError::Timeout))?;
            let values: Vec<_> = resolver
                .lookup_ipv4(host, INNER_TIMEOUT)
                .await?
                .filter_map(|ip| match ip {
                    IpAddr::V4(ip) => Some(ip),
                    IpAddr::V6(_) => None,
                })
                .collect();
            Ok(Box::new(values.into_iter()) as BoxIter<Ipv4Addr>)
        })
    }

    fn lookup_ipv6(&self, host: String) -> BoxFuture<Result<BoxIter<Ipv6Addr>, DnsError>> {
        let gate = self.gate.clone();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let _permit = gate
                .acquire_owned()
                .await
                .map_err(|_| e!(DnsError::Timeout))?;
            let values: Vec<_> = resolver
                .lookup_ipv6(host, INNER_TIMEOUT)
                .await?
                .filter_map(|ip| match ip {
                    IpAddr::V6(ip) => Some(ip),
                    IpAddr::V4(_) => None,
                })
                .collect();
            Ok(Box::new(values.into_iter()) as BoxIter<Ipv6Addr>)
        })
    }

    fn lookup_txt(&self, host: String) -> BoxFuture<Result<BoxIter<TxtRecordData>, DnsError>> {
        let gate = self.gate.clone();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let _permit = gate
                .acquire_owned()
                .await
                .map_err(|_| e!(DnsError::Timeout))?;
            let values: Vec<_> = resolver.lookup_txt(host, INNER_TIMEOUT).await?.collect();
            Ok(Box::new(values.into_iter()) as BoxIter<TxtRecordData>)
        })
    }

    fn clear_cache(&self) {
        self.resolver.clear_cache();
    }

    fn reset(&self) -> Box<dyn Resolver> {
        // Re-read system config and CA settings with the exact same builder,
        // do not replace the semaphore. Cancellation by outer DnsResolver
        // drops old in-flight futures rather than leaking permits.
        Box::new(Self {
            builder: self.builder.clone(),
            resolver: self.builder.clone().build(),
            gate: self.gate.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    #[cfg(target_os = "linux")]
    use std::io;
    use tokio::net::UdpSocket;

    // The workflow selects exactly one test at a time. Capture the process's
    // complete owned UDP4 socket set, not just two sampled descriptors. An
    // unconnected UDP socket has no remote address in proc; the test's private
    // blackhole receiver supplies every synthetic destination's source port.
    #[cfg(target_os = "linux")]
    fn owned_udp_sockets() -> io::Result<BTreeSet<(u16, String)>> {
        let mut inodes = BTreeSet::new();
        for fd in std::fs::read_dir("/proc/self/fd")? {
            let fd = fd?;
            match std::fs::read_link(fd.path()) {
                Ok(target) => {
                    let target = target.to_string_lossy();
                    if let Some(inode) = target
                        .strip_prefix("socket:[")
                        .and_then(|s| s.strip_suffix(']'))
                    {
                        inodes.insert(inode.to_owned());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let table = std::fs::read_to_string("/proc/self/net/udp")?;
        Ok(table
            .lines()
            .skip(1)
            .filter_map(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                if fields.len() <= 9 || !inodes.contains(fields[9]) {
                    return None;
                }
                let (_, port) = fields[1].rsplit_once(':')?;
                Some((u16::from_str_radix(port, 16).ok()?, fields[9].to_owned()))
            })
            .collect())
    }

    fn local_builder(addr: std::net::SocketAddr) -> Builder {
        DnsResolver::builder()
            .disable_fallback()
            .add_nameserver_config(
                iroh_dns::dns::NameserverConfig::udp(addr.ip()).with_port(addr.port()),
            )
    }

    fn answer_ipv4(query: &[u8]) -> Vec<u8> {
        // DNS header followed by the uncompressed question. Ignore the
        // query's optional EDNS additional section; return one A answer.
        let mut end = 12usize;
        while end < query.len() && query[end] != 0 {
            end += usize::from(query[end]) + 1;
        }
        end += 5;
        assert!(end <= query.len());
        assert_eq!(&query[end - 4..end], &[0, 1, 0, 1]);
        let mut reply = vec![query[0], query[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        reply.extend_from_slice(&query[12..end]);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 42]);
        reply
    }

    #[tokio::test]
    async fn blackhole_budget_and_abort() -> Result<(), Box<dyn std::error::Error>> {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        #[cfg(target_os = "linux")]
        let baseline = owned_udp_sockets()?;
        let gate = Arc::new(Semaphore::new(2));
        let builder = local_builder(blackhole.local_addr()?);
        // Two independent resolvers sharing the actual budget.
        let resolvers = [
            with_gate(builder.clone(), gate.clone()),
            with_gate(builder, gate.clone()),
        ];
        let mut tasks = Vec::new();
        for i in 0..32 {
            let resolver = resolvers[i % 2].clone();
            tasks.push(tokio::spawn(async move {
                let _ = resolver
                    .lookup_ipv4(format!("fd-budget-{i}.test."), Duration::from_secs(8))
                    .await;
            }));
        }
        // Observe first sends AND retransmissions. Query bytes are unchanged
        // across datagrams for each record lookup. Unique .test names mean
        // distinct request bytes distinguish admitted jobs, unlike UDP ports.
        let observed = tokio::time::timeout(Duration::from_secs(3), async {
            let mut queries = std::collections::BTreeMap::<Vec<u8>, BTreeSet<u16>>::new();
            let mut buf = [0; 2048];
            loop {
                let (n, peer) = blackhole.recv_from(&mut buf).await?;
                queries
                    .entry(buf[..n].to_vec())
                    .or_default()
                    .insert(peer.port());
                assert!(queries.len() <= 2, "queued lookup sent a datagram");
                if queries.len() == 2 && queries.values().all(|ports| ports.len() >= 2) {
                    // Consume already queued kernel datagrams without yielding.
                    while let Ok((n, peer)) = blackhole.try_recv_from(&mut buf) {
                        queries
                            .entry(buf[..n].to_vec())
                            .or_default()
                            .insert(peer.port());
                    }
                    assert_eq!(queries.len(), 2);
                    let observed: BTreeSet<_> = queries.values().flatten().copied().collect();
                    return Ok::<_, std::io::Error>(observed);
                }
            }
        })
        .await??;
        assert_eq!(gate.available_permits(), 0);
        assert!(observed.len() >= 4 && observed.len() <= 12);
        #[cfg(target_os = "linux")]
        {
            // No executor yield between receive drain and table snapshot.
            let active = owned_udp_sockets()?;
            let extra: Vec<_> = active.difference(&baseline).collect();
            assert!(baseline.is_subset(&active), "baseline sockets changed");
            let extra_ports: BTreeSet<_> = extra.iter().map(|(port, _)| *port).collect();
            assert_eq!(
                extra.len(),
                extra_ports.len(),
                "distinct sockets must have distinct ports"
            );
            assert_eq!(
                extra_ports, observed,
                "all additional owned UDP sockets reached only the test blackhole"
            );
        }
        // Current-thread executor: cancel every queued and admitted lookup
        // before yielding. This must close every observed socket.
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            assert!(task.await.is_err_and(|err| err.is_cancelled()));
        }
        assert_eq!(gate.available_permits(), 2);
        #[cfg(target_os = "linux")]
        assert_eq!(
            owned_udp_sockets()?,
            baseline,
            "all owned UDP sockets released"
        );
        Ok(())
    }

    #[tokio::test]
    async fn outer_timeout_releases_sockets() -> Result<(), Box<dyn std::error::Error>> {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        #[cfg(target_os = "linux")]
        let baseline = owned_udp_sockets()?;
        let gate = Arc::new(Semaphore::new(1));
        let resolver = with_gate(local_builder(blackhole.local_addr()?), gate.clone());

        // An outer deadline that expires while queued must never open a socket.
        let held = gate.clone().acquire_owned().await?;
        let queued = resolver
            .lookup_ipv4("fd-budget-queued.test.", Duration::from_millis(50))
            .await;
        assert!(matches!(queued, Err(DnsError::Timeout { .. })));
        assert_eq!(gate.available_permits(), 0);
        let mut buf = [0; 2048];
        assert_eq!(
            blackhole.try_recv_from(&mut buf).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        #[cfg(target_os = "linux")]
        assert_eq!(owned_udp_sockets()?, baseline);
        drop(held);

        let active_resolver = resolver.clone();
        let active = tokio::spawn(async move {
            active_resolver
                .lookup_ipv4("fd-budget-active.test.", Duration::from_secs(1))
                .await
                .map(|_| ())
        });
        let (_, _peer) =
            tokio::time::timeout(Duration::from_secs(1), blackhole.recv_from(&mut buf)).await??;
        assert_eq!(gate.available_permits(), 0);
        #[cfg(target_os = "linux")]
        assert!(
            owned_udp_sockets()?
                .iter()
                .any(|(port, _)| *port == _peer.port())
        );
        assert!(matches!(active.await?, Err(DnsError::Timeout { .. })));
        assert_eq!(gate.available_permits(), 1);
        #[cfg(target_os = "linux")]
        assert_eq!(
            owned_udp_sockets()?,
            baseline,
            "outer timeout closed all active sockets"
        );
        Ok(())
    }

    #[tokio::test]
    async fn reset_reopens_and_succeeds() -> Result<(), Box<dyn std::error::Error>> {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        #[cfg(target_os = "linux")]
        let baseline = owned_udp_sockets()?;
        let gate = Arc::new(Semaphore::new(1));
        let resolver = with_gate(local_builder(blackhole.local_addr()?), gate.clone());
        let active_resolver = resolver.clone();
        let active = tokio::spawn(async move {
            active_resolver
                .lookup_ipv4("fd-budget-reset.test.", Duration::from_secs(5))
                .await
                .map(|ips| ips.collect::<Vec<_>>())
        });
        let mut buf = [0; 2048];
        let (_, _old_peer) =
            tokio::time::timeout(Duration::from_secs(1), blackhole.recv_from(&mut buf)).await??;
        assert_eq!(gate.available_permits(), 0);
        #[cfg(target_os = "linux")]
        let old_inode = owned_udp_sockets()?
            .into_iter()
            .find(|(port, _)| *port == _old_peer.port())
            .expect("old socket owned")
            .1;

        // Outer DnsResolver atomically swaps inner resolver. Its restarted
        // lookup must share the SAME budget and close the original socket.
        while blackhole.try_recv_from(&mut buf).is_ok() {}
        resolver.reset();
        let (n, new_peer) =
            tokio::time::timeout(Duration::from_secs(2), blackhole.recv_from(&mut buf)).await??;
        assert_eq!(gate.available_permits(), 0);
        #[cfg(target_os = "linux")]
        {
            let current = owned_udp_sockets()?;
            assert!(!current.iter().any(|(_, inode)| inode == &old_inode));
            assert!(current.iter().any(|(port, _)| *port == new_peer.port()));
        }
        blackhole.send_to(&answer_ipv4(&buf[..n]), new_peer).await?;
        let result = active.await??;
        assert_eq!(result, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))]);
        assert_eq!(gate.available_permits(), 1);
        #[cfg(target_os = "linux")]
        assert_eq!(
            owned_udp_sockets()?,
            baseline,
            "reset and successful retry closed all sockets"
        );
        Ok(())
    }

    // Local authoritative response: exercise the same delegated builder, UDP
    // transport and real parse path, not a fake Resolver that bypasses them.
    #[tokio::test]
    async fn positive_result_and_cache() -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = server.local_addr()?;
        let gate = Arc::new(Semaphore::new(1));
        let resolver = with_gate(local_builder(addr), gate.clone());
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            let reply = answer_ipv4(&buf[..n]);
            server.send_to(&reply, peer).await.unwrap();
        });
        let expected = vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 42))];
        let host = "fd-budget-answer.test.";
        let result: Vec<_> = resolver
            .lookup_ipv4(host, Duration::from_secs(2))
            .await?
            .collect();
        assert_eq!(result, expected);
        server_task.await?;
        assert_eq!(gate.available_permits(), 1);
        // The server has exited, so success here proves the normal inner
        // cache still supplies the answer rather than another network query.
        let cached: Vec<_> = resolver
            .lookup_ipv4(host, Duration::from_secs(2))
            .await?
            .collect();
        assert_eq!(cached, expected);
        assert_eq!(gate.available_permits(), 1);
        Ok(())
    }
}
