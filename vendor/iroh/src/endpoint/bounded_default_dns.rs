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
// Tokio 1.54.1 safe_delay clamps Duration::MAX to its far-future timer; each admitted future
// is dropped by the outer timeout/reset, releasing its permit and sockets.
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
            let _permit = gate.acquire_owned().await.map_err(|_| e!(DnsError::Timeout))?;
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
            let _permit = gate.acquire_owned().await.map_err(|_| e!(DnsError::Timeout))?;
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
            let _permit = gate.acquire_owned().await.map_err(|_| e!(DnsError::Timeout))?;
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

    // Count only owned descriptors having the exact local ports observed
    // from the test's synthetic nameserver. Other test traffic cannot enter
    // this set, and the kernel count distinguishes packets from open sockets.
    #[cfg(target_os = "linux")]
    fn owned_udp_ports(ports: &BTreeSet<u16>) -> io::Result<usize> {
        let mut inodes = BTreeSet::new();
        for fd in std::fs::read_dir("/proc/self/fd")? {
            let fd = fd?;
            match std::fs::read_link(fd.path()) {
                Ok(target) => {
                    let target = target.to_string_lossy();
                    if let Some(inode) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                        inodes.insert(inode.to_owned());
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        let table = std::fs::read_to_string("/proc/self/net/udp")?;
        Ok(table.lines().skip(1).filter(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            if fields.len() <= 9 || !inodes.contains(fields[9]) {
                return false;
            }
            fields[1].rsplit_once(':')
                .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
                .is_some_and(|port| ports.contains(&port))
        }).count())
    }

    #[tokio::test]
    async fn default_dns_budget_releases_blackholed_sockets_on_cancel() -> Result<(), Box<dyn std::error::Error>> {
        let blackhole = UdpSocket::bind("127.0.0.1:0").await?;
        let gate = Arc::new(Semaphore::new(2));
        let builder = DnsResolver::builder()
            .disable_fallback()
            .add_nameserver_config(iroh_dns::dns::NameserverConfig::udp(blackhole.local_addr()?.ip())
                .with_port(blackhole.local_addr()?.port()));
        // Two independent resolvers sharing the actual budget, as default
        // endpoints do. No external DNS and no system configuration.
        let resolvers = [with_gate(builder.clone(), gate.clone()), with_gate(builder, gate.clone())];
        let mut tasks = Vec::new();
        for i in 0..32 {
            let resolver = resolvers[i % 2].clone();
            tasks.push(tokio::spawn(async move {
                let _ = resolver.lookup_ipv4(format!("fd-budget-{i}.test."), Duration::from_secs(8)).await;
            }));
        }
        let mut ports = BTreeSet::new();
        let mut buffer = [0; 2048];
        // First two admitted datagrams from a real bound UDP socket each.
        // Callers are blackholed and stay pending, leaving zero budget.
        while ports.len() < 2 {
            let (_, peer) = tokio::time::timeout(Duration::from_secs(2),
                blackhole.recv_from(&mut buffer)).await??;
            ports.insert(peer.port());
        }
        assert_eq!(gate.available_permits(), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(owned_udp_ports(&ports)?, 2, "two admitted real sockets");
        // Current-thread Tokio executor: marking all tasks aborted does not
        // let waiting tasks start until we yield below.
        for task in &tasks { task.abort(); }
        for task in tasks { assert!(task.await.is_err_and(|err| err.is_cancelled())); }
        assert_eq!(gate.available_permits(), 2);
        #[cfg(target_os = "linux")]
        assert_eq!(owned_udp_ports(&ports)?, 0, "cancellation closed real sockets");
        Ok(())
    }
    // Local authoritative response: exercise the same delegated builder, UDP
    // transport and real parse path, not a fake Resolver that bypasses them.
    #[tokio::test]
    async fn default_dns_budget_keeps_real_ipv4_result_and_cache() -> Result<(), Box<dyn std::error::Error>> {
        let server = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = server.local_addr()?;
        let gate = Arc::new(Semaphore::new(1));
        let resolver = with_gate(DnsResolver::builder().disable_fallback()
            .add_nameserver_config(iroh_dns::dns::NameserverConfig::udp(addr.ip()).with_port(addr.port())),
            gate.clone());
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            // DNS header, then the uncompressed query name and qtype/qclass.
            let mut end = 12usize;
            while end < n && buf[end] != 0 {
                end += usize::from(buf[end]) + 1;
            }
            end += 5;
            assert!(end <= n);
            assert_eq!(&buf[end - 4..end], &[0, 1, 0, 1]);
            let mut reply = vec![buf[0],buf[1],0x81,0x80,0,1,0,1,0,0,0,0];
            reply.extend_from_slice(&buf[12..end]);
            reply.extend_from_slice(&[0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,192,0,2,42]);
            server.send_to(&reply, peer).await.unwrap();
        });
        let expected = vec![IpAddr::V4(Ipv4Addr::new(192,0,2,42))];
        let host = "fd-budget-answer.test.";
        let result: Vec<_> = resolver.lookup_ipv4(host, Duration::from_secs(2)).await?.collect();
        assert_eq!(result, expected);
        server_task.await?;
        assert_eq!(gate.available_permits(), 1);
        // The server has exited, so success here proves the normal inner
        // cache still supplies the answer rather than another network query.
        let cached: Vec<_> = resolver.lookup_ipv4(host, Duration::from_secs(2)).await?.collect();
        assert_eq!(cached, expected);
        assert_eq!(gate.available_permits(), 1);
        Ok(())
    }

}
