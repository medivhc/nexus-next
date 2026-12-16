//! Independently hosted signed address lookup for ordinary, already enrolled peers.
//! The HTTP storage protocol is PKARR, but these records use the device key,
//! not the short-join-code rendezvous key. Only relay addresses are published.

use futures_util::{stream, stream::BoxStream, StreamExt};
use iroh::address_lookup::{
    pkarr::PkarrRelayClient, AddressLookup, AddressLookupBuilder, EndpointData, EndpointInfo,
    Error, Item, PkarrPublisher,
};
use iroh::{Endpoint, EndpointId};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

const SOURCE: &str = "nexus-pkarr";
const MAX_AGE: Duration = Duration::from_secs(15 * 60);
const MAX_CLOCK_SKEW: Duration = Duration::from_secs(2 * 60);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_LOOKUPS: usize = 8;

#[derive(Clone, Debug, Default)]
pub(crate) struct PeerLookup(Arc<Mutex<State>>);

#[derive(Debug, Default)]
struct State {
    slots: Vec<Arc<Slot>>,
    last_data: Option<EndpointData>,
    /// 出站代理（R197）：PKARR 经 endpoint 代理出站，这里只定超时预算。
    proxy: Option<crate::egress_proxy::ProxyEndpoint>,
}

#[derive(Debug)]
struct Slot {
    url: Url,
    client: PkarrRelayClient,
    publisher: Box<dyn AddressLookup>,
}

impl PeerLookup {
    pub(crate) fn new(proxy: Option<crate::egress_proxy::ProxyEndpoint>) -> Self {
        Self(Arc::new(Mutex::new(State { proxy, ..State::default() })))
    }

    /// Atomically apply the configured services. Removed publishers are dropped,
    /// while kept services keep their republish timers and client connections.
    pub(crate) fn set_urls(&self, ep: &Endpoint, urls: &[String]) -> io::Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut slots: Vec<Arc<Slot>> = Vec::with_capacity(urls.len());
        let public_default =
            Url::parse(crate::rendezvous::DEFAULT_URL).expect("default public PKARR URL is valid");
        for raw in urls {
            let mut url: Url = raw
                .parse()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid PKARR service URL",
                ));
            }
            // The implicit default short-code server is also the public N0 service.
            // The normal iroh discovery flag already controls publication there.
            // Treating the short-code default as a second publisher would bypass
            // discovery=false and would not add an independent fault domain.
            if url.host_str() == public_default.host_str()
                && url.path().trim_end_matches('/') == public_default.path()
            {
                continue;
            }
            // Appending the device key must not create two path separators.
            if let Ok(mut segments) = url.path_segments_mut() {
                segments.pop_if_empty();
            }
            if slots.iter().any(|slot| slot.url == url) {
                continue;
            }
            if let Some(slot) = state.slots.iter().find(|slot| slot.url == url) {
                slots.push(slot.clone());
                continue;
            }
            // PkarrPublisher defaults to relay-only, deliberately excluding direct IP addresses.
            let publisher = PkarrPublisher::builder(url.clone())
                .into_address_lookup(ep)
                .map_err(io::Error::other)?;
            let client = PkarrRelayClient::for_endpoint(url.clone(), ep)
                .map_err(io::Error::other)?;
            slots.push(Arc::new(Slot {
                url,
                client,
                publisher: Box::new(publisher),
            }));
        }
        if let Some(data) = &state.last_data {
            for slot in &slots {
                if !state.slots.iter().any(|old| Arc::ptr_eq(old, slot)) {
                    slot.publisher.publish(data);
                }
            }
        }
        state.slots = slots;
        Ok(())
    }
}

fn lookup_error(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    Error::from_err(SOURCE, e)
}

fn timestamp_in_window(timestamp: u64, now: u64) -> bool {
    now.saturating_sub(timestamp) <= MAX_AGE.as_micros() as u64
        && timestamp.saturating_sub(now) <= MAX_CLOCK_SKEW.as_micros() as u64
}

async fn resolve(client: PkarrRelayClient, id: EndpointId, proxy: Option<crate::egress_proxy::ProxyEndpoint>) -> Result<Item, Error> {
    // resolve() verifies the PKARR packet's signature against the requested key.
    let packet = tokio::time::timeout(crate::egress_proxy::request_timeout(proxy.as_ref(), REQUEST_TIMEOUT), client.resolve(id))
        .await
        .map_err(lookup_error)??;
    let timestamp = packet.timestamp().as_micros();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(lookup_error)?
        .as_micros() as u64;
    if !timestamp_in_window(timestamp, now) {
        return Err(lookup_error(io::Error::new(
            io::ErrorKind::InvalidData,
            "expired or future-dated peer address record",
        )));
    }
    let info = EndpointInfo::from_pkarr_signed_packet(&packet).map_err(lookup_error)?;
    if info.endpoint_id != id || info.addrs().next().is_none() {
        return Err(lookup_error(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong endpoint or empty peer address record",
        )));
    }
    Ok(Item::new(info, SOURCE, Some(timestamp)))
}

impl AddressLookup for PeerLookup {
    fn publish(&self, data: &EndpointData) {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for slot in &state.slots {
            slot.publisher.publish(data);
        }
        state.last_data = Some(data.clone());
    }

    fn resolve(&self, id: EndpointId) -> Option<BoxStream<'static, Result<Item, Error>>> {
        let (clients, proxy): (Vec<_>, _) = {
            let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
            (state.slots.iter().map(|slot| slot.client.clone()).collect(), state.proxy.clone())
        };
        if clients.is_empty() {
            return None;
        }
        Some(
            stream::iter(clients)
                .map(move |client| resolve(client, id, proxy.clone()))
                .buffer_unordered(MAX_CONCURRENT_LOOKUPS)
                .boxed(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hint_relay, rendezvous, Config, IrohTransport, Relay};
    use iroh_dns::pkarr::SignedPacket;
    use nexus_core_proto::{authz::Principal, NodeId};
    use nexus_fabric::{
        read_msg, read_response, write_msg, write_response, Connection, Proto, Transport,
    };
    use nexus_wire::{Request, RequestHeader, Response};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    async fn test_directory() -> (
        String,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
        rendezvous::Store,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/pkarr", listener.local_addr().unwrap());
        let down = Arc::new(AtomicBool::new(false));
        let gets = Arc::new(AtomicUsize::new(0));
        let store = rendezvous::Store::default();
        let (flag, counter, records) = (down.clone(), gets.clone(), store.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (flag, counter, records) = (flag.clone(), counter.clone(), records.clone());
                tokio::spawn(async move {
                    let Ok(head) = rendezvous::read_head(&mut stream).await else {
                        return;
                    };
                    if head.starts_with(b"GET ") {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    if flag.load(Ordering::Acquire) {
                        let _ = stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
                    } else {
                        let _ = rendezvous::respond(&mut stream, &head, &records).await;
                    }
                });
            }
        });
        (url, down, gets, store, task)
    }

    async fn relay() -> (iroh_relay::server::Server, String) {
        let mut config = iroh_relay::server::ServerConfig::default();
        config.relay = Some(iroh_relay::server::RelayConfig::new(([127, 0, 0, 1], 0)));
        let server = iroh_relay::server::Server::spawn(config).await.unwrap();
        let url = format!("http://{}", server.http_addr().unwrap());
        (server, url)
    }

    async fn endpoint(seed: u8, relay: &str) -> IrohTransport {
        let mut cfg = Config::local_only();
        cfg.relay = Relay::Custom(relay.to_string());
        cfg.direct = false; // No alternative route through UDP, mDNS, or public discovery.
        let t = IrohTransport::bind([seed; 32], cfg).await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), t.ep.online())
            .await
            .unwrap();
        t
    }

    async fn request(a: &IrohTransport, b: &IrohTransport) {
        tokio::time::timeout(Duration::from_secs(12), async {
            let client = async {
                let conn = a
                    .connect(b.node_id(), Proto::Rpc)
                    .await
                    .expect("authenticated RPC dial");
                assert_eq!(conn.remote(), b.node_id());
                let mut io = conn.open_bi().await.unwrap();
                let header = RequestHeader::new(1, Principal::Device, &Request::RosterSync);
                write_msg(&mut io, &header).await.unwrap();
                io.shutdown().await.unwrap();
                assert_eq!(read_response(&mut io).await.unwrap(), Response::Ok);
            };
            let responder = async {
                let (conn, proto) = b.accept().await.unwrap();
                assert_eq!(proto, Proto::Rpc);
                assert_eq!(conn.remote(), a.node_id());
                let mut io = conn
                    .accept_bi()
                    .await
                    .unwrap()
                    .expect("the inbound RPC stream");
                let header: RequestHeader = read_msg(&mut io).await.unwrap();
                assert_eq!(header.principal, Principal::Device);
                assert_eq!(
                    header.request("discovery fixture").unwrap(),
                    Request::RosterSync
                );
                write_response(&mut io, &Response::Ok).await.unwrap();
                io.shutdown().await.unwrap();
            };
            tokio::join!(client, responder);
        })
        .await
        .expect("authenticated response using the backup service");
    }

    fn current_record_at(store: &rendezvous::Store, node_id: NodeId, relay: &str) -> bool {
        let key = iroh::EndpointId::from_bytes(&node_id.0).unwrap();
        let (status, bytes) = store.handle("GET", &key.to_z32(), &[]);
        if status != 200 {
            return false;
        }
        let packet = SignedPacket::from_relay_payload(&key, &bytes)
            .expect("fixture found its device-signed packet");
        let info = EndpointInfo::from_pkarr_signed_packet(&packet).unwrap();
        assert_eq!(info.endpoint_id, key);
        assert!(
            info.ip_addrs().next().is_none(),
            "advertisement leaks an IP address"
        );
        let found = info
            .relay_urls()
            .any(|r| r.as_str().trim_end_matches('/') == relay.trim_end_matches('/'));
        found
    }

    #[test]
    fn peer_address_record_freshness_rejects_old_and_future_timestamps() {
        let now = 10_000_000_000;
        assert!(timestamp_in_window(now, now));
        assert!(timestamp_in_window(now - MAX_AGE.as_micros() as u64, now));
        assert!(!timestamp_in_window(
            now - MAX_AGE.as_micros() as u64 - 1,
            now
        ));
        assert!(!timestamp_in_window(
            now + MAX_CLOCK_SKEW.as_micros() as u64 + 1,
            now
        ));
    }

    // covers: R123, R130
    #[tokio::test(flavor = "current_thread")]
    async fn existing_peers_reconnect_after_both_change_relay_and_primary_lookup_fails() {
        let (primary, failed, first_gets, primary_records, first_task) = test_directory().await;
        let (backup, _, backup_gets, backup_records, backup_task) = test_directory().await;
        let urls = [primary, backup];
        let (old_relay, old_url) = relay().await;
        let (new_a_relay, new_a_url) = relay().await;
        let (new_b_relay, new_b_url) = relay().await;
        assert_ne!(old_url, new_a_url);
        assert_ne!(old_url, new_b_url);
        assert_ne!(new_a_url, new_b_url);

        let old_a = endpoint(31, &old_url).await;
        let old_b = endpoint(32, &old_url).await;
        old_a.set_rendezvous(&urls).unwrap();
        old_b.set_rendezvous(&urls).unwrap();
        let old_a_hint = old_a.local_hint();
        let old_b_hint = old_b.local_hint();
        assert_eq!(
            hint_relay(&old_a_hint)
                .as_deref()
                .map(|s| s.trim_end_matches('/')),
            Some(old_url.as_str())
        );
        assert_eq!(
            hint_relay(&old_b_hint)
                .as_deref()
                .map(|s| s.trim_end_matches('/')),
            Some(old_url.as_str())
        );
        old_a.add_hint(old_b.node_id(), &old_b_hint);
        request(&old_a, &old_b).await;
        tokio::time::timeout(Duration::from_secs(10), async {
            while !current_record_at(&primary_records, old_a.node_id(), &old_url)
                || !current_record_at(&primary_records, old_b.node_id(), &old_url)
                || !current_record_at(&backup_records, old_a.node_id(), &old_url)
                || !current_record_at(&backup_records, old_b.node_id(), &old_url)
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("both independent directories received the old endpoint addresses");

        failed.store(true, Ordering::Release);
        old_a.ep.close().await;
        old_b.ep.close().await;
        old_relay.shutdown().await.unwrap();

        // Different relays prevent client-side home-relay probing from guessing the answer.
        let a = endpoint(31, &new_a_url).await;
        let b = endpoint(32, &new_b_url).await;
        assert_eq!(a.node_id(), old_a.node_id());
        assert_eq!(b.node_id(), old_b.node_id());
        a.set_rendezvous(&urls).unwrap();
        b.set_rendezvous(&urls).unwrap();
        a.add_hint(b.node_id(), &old_b_hint);
        b.add_hint(a.node_id(), &old_a_hint);

        tokio::time::timeout(Duration::from_secs(10), async {
            while !current_record_at(&backup_records, a.node_id(), &new_a_url)
                || !current_record_at(&backup_records, b.node_id(), &new_b_url)
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        })
        .await
        .expect("backup has updated signed addresses for both restarted nodes");
        assert!(current_record_at(&primary_records, b.node_id(), &old_url));

        let prev_backup_gets = backup_gets.load(Ordering::Relaxed);
        let prev_first_gets = first_gets.load(Ordering::Relaxed);
        request(&a, &b).await;
        assert!(
            first_gets.load(Ordering::Relaxed) > prev_first_gets,
            "primary was not attempted"
        );
        assert!(
            backup_gets.load(Ordering::Relaxed) > prev_backup_gets,
            "backup was not used"
        );
        assert!(
            a.managed_paths(b.node_id())
                .iter()
                .any(|sample| sample.selected == Some(true)
                    && sample.path.remote.trim_end_matches('/') == new_b_url),
            "RPC did not use the target's address published to the backup"
        );
        a.ep.close().await;
        b.ep.close().await;
        new_a_relay.shutdown().await.unwrap();
        new_b_relay.shutdown().await.unwrap();
        first_task.abort();
        backup_task.abort();
    }
}
