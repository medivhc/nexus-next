//! Diagnostic-only localhost relay throughput fixture. Not a production gate.
use ed25519_dalek::SigningKey;
use nexus_mesh::relay::{
    encode_forward, encode_signed_register_now, RelayServer, OP_REGISTERED_ACK, RELAY_MAGIC,
};
use nexus_mesh_core::types::NodeId;
use tokio::net::UdpSocket;
use tokio::time::{sleep_until, timeout, timeout_at, Duration, Instant};

const PAYLOAD: usize = 1200;
const SECONDS: u64 = 2;

async fn register(socket: &UdpSocket, relay: std::net::SocketAddr, seed: &[u8; 32]) -> NodeId {
    let request = encode_signed_register_now(seed);
    socket.send_to(&request, relay).await.unwrap();
    let mut ack = [0; 64];
    let (n, src) = timeout(Duration::from_secs(2), socket.recv_from(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(src, relay);
    assert_eq!(
        &ack[..n],
        &[RELAY_MAGIC[0], RELAY_MAGIC[1], OP_REGISTERED_ACK]
    );
    NodeId(SigningKey::from_bytes(seed).verifying_key().to_bytes())
}

async fn trial(mbps: u64, repetition: usize) {
    let mut relay = RelayServer::start("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let addr = relay.udp_addr();
    let source = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    register(&source, addr, &[11; 32]).await;
    let dst = register(&destination, addr, &[12; 32]).await;
    let total = (mbps * 1_000_000 * SECONDS / (PAYLOAD as u64 * 8)) as usize;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(6);
    let receiver = tokio::spawn(async move {
        let mut got = vec![false; total];
        let mut count = 0;
        let mut duplicates = 0;
        let mut last = started;
        let mut buf = [0u8; PAYLOAD + 1];
        while count < total {
            let Ok(result) = timeout_at(deadline, destination.recv_from(&mut buf)).await else {
                break;
            };
            let (n, from) = result.unwrap();
            assert_eq!(from, addr);
            assert_eq!(n, PAYLOAD);
            let index = u64::from_be_bytes(buf[..8].try_into().unwrap()) as usize;
            assert!(index < total);
            assert!(buf[8..n].iter().all(|&b| b == 0xa5));
            if got[index] {
                duplicates += 1;
            } else {
                got[index] = true;
                count += 1;
            }
            last = Instant::now();
        }
        (
            count,
            duplicates,
            last.duration_since(started).as_secs_f64(),
        )
    });

    let mut payload = [0xa5; PAYLOAD];
    for index in 0..total {
        if index % 16 == 0 {
            sleep_until(
                started
                    + Duration::from_secs_f64(
                        (index * PAYLOAD * 8) as f64 / (mbps * 1_000_000) as f64,
                    ),
            )
            .await;
        }
        payload[..8].copy_from_slice(&(index as u64).to_be_bytes());
        let packet = encode_forward(dst, &payload);
        assert_eq!(source.send_to(&packet, addr).await.unwrap(), packet.len());
    }
    let send_secs = started.elapsed().as_secs_f64();
    let (received, duplicates, receive_secs) = receiver.await.unwrap();
    relay.shutdown();
    println!("RELAY_BUDGET_RESULT {{\"target_mbps\":{mbps},\"repetition\":{repetition},\"total\":{total},\"received\":{received},\"duplicates\":{duplicates},\"send_secs\":{send_secs:.6},\"receive_secs\":{receive_secs:.6},\"payload_bytes\":{PAYLOAD}}}");
    assert_eq!(duplicates, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paced_localhost_relay() {
    for repetition in 0..2 {
        // Counterbalance rates within each arm; every trial creates new sockets.
        for mbps in if repetition == 0 { [10, 50] } else { [50, 10] } {
            trial(mbps, repetition).await;
        }
    }
}
