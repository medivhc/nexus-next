//! Phase 3 / Track A4 服务端数据面多核扩展、零堆分配与内核卸载基准（R411 / R412）。
//! 输出 JSON 直接兼容 `tools/bench_server_2core_vps.py` 与 `tools/bench_vs_easytier_mihomo.py --evaluate`。
// covers: R411 F411-1, F411-2
// covers: R412 F412-1, F412-2

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use nexus_dataplane::fib::{FibSnapshot, FibStore, SessionKeyEntry};
use nexus_dataplane::nonce_guard::RestartSafeNonceGuard;
use nexus_dataplane::slab::{SlabPool, DEFAULT_SLOT_BYTES};
use nexus_dataplane::tun_offload::{TunOffloadCaps, TunOffloadConfig, TunOffloadDevice};
use nexus_dataplane::udp_server::{
    DataPlaneConfig, DataPlaneUdpServer, UdpOffloadCaps, UDP_BATCH_SIZE,
};
use nexus_dataplane::worker::{DataPlaneWorker, ForwardResult, ShardedReplayState};
use nexus_mesh_core::frame::{
    FrameHeader, FrameType, HopHeader, FLAG_ENCRYPTED, FLAG_HAS_HOP_HEADER, HEADER_LEN, TAG_LEN,
};
use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

struct CountingAlloc;

static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if COUNTING.load(Ordering::Relaxed) {
            ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        }
        System.alloc(layout)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout);
    }
}

struct BenchArgs {
    env: String,
    workers: usize,
    also_4core: bool,
    packets_per_core: usize,
    duration_secs: f64,
    payload_bytes: usize,
    sessions: usize,
    gso: bool,
    gro: bool,
    reuseport: bool,
    check_tun_offload: bool,
    require_tun_offload: bool,
    nonce_state_file: Option<PathBuf>,
    max_rss_mib: f64,
}

impl Default for BenchArgs {
    fn default() -> Self {
        Self {
            env: "host".to_string(),
            workers: 2,
            also_4core: false,
            packets_per_core: 200_000,
            duration_secs: 2.0,
            payload_bytes: 1350,
            sessions: 32,
            gso: cfg!(target_os = "linux"),
            gro: cfg!(target_os = "linux"),
            reuseport: true,
            check_tun_offload: false,
            require_tun_offload: false,
            nonce_state_file: None,
            max_rss_mib: 200.0,
        }
    }
}

fn parse_args() -> Result<BenchArgs, String> {
    let mut cfg = BenchArgs::default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0usize;
    while i < args.len() {
        let take_val = |flag: &str, idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match args[i].as_str() {
            "--env" => {
                let v = take_val("--env", &mut i)?;
                if !matches!(v.as_str(), "host" | "netns" | "real-vps" | "baremetal") {
                    return Err(format!("invalid --env: {v}"));
                }
                cfg.env = v;
            }
            "--workers" => {
                let v: usize = take_val("--workers", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --workers".to_string())?;
                if v == 0 {
                    return Err("--workers must be >= 1".to_string());
                }
                cfg.workers = v;
            }
            "--also-4core" => cfg.also_4core = true,
            "--packets-per-core" => {
                let v: usize = take_val("--packets-per-core", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --packets-per-core".to_string())?;
                if v == 0 {
                    return Err("--packets-per-core must be >= 1".to_string());
                }
                cfg.packets_per_core = v;
            }
            "--duration" => {
                let v: f64 = take_val("--duration", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --duration".to_string())?;
                if !v.is_finite() || v <= 0.0 {
                    return Err("--duration must be > 0".to_string());
                }
                cfg.duration_secs = v;
            }
            "--payload-bytes" => {
                let v: usize = take_val("--payload-bytes", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --payload-bytes".to_string())?;
                if !(64..=1420).contains(&v) {
                    return Err("--payload-bytes must be within 64..=1420".to_string());
                }
                cfg.payload_bytes = v;
            }
            "--sessions" => {
                let v: usize = take_val("--sessions", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --sessions".to_string())?;
                if v < 16 {
                    return Err("--sessions must be >= 16".to_string());
                }
                cfg.sessions = v;
            }
            "--gso" => cfg.gso = true,
            "--no-gso" => cfg.gso = false,
            "--gro" => cfg.gro = true,
            "--no-gro" => cfg.gro = false,
            "--reuseport" => cfg.reuseport = true,
            "--no-reuseport" => cfg.reuseport = false,
            "--check-tun-offload" => cfg.check_tun_offload = true,
            "--require-tun-offload" => {
                cfg.check_tun_offload = true;
                cfg.require_tun_offload = true;
            }
            "--nonce-state-file" => {
                cfg.nonce_state_file = Some(PathBuf::from(take_val("--nonce-state-file", &mut i)?));
            }
            "--max-rss-mib" => {
                let v: f64 = take_val("--max-rss-mib", &mut i)?
                    .parse()
                    .map_err(|_| "invalid --max-rss-mib".to_string())?;
                if !v.is_finite() || v <= 0.0 {
                    return Err("--max-rss-mib must be > 0".to_string());
                }
                cfg.max_rss_mib = v;
            }
            "--help" | "-h" => {
                eprintln!(
                    "Usage: dataplane_bench [--env host|netns|real-vps|baremetal] [--workers N] [--also-4core] [--packets-per-core N] [--duration SECS] [--payload-bytes N] [--sessions N] [--gso|--no-gso] [--gro|--no-gro] [--reuseport|--no-reuseport] [--check-tun-offload] [--require-tun-offload] [--nonce-state-file PATH] [--max-rss-mib MIB]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        i += 1;
    }
    Ok(cfg)
}

fn make_key(tag: u8, idx: usize) -> [u8; 32] {
    let mut k = [0u8; 32];
    k[0] = tag;
    k[1] = (idx & 0xff) as u8;
    k[2] = ((idx >> 8) & 0xff) as u8;
    for (pos, byte) in k.iter_mut().enumerate().skip(3) {
        *byte = tag
            .wrapping_add((pos as u8).wrapping_mul(17))
            .wrapping_add(idx as u8);
    }
    k
}

fn make_dst_short(idx: usize) -> NodeShortId {
    NodeShortId([0xcc, ((idx >> 8) & 0xff) as u8, (idx & 0xff) as u8])
}

fn make_src_short(idx: usize) -> NodeShortId {
    NodeShortId([0xaa, ((idx >> 8) & 0xff) as u8, (idx & 0xff) as u8])
}

const RELAY_SHORT: NodeShortId = NodeShortId([0xbb, 0x00, 0x01]);

fn build_multi_session_stores(
    sessions_count: usize,
    peer_addr: Option<SocketAddr>,
    guard: Option<Arc<RestartSafeNonceGuard>>,
) -> (Arc<FibStore>, Arc<FibStore>) {
    let mut relay_sessions = HashMap::with_capacity(sessions_count * 2);
    let mut relay_routes = HashMap::with_capacity(sessions_count);
    let mut relay_peers = HashMap::with_capacity(sessions_count);
    let mut sender_sessions = HashMap::with_capacity(sessions_count);

    for i in 0..sessions_count {
        let sid_in = SessionId(1_000 + i as u64);
        let sid_out = SessionId(2_000 + i as u64);
        let k_ab = make_key(0x11, i);
        let k_ba = make_key(0x22, i);
        let k_bc = make_key(0x33, i);
        let k_cb = make_key(0x44, i);
        let src = make_src_short(i);
        let dst = make_dst_short(i);

        relay_sessions.insert(
            sid_in,
            SessionKeyEntry::new(sid_in, src, CipherSuite::Aes256Gcm, &k_ab, &k_ba).unwrap(),
        );
        relay_sessions.insert(
            sid_out,
            SessionKeyEntry::new(sid_out, dst, CipherSuite::Aes256Gcm, &k_cb, &k_bc).unwrap(),
        );
        relay_routes.insert(dst, sid_out);
        if let Some(addr) = peer_addr {
            relay_peers.insert(sid_out, addr);
        }

        sender_sessions.insert(
            sid_in,
            SessionKeyEntry::new(sid_in, RELAY_SHORT, CipherSuite::Aes256Gcm, &k_ba, &k_ab)
                .unwrap(),
        );
    }

    let relay_snap = FibSnapshot::new(relay_sessions, relay_routes).with_peer_addrs(relay_peers);
    let relay_store = match guard {
        Some(g) => Arc::new(FibStore::with_nonce_guard(relay_snap, g).unwrap()),
        None => Arc::new(FibStore::new(relay_snap)),
    };
    let sender_store = Arc::new(FibStore::new(FibSnapshot::new(
        sender_sessions,
        HashMap::new(),
    )));
    (relay_store, sender_store)
}

/// Phase 1: 生产共享状态（单 FibStore + 单 ShardedReplayState + 每会话 AtomicU64 + RestartSafeNonceGuard）
/// 严格 4 屏障精确测量多核扩展与稳态热路径 0 堆分配。
fn run_shared_state_scaling(
    cores: usize,
    sessions_count: usize,
    packets_per_core: usize,
    payload_bytes: usize,
    measure_allocs: bool,
    nonce_path: &PathBuf,
) -> (f64, u64, u64) {
    let guard = Arc::new(
        RestartSafeNonceGuard::open(nonce_path).expect("open RestartSafeNonceGuard for Phase 1"),
    );
    let (relay_store, sender_store) = build_multi_session_stores(sessions_count, None, Some(guard));
    let relay_replay = ShardedReplayState::for_store(&relay_store);
    let sender_replay = ShardedReplayState::for_store(&sender_store);

    let ready_barrier = Arc::new(Barrier::new(cores + 1));
    let go_barrier = Arc::new(Barrier::new(cores + 1));
    let done_barrier = Arc::new(Barrier::new(cores + 1));
    let exit_barrier = Arc::new(Barrier::new(cores + 1));

    let mut handles = Vec::with_capacity(cores);
    for worker_id in 0..cores {
        let relay_store = Arc::clone(&relay_store);
        let sender_store = Arc::clone(&sender_store);
        let relay_replay = Arc::clone(&relay_replay);
        let sender_replay = Arc::clone(&sender_replay);
        let ready = Arc::clone(&ready_barrier);
        let go = Arc::clone(&go_barrier);
        let done = Arc::clone(&done_barrier);
        let exit = Arc::clone(&exit_barrier);

        // 按 RSS 流哈希分片：每个 worker 处理 `idx % cores == worker_id` 的会话子集，
        // 同时全部共享同一个 `FibStore`、`ShardedReplayState` 与 `RestartSafeNonceGuard`。
        let my_sessions: Vec<(SessionId, NodeShortId)> = (0..sessions_count)
            .filter(|idx| idx % cores == worker_id)
            .map(|idx| (SessionId(1_000 + idx as u64), make_dst_short(idx)))
            .collect();

        handles.push(std::thread::spawn(move || {
            let mut sender =
                DataPlaneWorker::new(NodeShortId([0xaa, 0, 0]), sender_store, sender_replay);
            let mut worker = DataPlaneWorker::new(RELAY_SHORT, relay_store, relay_replay);
            let mut pool = SlabPool::new(4, DEFAULT_SLOT_BYTES);
            let slot = pool.acquire().unwrap();
            let buf = pool.slot_mut(slot);
            let s_len = my_sessions.len();

            // Warmup (excluded from allocation count and timing)
            for i in 0..1000usize {
                let (sid_in, dst) = my_sessions[i % s_len];
                let n = sender
                    .seal_in_place(
                        buf,
                        sid_in,
                        FrameType::DataL3,
                        Some(HopHeader { ttl: 8, dst }),
                        payload_bytes,
                    )
                    .unwrap();
                let _ = worker.process_in_place(buf, n);
            }

            ready.wait();
            go.wait();

            let mut ok_pkts = 0u64;
            for i in 0..packets_per_core {
                let (sid_in, dst) = my_sessions[i % s_len];
                buf[HEADER_LEN] = (i & 0xff) as u8;
                let n = sender
                    .seal_in_place(
                        buf,
                        sid_in,
                        FrameType::DataL3,
                        Some(HopHeader { ttl: 8, dst }),
                        payload_bytes,
                    )
                    .unwrap();
                if matches!(
                    worker.process_in_place(buf, n),
                    ForwardResult::Forwarded { .. }
                ) {
                    ok_pkts += 1;
                }
            }

            done.wait();
            exit.wait();
            pool.release(slot);
            ok_pkts
        }));
    }

    ready_barrier.wait();
    if measure_allocs {
        ALLOC_COUNT.store(0, Ordering::SeqCst);
        COUNTING.store(true, Ordering::SeqCst);
    }
    let t0 = Instant::now();
    go_barrier.wait();
    done_barrier.wait();
    let dt = t0.elapsed().as_secs_f64();
    let allocs = if measure_allocs {
        COUNTING.store(false, Ordering::SeqCst);
        ALLOC_COUNT.load(Ordering::SeqCst)
    } else {
        0
    };
    exit_barrier.wait();

    let mut total_pkts = 0u64;
    for h in handles {
        total_pkts += h.join().unwrap();
    }
    (dt, total_pkts, allocs)
}

fn make_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn seal_packet_into(
    out: &mut [u8],
    key: &LessSafeKey,
    sid: SessionId,
    counter: u64,
    dst: NodeShortId,
    ttl: u8,
    payload_len: usize,
) -> usize {
    let total = HEADER_LEN + payload_len + TAG_LEN;
    let hdr = FrameHeader {
        frame_type: FrameType::DataL3,
        flags: FLAG_ENCRYPTED | FLAG_HAS_HOP_HEADER,
        payload_len: payload_len as u16,
        session_id: sid,
        counter,
        hop: Some(HopHeader { ttl, dst }),
    };
    let (h, rest) = out[..total].split_at_mut(HEADER_LEN);
    let hdr_arr: &mut [u8; HEADER_LEN] = h.try_into().unwrap();
    hdr.encode(hdr_arr);
    let tag = key
        .seal_in_place_separate_tag(
            make_nonce(counter),
            Aad::from(&hdr_arr[..]),
            &mut rest[..payload_len],
        )
        .unwrap();
    rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());
    total
}

struct UdpBenchResult {
    caps: UdpOffloadCaps,
    payload_gbps: f64,
    wire_gbps: f64,
    kpps: f64,
    kpps_per_core: f64,
    forwarded_pkts: u64,
    dropped_pkts: u64,
    gso_tx_batches: u64,
    gso_tx_packets: u64,
    gro_rx_batches: u64,
    replay_blocked_verified: bool,
}

fn bind_sink_socket(enable_gro: bool) -> UdpSocket {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
    let _ = sock.set_recv_buffer_size(8 * 1024 * 1024);
    sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .unwrap();
    let std_sock: UdpSocket = sock.into();
    std_sock
        .set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    #[cfg(target_os = "linux")]
    if enable_gro {
        use nix::sys::socket::{setsockopt, sockopt};
        let _ = setsockopt(&std_sock, sockopt::UdpGroSegment, &true);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = enable_gro;
    std_sock
}

/// Phase 2: 真实多 worker `DataPlaneUdpServer`（`SO_REUSEPORT` + `UDP_SEGMENT` GSO + `UDP_GRO` + `RestartSafeNonceGuard`）
/// 端到端 UDP 加密转发吞吐与跨 worker 防重放验证。
#[allow(clippy::too_many_arguments)]
fn run_real_udp_forwarding(
    workers: usize,
    sessions_count: usize,
    payload_bytes: usize,
    duration_secs: f64,
    enable_gso: bool,
    enable_gro: bool,
    enable_reuseport: bool,
    nonce_path: &Path,
) -> UdpBenchResult {
    let sink_sock = bind_sink_socket(enable_gro);
    let sink_addr = sink_sock.local_addr().unwrap();

    let (relay_store, _) = build_multi_session_stores(sessions_count, Some(sink_addr), None);

    let mut dp_cfg = DataPlaneConfig::loopback("127.0.0.1:0".parse().unwrap(), RELAY_SHORT);
    dp_cfg.workers = workers;
    dp_cfg.slab_slots = 64;
    dp_cfg.reuseport = enable_reuseport;
    dp_cfg.enable_gso = enable_gso;
    dp_cfg.enable_gro = enable_gro;
    dp_cfg.nonce_state_file = Some(nonce_path.to_path_buf());

    let server = DataPlaneUdpServer::bind_with_config(dp_cfg, relay_store).unwrap();
    let server_addr = server.local_addr();
    let caps = server.offload_caps();
    let frame_len = HEADER_LEN + payload_bytes + TAG_LEN;

    // Step 2a: Correctness + cross-worker replay verification
    let sanity_sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut first_pkt = vec![0u8; frame_len];
    let mut expected_out_keys = HashMap::new();
    for i in 0..sessions_count {
        let sid_out = SessionId(2_000 + i as u64);
        let k_bc = make_key(0x33, i);
        expected_out_keys.insert(
            sid_out,
            LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k_bc).unwrap()),
        );
    }

    const SANITY_PKTS: usize = 64;
    for seq in 0..SANITY_PKTS {
        let idx = seq % sessions_count;
        let sid_in = SessionId(1_000 + idx as u64);
        let k_ab = make_key(0x11, idx);
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &k_ab).unwrap());
        let counter = (seq / sessions_count) as u64 + 1;
        let mut pkt = vec![0u8; frame_len];
        pkt[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&(seq as u64).to_be_bytes());
        let n = seal_packet_into(
            &mut pkt,
            &key,
            sid_in,
            counter,
            make_dst_short(idx),
            6,
            payload_bytes,
        );
        if seq == 0 {
            first_pkt.copy_from_slice(&pkt[..n]);
        }
        sanity_sender.send_to(&pkt[..n], server_addr).unwrap();
    }

    let mut sanity_rx_count = 0usize;
    let mut seen_nonces: HashSet<(SessionId, u64)> = HashSet::new();
    let mut rx_buf = vec![0u8; 65_536];
    let sanity_deadline = Instant::now() + Duration::from_secs(3);
    while sanity_rx_count < SANITY_PKTS && Instant::now() < sanity_deadline {
        if let Ok((n, _)) = sink_sock.recv_from(&mut rx_buf) {
            // Sink may have UDP_GRO enabled -> split by frame_len
            let mut off = 0usize;
            while off + frame_len <= n {
                let slice = &mut rx_buf[off..off + frame_len];
                let hdr = FrameHeader::decode(&slice[..HEADER_LEN]).unwrap();
                assert_eq!(hdr.hop.unwrap().ttl, 5);
                assert!(seen_nonces.insert((hdr.session_id, hdr.counter)));
                let out_key = expected_out_keys.get(&hdr.session_id).unwrap();
                let (h, rest) = slice.split_at_mut(HEADER_LEN);
                out_key
                    .open_in_place(make_nonce(hdr.counter), Aad::from(&h[..]), rest)
                    .unwrap();
                sanity_rx_count += 1;
                off += frame_len;
            }
        }
    }
    assert_eq!(sanity_rx_count, SANITY_PKTS, "sanity pass failed");

    // Replay frame #0 five times across workers -> MUST all be dropped
    let drops_before = server.stats().dropped;
    for _ in 0..5 {
        sanity_sender.send_to(&first_pkt, server_addr).unwrap();
    }
    let replay_deadline = Instant::now() + Duration::from_secs(2);
    while server.stats().dropped < drops_before + 5 && Instant::now() < replay_deadline {
        std::thread::sleep(Duration::from_millis(2));
    }
    let replay_blocked_verified = server.stats().dropped >= drops_before + 5;
    assert!(replay_blocked_verified, "replay block sanity failed");

    // Step 2b: Sustained multi-worker UDP forwarding throughput with 32 client sockets (SO_REUSEPORT fan-out)
    let sink_stop = Arc::new(AtomicBool::new(false));
    let sink_pkts = Arc::new(AtomicU64::new(0));
    let sink_bytes = Arc::new(AtomicU64::new(0));
    let sink_handle = {
        let stop = Arc::clone(&sink_stop);
        let pkts = Arc::clone(&sink_pkts);
        let bytes = Arc::clone(&sink_bytes);
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            let mut local_pkts = 0u64;
            let mut local_bytes = 0u64;
            while !stop.load(Ordering::Relaxed) {
                match sink_sock.recv_from(&mut buf) {
                    Ok((n, _)) if n >= frame_len => {
                        let count = (n / frame_len) as u64;
                        // Spot-check valid header on first segment
                        if FrameHeader::decode(&buf[..HEADER_LEN]).is_ok() {
                            local_pkts += count;
                            local_bytes += count * (payload_bytes as u64);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
            pkts.store(local_pkts, Ordering::Relaxed);
            bytes.store(local_bytes, Ordering::Relaxed);
        })
    };

    let loadgen_stop = Arc::new(AtomicBool::new(false));
    let loadgen_ready = Arc::new(Barrier::new(workers + 1));
    let loadgen_go = Arc::new(Barrier::new(workers + 1));
    let mut loadgen_handles = Vec::with_capacity(workers);

    for tid in 0..workers {
        let stop = Arc::clone(&loadgen_stop);
        let ready = Arc::clone(&loadgen_ready);
        let go = Arc::clone(&loadgen_go);
        let my_indices: Vec<usize> = (0..sessions_count)
            .filter(|idx| idx % workers == tid)
            .collect();

        loadgen_handles.push(std::thread::spawn(move || {
            let mut sockets = Vec::with_capacity(my_indices.len());
            let mut keys = Vec::with_capacity(my_indices.len());
            let mut counters = vec![100u64; my_indices.len()];

            for &idx in &my_indices {
                use socket2::{Domain, Protocol, Socket, Type};
                let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
                let _ = s.set_send_buffer_size(4 * 1024 * 1024);
                s.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
                    .unwrap();
                let std_s: UdpSocket = s.into();
                sockets.push(std_s);
                let k_ab = make_key(0x11, idx);
                keys.push(LessSafeKey::new(
                    UnboundKey::new(&AES_256_GCM, &k_ab).unwrap(),
                ));
            }

            let batch_pkts = (UDP_BATCH_SIZE).min(65_400 / frame_len).max(1);
            let mut batch_buf = vec![0u8; batch_pkts * frame_len];
            #[cfg(target_os = "linux")]
            let mut gso_headers =
                nix::sys::socket::MultiHeaders::<nix::sys::socket::SockaddrStorage>::preallocate(
                    1,
                    Some(nix::cmsg_space!(u16)),
                );
            #[cfg(target_os = "linux")]
            let dst_ss = nix::sys::socket::SockaddrStorage::from(server_addr);
            let mut use_gso = cfg!(target_os = "linux") && enable_gso;

            ready.wait();
            go.wait();

            let mut cursor = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let local_i = cursor % my_indices.len();
                cursor = cursor.wrapping_add(1);
                let idx = my_indices[local_i];
                let sid_in = SessionId(1_000 + idx as u64);
                let dst = make_dst_short(idx);
                let key = &keys[local_i];
                let sock = &sockets[local_i];

                for b in 0..batch_pkts {
                    let ctr = counters[local_i];
                    counters[local_i] += 1;
                    let off = b * frame_len;
                    seal_packet_into(
                        &mut batch_buf[off..off + frame_len],
                        key,
                        sid_in,
                        ctr,
                        dst,
                        6,
                        payload_bytes,
                    );
                }

                #[cfg(target_os = "linux")]
                if use_gso && batch_pkts >= 2 {
                    use std::io::IoSlice;
                    use std::os::fd::AsRawFd;
                    let seg_u16 = frame_len as u16;
                    let iovs = [[IoSlice::new(&batch_buf[..batch_pkts * frame_len])]];
                    let addrs = [Some(dst_ss)];
                    let cmsgs = [nix::sys::socket::ControlMessage::UdpGsoSegments(&seg_u16)];
                    match nix::sys::socket::sendmmsg(
                        sock.as_raw_fd(),
                        &mut gso_headers,
                        &iovs,
                        addrs,
                        cmsgs,
                        nix::sys::socket::MsgFlags::empty(),
                    ) {
                        Ok(_) => continue,
                        Err(_) => {
                            use_gso = false;
                        }
                    }
                }

                for b in 0..batch_pkts {
                    let off = b * frame_len;
                    let _ = sock.send_to(&batch_buf[off..off + frame_len], server_addr);
                }
            }
        }));
    }

    loadgen_ready.wait();
    let t0 = Instant::now();
    loadgen_go.wait();
    std::thread::sleep(Duration::from_secs_f64(duration_secs));
    loadgen_stop.store(true, Ordering::Relaxed);
    for h in loadgen_handles {
        h.join().unwrap();
    }
    let elapsed = t0.elapsed().as_secs_f64().max(1e-6);
    std::thread::sleep(Duration::from_millis(60));
    sink_stop.store(true, Ordering::Relaxed);
    sink_handle.join().unwrap();

    let rx_pkts = sink_pkts.load(Ordering::Relaxed);
    let rx_payload_bytes = sink_bytes.load(Ordering::Relaxed);
    let st = server.stats();
    let final_caps = server.offload_caps();
    server.shutdown();

    let payload_gbps = (rx_payload_bytes as f64 * 8.0) / elapsed / 1e9;
    let wire_gbps = ((rx_pkts as f64) * (frame_len as f64) * 8.0) / elapsed / 1e9;
    let kpps = (rx_pkts as f64) / elapsed / 1000.0;
    let kpps_per_core = kpps / (workers as f64);

    UdpBenchResult {
        caps: UdpOffloadCaps {
            udp_gso_send_enabled: final_caps.udp_gso_send_enabled,
            ..caps
        },
        payload_gbps,
        wire_gbps,
        kpps,
        kpps_per_core,
        forwarded_pkts: st.forwarded,
        dropped_pkts: st.dropped,
        gso_tx_batches: st.gso_tx_batches,
        gso_tx_packets: st.gso_tx_packets,
        gro_rx_batches: st.gro_rx_batches,
        replay_blocked_verified,
    }
}

struct TunProbeResult {
    checked: bool,
    status: String,
    caps: Option<TunOffloadCaps>,
    error: Option<String>,
}

fn probe_tun_offload(check: bool) -> TunProbeResult {
    if !check {
        return TunProbeResult {
            checked: false,
            status: "NOT_RUN".to_string(),
            caps: None,
            error: None,
        };
    }
    let cfg = TunOffloadConfig::default_with_ipv4(Ipv4Addr::new(10, 201, 44, 1), 24, 1380);
    match TunOffloadDevice::open(cfg) {
        Ok(dev) => {
            let caps = dev.caps();
            let status = if caps.vnet_hdr_enabled {
                "PASS".to_string()
            } else {
                "FALLBACK_NO_VNET_HDR".to_string()
            };
            drop(dev);
            TunProbeResult {
                checked: true,
                status,
                caps: Some(caps),
                error: None,
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => TunProbeResult {
            checked: true,
            status: "SKIPPED(unprivileged)".to_string(),
            caps: None,
            error: Some(e.to_string()),
        },
        Err(e) => TunProbeResult {
            checked: true,
            status: "FAIL".to_string(),
            caps: None,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(target_os = "linux")]
fn read_rss_hwm_mib() -> (f64, f64) {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut rss_kib = 0.0f64;
    let mut hwm_kib = 0.0f64;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(v) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
            {
                rss_kib = v;
            }
        } else if let Some(rest) = line.strip_prefix("VmHWM:") {
            if let Some(v) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<f64>().ok())
            {
                hwm_kib = v;
            }
        }
    }
    (rss_kib / 1024.0, hwm_kib / 1024.0)
}

#[cfg(not(target_os = "linux"))]
fn read_rss_hwm_mib() -> (f64, f64) {
    (0.0, 0.0)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("dataplane_bench argument error: {e}");
            std::process::exit(2);
        }
    };

    let available_cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let pid = std::process::id();
    let tmp_base = std::env::temp_dir().join(format!("nexus-dp-bench-{pid}"));
    let cleanup_paths = cfg.nonce_state_file.is_none();
    let phase1_nonce_1 = tmp_base.with_extension("p1_1c.state");
    let phase1_nonce_2 = tmp_base.with_extension("p1_2c.state");
    let phase1_nonce_4 = tmp_base.with_extension("p1_4c.state");
    let phase2_nonce_1 = tmp_base.with_extension("p2_1c.state");
    let phase2_nonce_primary = cfg
        .nonce_state_file
        .clone()
        .unwrap_or_else(|| tmp_base.with_extension("p2_primary.state"));
    let phase2_nonce_4 = tmp_base.with_extension("p2_4c.state");

    // Clean any stale ephemeral files from a prior PID reuse
    for p in [
        &phase1_nonce_1,
        &phase1_nonce_2,
        &phase1_nonce_4,
        &phase2_nonce_1,
        &phase2_nonce_4,
    ] {
        let _ = std::fs::remove_file(p);
    }
    if cleanup_paths {
        let _ = std::fs::remove_file(&phase2_nonce_primary);
    }

    // Phase 1: Production shared-state scaling & exact 0-alloc measurement
    let (dt1, pkts1, allocs1) = run_shared_state_scaling(
        1,
        cfg.sessions,
        cfg.packets_per_core,
        cfg.payload_bytes,
        true,
        &phase1_nonce_1,
    );
    let (dt2, pkts2, allocs2) = run_shared_state_scaling(
        2,
        cfg.sessions,
        cfg.packets_per_core,
        cfg.payload_bytes,
        true,
        &phase1_nonce_2,
    );
    let pps1 = pkts1 as f64 / dt1.max(1e-9);
    let pps2 = pkts2 as f64 / dt2.max(1e-9);
    let scaling_2core = pps2 / pps1.max(1.0);
    let total_allocs = allocs1 + allocs2;
    let allocs_per_pkt = total_allocs as f64 / (pkts1 + pkts2).max(1) as f64;

    let run_4core = cfg.also_4core && available_cpus >= 4;
    let four_core_scaling = if run_4core {
        let (dt4, pkts4, _) = run_shared_state_scaling(
            4,
            cfg.sessions,
            cfg.packets_per_core,
            cfg.payload_bytes,
            false,
            &phase1_nonce_4,
        );
        let pps4 = pkts4 as f64 / dt4.max(1e-9);
        Some((pkts4, pps4, pps4 / pps1.max(1.0)))
    } else {
        None
    };

    // Phase 2: Real multi-worker UDP forwarding (1c baseline + primary 2c + optional 4c)
    let udp_1c = run_real_udp_forwarding(
        1,
        cfg.sessions,
        cfg.payload_bytes,
        (cfg.duration_secs * 0.5).clamp(0.5, 2.0),
        cfg.gso,
        cfg.gro,
        cfg.reuseport,
        &phase2_nonce_1,
    );
    let udp_primary = run_real_udp_forwarding(
        cfg.workers,
        cfg.sessions,
        cfg.payload_bytes,
        cfg.duration_secs,
        cfg.gso,
        cfg.gro,
        cfg.reuseport,
        &phase2_nonce_primary,
    );
    let udp_4c = if run_4core {
        Some(run_real_udp_forwarding(
            4,
            cfg.sessions,
            cfg.payload_bytes,
            cfg.duration_secs,
            cfg.gso,
            cfg.gro,
            cfg.reuseport,
            &phase2_nonce_4,
        ))
    } else {
        None
    };
    let udp_scaling_2core = udp_primary.payload_gbps / udp_1c.payload_gbps.max(1e-6);

    // Phase 3: Optional Linux TUN IFF_VNET_HDR probe
    let tun_probe = probe_tun_offload(cfg.check_tun_offload);

    // Phase 4: Memory / RSS budget
    let (vm_rss_mib, vm_hwm_mib) = read_rss_hwm_mib();
    let rss_budget_pass = vm_hwm_mib <= cfg.max_rss_mib;

    // Clean up ephemeral nonce files
    for p in [
        &phase1_nonce_1,
        &phase1_nonce_2,
        &phase1_nonce_4,
        &phase2_nonce_1,
        &phase2_nonce_4,
    ] {
        let _ = std::fs::remove_file(p);
    }
    if cleanup_paths {
        let _ = std::fs::remove_file(&phase2_nonce_primary);
    }

    let scale_env = if cfg.env == "netns" {
        "host"
    } else {
        cfg.env.as_str()
    };

    let tun_caps_json = match tun_probe.caps {
        Some(c) => format!(
            "{{\"vnet_hdr_enabled\":{},\"tcp_gso\":{},\"udp_gso\":{}}}",
            c.vnet_hdr_enabled, c.tcp_gso, c.udp_gso
        ),
        None => "null".to_string(),
    };
    let tun_err_json = match &tun_probe.error {
        Some(e) => format!("\"{}\"", json_escape(e)),
        None => "null".to_string(),
    };

    let mut all_metrics_parts = vec![
        format!(
            "\"server_hotpath_heap_allocs_per_pkt\":{{\"value\":{allocs_per_pkt:.6},\"env\":\"{}\"}}",
            cfg.env
        ),
        format!(
            "\"server_2core_scaling_ratio\":{{\"nexus\":{pps2:.2},\"baseline\":{pps1:.2},\"env\":\"{scale_env}\"}}"
        ),
        format!(
            "\"server_2core_gbps\":{{\"value\":{:.4},\"env\":\"{}\"}}",
            udp_primary.payload_gbps, cfg.env
        ),
    ];
    let mut four_core_details = String::new();
    if let Some((pkts4, pps4, sc4)) = four_core_scaling {
        all_metrics_parts.push(format!(
            "\"server_4core_scaling_ratio\":{{\"nexus\":{pps4:.2},\"baseline\":{pps1:.2},\"env\":\"{scale_env}\"}}"
        ));
        four_core_details.push_str(&format!(
            ",\"pkts_4core\":{pkts4},\"pps_4core\":{pps4:.2},\"scaling_4core\":{sc4:.4}"
        ));
    }
    let mut udp_4c_details = String::new();
    if let Some(ref u4) = udp_4c {
        all_metrics_parts.push(format!(
            "\"server_4core_gbps\":{{\"value\":{:.4},\"env\":\"{}\"}}",
            u4.payload_gbps, cfg.env
        ));
        udp_4c_details.push_str(&format!(
            ",\"udp_4core_gbps\":{:.4},\"udp_4core_wire_gbps\":{:.4},\"udp_4core_kpps\":{:.2}",
            u4.payload_gbps, u4.wire_gbps, u4.kpps
        ));
    }
    let all_metrics_json = all_metrics_parts.join(",");

    let caps = udp_primary.caps;
    println!(
        "{{\"env\":\"{}\",\"metrics\":{{{all_metrics_json}}},\"all_metrics\":{{{all_metrics_json}}},\"details\":{{\"payload_bytes\":{},\"sessions\":{},\"workers_requested\":{},\"available_cpus\":{},\"worker_scaling\":{{\"pkts_1core\":{pkts1},\"pps_1core\":{pps1:.2},\"allocs_1core\":{allocs1},\"pkts_2core\":{pkts2},\"pps_2core\":{pps2:.2},\"allocs_2core\":{allocs2},\"scaling_2core\":{scaling_2core:.4}{four_core_details}}},\"udp_forwarding\":{{\"duration_secs\":{:.2},\"offload_caps\":{{\"batch_mmsg\":{},\"udp_gso_supported\":{},\"udp_gro_supported\":{},\"udp_gso_send_enabled\":{},\"udp_gro_recv_enabled\":{},\"reuseport_enabled\":{}}},\"udp_1core_gbps\":{:.4},\"udp_2core_gbps\":{:.4},\"udp_2core_wire_gbps\":{:.4},\"udp_2core_kpps\":{:.2},\"udp_2core_kpps_per_core\":{:.2},\"udp_scaling_2core\":{udp_scaling_2core:.4},\"forwarded_pkts_2core\":{},\"dropped_pkts_2core\":{},\"gso_tx_batches_2core\":{},\"gso_tx_packets_2core\":{},\"gro_rx_batches_2core\":{},\"replay_blocked_verified\":{}{udp_4c_details}}},\"tun_offload\":{{\"checked\":{},\"status\":\"{}\",\"caps\":{tun_caps_json},\"error\":{tun_err_json}}},\"memory\":{{\"vm_rss_mib\":{vm_rss_mib:.2},\"vm_hwm_mib\":{vm_hwm_mib:.2},\"max_rss_mib\":{:.2},\"rss_budget_pass\":{rss_budget_pass}}}}}}}",
        cfg.env,
        cfg.payload_bytes,
        cfg.sessions,
        cfg.workers,
        available_cpus,
        cfg.duration_secs,
        caps.batch_mmsg,
        caps.udp_gso_supported,
        caps.udp_gro_supported,
        caps.udp_gso_send_enabled,
        caps.udp_gro_recv_enabled,
        caps.reuseport_enabled,
        udp_1c.payload_gbps,
        udp_primary.payload_gbps,
        udp_primary.wire_gbps,
        udp_primary.kpps,
        udp_primary.kpps_per_core,
        udp_primary.forwarded_pkts,
        udp_primary.dropped_pkts,
        udp_primary.gso_tx_batches,
        udp_primary.gso_tx_packets,
        udp_primary.gro_rx_batches,
        udp_primary.replay_blocked_verified,
        tun_probe.checked,
        tun_probe.status,
        cfg.max_rss_mib,
    );

    if cfg.require_tun_offload && !tun_probe.caps.is_some_and(|c| c.vnet_hdr_enabled) {
        eprintln!(
            "FAIL: --require-tun-offload requested but TUN IFF_VNET_HDR status is {}",
            tun_probe.status
        );
        std::process::exit(1);
    }
    if !rss_budget_pass {
        eprintln!(
            "FAIL: VmHWM {vm_hwm_mib:.2} MiB exceeded max_rss_mib {:.2} MiB",
            cfg.max_rss_mib
        );
        std::process::exit(1);
    }
}
