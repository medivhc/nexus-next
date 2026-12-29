//! Phase 3 M3.1 服务端数据面多核扩展与零堆分配基准（R411 / F411-1, F411-2）。
//! 输出 JSON 直接兼容 `tools/bench_vs_easytier_mihomo.py --evaluate`。

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::Instant;

use nexus_dataplane::fib::{FibSnapshot, FibStore, SessionKeyEntry};
use nexus_dataplane::slab::{SlabPool, DEFAULT_SLOT_BYTES};
use nexus_dataplane::worker::{DataPlaneWorker, ForwardResult};
use nexus_mesh_core::frame::{FrameType, HopHeader, HEADER_LEN};
use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};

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

const PACKET_PAYLOAD_BYTES: usize = 1350;
const PACKETS_PER_CORE: usize = 200_000;

fn build_fixture() -> (Arc<FibStore>, Vec<u8>) {
    let k_ab = [0x11u8; 32];
    let k_ba = [0x22u8; 32];
    let k_bc = [0x33u8; 32];
    let k_cb = [0x44u8; 32];
    let sid_in = SessionId(100);
    let sid_out = SessionId(200);
    let short_a = NodeShortId([0xaa, 0x00, 0x01]);
    let short_b = NodeShortId([0xbb, 0x00, 0x02]);
    let short_c = NodeShortId([0xcc, 0x00, 0x03]);

    let mut sessions = HashMap::new();
    sessions.insert(
        sid_in,
        SessionKeyEntry::new(sid_in, short_a, CipherSuite::Aes256Gcm, &k_ab, &k_ba).unwrap(),
    );
    sessions.insert(
        sid_out,
        SessionKeyEntry::new(sid_out, short_c, CipherSuite::Aes256Gcm, &k_cb, &k_bc).unwrap(),
    );
    let mut routes = HashMap::new();
    routes.insert(short_c, sid_out);
    let store = Arc::new(FibStore::new(FibSnapshot::new(sessions, routes)));

    // 预造一个合法加密报文（供热路径原地反复解密+重封测量）
    let mut sender_sessions = HashMap::new();
    sender_sessions.insert(
        sid_in,
        SessionKeyEntry::new(sid_in, short_b, CipherSuite::Aes256Gcm, &k_ba, &k_ab).unwrap(),
    );
    let mut sender = DataPlaneWorker::new(
        short_a,
        Arc::new(FibStore::new(FibSnapshot::new(
            sender_sessions,
            HashMap::new(),
        ))),
    );
    let mut tmp = vec![0u8; DEFAULT_SLOT_BYTES];
    let len = sender
        .seal_in_place(
            &mut tmp,
            sid_in,
            FrameType::DataL3,
            Some(HopHeader {
                ttl: 8,
                dst: short_c,
            }),
            PACKET_PAYLOAD_BYTES,
        )
        .unwrap();
    tmp.truncate(len);
    (store, tmp)
}

fn run_workers(cores: usize, store: Arc<FibStore>, measure_allocs: bool) -> (f64, u64) {
    let short_b = NodeShortId([0xbb, 0x00, 0x02]);
    let short_a = NodeShortId([0xaa, 0x00, 0x01]);
    let short_c = NodeShortId([0xcc, 0x00, 0x03]);
    let sid_in = SessionId(100);
    let k_ab = [0x11u8; 32];
    let k_ba = [0x22u8; 32];
    let barrier = Arc::new(Barrier::new(cores + 1));

    let mut handles = Vec::with_capacity(cores);
    for _ in 0..cores {
        let store = Arc::clone(&store);
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            let mut sender_sessions = HashMap::new();
            sender_sessions.insert(
                sid_in,
                SessionKeyEntry::new(sid_in, short_b, CipherSuite::Aes256Gcm, &k_ba, &k_ab)
                    .unwrap(),
            );
            let mut sender = DataPlaneWorker::new(
                short_a,
                Arc::new(FibStore::new(FibSnapshot::new(
                    sender_sessions,
                    HashMap::new(),
                ))),
            );
            let mut worker = DataPlaneWorker::new(short_b, store);
            let mut pool = SlabPool::new(4, DEFAULT_SLOT_BYTES);
            let slot = pool.acquire().unwrap();
            let buf = pool.slot_mut(slot);

            // 预热
            for _ in 0..1000 {
                let n = sender
                    .seal_in_place(
                        buf,
                        sid_in,
                        FrameType::DataL3,
                        Some(HopHeader {
                            ttl: 8,
                            dst: short_c,
                        }),
                        PACKET_PAYLOAD_BYTES,
                    )
                    .unwrap();
                let _ = worker.process_in_place(buf, n);
            }

            b.wait();
            let mut ok_pkts = 0u64;
            for _ in 0..PACKETS_PER_CORE {
                buf[HEADER_LEN] = (ok_pkts & 0xff) as u8;
                let n = sender
                    .seal_in_place(
                        buf,
                        sid_in,
                        FrameType::DataL3,
                        Some(HopHeader {
                            ttl: 8,
                            dst: short_c,
                        }),
                        PACKET_PAYLOAD_BYTES,
                    )
                    .unwrap();
                if matches!(
                    worker.process_in_place(buf, n),
                    ForwardResult::Forwarded { .. }
                ) {
                    ok_pkts += 1;
                }
            }
            if measure_allocs {
                COUNTING.store(false, Ordering::SeqCst);
            }
            pool.release(slot);
            ok_pkts
        }));
    }

    barrier.wait();
    if measure_allocs {
        ALLOC_COUNT.store(0, Ordering::Relaxed);
        COUNTING.store(true, Ordering::SeqCst);
    }
    let t0 = Instant::now();
    let mut total_pkts = 0u64;
    for h in handles {
        total_pkts += h.join().unwrap();
    }
    let dt = t0.elapsed().as_secs_f64();
    (dt, total_pkts)
}

fn main() {
    let (store, _template) = build_fixture();
    let avail_cpus = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    // 1. 稳态热路径堆分配计数（单核转发 200,000 包，严格断言 == 0.0 allocs/pkt）
    let (dt1, pkts1) = run_workers(1, Arc::clone(&store), true);
    let allocs1 = ALLOC_COUNT.load(Ordering::Relaxed);
    let allocs_per_pkt = allocs1 as f64 / pkts1.max(1) as f64;
    let pps1 = pkts1 as f64 / dt1;
    let kpps1 = pps1 / 1000.0;

    // 2. 2 核并发扩展压测（必过门禁，直接适配 2 vCPU EPYC 7K83 等主机）
    let (dt2, pkts2) = run_workers(2, Arc::clone(&store), false);
    let pps2 = pkts2 as f64 / dt2;
    let scaling2 = pps2 / pps1.max(1.0);
    let gbps2 = (pps2 * (PACKET_PAYLOAD_BYTES as f64) * 8.0) / 1e9;

    // 3. 4 核并发扩展压测（可选扩展项；仅在可用 CPU >= 4 时上报，避免 2 核机超卖误报）
    if avail_cpus >= 4 {
        let (dt4, pkts4) = run_workers(4, Arc::clone(&store), false);
        let pps4 = pkts4 as f64 / dt4;
        let scaling4 = pps4 / pps1.max(1.0);
        let gbps4 = (pps4 * (PACKET_PAYLOAD_BYTES as f64) * 8.0) / 1e9;
        println!(
            "{{\"env\":\"host\",\"metrics\":{{\"server_2core_scaling_ratio\":{{\"value\":{scaling2:.3},\"env\":\"host\"}},\"server_4core_scaling_ratio\":{{\"value\":{scaling4:.3},\"env\":\"host\"}},\"server_hotpath_heap_allocs_per_pkt\":{{\"value\":{allocs_per_pkt:.6},\"env\":\"host\"}}}},\"details\":{{\"avail_cpus\":{avail_cpus},\"pkts_1core\":{pkts1},\"pkts_2core\":{pkts2},\"pkts_4core\":{pkts4},\"kpps_1core\":{kpps1:.2},\"gbps_2core\":{gbps2:.2},\"gbps_4core\":{gbps4:.2},\"allocs_total\":{allocs1}}}}}"
        );
    } else {
        println!(
            "{{\"env\":\"host\",\"metrics\":{{\"server_2core_scaling_ratio\":{{\"value\":{scaling2:.3},\"env\":\"host\"}},\"server_hotpath_heap_allocs_per_pkt\":{{\"value\":{allocs_per_pkt:.6},\"env\":\"host\"}}}},\"details\":{{\"avail_cpus\":{avail_cpus},\"pkts_1core\":{pkts1},\"pkts_2core\":{pkts2},\"kpps_1core\":{kpps1:.2},\"gbps_2core\":{gbps2:.2},\"allocs_total\":{allocs1}}}}}"
        );
    }
}
