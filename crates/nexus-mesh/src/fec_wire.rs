//! 按跳自适应 RS-FEC 线上分片封装与擦除恢复管线（R404 / F404-1, F404-2）。
//!
//! 关键零额外延迟设计：
//! - 发送端：每个原始报文立刻以系统化数据片（`shard_idx < k`）形式发出（**零凑包等待延迟**）；
//!   凑满 `k` 片或显式 flush 时，通过 `nexus_mesh_core::fec::encode_parity` 生成 `m` 片冗余分片并立刻发出。
//! - 接收端：收到数据片立刻交付上层（零等待）；若块内有丢片，只要总计收到任意 `k` 片（数据+冗余），
//!   立刻用 GF(2^8) Cauchy RS-FEC 无损恢复所有丢失的数据片并交付。
//! - 结合 `AdaptiveFecPolicy`：单跳丢包 `> 3%` 自动开启并随丢包升档，恢复 `0%` 持续 10s 自动关闭。

use std::collections::{BTreeMap, VecDeque};

use nexus_mesh_core::fec::{encode_parity, reconstruct_data, AdaptiveFecPolicy, FecConfig};

/// FEC 线缆分片头（10 字节）：
/// `[block_id: u32][shard_idx: u8][data_shards: u8][parity_shards: u8][flags: u8][orig_len: u16]`
pub const FEC_WIRE_HDR_LEN: usize = 10;
const MAX_TRACKED_BLOCKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FecWireShard {
    pub block_id: u32,
    pub shard_idx: u8,
    pub data_shards: u8,
    pub parity_shards: u8,
    /// 非零时表示提前冲刷的部分块：高字节语义为实际发送的数据片数量 `1..k`（其余槽位隐式全零）。
    pub flags: u8,
    pub orig_len: u16,
    pub body: Vec<u8>,
}

impl FecWireShard {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FEC_WIRE_HDR_LEN + self.body.len());
        out.extend_from_slice(&self.block_id.to_be_bytes());
        out.push(self.shard_idx);
        out.push(self.data_shards);
        out.push(self.parity_shards);
        out.push(self.flags);
        out.extend_from_slice(&self.orig_len.to_be_bytes());
        out.extend_from_slice(&self.body);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < FEC_WIRE_HDR_LEN {
            return None;
        }
        let block_id = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
        let shard_idx = raw[4];
        let data_shards = raw[5];
        let parity_shards = raw[6];
        let flags = raw[7];
        let orig_len = u16::from_be_bytes([raw[8], raw[9]]);
        if data_shards == 0
            || parity_shards == 0
            || (shard_idx as usize) >= (data_shards as usize + parity_shards as usize)
        {
            return None;
        }
        Some(Self {
            block_id,
            shard_idx,
            data_shards,
            parity_shards,
            flags,
            orig_len,
            body: raw[FEC_WIRE_HDR_LEN..].to_vec(),
        })
    }
}

/// 按跳自适应 FEC 发送端。
pub struct FecWireSender {
    policy: AdaptiveFecPolicy,
    next_block_id: u32,
    pending_data: Vec<Vec<u8>>,
}

impl Default for FecWireSender {
    fn default() -> Self {
        Self::new()
    }
}

impl FecWireSender {
    pub fn new() -> Self {
        Self {
            policy: AdaptiveFecPolicy::new(),
            next_block_id: 1,
            pending_data: Vec::new(),
        }
    }

    pub fn update_loss(&mut self, loss_rate: f32, now_ms: u64) -> FecConfig {
        let prev = self.policy.current();
        let next = self.policy.update(loss_rate, now_ms);
        if prev != next && !self.pending_data.is_empty() {
            // 档位切换丢弃旧未满块时必须推进 block_id，否则接收端因 (k,m) 不匹配会永久丢弃该 block_id！
            self.pending_data.clear();
            self.next_block_id = self.next_block_id.wrapping_add(1).max(1);
        }
        next
    }

    pub fn config(&self) -> FecConfig {
        self.policy.current()
    }

    /// 是否存在尚未凑满 `k` 片、等待校验分片的在途数据片。
    pub fn has_pending(&self) -> bool {
        !self.pending_data.is_empty()
    }

    /// 推入一个待发报文：
    /// - 若 FEC 未开启，返回空（调用方直接发原包）；
    /// - 若 FEC 开启，立即返回当前数据片；若刚好凑满 `k` 片，同时附上 `m` 片校验分片。
    pub fn push_packet(&mut self, payload: &[u8]) -> Vec<Vec<u8>> {
        let cfg = self.policy.current();
        if !cfg.enabled {
            return Vec::new();
        }
        let idx = self.pending_data.len();
        let block_id = self.next_block_id;
        // 每个数据片内嵌 2 字节原始长度，便于等长零填充后恢复真实包长。
        let mut framed = Vec::with_capacity(2 + payload.len());
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);

        let data_wire = FecWireShard {
            block_id,
            shard_idx: idx as u8,
            data_shards: cfg.data_shards as u8,
            parity_shards: cfg.parity_shards as u8,
            flags: 0,
            orig_len: payload.len() as u16,
            body: framed.clone(),
        }
        .encode();
        self.pending_data.push(framed);

        let mut emitted = vec![data_wire];
        if self.pending_data.len() == cfg.data_shards {
            emitted.extend(self.emit_parities(block_id, cfg.data_shards, cfg.parity_shards, 0));
            self.pending_data.clear();
            self.next_block_id = self.next_block_id.wrapping_add(1).max(1);
        }
        emitted
    }

    /// 冲刷未凑满 `k` 片的部分块：以虚拟零片补齐到 `k` 并立即发出 `m` 片校验分片，
    /// 避免小窗口 TCP 在丢包时因凑不满 `k` 片而触发 200ms+ RTO。
    pub fn flush_partial(&mut self) -> Vec<Vec<u8>> {
        let cfg = self.policy.current();
        let actual_n = self.pending_data.len();
        if !cfg.enabled || actual_n == 0 {
            return Vec::new();
        }
        let block_id = self.next_block_id;
        let emitted = if actual_n < cfg.data_shards {
            self.emit_parities(block_id, cfg.data_shards, cfg.parity_shards, actual_n as u8)
        } else {
            self.emit_parities(block_id, cfg.data_shards, cfg.parity_shards, 0)
        };
        self.pending_data.clear();
        self.next_block_id = self.next_block_id.wrapping_add(1).max(1);
        emitted
    }

    fn emit_parities(&self, block_id: u32, k: usize, m: usize, partial_n: u8) -> Vec<Vec<u8>> {
        let max_len = self.pending_data.iter().map(|p| p.len()).max().unwrap_or(0);
        if max_len == 0 {
            return Vec::new();
        }
        let mut padded: Vec<Vec<u8>> = self
            .pending_data
            .iter()
            .map(|p| {
                let mut v = p.clone();
                v.resize(max_len, 0);
                v
            })
            .collect();
        while padded.len() < k {
            padded.push(vec![0u8; max_len]);
        }
        let refs: Vec<&[u8]> = padded.iter_mut().map(|v| v.as_slice()).collect();
        let Ok(parities) = encode_parity(&refs, m) else {
            return Vec::new();
        };
        parities
            .into_iter()
            .enumerate()
            .map(|(r, body)| {
                FecWireShard {
                    block_id,
                    shard_idx: (k + r) as u8,
                    data_shards: k as u8,
                    parity_shards: m as u8,
                    flags: partial_n,
                    orig_len: 0,
                    body,
                }
                .encode()
            })
            .collect()
    }
}

struct RecvBlock {
    k: usize,
    m: usize,
    shards: Vec<Option<Vec<u8>>>,
    delivered: Vec<bool>,
    max_len: usize,
}

/// 按跳自适应 FEC 接收端（数据片零延迟交付 + 丢片即时 RS-FEC 擦除恢复）。
#[derive(Default)]
pub struct FecWireReceiver {
    blocks: BTreeMap<u32, RecvBlock>,
    order: VecDeque<u32>,
}

impl FecWireReceiver {
    pub fn new() -> Self {
        Self::default()
    }

    /// 喂入一条线缆 `FecShard`，返回本次立即可交付上层的 0..=k 个原始报文。
    pub fn on_wire_shard(&mut self, raw: &[u8]) -> Vec<Vec<u8>> {
        self.on_wire_shard_with_stats(raw).0
    }

    /// 喂入一条线缆 `FecShard`，返回 `(交付的原始报文列表, 其中经 RS-FEC 擦除恢复的报文数)`。
    pub fn on_wire_shard_with_stats(&mut self, raw: &[u8]) -> (Vec<Vec<u8>>, usize) {
        let Some(shard) = FecWireShard::decode(raw) else {
            return (Vec::new(), 0);
        };
        let k = shard.data_shards as usize;
        let m = shard.parity_shards as usize;
        let total = k + m;
        let idx = shard.shard_idx as usize;

        if !self.blocks.contains_key(&shard.block_id) {
            if self.order.len() >= MAX_TRACKED_BLOCKS {
                if let Some(oldest) = self.order.pop_front() {
                    self.blocks.remove(&oldest);
                }
            }
            self.order.push_back(shard.block_id);
            self.blocks.insert(
                shard.block_id,
                RecvBlock {
                    k,
                    m,
                    shards: vec![None; total],
                    delivered: vec![false; k],
                    max_len: 0,
                },
            );
        }

        let Some(blk) = self.blocks.get_mut(&shard.block_id) else {
            return (Vec::new(), 0);
        };
        if blk.k != k || blk.m != m || idx >= blk.shards.len() {
            return (Vec::new(), 0);
        }
        if blk.shards[idx].is_some() {
            return (Vec::new(), 0);
        }
        blk.max_len = blk.max_len.max(shard.body.len());
        blk.shards[idx] = Some(shard.body);

        // 若该校验分片标记了部分块冲刷（flags = actual_n < k），补齐尾部虚拟全零槽位并标记无需交付。
        if idx >= k && shard.flags > 0 {
            let actual_n = shard.flags as usize;
            if actual_n < k {
                let zlen = blk.max_len;
                for slot in actual_n..k {
                    if blk.shards[slot].is_none() {
                        blk.shards[slot] = Some(vec![0u8; zlen]);
                    }
                    blk.delivered[slot] = true;
                }
            }
        }

        let mut out = Vec::new();
        let mut recovered_count = 0usize;

        // 1. 数据片立即零等待交付
        if idx < k && !blk.delivered[idx] {
            if let Some(body) = blk.shards[idx].as_ref() {
                if let Some(orig) = strip_framed_len(body) {
                    blk.delivered[idx] = true;
                    out.push(orig);
                }
            }
        }

        // 2. 若还有未交付数据片且已收齐任意 k 片，触发 GF(2^8) RS-FEC 擦除恢复
        let pending_missing = blk.delivered.iter().any(|&d| !d);
        let received_count = blk.shards.iter().filter(|s| s.is_some()).count();
        if pending_missing && received_count >= k {
            let max_len = blk.max_len;
            let padded: Vec<Option<Vec<u8>>> = blk
                .shards
                .iter()
                .map(|opt| {
                    opt.as_ref().map(|v| {
                        let mut p = v.clone();
                        p.resize(max_len, 0);
                        p
                    })
                })
                .collect();
            let refs: Vec<Option<&[u8]>> = padded.iter().map(|o| o.as_deref()).collect();
            if let Ok(recovered) = reconstruct_data(&refs, k, m) {
                for (d_idx, rec_body) in recovered.into_iter().enumerate() {
                    if !blk.delivered[d_idx] {
                        if let Some(orig) = strip_framed_len(&rec_body) {
                            blk.delivered[d_idx] = true;
                            recovered_count += 1;
                            out.push(orig);
                        }
                    }
                }
            }
        }
        (out, recovered_count)
    }
}

fn strip_framed_len(framed: &[u8]) -> Option<Vec<u8>> {
    if framed.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([framed[0], framed[1]]) as usize;
    if 2 + len > framed.len() {
        return None;
    }
    Some(framed[2..2 + len].to_vec())
}
