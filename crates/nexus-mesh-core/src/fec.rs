//! 弱网按跳自适应 Reed-Solomon FEC 与小包冗余策略（R404 / F404-1, F404-2）。
//!
//! - 纯安全 Rust 实现基于 GF(2^8)（本原多项式 `0x11D`）Cauchy 矩阵的系统化 RS-FEC 编解码，
//!   只要收到任意 `k` 片（数据+冗余共 `k+m <= 255`），即可无损恢复全部 `k` 片原始数据；
//! - 丢包率持续 `> 3%` 自动开启并按丢包动态调整冗余率（10%–35%）；
//! - 丢包率回落 `<= 0.5%` 持续稳定窗口后自动关闭 FEC，零多余带宽与电耗。

/// 小包冗余的最大字节长度（控制帧 / DNS / TCP SYN-ACK / 交互小包）。
pub const SMALL_PACKET_DUP_MAX_BYTES: usize = 300;
/// 触发小包 2x 冗余的最小丢包率（0.5%）。
pub const SMALL_PACKET_DUP_MIN_LOSS: f32 = 0.005;
/// 开启按跳 RS-FEC 的丢包率阈值（3%）。
pub const FEC_ENABLE_LOSS_THRESHOLD: f32 = 0.03;
/// 关闭按跳 RS-FEC 的低丢包阈值（0.5%）。
pub const FEC_DISABLE_LOSS_THRESHOLD: f32 = 0.005;
/// 丢包恢复后关闭 FEC 所需的连续稳定时长（毫秒）。
pub const FEC_DISABLE_STABLE_MS: u64 = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FecError {
    InvalidParameters,
    ShardLengthMismatch,
    NotEnoughShards,
    SingularMatrix,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FecConfig {
    pub enabled: bool,
    pub data_shards: usize,
    pub parity_shards: usize,
}

impl FecConfig {
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            data_shards: 0,
            parity_shards: 0,
        }
    }
}

/// 单跳自适应 FEC 与小包冗余控制器。
#[derive(Debug, Clone)]
pub struct AdaptiveFecPolicy {
    config: FecConfig,
    clean_since_ms: Option<u64>,
}

impl Default for AdaptiveFecPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl AdaptiveFecPolicy {
    pub const fn new() -> Self {
        Self {
            config: FecConfig::disabled(),
            clean_since_ms: None,
        }
    }

    pub const fn current(&self) -> FecConfig {
        self.config
    }

    /// 判断 `<= 300B` 的交互/控制小包是否应启用轻量 2x 双发。
    pub fn should_duplicate_small_packet(payload_len: usize, loss_rate: f32) -> bool {
        payload_len <= SMALL_PACKET_DUP_MAX_BYTES && loss_rate >= SMALL_PACKET_DUP_MIN_LOSS
    }

    /// 按最新单跳丢包样本更新 FEC 参数（5%→10%~20%，10%→25%，15%+→35%）。
    pub fn update(&mut self, loss_rate: f32, now_ms: u64) -> FecConfig {
        if loss_rate > FEC_ENABLE_LOSS_THRESHOLD {
            self.clean_since_ms = None;
            let (data_shards, parity_shards) = if loss_rate >= 0.14 {
                // ~35% 冗余（10 数据 + 4 冗余，可容忍 4/14 丢包）
                (10, 4)
            } else if loss_rate >= 0.08 {
                // ~25% 冗余（12 数据 + 3 冗余）
                (12, 3)
            } else {
                // ~16.7% 冗余（12 数据 + 2 冗余）
                (12, 2)
            };
            self.config = FecConfig {
                enabled: true,
                data_shards,
                parity_shards,
            };
            return self.config;
        }

        if self.config.enabled {
            if loss_rate <= FEC_DISABLE_LOSS_THRESHOLD {
                match self.clean_since_ms {
                    Some(since) if now_ms.saturating_sub(since) >= FEC_DISABLE_STABLE_MS => {
                        self.config = FecConfig::disabled();
                        self.clean_since_ms = None;
                    }
                    None => {
                        self.clean_since_ms = Some(now_ms);
                    }
                    _ => {}
                }
            } else {
                self.clean_since_ms = None;
            }
        }
        self.config
    }
}

// ============================================================================
// GF(2^8) 有限域运算（本原多项式 x^8 + x^4 + x^3 + x^2 + 1 = 0x11D）
// ============================================================================

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut acc = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    // Fermat: a^(2^8 - 2) = a^254
    gf_pow(a, 254)
}

#[inline]
fn cauchy_entry(parity_row: usize, data_col: usize, parity_shards: usize) -> u8 {
    let x = parity_row as u8;
    let y = (parity_shards + data_col) as u8;
    gf_inv(x ^ y)
}

/// 系统化 RS-FEC 编码：输入 `k` 片等长数据，输出 `m` 片冗余校验分片。
pub fn encode_parity(
    data_shards: &[&[u8]],
    parity_shards: usize,
) -> Result<Vec<Vec<u8>>, FecError> {
    let k = data_shards.len();
    let m = parity_shards;
    if k == 0 || m == 0 || k + m > 255 {
        return Err(FecError::InvalidParameters);
    }
    let shard_len = data_shards[0].len();
    if data_shards.iter().any(|s| s.len() != shard_len) {
        return Err(FecError::ShardLengthMismatch);
    }

    let mut parities = vec![vec![0u8; shard_len]; m];
    for (r, parity) in parities.iter_mut().enumerate() {
        for (c, data) in data_shards.iter().enumerate() {
            let coeff = cauchy_entry(r, c, m);
            for (dst, &src) in parity.iter_mut().zip(data.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
    }
    Ok(parities)
}

/// 系统化 RS-FEC 擦除恢复：输入长度为 `k + m` 的分片列表（缺失用 `None`），恢复全部 `k` 片原始数据。
pub fn reconstruct_data(
    shards: &[Option<&[u8]>],
    data_shards: usize,
    parity_shards: usize,
) -> Result<Vec<Vec<u8>>, FecError> {
    let k = data_shards;
    let m = parity_shards;
    if k == 0 || m == 0 || k + m > 255 || shards.len() != k + m {
        return Err(FecError::InvalidParameters);
    }

    let mut present: Vec<(usize, &[u8])> = Vec::with_capacity(k);
    for (idx, s) in shards.iter().enumerate() {
        if let Some(bytes) = s {
            present.push((idx, *bytes));
            if present.len() == k {
                break;
            }
        }
    }
    if present.len() < k {
        return Err(FecError::NotEnoughShards);
    }
    let shard_len = present[0].1.len();
    if present.iter().any(|(_, s)| s.len() != shard_len) {
        return Err(FecError::ShardLengthMismatch);
    }

    // 快速路径：全部 k 片原始数据均未丢失，直接复制返回。
    if present.iter().enumerate().all(|(i, (idx, _))| *idx == i) {
        return Ok(present.into_iter().map(|(_, s)| s.to_vec()).collect());
    }

    // 构造 k×k 子矩阵并在 GF(2^8) 上高斯-约旦求逆。
    let mut mat = vec![vec![0u8; k]; k];
    let mut inv = vec![vec![0u8; k]; k];
    for row in 0..k {
        inv[row][row] = 1;
        let shard_idx = present[row].0;
        if shard_idx < k {
            mat[row][shard_idx] = 1;
        } else {
            let p_row = shard_idx - k;
            for (col, cell) in mat[row].iter_mut().enumerate().take(k) {
                *cell = cauchy_entry(p_row, col, m);
            }
        }
    }

    for col in 0..k {
        let pivot = (col..k)
            .find(|&r| mat[r][col] != 0)
            .ok_or(FecError::SingularMatrix)?;
        if pivot != col {
            mat.swap(pivot, col);
            inv.swap(pivot, col);
        }
        let inv_diag = gf_inv(mat[col][col]);
        for j in 0..k {
            mat[col][j] = gf_mul(mat[col][j], inv_diag);
            inv[col][j] = gf_mul(inv[col][j], inv_diag);
        }
        for row in 0..k {
            if row == col {
                continue;
            }
            let factor = mat[row][col];
            if factor != 0 {
                for j in 0..k {
                    mat[row][j] ^= gf_mul(factor, mat[col][j]);
                    inv[row][j] ^= gf_mul(factor, inv[col][j]);
                }
            }
        }
    }

    let mut recovered = vec![vec![0u8; shard_len]; k];
    for d in 0..k {
        if let Some(Some(orig)) = shards.get(d) {
            recovered[d].copy_from_slice(orig);
            continue;
        }
        for (u, (_, shard_bytes)) in present.iter().enumerate() {
            let coeff = inv[d][u];
            if coeff == 0 {
                continue;
            }
            for (dst, &src) in recovered[d].iter_mut().zip(shard_bytes.iter()) {
                *dst ^= gf_mul(coeff, src);
            }
        }
    }
    Ok(recovered)
}
