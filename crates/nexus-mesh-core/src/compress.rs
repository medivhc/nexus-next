//! 熵检测智能 LZ4 块压缩（R401 / F401-4）。
//!
//! - 快速扫描前 `min(len, 512)` 字节计算香农熵（bits/byte）；
//! - 长度 `< 256` 或熵 `>= 7.2`（如 TLS/QUIC/音视频密文）直接跳过，零无效 CPU 消耗；
//! - 纯安全 Rust 实现 LZ4 block 编解码，解压强制校验最大输出长度上限，防解压炸弹 DoS。

/// 启动压缩检查的最小载荷长度（字节）。
pub const MIN_COMPRESS_LEN: usize = 256;
/// 跳过高熵流（加密/已压缩数据）的香农熵阈值（bits/byte）。
pub const ENTROPY_SKIP_THRESHOLD: f32 = 7.2;
/// 仅当压缩后至少节省该字节数时才真正启用压缩标志。
pub const MIN_SAVINGS_BYTES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompressError {
    MalformedInput,
    OutputLimitExceeded,
}

/// 估算前 `min(data.len(), 512)` 字节的香农熵（范围 `0.0..=8.0` bits/byte）。
pub fn shannon_entropy_bits_per_byte(data: &[u8]) -> f32 {
    let sample_len = data.len().min(512);
    if sample_len == 0 {
        return 0.0;
    }
    let mut counts = [0u16; 256];
    for &b in &data[..sample_len] {
        counts[b as usize] += 1;
    }
    let n = sample_len as f32;
    let mut entropy = 0.0f32;
    for &c in &counts {
        if c > 0 {
            let p = (c as f32) / n;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// 判断报文是否值得尝试压缩。
pub fn should_compress(data: &[u8]) -> bool {
    data.len() >= MIN_COMPRESS_LEN && shannon_entropy_bits_per_byte(data) < ENTROPY_SKIP_THRESHOLD
}

/// 尝试智能压缩：若高熵、过短或收益不足则返回 `None`（调用方直接发送原文）。
pub fn maybe_compress(data: &[u8]) -> Option<Vec<u8>> {
    if !should_compress(data) {
        return None;
    }
    let compressed = lz4_compress_block(data);
    if compressed.len() + MIN_SAVINGS_BYTES <= data.len() {
        Some(compressed)
    } else {
        None
    }
}

/// 纯安全 Rust LZ4 Block 编码器（兼容标准 LZ4 block 格式，无 4B 长度头）。
pub fn lz4_compress_block(input: &[u8]) -> Vec<u8> {
    if input.is_empty() {
        return Vec::new();
    }
    const HASH_BITS: usize = 12;
    const HASH_SIZE: usize = 1 << HASH_BITS;
    const MIN_MATCH: usize = 4;
    const MAX_DIST: usize = 65535;
    const MFLIMIT: usize = 12;

    let mut out = Vec::with_capacity(input.len() + (input.len() / 255) + 16);
    if input.len() < MFLIMIT {
        write_literals_only(&mut out, input);
        return out;
    }

    let mut table = [u32::MAX; HASH_SIZE];
    let mut anchor = 0usize;
    let mut ip = 0usize;
    let match_limit = input.len() - 5;
    let mf_limit = input.len() - MFLIMIT;

    while ip <= mf_limit {
        let h = hash4(&input[ip..ip + 4], HASH_BITS);
        let prev = table[h];
        table[h] = ip as u32;

        let candidate = prev as usize;
        if prev != u32::MAX
            && ip > candidate
            && (ip - candidate) <= MAX_DIST
            && input[candidate..candidate + 4] == input[ip..ip + 4]
        {
            let mut match_len = MIN_MATCH;
            while ip + match_len < match_limit
                && input[candidate + match_len] == input[ip + match_len]
            {
                match_len += 1;
            }
            let lit_len = ip - anchor;
            let offset = (ip - candidate) as u16;
            let ml_code = match_len - MIN_MATCH;

            let tok_lit = lit_len.min(15) as u8;
            let tok_ml = ml_code.min(15) as u8;
            out.push((tok_lit << 4) | tok_ml);
            if lit_len >= 15 {
                write_extra_len(&mut out, lit_len - 15);
            }
            out.extend_from_slice(&input[anchor..ip]);
            out.extend_from_slice(&offset.to_le_bytes());
            if ml_code >= 15 {
                write_extra_len(&mut out, ml_code - 15);
            }

            ip += match_len;
            anchor = ip;
        } else {
            ip += 1;
        }
    }

    // 尾部剩余字面量（LZ4 规范要求末尾至少 5 字节以字面量收尾）。
    write_literals_only(&mut out, &input[anchor..]);
    out
}

/// 纯安全 Rust LZ4 Block 解码器（强制校验 `max_output_len` 防止恶意解压膨胀）。
pub fn lz4_decompress_block(input: &[u8], max_output_len: usize) -> Result<Vec<u8>, CompressError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(input.len().min(max_output_len));
    let mut ip = 0usize;

    while ip < input.len() {
        let token = input[ip];
        ip += 1;

        let mut lit_len = (token >> 4) as usize;
        if lit_len == 15 {
            lit_len = read_extra_len(input, &mut ip, lit_len, max_output_len)?;
        }
        if ip + lit_len > input.len() {
            return Err(CompressError::MalformedInput);
        }
        if out.len() + lit_len > max_output_len {
            return Err(CompressError::OutputLimitExceeded);
        }
        out.extend_from_slice(&input[ip..ip + lit_len]);
        ip += lit_len;

        if ip == input.len() {
            break;
        }
        if ip + 2 > input.len() {
            return Err(CompressError::MalformedInput);
        }
        let offset = u16::from_le_bytes([input[ip], input[ip + 1]]) as usize;
        ip += 2;
        if offset == 0 || offset > out.len() {
            return Err(CompressError::MalformedInput);
        }

        let mut match_len = ((token & 0x0f) as usize) + 4;
        if (token & 0x0f) == 15 {
            match_len = read_extra_len(input, &mut ip, match_len, max_output_len)?;
        }
        if out.len() + match_len > max_output_len {
            return Err(CompressError::OutputLimitExceeded);
        }

        // 支持重叠拷贝（RLE 情形：offset < match_len）。
        let start = out.len() - offset;
        for src in start..start + match_len {
            let b = out[src];
            out.push(b);
        }
    }
    Ok(out)
}

#[inline]
fn hash4(four: &[u8], bits: usize) -> usize {
    let v = u32::from_le_bytes([four[0], four[1], four[2], four[3]]);
    (v.wrapping_mul(2_654_435_761u32) >> (32 - bits)) as usize
}

fn write_extra_len(out: &mut Vec<u8>, mut rem: usize) {
    while rem >= 255 {
        out.push(255);
        rem -= 255;
    }
    out.push(rem as u8);
}

fn write_literals_only(out: &mut Vec<u8>, lits: &[u8]) {
    let lit_len = lits.len();
    let tok = (lit_len.min(15) as u8) << 4;
    out.push(tok);
    if lit_len >= 15 {
        write_extra_len(out, lit_len - 15);
    }
    out.extend_from_slice(lits);
}

fn read_extra_len(
    input: &[u8],
    ip: &mut usize,
    base: usize,
    max_output_len: usize,
) -> Result<usize, CompressError> {
    let mut total = base;
    loop {
        if *ip >= input.len() {
            return Err(CompressError::MalformedInput);
        }
        let b = input[*ip] as usize;
        *ip += 1;
        total = total
            .checked_add(b)
            .ok_or(CompressError::OutputLimitExceeded)?;
        if total > max_output_len {
            return Err(CompressError::OutputLimitExceeded);
        }
        if b != 255 {
            break;
        }
    }
    Ok(total)
}
