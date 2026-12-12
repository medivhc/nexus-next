//! 转接 UDP 数据面（R183）的包格式与会话。
//!
//! 可靠流转接（R132）把 A–C 的 QUIC 包塞进 A–B、B–C 连接上的一条流里：丢一个包，后面的全部等重传（队头阻塞），
//! 内外两层拥塞控制还会叠加。转接节点开了 UDP 端口时，A、C 把 QUIC 包直接作为 UDP 包经 B 转发：
//! 不重传、不排序、没有外层拥塞控制，丢包由端到端 QUIC 自己处理。
//!
//! 每个 UDP 包 19 字节头：
//!
//! ```text
//! 0      1      2      3            11           19
//! | 魔数 | 种类 | 方向 | 会话号(8)  | 校验(8)    | 负载 ...
//! ```
//!
//! - 种类：`DATA`（A–C 的 QUIC 包）、`BIND`（端点向 B 登记自己的地址，也作保活；负载是 8 字节递增计数，防重放改地址）、
//!   `BIND_ACK`（B 的确认，原样带回计数，不比 `BIND` 大）。
//! - 方向：0 = 发起方一侧，1 = 目标一侧。B 按方向找另一侧的地址转发：负载原样转出，校验按另一侧的方向密钥重签（见下一条）。
//! - 校验：本方向的会话密钥（由主密钥按方向派生，见 [`dir_key`]）对「魔数、种类、方向、会话号、负载」的带密钥 BLAKE3 取前 8 字节。会话密钥由 B 在已认证的转接控制连接上
//!   发给 A、C，每次授权一把主密钥；端点只拿到自己方向的那把，转接节点验过后用另一侧的钥匙重签再转出。它只证明「这个包来自拿到授权的那一侧」，不涉及 A–C 的会话密钥（B 解不开负载）。

use std::net::{IpAddr, SocketAddr};

pub const MAGIC: u8 = 0xA7;
pub const DATA: u8 = 0;
pub const BIND: u8 = 1;
pub const BIND_ACK: u8 = 2;
pub const HEADER: usize = 19;
/// 发起方一侧。
pub const DIR_REQUESTER: u8 = 0;
/// 目标一侧。
pub const DIR_TARGET: u8 = 1;

/// 会话参数：会话号与会话密钥。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionKey {
    pub id: u64,
    pub key: [u8; 32],
}

impl SessionKey {
    /// 新会话：会话号和密钥都取系统随机数。
    pub fn random() -> std::io::Result<Self> {
        let mut buf = [0u8; 40];
        getrandom::fill(&mut buf).map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut key = [0u8; 32];
        key.copy_from_slice(&buf[8..]);
        Ok(Self { id: u64::from_be_bytes(buf[..8].try_into().unwrap()), key })
    }
}

/// 每个方向一把密钥（由会话主密钥派生）：端点只拿到自己方向的那把，不能冒充另一侧；转接节点验过后用对方的那把重签再转出。
pub fn dir_key(master: &[u8; 32], dir: u8) -> [u8; 32] {
    let ctx = if dir == DIR_REQUESTER { "nexus transit udp v1 requester" } else { "nexus transit udp v1 target" };
    blake3::derive_key(ctx, master)
}

fn tag(key: &[u8; 32], kind: u8, dir: u8, id: u64, payload: &[u8]) -> [u8; 8] {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&[MAGIC, kind, dir]);
    h.update(&id.to_be_bytes());
    h.update(payload);
    let mut out = [0u8; 8];
    out.copy_from_slice(&h.finalize().as_bytes()[..8]);
    out
}

/// 组一个包。
pub fn encode(s: &SessionKey, kind: u8, dir: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + payload.len());
    out.push(MAGIC);
    out.push(kind);
    out.push(dir);
    out.extend_from_slice(&s.id.to_be_bytes());
    out.extend_from_slice(&tag(&s.key, kind, dir, s.id, payload));
    out.extend_from_slice(payload);
    out
}

/// 只读出头部（不校验）：(种类, 方向, 会话号)。不是本协议的包返回 `None`。
pub fn peek(pkt: &[u8]) -> Option<(u8, u8, u64)> {
    if pkt.len() < HEADER || pkt[0] != MAGIC || pkt[1] > BIND_ACK || pkt[2] > DIR_TARGET {
        return None;
    }
    Some((pkt[1], pkt[2], u64::from_be_bytes(pkt[3..11].try_into().unwrap())))
}

/// 用会话密钥校验，通过时返回负载。
pub fn verify<'a>(key: &[u8; 32], pkt: &'a [u8]) -> Option<&'a [u8]> {
    let (kind, dir, id) = peek(pkt)?;
    let payload = &pkt[HEADER..];
    let want = tag(key, kind, dir, id, payload);
    // 常数时间比较：校验值不能被逐字节试出来。
    let diff = want.iter().zip(&pkt[11..19]).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    (diff == 0).then_some(payload)
}

/// 转接控制连接上的 `UDP_OFFER` 负载：会话号、会话密钥、本端方向、转接节点的 UDP 地址候选。
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Offer {
    pub session: SessionKey,
    pub dir: u8,
    pub addrs: Vec<SocketAddr>,
}

pub fn encode_offer(o: &Offer) -> Vec<u8> {
    let mut out = Vec::with_capacity(42 + o.addrs.len() * 19);
    out.extend_from_slice(&o.session.id.to_be_bytes());
    out.extend_from_slice(&o.session.key);
    out.push(o.dir);
    let addrs: Vec<_> = o.addrs.iter().take(8).collect();
    out.push(addrs.len() as u8);
    for a in addrs {
        match a.ip() {
            IpAddr::V4(ip) => {
                out.push(4);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(6);
                out.extend_from_slice(&ip.octets());
            }
        }
        out.extend_from_slice(&a.port().to_be_bytes());
    }
    out
}

pub fn decode_offer(b: &[u8]) -> Option<Offer> {
    if b.len() < 42 {
        return None;
    }
    let id = u64::from_be_bytes(b[..8].try_into().ok()?);
    let mut key = [0u8; 32];
    key.copy_from_slice(&b[8..40]);
    let dir = b[40];
    if dir > DIR_TARGET {
        return None;
    }
    let n = b[41] as usize;
    let mut rest = &b[42..];
    let mut addrs = Vec::with_capacity(n);
    for _ in 0..n {
        let (&fam, r) = rest.split_first()?;
        let len = match fam {
            4 => 4,
            6 => 16,
            _ => return None,
        };
        if r.len() < len + 2 {
            return None;
        }
        let ip: IpAddr = if fam == 4 {
            <[u8; 4]>::try_from(&r[..4]).ok()?.into()
        } else {
            <[u8; 16]>::try_from(&r[..16]).ok()?.into()
        };
        let port = u16::from_be_bytes([r[len], r[len + 1]]);
        addrs.push(SocketAddr::new(ip, port));
        rest = &r[len + 2..];
    }
    Some(Offer { session: SessionKey { id, key }, dir, addrs })
}

#[cfg(test)]
mod tests {
    // covers: R183
    use super::*;

    fn s() -> SessionKey {
        SessionKey { id: 0x0102_0304_0506_0708, key: [7; 32] }
    }

    #[test]
    fn round_trip_and_tamper() {
        let pkt = encode(&s(), DATA, DIR_TARGET, b"quic packet");
        assert_eq!(pkt.len(), HEADER + 11);
        assert_eq!(peek(&pkt), Some((DATA, DIR_TARGET, s().id)));
        assert_eq!(verify(&s().key, &pkt), Some(&b"quic packet"[..]));
        // 负载、头部、校验任意一位错都拒绝。
        for i in 0..pkt.len() {
            let mut bad = pkt.clone();
            bad[i] ^= 0x01;
            assert!(peek(&bad).is_none() || verify(&s().key, &bad).is_none(), "byte {i}");
        }
        // 密钥不对拒绝。
        assert!(verify(&[8; 32], &pkt).is_none());
        // 太短、魔数不对、种类或方向越界拒绝。
        assert!(peek(&pkt[..HEADER - 1]).is_none());
        let mut bad = pkt.clone();
        bad[1] = 9;
        assert!(peek(&bad).is_none());
        let mut bad = pkt;
        bad[2] = 2;
        assert!(peek(&bad).is_none());
        // 空负载（BIND）也能校验。
        let bind = encode(&s(), BIND, DIR_REQUESTER, &[]);
        assert_eq!(verify(&s().key, &bind), Some(&[][..]));
    }

    #[test]
    fn offer_round_trip() {
        let o = Offer {
            session: s(),
            dir: DIR_REQUESTER,
            addrs: vec!["124.221.50.187:3478".parse().unwrap(), "[2001:db8::1]:3478".parse().unwrap()],
        };
        assert_eq!(decode_offer(&encode_offer(&o)), Some(o.clone()));
        let enc = encode_offer(&o);
        assert!(decode_offer(&enc[..enc.len() - 1]).is_none());
        assert!(decode_offer(&enc[..41]).is_none());
        let mut bad = enc.clone();
        bad[40] = 5;
        assert!(decode_offer(&bad).is_none());
    }

    #[test]
    fn direction_keys_differ() {
        let m = [3u8; 32];
        assert_ne!(dir_key(&m, DIR_REQUESTER), dir_key(&m, DIR_TARGET));
        assert_ne!(dir_key(&m, DIR_REQUESTER), m);
        // 发起方的钥匙签的包，目标方的钥匙验不过。
        let a = SessionKey { id: 1, key: dir_key(&m, DIR_REQUESTER) };
        let pkt = encode(&a, DATA, DIR_REQUESTER, b"x");
        assert!(verify(&dir_key(&m, DIR_TARGET), &pkt).is_none());
    }

    #[test]
    fn random_sessions_differ() {
        let a = SessionKey::random().unwrap();
        let b = SessionKey::random().unwrap();
        assert_ne!(a.id, b.id);
        assert_ne!(a.key, b.key);
    }
}
