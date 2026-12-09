//! SSH 服务的主机密钥指纹（R164）：分享设备在创建 SSH 分享时读一次本机 SSH 服务的主机密钥，
//! 把指纹告诉分享者并写进分享链接；访客浏览器里的 SSH 客户端拿到的主机密钥必须与它一致。
//!
//! 只做到服务端在密钥交换回应（`SSH_MSG_KEX_ECDH_REPLY`）里亮出主机密钥为止，不认证、不建立会话。
//! 纯逻辑（不碰网络）：调用方把读到的字节喂进来，把要发的字节发出去。
//!
//! 两边选到的必须是同一把主机密钥：服务端通常有几把（ed25519、ECDSA、RSA），用哪把由客户端列出的
//! 主机密钥算法顺序决定（服务端取客户端列表里第一个自己支持的）。所以这里的 [`HOST_KEY_ALGORITHMS`]
//! 也是网页 SSH 客户端的顺序。

use sha2::{Digest, Sha256};

/// 主机密钥算法，按偏好排序。网页 SSH 客户端（`nexus-web-ssh`）用同一个顺序。
pub const HOST_KEY_ALGORITHMS: [&str; 6] = [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
];

const KEX: &str = "curve25519-sha256,curve25519-sha256@libssh.org";
const CIPHERS: &str = "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr";
const MACS: &str = "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512";
const MSG_KEXINIT: u8 = 20;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
/// 版本行之前服务端可以先发几行别的文字（RFC 4253 §4.2），这里也给个上限。
const MAX_PREAMBLE: usize = 8 * 1024;
const MAX_PACKET: usize = 256 * 1024;

/// OpenSSH 格式的指纹：`SHA256:` 加主机密钥（线上编码）SHA-256 的无填充 base64。
pub fn fingerprint(public_key_blob: &[u8]) -> String {
    let b64 = crate::ws::base64(&Sha256::digest(public_key_blob));
    format!("SHA256:{}", b64.trim_end_matches('='))
}

/// 读到的主机密钥。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostKey {
    /// 密钥类型，例如 `ssh-ed25519`。
    pub algorithm: String,
    /// [`fingerprint`] 的结果。
    pub fingerprint: String,
}

/// 读主机密钥的过程。
pub struct Probe {
    buf: Vec<u8>,
    state: State,
    ephemeral: [u8; 32],
}

enum State {
    Version,
    KexInit,
    Reply,
    Done,
}

/// [`Probe::feed`] 的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    /// 还要更多字节。
    More,
    /// 把这些字节发给服务端，再继续读。
    Send(Vec<u8>),
    /// 读到了。
    Found(HostKey),
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

/// 未加密阶段的二进制包：长度、填充长度、内容、至少 4 字节填充，总长是 8 的倍数。
fn packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (payload.len() + 5) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut out = Vec::with_capacity(payload.len() + 5 + pad);
    out.extend_from_slice(&((payload.len() + pad + 1) as u32).to_be_bytes());
    out.push(pad as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn string(&mut self) -> Result<&'a [u8], String> {
        if self.0.len() < 4 {
            return Err("密钥交换回应太短".into());
        }
        let n = u32::from_be_bytes([self.0[0], self.0[1], self.0[2], self.0[3]]) as usize;
        let rest = &self.0[4..];
        if rest.len() < n {
            return Err("密钥交换回应太短".into());
        }
        self.0 = &rest[n..];
        Ok(&rest[..n])
    }
}

impl Probe {
    /// `cookie` 和 `ephemeral` 都应是随机数：`ephemeral` 当作 X25519 公钥发给服务端（不需要算出共享密钥）。
    /// 返回要先发给服务端的字节（版本行和 KEXINIT）。
    pub fn start(cookie: [u8; 16], ephemeral: [u8; 32]) -> (Self, Vec<u8>) {
        let mut out = b"SSH-2.0-nexus_hostkey_probe\r\n".to_vec();
        let mut kexinit = vec![MSG_KEXINIT];
        kexinit.extend_from_slice(&cookie);
        let keys = HOST_KEY_ALGORITHMS.join(",");
        for list in [KEX, &keys, CIPHERS, CIPHERS, MACS, MACS, "none", "none", "", ""] {
            put_string(&mut kexinit, list.as_bytes());
        }
        kexinit.push(0); // first_kex_packet_follows
        kexinit.extend_from_slice(&[0; 4]);
        out.extend(packet(&kexinit));
        (Self { buf: Vec::new(), state: State::Version, ephemeral }, out)
    }

    /// 喂进从服务端读到的字节。
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Step, String> {
        self.buf.extend_from_slice(bytes);
        loop {
            match self.state {
                State::Version => {
                    let Some(end) = self.buf.iter().position(|&b| b == b'\n') else {
                        if self.buf.len() > MAX_PREAMBLE {
                            return Err("服务端没有发来 SSH 版本行，它可能不是 SSH 服务".into());
                        }
                        return Ok(Step::More);
                    };
                    let line: Vec<u8> = self.buf.drain(..=end).collect();
                    if line.starts_with(b"SSH-") {
                        if !line.starts_with(b"SSH-2.0-") && !line.starts_with(b"SSH-1.99-") {
                            return Err("服务端不支持 SSH 2".into());
                        }
                        self.state = State::KexInit;
                    }
                }
                State::KexInit | State::Reply => {
                    if self.buf.len() < 5 {
                        return Ok(Step::More);
                    }
                    let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
                    if !(2..=MAX_PACKET).contains(&len) {
                        return Err("服务端发来的 SSH 包长度不对".into());
                    }
                    if self.buf.len() < 4 + len {
                        return Ok(Step::More);
                    }
                    let pkt: Vec<u8> = self.buf.drain(..4 + len).collect();
                    let pad = pkt[4] as usize;
                    if pad + 1 > len {
                        return Err("服务端发来的 SSH 包填充长度不对".into());
                    }
                    let payload = &pkt[5..4 + len - pad];
                    let Some(&kind) = payload.first() else { continue };
                    match (&self.state, kind) {
                        (State::KexInit, MSG_KEXINIT) => {
                            self.state = State::Reply;
                            let mut init = vec![MSG_KEX_ECDH_INIT];
                            put_string(&mut init, &self.ephemeral);
                            return Ok(Step::Send(packet(&init)));
                        }
                        (State::Reply, MSG_KEX_ECDH_REPLY) => {
                            let blob = Reader(&payload[1..]).string()?;
                            let algorithm = Reader(blob).string().map(|a| String::from_utf8_lossy(a).into_owned())?;
                            self.state = State::Done;
                            return Ok(Step::Found(HostKey { algorithm, fingerprint: fingerprint(blob) }));
                        }
                        // 断开（1）：通常是算法协商失败。
                        (_, 1) => return Err("SSH 服务断开了连接（可能不支持 curve25519 密钥交换）".into()),
                        // 忽略、调试、扩展信息等其他消息。
                        _ => {}
                    }
                }
                State::Done => return Ok(Step::More),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_matches_openssh_format() {
        // 空输入的 SHA-256 是 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=，OpenSSH 去掉填充。
        assert_eq!(fingerprint(b""), "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
    }

    #[test]
    fn packets_are_padded_to_eight_bytes() {
        for n in 0..40 {
            let p = packet(&vec![7; n]);
            assert_eq!(p.len() % 8, 0);
            assert!(p[4] >= 4);
            assert_eq!(u32::from_be_bytes([p[0], p[1], p[2], p[3]]) as usize, p.len() - 4);
        }
    }

    fn server_packet(payload: &[u8]) -> Vec<u8> {
        packet(payload)
    }

    #[test]
    fn probe_reads_the_host_key_from_the_reply() {
        let (mut probe, hello) = Probe::start([1; 16], [2; 32]);
        assert!(hello.starts_with(b"SSH-2.0-"));
        assert_eq!(probe.feed(b"hello banner\r\nSSH-2.0-Open").unwrap(), Step::More);
        assert_eq!(probe.feed(b"SSH_9.6\r\n").unwrap(), Step::More);
        let mut kexinit = vec![MSG_KEXINIT];
        kexinit.extend_from_slice(&[0; 16]);
        let Step::Send(init) = probe.feed(&server_packet(&kexinit)).unwrap() else { panic!("应当回 ECDH_INIT") };
        assert_eq!(init[5], MSG_KEX_ECDH_INIT);
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-ed25519");
        put_string(&mut blob, &[9; 32]);
        let mut reply = vec![MSG_KEX_ECDH_REPLY];
        put_string(&mut reply, &blob);
        put_string(&mut reply, &[3; 32]);
        put_string(&mut reply, b"sig");
        let bytes = server_packet(&reply);
        // 分两次到达也行。
        assert_eq!(probe.feed(&bytes[..7]).unwrap(), Step::More);
        assert_eq!(
            probe.feed(&bytes[7..]).unwrap(),
            Step::Found(HostKey { algorithm: "ssh-ed25519".into(), fingerprint: fingerprint(&blob) })
        );
    }

    #[test]
    fn probe_rejects_non_ssh_and_garbage() {
        let (mut probe, _) = Probe::start([0; 16], [0; 32]);
        assert!(probe.feed(&vec![b'x'; MAX_PREAMBLE + 1]).is_err());
        let (mut probe, _) = Probe::start([0; 16], [0; 32]);
        assert!(probe.feed(b"SSH-1.5-old\r\n").is_err());
        let (mut probe, _) = Probe::start([0; 16], [0; 32]);
        probe.feed(b"SSH-2.0-x\r\n").unwrap();
        assert!(probe.feed(&[0xff, 0xff, 0xff, 0xff, 0]).is_err());
        let (mut probe, _) = Probe::start([0; 16], [0; 32]);
        probe.feed(b"SSH-2.0-x\r\n").unwrap();
        let mut kexinit = vec![MSG_KEXINIT];
        kexinit.extend_from_slice(&[0; 16]);
        probe.feed(&server_packet(&kexinit)).unwrap();
        // 回应里的主机密钥长度越界。
        assert!(probe.feed(&server_packet(&[MSG_KEX_ECDH_REPLY, 0, 0, 1, 0])).is_err());
    }
}
