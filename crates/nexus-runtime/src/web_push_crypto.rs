//! 网页推送（R173）的密码学部分：RFC 8291（Web Push 消息加密，`aes128gcm`）与 RFC 8292（VAPID，ES256 的 JWT）。
//!
//! 只在常驻设备一侧（发送方）运行；浏览器只交出订阅（推送地址、`p256dh`、`auth`）和它为这个订阅生成的 VAPID 私钥。
//! 随机数（临时密钥、盐）由调用方从系统随机源取，这里不碰随机源，便于用 RFC 的样例核对。

use aes_gcm_webpush::aead::{Aead, KeyInit};
use aes_gcm_webpush::{Aes128Gcm, Nonce};
use hkdf_webpush::Hkdf;
use p256_webpush::ecdsa::signature::Signer;
use p256_webpush::ecdsa::{Signature, SigningKey};
use p256_webpush::{PublicKey, SecretKey};
use sha2_webpush::Sha256;

/// 一条记录的大小（RFC 8188 的 `rs`）：内容只有一个句柄，一条记录就够。
const RECORD_SIZE: u32 = 4096;

/// 无填充的 base64url（RFC 4648 §5）。
pub(crate) fn b64url_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

/// 解码 base64url（接受有无 `=` 填充，也接受标准 base64 的 `+` `/`：浏览器的 `toJSON()` 给的是 base64url）。
pub(crate) fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_end_matches('=');
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // 剩下的位只能是 2 或 4 位且为零（否则不是规范的编码）。
    if bits >= 6 || acc & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

/// 订阅的公钥：65 字节的未压缩 P-256 点。
pub(crate) fn parse_ua_public(raw: &[u8]) -> Option<PublicKey> {
    if raw.len() != 65 || raw[0] != 4 {
        return None;
    }
    PublicKey::from_sec1_bytes(raw).ok()
}

/// VAPID 私钥：32 字节的 P-256 标量。
pub(crate) fn parse_vapid_key(raw: &[u8]) -> Option<SigningKey> {
    if raw.len() != 32 {
        return None;
    }
    SigningKey::from_slice(raw).ok()
}

fn uncompressed(public: &PublicKey) -> Vec<u8> {
    public.to_sec1_bytes().into_vec()
}

/// RFC 8291：把 `plaintext` 加密成 `aes128gcm` 的消息体。`as_secret` 是本次的临时私钥（32 字节），`salt` 16 字节。
/// 私钥无效（0 或不小于阶）时返回 `None`，调用方换一个随机数重来。
pub(crate) fn encrypt(ua_public: &PublicKey, auth: &[u8], as_secret: &[u8; 32], salt: &[u8; 16], plaintext: &[u8]) -> Option<Vec<u8>> {
    let as_secret = SecretKey::from_slice(as_secret).ok()?;
    let as_public = uncompressed(&as_secret.public_key());
    let ua_raw = uncompressed(ua_public);
    let shared = p256_webpush::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_public.as_affine());
    // PRK_key = HMAC(auth_secret, ecdh_secret)；IKM = HKDF-Expand(PRK_key, "WebPush: info" || 0 || ua_public || as_public, 32)
    let mut key_info = b"WebPush: info\0".to_vec();
    key_info.extend_from_slice(&ua_raw);
    key_info.extend_from_slice(&as_public);
    let mut ikm = [0u8; 32];
    Hkdf::<Sha256>::new(Some(auth), shared.raw_secret_bytes()).expand(&key_info, &mut ikm).ok()?;
    // RFC 8188：CEK 与 NONCE。
    let hk = Hkdf::<Sha256>::new(Some(salt), &ikm);
    let mut cek = [0u8; 16];
    let mut nonce = [0u8; 12];
    hk.expand(b"Content-Encoding: aes128gcm\0", &mut cek).ok()?;
    hk.expand(b"Content-Encoding: nonce\0", &mut nonce).ok()?;
    // 唯一的一条记录：明文后接分隔符 0x02（最后一条），不加填充。
    let mut record = plaintext.to_vec();
    record.push(2);
    let cipher = Aes128Gcm::new_from_slice(&cek).ok()?;
    let sealed = cipher.encrypt(&Nonce::from(nonce), record.as_slice()).ok()?;
    // 头：salt(16) || rs(4) || idlen(1) || keyid(as_public)
    let mut body = Vec::with_capacity(16 + 4 + 1 + 65 + sealed.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(as_public.len() as u8);
    body.extend_from_slice(&as_public);
    body.extend_from_slice(&sealed);
    Some(body)
}

/// 推送地址的“源”（RFC 8292 的 `aud`）：`方案://主机[:端口]`。
pub(crate) fn audience(endpoint: &str) -> Option<String> {
    let (scheme, rest) = endpoint.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() {
        return None;
    }
    // 默认端口不写。
    let authority = match scheme {
        "https" => authority.strip_suffix(":443").unwrap_or(authority),
        "http" => authority.strip_suffix(":80").unwrap_or(authority),
        _ => return None,
    };
    Some(format!("{scheme}://{authority}"))
}

/// VAPID 的联系方式（JWT 的 `sub`）：固定的、不指向任何人的地址，推送服务从里面看不出网络或用户。
pub(crate) const VAPID_SUBJECT: &str = "mailto:webpush@nexus.invalid";

/// RFC 8292：`Authorization: vapid t=<JWT>, k=<公钥>` 的值。`exp_secs` 是 JWT 的到期时间（Unix 秒，不超过 24 小时后）。
pub(crate) fn vapid_authorization(key: &SigningKey, endpoint: &str, exp_secs: u64) -> Option<String> {
    let aud = audience(endpoint)?;
    let header = b64url_encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    // aud 与 sub 都不含引号或反斜杠（推送地址的校验不允许空白与控制字符，这里再保险一次）。
    if aud.contains(['"', '\\']) {
        return None;
    }
    let claims = b64url_encode(format!(r#"{{"aud":"{aud}","exp":{exp_secs},"sub":"{VAPID_SUBJECT}"}}"#).as_bytes());
    let signing_input = format!("{header}.{claims}");
    let signature: Signature = key.sign(signing_input.as_bytes());
    let public = key.verifying_key().to_sec1_point(false);
    Some(format!("vapid t={signing_input}.{}, k={}", b64url_encode(&signature.to_bytes()), b64url_encode(public.as_bytes())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Vec<u8> {
        b64url_decode(s).unwrap()
    }

    /// RFC 8291 附录 A 的样例：同样的临时密钥与盐得到逐字节相同的消息体。
    #[test]
    fn rfc8291_appendix_a() {
        // covers: R173
        let ua_public = parse_ua_public(&d("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")).unwrap();
        let auth = d("BTBZMqHH6r4Tts7J_aSIgg");
        let as_secret: [u8; 32] = d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw").try_into().unwrap();
        let salt: [u8; 16] = d("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let body = encrypt(&ua_public, &auth, &as_secret, &salt, b"When I grow up, I want to be a watermelon").unwrap();
        assert_eq!(
            b64url_encode(&body),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    #[test]
    fn base64url_round_trips_and_rejects_junk() {
        for n in 0..40u8 {
            let data: Vec<u8> = (0..n).map(|i| i.wrapping_mul(37)).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)).unwrap(), data);
        }
        assert_eq!(b64url_decode("BTBZMqHH6r4Tts7J_aSIgg==").unwrap().len(), 16);
        assert!(b64url_decode("ab$c").is_none());
        assert!(b64url_decode("B").is_none());
    }

    #[test]
    fn vapid_jwt_is_es256_over_the_endpoint_origin() {
        use p256_webpush::ecdsa::signature::Verifier;
        let key = parse_vapid_key(&[7u8; 32]).unwrap();
        let v = vapid_authorization(&key, "https://fcm.googleapis.com:443/wp/abc?x=1", 1_700_000_000).unwrap();
        let rest = v.strip_prefix("vapid t=").unwrap();
        let (jwt, k) = rest.split_once(", k=").unwrap();
        let mut parts = jwt.split('.');
        let (h, c, s) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
        let claims = String::from_utf8(d(c)).unwrap();
        assert_eq!(claims, r#"{"aud":"https://fcm.googleapis.com","exp":1700000000,"sub":"mailto:webpush@nexus.invalid"}"#);
        assert_eq!(String::from_utf8(d(h)).unwrap(), r#"{"typ":"JWT","alg":"ES256"}"#);
        let public = p256_webpush::ecdsa::VerifyingKey::from_sec1_bytes(&d(k)).unwrap();
        let sig = Signature::from_slice(&d(s)).unwrap();
        public.verify(format!("{h}.{c}").as_bytes(), &sig).unwrap();
        assert_eq!(audience("http://127.0.0.1:8080/up"), Some("http://127.0.0.1:8080".into()));
        assert!(parse_vapid_key(&[0u8; 32]).is_none());
        assert!(parse_ua_public(&[4u8; 65]).is_none());
    }
}
