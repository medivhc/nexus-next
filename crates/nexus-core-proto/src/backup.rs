//! 身份与配置加密备份（R286）：v1 单文件容器、Argon2id + AES-256-GCM 与 payload 严格校验。
//! 纯逻辑层：不读时间/随机源/文件系统，salt/nonce 由调用方传入。
// covers: R286 F286-1 F286-2
use crate::connection_settings::{
    normalize_relay_candidate, normalize_rendezvous_candidate, ConnectionSettings,
};
use crate::connectivity::{SignedConnectivityConfig, TransitLimits};
use crate::crypto::{PublicKey, SecretKey};
use crate::enrollment::{
    EnrollmentQueue, EnrollmentRecord, RequestId, SignedEnrollmentDecision, SignedEnrollmentRequest,
    SignedMembershipGrant,
};
use crate::roster::{SignedRoster, SignedRootRotation};
use crate::{NodeId, Timestamp};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const BACKUP_MAGIC: [u8; 8] = *b"NEXUSBKP";
pub const BACKUP_VERSION: u16 = 1;
pub const MAX_HEADER_BYTES: usize = 4096;
pub const MAX_PLAINTEXT_BYTES: usize = 16 * 1024 * 1024;
pub const CHECKSUM_BYTES: usize = 32;
pub const MAX_ENVELOPE_BYTES: usize = 14 + MAX_HEADER_BYTES + CHECKSUM_BYTES + MAX_PLAINTEXT_BYTES + 16;
pub const MIN_PASSWORD_BYTES: usize = 12;
pub const MAX_PASSWORD_BYTES: usize = 1024;
pub const SALT_BYTES: usize = 16;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const ARGON2_MEMORY_KIB: u32 = 19456;
pub const ARGON2_ITERATIONS: u32 = 2;
pub const ARGON2_PARALLELISM: u32 = 1;
pub const ARGON2_OUTPUT_BYTES: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupHeader {
    pub kdf: BackupKdfHeader,
    pub aead: BackupAeadHeader,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupKdfHeader {
    pub algorithm: String,
    pub version: u32,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupAeadHeader {
    pub algorithm: String,
    pub nonce: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupError {
    PasswordPolicy,
    UnsupportedVersion(u16),
    Corrupt(&'static str),
    WrongPassword,
    TooLarge,
    InvalidPayload(&'static str),
    Crypto,
}

impl BackupError {
    pub fn code(&self) -> &'static str {
        match self {
            BackupError::PasswordPolicy => "password_policy",
            BackupError::UnsupportedVersion(_) => "unsupported_version",
            BackupError::Corrupt(_) => "corrupt",
            BackupError::WrongPassword => "bad_password",
            BackupError::TooLarge => "too_large",
            BackupError::InvalidPayload(_) => "invalid_payload",
            BackupError::Crypto => "corrupt",
        }
    }

    pub fn message(&self) -> &'static str {
        match self {
            BackupError::PasswordPolicy => "备份口令需要 12 到 1024 个 UTF-8 字节。",
            BackupError::WrongPassword => "备份口令错误，或文件已被篡改。",
            BackupError::Corrupt(_) => "备份文件损坏或不完整。",
            BackupError::UnsupportedVersion(_) => "备份文件版本较新，当前应用无法恢复：请先升级 Nexus。",
            BackupError::TooLarge => "备份文件超过大小上限（16 MiB）。",
            BackupError::InvalidPayload(_) => "备份内容不完整或不合法，未导入任何更改。",
            BackupError::Crypto => "备份文件损坏或不完整。",
        }
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

fn b64_encode(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64_decode_canonical(text: &str) -> Option<Vec<u8>> {
    if !text.is_ascii() || text.contains(char::is_whitespace) {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD.decode(text).ok()?;
    if b64_encode(&bytes) != text {
        return None;
    }
    Some(bytes)
}

// -------------------- strict JSON parser (reject duplicate keys) --------------------

struct StrictValue(serde_json::Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictValue;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON 值")
            }
            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Number(v.into())))
            }
            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Number(v.into())))
            }
            fn visit_f64<E: de::Error>(self, _v: f64) -> Result<Self::Value, E> {
                Err(E::custom("JSON 数字不支持浮点"))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::String(v.to_string())))
            }
            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Null))
            }
            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(serde_json::Value::Null))
            }
            fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                StrictValue::deserialize(d)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::new();
                while let Some(StrictValue(v)) = seq.next_element()? {
                    out.push(v);
                }
                Ok(StrictValue(serde_json::Value::Array(out)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut seen = BTreeSet::new();
                let mut out = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("重复 key：{key}")));
                    }
                    let StrictValue(value) = map.next_value()?;
                    out.insert(key, value);
                }
                Ok(StrictValue(serde_json::Value::Object(out)))
            }
        }
        deserializer.deserialize_any(V)
    }
}

fn parse_strict_json(bytes: &[u8]) -> Result<serde_json::Value, ()> {
    let text = std::str::from_utf8(bytes).map_err(|_| ())?;
    let mut de = serde_json::Deserializer::from_str(text);
    let StrictValue(value) = StrictValue::deserialize(&mut de).map_err(|_| ())?;
    de.end().map_err(|_| ())?;
    Ok(value)
}

fn object_exact<'a>(
    value: &'a serde_json::Value,
    keys: &[&str],
) -> Option<&'a serde_json::Map<String, serde_json::Value>> {
    let obj = value.as_object()?;
    if obj.len() != keys.len() {
        return None;
    }
    for key in keys {
        if !obj.contains_key(*key) {
            return None;
        }
    }
    Some(obj)
}

fn get_str<'a>(obj: &'a serde_json::Map<String, serde_json::Value>, key: &str) -> Option<&'a str> {
    obj.get(key)?.as_str()
}

fn get_u64_exact(obj: &serde_json::Map<String, serde_json::Value>, key: &str, expected: u64) -> bool {
    obj.get(key).and_then(|v| v.as_u64()) == Some(expected)
}

fn parse_header_json(header_bytes: &[u8]) -> Result<BackupHeader, BackupError> {
    let value = parse_strict_json(header_bytes).map_err(|_| BackupError::Corrupt("header json"))?;
    let root = object_exact(&value, &["kdf", "aead"]).ok_or(BackupError::Corrupt("header fields"))?;
    let kdf = object_exact(
        root.get("kdf").ok_or(BackupError::Corrupt("header kdf"))?,
        &["algorithm", "version", "memory_kib", "iterations", "parallelism", "salt"],
    )
    .ok_or(BackupError::Corrupt("header kdf fields"))?;
    let aead = object_exact(
        root.get("aead").ok_or(BackupError::Corrupt("header aead"))?,
        &["algorithm", "nonce"],
    )
    .ok_or(BackupError::Corrupt("header aead fields"))?;
    if get_str(kdf, "algorithm") != Some("argon2id")
        || !get_u64_exact(kdf, "version", 19)
        || !get_u64_exact(kdf, "memory_kib", u64::from(ARGON2_MEMORY_KIB))
        || !get_u64_exact(kdf, "iterations", u64::from(ARGON2_ITERATIONS))
        || !get_u64_exact(kdf, "parallelism", u64::from(ARGON2_PARALLELISM))
        || get_str(aead, "algorithm") != Some("aes-256-gcm")
    {
        return Err(BackupError::Corrupt("header params"));
    }
    let salt = get_str(kdf, "salt").ok_or(BackupError::Corrupt("header salt"))?;
    let nonce = get_str(aead, "nonce").ok_or(BackupError::Corrupt("header nonce"))?;
    let salt_bytes = b64_decode_canonical(salt).ok_or(BackupError::Corrupt("header salt"))?;
    let nonce_bytes = b64_decode_canonical(nonce).ok_or(BackupError::Corrupt("header nonce"))?;
    if salt_bytes.len() != SALT_BYTES || nonce_bytes.len() != NONCE_BYTES {
        return Err(BackupError::Corrupt("header salt/nonce length"));
    }
    Ok(BackupHeader {
        kdf: BackupKdfHeader {
            algorithm: "argon2id".into(),
            version: 19,
            memory_kib: ARGON2_MEMORY_KIB,
            iterations: ARGON2_ITERATIONS,
            parallelism: ARGON2_PARALLELISM,
            salt: salt.to_string(),
        },
        aead: BackupAeadHeader { algorithm: "aes-256-gcm".into(), nonce: nonce.to_string() },
    })
}

/// 解析并校验外层 header；不派生密钥、不泄露明文。优先判断总长度上限。
pub fn read_header(envelope: &[u8]) -> Result<BackupHeader, BackupError> {
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(BackupError::TooLarge);
    }
    if envelope.len() < 8 || envelope[..8] != BACKUP_MAGIC {
        return Err(BackupError::Corrupt("magic"));
    }
    if envelope.len() < 10 {
        return Err(BackupError::Corrupt("version truncated"));
    }
    let version = u16::from_be_bytes([envelope[8], envelope[9]]);
    if version > BACKUP_VERSION {
        return Err(BackupError::UnsupportedVersion(version));
    }
    if version != BACKUP_VERSION {
        return Err(BackupError::Corrupt("version"));
    }
    if envelope.len() < 14 {
        return Err(BackupError::Corrupt("header length truncated"));
    }
    let header_len = u32::from_be_bytes([envelope[10], envelope[11], envelope[12], envelope[13]]) as usize;
    if header_len == 0 || header_len > MAX_HEADER_BYTES {
        return Err(BackupError::Corrupt("header length"));
    }
    if envelope.len() < 14 + header_len {
        return Err(BackupError::Corrupt("header truncated"));
    }
    parse_header_json(&envelope[14..14 + header_len])
}

fn derive_key(password: &[u8], salt: &[u8]) -> Result<[u8; ARGON2_OUTPUT_BYTES], BackupError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let params = Params::new(ARGON2_MEMORY_KIB, ARGON2_ITERATIONS, ARGON2_PARALLELISM, Some(ARGON2_OUTPUT_BYTES))
        .map_err(|_| BackupError::Crypto)?;
    let mut key = [0u8; ARGON2_OUTPUT_BYTES];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut key)
        .map_err(|_| BackupError::Crypto)?;
    Ok(key)
}

fn check_password(password: &[u8]) -> Result<(), BackupError> {
    if !(MIN_PASSWORD_BYTES..=MAX_PASSWORD_BYTES).contains(&password.len()) {
        return Err(BackupError::PasswordPolicy);
    }
    Ok(())
}

fn header_bytes(salt: [u8; SALT_BYTES], nonce: [u8; NONCE_BYTES]) -> Result<Vec<u8>, BackupError> {
    let header = BackupHeader {
        kdf: BackupKdfHeader {
            algorithm: "argon2id".into(),
            version: 19,
            memory_kib: ARGON2_MEMORY_KIB,
            iterations: ARGON2_ITERATIONS,
            parallelism: ARGON2_PARALLELISM,
            salt: b64_encode(&salt),
        },
        aead: BackupAeadHeader { algorithm: "aes-256-gcm".into(), nonce: b64_encode(&nonce) },
    };
    let encoded = serde_json::to_vec(&header).map_err(|_| BackupError::Crypto)?;
    if encoded.is_empty() || encoded.len() > MAX_HEADER_BYTES {
        return Err(BackupError::Corrupt("header length"));
    }
    Ok(encoded)
}

pub fn seal_backup(
    password: &[u8],
    plaintext_json: &[u8],
    salt: [u8; SALT_BYTES],
    nonce: [u8; NONCE_BYTES],
) -> Result<Vec<u8>, BackupError> {
    check_password(password)?;
    if plaintext_json.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    let header_json = header_bytes(salt, nonce)?;
    let mut aad = Vec::with_capacity(14 + header_json.len());
    aad.extend_from_slice(&BACKUP_MAGIC);
    aad.extend_from_slice(&BACKUP_VERSION.to_be_bytes());
    aad.extend_from_slice(&(header_json.len() as u32).to_be_bytes());
    aad.extend_from_slice(&header_json);
    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| BackupError::Crypto)?;
    let sealed = cipher
        .encrypt(&Nonce::try_from(&nonce[..]).map_err(|_| BackupError::Crypto)?, Payload { msg: plaintext_json, aad: &aad })
        .map_err(|_| BackupError::Crypto)?;
    let checksum = Sha256::digest(&sealed);
    let mut out = Vec::with_capacity(aad.len() + CHECKSUM_BYTES + sealed.len());
    out.extend_from_slice(&aad);
    out.extend_from_slice(&checksum);
    out.extend_from_slice(&sealed);
    Ok(out)
}

pub fn open_backup(password: &[u8], envelope: &[u8]) -> Result<Vec<u8>, BackupError> {
    if envelope.len() > MAX_ENVELOPE_BYTES {
        return Err(BackupError::TooLarge);
    }
    let header = read_header(envelope)?;
    let header_len = u32::from_be_bytes([envelope[10], envelope[11], envelope[12], envelope[13]]) as usize;
    let header_end = 14 + header_len;
    if envelope.len() < header_end + CHECKSUM_BYTES + TAG_BYTES {
        return Err(BackupError::Corrupt("truncated"));
    }
    let checksum = &envelope[header_end..header_end + CHECKSUM_BYTES];
    let sealed = &envelope[header_end + CHECKSUM_BYTES..];
    if Sha256::digest(sealed).as_slice() != checksum {
        return Err(BackupError::Corrupt("checksum"));
    }
    check_password(password)?;
    let salt_vec = b64_decode_canonical(&header.kdf.salt).ok_or(BackupError::Corrupt("salt"))?;
    let nonce_vec = b64_decode_canonical(&header.aead.nonce).ok_or(BackupError::Corrupt("nonce"))?;
    let mut salt = [0u8; SALT_BYTES];
    salt.copy_from_slice(&salt_vec);
    let mut nonce = [0u8; NONCE_BYTES];
    nonce.copy_from_slice(&nonce_vec);
    let key = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| BackupError::Crypto)?;
    let plain = cipher
        .decrypt(&Nonce::try_from(&nonce[..]).map_err(|_| BackupError::Crypto)?, Payload { msg: sealed, aad: &envelope[..header_end] })
        .map_err(|_| BackupError::WrongPassword)?;
    if plain.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    Ok(plain)
}

// -------------------- payload schema --------------------

fn b64_map_serialize<S: serde::Serializer>(
    map: &BTreeMap<String, Vec<u8>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut out = serializer.serialize_map(Some(map.len()))?;
    for (k, v) in map {
        out.serialize_entry(k, &b64_encode(v))?;
    }
    out.end()
}

fn b64_map_deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
    let raw = BTreeMap::<String, String>::deserialize(deserializer)?;
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let bytes = b64_decode_canonical(&v).ok_or_else(|| de::Error::custom("base64 非法"))?;
        out.insert(k, bytes);
    }
    Ok(out)
}

mod b64_map {
    use super::*;
    pub fn serialize<S: serde::Serializer>(map: &BTreeMap<String, Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        b64_map_serialize(map, s)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Vec<u8>>, D::Error> {
        b64_map_deserialize(d)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupPayload {
    pub format: String,
    pub version: u64,
    pub created_at_ms: u64,
    pub source: BackupSource,
    pub identity: BackupIdentity,
    pub connection: BackupConnection,
    pub proxy_engine: BackupProxyEngine,
    pub app_settings: BackupAppSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupSource {
    pub platform: String,
    pub app_version: String,
    pub profile_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupIdentity {
    pub network_name: String,
    pub device_name: String,
    #[serde(with = "b64_map")]
    pub files: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupConnection {
    #[serde(with = "b64_map")]
    pub files: BTreeMap<String, Vec<u8>>,
    pub settings: ConnectionSettings,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupProxyEngine {
    #[serde(with = "b64_map")]
    pub files: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BackupAppSettings {
    pub vpn_prefs: BTreeMap<String, String>,
    pub power_mode: String,
    pub bypass_packages: Vec<String>,
    pub policy_notice_enabled: bool,
}

#[allow(dead_code)]
#[derive(Deserialize)]
struct MirrorTransitLocal {
    enabled: bool,
    limits: TransitLimits,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize)]
struct MirrorOutgoing {
    request_id: RequestId,
    network_id: PublicKey,
    provider_url: String,
    admin_node_id: NodeId,
    admin_addr_hint: String,
    record: EnrollmentRecord,
    #[serde(default)]
    signed_request: Option<SignedEnrollmentRequest>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize)]
struct MirrorEnrollmentState {
    queue: EnrollmentQueue,
    discovery_url: Option<String>,
    pinned_ca_sha256: Option<String>,
    record_revision: u64,
    outgoing: Option<MirrorOutgoing>,
    membership_grant: Option<SignedMembershipGrant>,
}

// EnrollmentState::save 在兼容前缀后追加私有 auxiliary postcard 段（legacy 仍可只读前缀）；
// 这里镜像其格式，允许“前缀 + 恰好一段合法 auxiliary”，拒绝其余任何尾随字节。
#[allow(dead_code)]
#[derive(Serialize, Deserialize, Default)]
struct MirrorEnrollmentAuxiliary {
    deliveries: BTreeMap<RequestId, MirrorEnrollmentDelivery>,
    previous_providers: BTreeMap<String, Timestamp>,
}

#[allow(dead_code)]
#[derive(Serialize, Deserialize)]
struct MirrorEnrollmentDelivery {
    provider: String,
    decision: SignedEnrollmentDecision,
    expires_at: Timestamp,
    next_attempt_at: Timestamp,
}

fn validate_enrollment_bytes(bytes: &[u8]) -> Result<(), BackupError> {
    let (_, rest) = postcard::take_from_bytes::<MirrorEnrollmentState>(bytes)
        .map_err(|_| BackupError::InvalidPayload("enrollment decode"))?;
    if !rest.is_empty() {
        let (_, tail) = postcard::take_from_bytes::<MirrorEnrollmentAuxiliary>(rest)
            .map_err(|_| BackupError::InvalidPayload("enrollment trailing"))?;
        if !tail.is_empty() {
            return Err(BackupError::InvalidPayload("enrollment trailing"));
        }
    }
    Ok(())
}

// spec 仅定义 `app_route:<包名>` 未展开字符集；按 Android 应用包名常规补充：
// 至少两个点分段，每段以 ASCII 字母开头，后续仅 ASCII 字母/数字/下划线。
fn is_valid_android_package_name(name: &str) -> bool {
    let mut segments = 0usize;
    for segment in name.split('.') {
        let mut bytes = segment.bytes();
        let Some(first) = bytes.next() else {
            return false;
        };
        if !first.is_ascii_alphabetic() {
            return false;
        }
        if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return false;
        }
        segments += 1;
    }
    segments >= 2
}

fn is_lower_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *c != b'-' {
                return false;
            }
        } else if !matches!(c, b'0'..=b'9' | b'a'..=b'f') {
            return false;
        }
    }
    true
}

fn valid_label(s: &str, legacy_source: bool) -> bool {
    if s.chars().count() > 64 {
        return false;
    }
    if s.chars().any(char::is_control) {
        return false;
    }
    if s.trim() != s {
        return false;
    }
    legacy_source || !s.trim().is_empty()
}

fn validate_connection_settings_raw(value: &serde_json::Value) -> Result<(), BackupError> {
    let obj = value.as_object().ok_or(BackupError::InvalidPayload("connection.settings"))?;
    let allowed = ["version", "seeded", "relay_candidates", "relay_public_fallback", "rendezvous_candidates", "rendezvous_public_fallback"];
    if obj.len() != allowed.len() || !allowed.iter().all(|k| obj.contains_key(*k)) {
        return Err(BackupError::InvalidPayload("connection.settings fields"));
    }
    if obj.get("seeded").and_then(|v| v.as_bool()) != Some(true) {
        return Err(BackupError::InvalidPayload("connection.seeded"));
    }
    if obj.get("version").and_then(|v| v.as_u64()) != Some(1) {
        return Err(BackupError::InvalidPayload("connection.version"));
    }
    for (key, rendezvous) in [("relay_candidates", false), ("rendezvous_candidates", true)] {
        let list = obj.get(key).and_then(|v| v.as_array()).ok_or(BackupError::InvalidPayload("connection candidates"))?;
        if list.len() > 32 {
            return Err(BackupError::InvalidPayload("connection candidates max"));
        }
        let mut seen = BTreeSet::new();
        for item in list {
            let raw = item.as_str().ok_or(BackupError::InvalidPayload("connection candidate type"))?;
            let normalized = if rendezvous {
                normalize_rendezvous_candidate(raw)
            } else {
                normalize_relay_candidate(raw)
            }
            .map_err(|_| BackupError::InvalidPayload("connection candidate invalid"))?;
            if normalized != raw {
                return Err(BackupError::InvalidPayload("connection candidate not canonical"));
            }
            if !seen.insert(normalized) {
                return Err(BackupError::InvalidPayload("connection candidate duplicate"));
            }
        }
    }
    Ok(())
}

pub fn validate_payload(plaintext_json: &[u8]) -> Result<BackupPayload, BackupError> {
    if plaintext_json.len() > MAX_PLAINTEXT_BYTES {
        return Err(BackupError::TooLarge);
    }
    let value = parse_strict_json(plaintext_json).map_err(|_| BackupError::InvalidPayload("payload json"))?;
    let obj = value.as_object().ok_or(BackupError::InvalidPayload("payload object"))?;
    if obj.get("format").and_then(|v| v.as_str()) != Some("nexus-backup-payload") {
        return Err(BackupError::InvalidPayload("payload format"));
    }
    match obj.get("version").and_then(|v| v.as_u64()) {
        Some(1) => {}
        Some(v) if v > 1 => return Err(BackupError::UnsupportedVersion(v.min(u16::MAX as u64) as u16)),
        _ => return Err(BackupError::InvalidPayload("payload version")),
    }
    if let Some(settings) = obj.get("connection").and_then(|c| c.as_object()).and_then(|c| c.get("settings")) {
        validate_connection_settings_raw(settings)?;
    }
    let payload: BackupPayload = serde_json::from_value(value).map_err(|_| BackupError::InvalidPayload("payload schema"))?;
    validate_payload_struct(&payload)?;
    Ok(payload)
}

fn validate_payload_struct(payload: &BackupPayload) -> Result<(), BackupError> {
    if payload.format != "nexus-backup-payload" {
        return Err(BackupError::InvalidPayload("format"));
    }
    if payload.version > 1 {
        return Err(BackupError::UnsupportedVersion(payload.version.min(u16::MAX as u64) as u16));
    }
    if payload.version != 1 {
        return Err(BackupError::InvalidPayload("version"));
    }
    if payload.source.platform != "android" {
        return Err(BackupError::InvalidPayload("source.platform"));
    }
    if payload.source.app_version.is_empty() || payload.source.app_version.len() > 64 {
        return Err(BackupError::InvalidPayload("source.app_version"));
    }
    let profile_id = &payload.source.profile_id;
    if profile_id != "legacy" && !is_lower_uuid(profile_id) {
        return Err(BackupError::InvalidPayload("source.profile_id"));
    }
    let legacy_source = profile_id == "legacy";
    if !valid_label(&payload.identity.network_name, legacy_source)
        || !valid_label(&payload.identity.device_name, legacy_source)
    {
        return Err(BackupError::InvalidPayload("identity labels"));
    }

    const IDENTITY_KEYS: [&str; 6] = [
        "device_key.bin", "root_pub.bin", "root_key.bin", "roster.bin",
        "root-rotations-v1.bin", "enrollment-v1.bin",
    ];
    for key in payload.identity.files.keys() {
        if !IDENTITY_KEYS.contains(&key.as_str()) {
            return Err(BackupError::InvalidPayload("identity file whitelist"));
        }
    }
    let device_key = payload
        .identity
        .files
        .get("device_key.bin")
        .ok_or(BackupError::InvalidPayload("missing device_key.bin"))?;
    if device_key.len() != 32 {
        return Err(BackupError::InvalidPayload("device_key.bin length"));
    }
    let root_pub = match payload.identity.files.get("root_pub.bin") {
        Some(bytes) if bytes.len() == 32 => {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(bytes);
            Some(PublicKey(raw))
        }
        Some(_) => return Err(BackupError::InvalidPayload("root_pub.bin length")),
        None => None,
    };
    let root_key = match payload.identity.files.get("root_key.bin") {
        Some(bytes) if bytes.len() == 32 => {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(bytes);
            Some(raw)
        }
        Some(_) => return Err(BackupError::InvalidPayload("root_key.bin length")),
        None => None,
    };
    if let Some(root_key) = root_key {
        let root_pub = root_pub.ok_or(BackupError::InvalidPayload("root_key without root_pub"))?;
        if SecretKey::from_seed(root_key).public() != root_pub {
            return Err(BackupError::InvalidPayload("root_key/root_pub mismatch"));
        }
    }
    let device_public = SecretKey::from_seed({
        let mut raw = [0u8; 32];
        raw.copy_from_slice(device_key);
        raw
    })
    .public();
    for key in ["roster.bin", "root-rotations-v1.bin", "enrollment-v1.bin"] {
        if let Some(bytes) = payload.identity.files.get(key) {
            if bytes.len() > 1024 * 1024 {
                return Err(BackupError::InvalidPayload("identity file too large"));
            }
        }
    }
    if let Some(bytes) = payload.identity.files.get("roster.bin") {
        let roster = SignedRoster::decode_stored(bytes).ok_or(BackupError::InvalidPayload("roster decode"))?;
        // 不接受 roster 内嵌 root 自签锚定：必须由备份内的 root_pub.bin 明确锚定。
        let trusted = root_pub.ok_or(BackupError::InvalidPayload("roster without root_pub"))?;
        if roster.roster.root != trusted || roster.verify(&trusted).is_err() {
            return Err(BackupError::InvalidPayload("roster verify"));
        }
        if roster.roster.device(NodeId(device_public.0)).is_none() {
            return Err(BackupError::InvalidPayload("roster missing device"));
        }
    }
    if let Some(bytes) = payload.identity.files.get("root-rotations-v1.bin") {
        let (_, rest) = postcard::take_from_bytes::<Vec<(SignedRootRotation, SignedRoster)>>(bytes)
            .map_err(|_| BackupError::InvalidPayload("root-rotations decode"))?;
        if !rest.is_empty() {
            return Err(BackupError::InvalidPayload("root-rotations trailing"));
        }
    }
    if let Some(bytes) = payload.identity.files.get("enrollment-v1.bin") {
        validate_enrollment_bytes(bytes)?;
    }

    for key in payload.connection.files.keys() {
        if key != "connectivity-v1.bin" && key != "transit-local-v1.bin" {
            return Err(BackupError::InvalidPayload("connection file whitelist"));
        }
    }
    if let Some(bytes) = payload.connection.files.get("connectivity-v1.bin") {
        if bytes.len() > 1024 * 1024 {
            return Err(BackupError::InvalidPayload("connectivity too large"));
        }
        let root = root_pub.ok_or(BackupError::InvalidPayload("connectivity without root_pub"))?;
        let (cfg, rest) = postcard::take_from_bytes::<SignedConnectivityConfig>(bytes)
            .map_err(|_| BackupError::InvalidPayload("connectivity decode"))?;
        if !rest.is_empty() {
            return Err(BackupError::InvalidPayload("connectivity trailing"));
        }
        cfg.verify(&root).map_err(|_| BackupError::InvalidPayload("connectivity verify"))?;
    }
    if let Some(bytes) = payload.connection.files.get("transit-local-v1.bin") {
        if bytes.len() > 4096 {
            return Err(BackupError::InvalidPayload("transit-local too large"));
        }
        let (_, rest) = postcard::take_from_bytes::<MirrorTransitLocal>(bytes)
            .map_err(|_| BackupError::InvalidPayload("transit-local decode"))?;
        if !rest.is_empty() {
            return Err(BackupError::InvalidPayload("transit-local trailing"));
        }
    }
    validate_connection_settings_raw(&serde_json::to_value(&payload.connection.settings)
        .map_err(|_| BackupError::InvalidPayload("connection settings encode"))?)?;
    // 再次确认 from_json 同源判定（seeded=false / 重复候选等已由原始检查与反序列化拦住）。
    ConnectionSettings::from_json(
        &serde_json::to_string(&payload.connection.settings).map_err(|_| BackupError::InvalidPayload("connection settings"))?,
    )
    .map_err(|_| BackupError::InvalidPayload("connection settings"))?;

    for key in payload.proxy_engine.files.keys() {
        if key != "config.json" && key != "subscription.raw.yaml" {
            return Err(BackupError::InvalidPayload("proxy_engine file whitelist"));
        }
    }
    if let Some(sub) = payload.proxy_engine.files.get("subscription.raw.yaml") {
        if sub.len() > 8 * 1024 * 1024 {
            return Err(BackupError::InvalidPayload("subscription too large"));
        }
        if !payload.proxy_engine.files.contains_key("config.json") {
            return Err(BackupError::InvalidPayload("subscription without config"));
        }
    }
    if let Some(config) = payload.proxy_engine.files.get("config.json") {
        if config.len() > 256 * 1024 {
            return Err(BackupError::InvalidPayload("engine config too large"));
        }
        let value = parse_strict_json(config).map_err(|_| BackupError::InvalidPayload("engine config json"))?;
        validate_engine_config(&value)?;
    }

    let settings = &payload.app_settings;
    if settings.vpn_prefs.len() > 4096 {
        return Err(BackupError::InvalidPayload("vpn_prefs too many"));
    }
    let mut total = 0usize;
    for (key, value) in &settings.vpn_prefs {
        let allowed = key == "app_route_peer_names"
            || key == "socks5_upstreams"
            || key.strip_prefix("app_route:").is_some_and(is_valid_android_package_name);
        if !allowed || key.chars().count() > 256 || key.chars().any(char::is_control) {
            return Err(BackupError::InvalidPayload("vpn_prefs key"));
        }
        total = total.saturating_add(value.len());
        if total > 256 * 1024 {
            return Err(BackupError::InvalidPayload("vpn_prefs too large"));
        }
    }
    if !matches!(settings.power_mode.as_str(), "balanced" | "powersave" | "realtime") {
        return Err(BackupError::InvalidPayload("power_mode"));
    }
    if settings.bypass_packages.len() > 2000 {
        return Err(BackupError::InvalidPayload("bypass_packages"));
    }
    for pkg in &settings.bypass_packages {
        if pkg.is_empty() || pkg.len() > 256 || pkg.chars().any(char::is_control) {
            return Err(BackupError::InvalidPayload("bypass package"));
        }
    }
    // policy_notice_enabled 是 bool 已由 serde 保证。
    Ok(())
}

fn validate_engine_config(value: &serde_json::Value) -> Result<(), BackupError> {
    let obj = value.as_object().ok_or(BackupError::InvalidPayload("engine config object"))?;
    let bool_fields = [
        "enabled", "allow_ipv6", "has_proxies", "has_proxy_providers", "has_proxy_groups", "has_rules",
    ];
    let num_fields = ["generation", "proxy_count", "rule_count"];
    let opt_str = ["subscription_url", "subscription_user_agent", "subscription_name", "binary_path", "mode"];
    let known: BTreeSet<&str> = bool_fields
        .iter()
        .chain(num_fields.iter())
        .chain(opt_str.iter())
        .copied()
        .chain(["updated_at_ms", "stripped_keys"])
        .collect();
    for (key, val) in obj {
        if !known.contains(key.as_str()) {
            return Err(BackupError::InvalidPayload("engine config unknown field"));
        }
        if bool_fields.contains(&key.as_str()) {
            if !val.is_boolean() {
                return Err(BackupError::InvalidPayload("engine config field type"));
            }
        } else if num_fields.contains(&key.as_str()) || key == "updated_at_ms" {
            if val.as_u64().is_none() {
                return Err(BackupError::InvalidPayload("engine config field type"));
            }
        } else if opt_str.contains(&key.as_str()) {
            if !val.is_null() && val.as_str().is_none() {
                return Err(BackupError::InvalidPayload("engine config field type"));
            }
        } else if key == "stripped_keys" {
            let arr = val.as_array().ok_or(BackupError::InvalidPayload("engine config stripped_keys"))?;
            if arr.iter().any(|v| v.as_str().is_none()) {
                return Err(BackupError::InvalidPayload("engine config stripped_keys"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connectivity::ConnectivityConfig;
    use crate::Timestamp;

    const PW: &[u8] = b"correct horse battery";
    const SALT: [u8; SALT_BYTES] = [7u8; SALT_BYTES];
    const NONCE: [u8; NONCE_BYTES] = [9u8; NONCE_BYTES];

    fn minimal_payload() -> serde_json::Value {
        let device = [3u8; 32];
        let root = [5u8; 32];
        let root_key = SecretKey::from_seed(root);
        let root_pub = root_key.public();
        let mut payload = serde_json::json!({
            "format": "nexus-backup-payload",
            "version": 1,
            "created_at_ms": 1766550000000u64,
            "source": { "platform": "android", "app_version": "0.6.12", "profile_id": "legacy" },
            "identity": {
                "network_name": "",
                "device_name": "",
                "files": {
                    "device_key.bin": b64_encode(&device),
                    "root_pub.bin": b64_encode(&root_pub.0),
                    "root_key.bin": b64_encode(&root_key.to_seed()),
                }
            },
            "connection": {
                "files": {},
                "settings": ConnectionSettings::default()
            },
            "proxy_engine": { "files": {} },
            "app_settings": {
                "vpn_prefs": {},
                "power_mode": "balanced",
                "bypass_packages": [],
                "policy_notice_enabled": true
            }
        });
        // root_key.bin in minimal fixture must match root_pub (use root_key from above)
        payload["identity"]["files"]["root_pub.bin"] = serde_json::Value::String(b64_encode(&root_pub.0));
        payload
    }

    #[test]
    fn seal_open_known_vector_and_c1_checksum() {
        let plain = br#"{"hello":"world"}"#;
        let env = seal_backup(PW, plain, SALT, NONCE).unwrap();
        assert_eq!(&env[..8], b"NEXUSBKP");
        assert_eq!(u16::from_be_bytes([env[8], env[9]]), 1);
        let h = u32::from_be_bytes([env[10], env[11], env[12], env[13]]) as usize;
        assert!(h > 0 && h <= MAX_HEADER_BYTES);
        let aad = &env[..14 + h];
        let header = parse_header_json(&env[14..14 + h]).unwrap();
        assert_eq!(header.kdf.algorithm, "argon2id");
        assert_eq!(header.kdf.memory_kib, 19456);
        assert_eq!(header.kdf.iterations, 2);
        assert_eq!(header.aead.algorithm, "aes-256-gcm");
        // C1: checksum is raw 32 bytes after header, equals SHA-256(ciphertext || tag), not in AAD/header.
        let checksum = &env[14 + h..14 + h + 32];
        let sealed = &env[14 + h + 32..];
        assert_eq!(checksum, Sha256::digest(sealed).as_slice());
        assert!(!String::from_utf8_lossy(aad).contains("checksum"));
        let data = open_backup(PW, &env).unwrap();
        assert_eq!(data, plain);
        // every outer region tamper -> corrupt/bad password, never plaintext
        let mut flipped = env.clone();
        flipped[env.len() - 1] ^= 1; // tag
        assert_eq!(open_backup(PW, &flipped), Err(BackupError::Corrupt("checksum")));
        let mut flipped = env.clone();
        flipped[0] ^= 1;
        assert!(matches!(open_backup(PW, &flipped), Err(BackupError::Corrupt(_))));
        let mut flipped = env.clone();
        let idx = 14 + h + 32 + 1;
        flipped[idx] ^= 1;
        assert_eq!(open_backup(PW, &flipped), Err(BackupError::Corrupt("checksum")));
        // wrong password has valid checksum -> WrongPassword
        assert_eq!(open_backup(b"wrong password 12345", &env), Err(BackupError::WrongPassword));
    }

    #[test]
    fn header_duplicate_keys_version_and_limits() {
        let env = seal_backup(PW, b"payload", SALT, NONCE).unwrap();
        let h = u32::from_be_bytes([env[10], env[11], env[12], env[13]]) as usize;
        let header = std::str::from_utf8(&env[14..14 + h]).unwrap();
        // duplicate key in header
        let dup = header.replace("\"kdf\":{", "\"kdf\":{\"algorithm\":\"argon2id\",");
        let mut malformed = env[..14].to_vec();
        malformed.extend_from_slice(dup.as_bytes());
        malformed.extend_from_slice(&(dup.len() as u32).to_be_bytes());
        // fix header len at 10..14
        malformed[10..14].copy_from_slice(&(dup.len() as u32).to_be_bytes());
        assert!(matches!(read_header(&malformed), Err(BackupError::Corrupt(_))));

        let mut version2 = env.clone();
        version2[8..10].copy_from_slice(&2u16.to_be_bytes());
        assert_eq!(reach_err(read_header(&version2)), Err(BackupError::UnsupportedVersion(2)));
        // S14: 17MiB wrong magic returns too_large, not corrupt
        let too_big = vec![0u8; MAX_ENVELOPE_BYTES + 1];
        assert_eq!(read_header(&too_big), Err(BackupError::TooLarge));
        assert_eq!(open_backup(PW, &too_big), Err(BackupError::TooLarge));
        // truncated ciphertext/header
        let loose = &env[..env.len() - 5];
        assert!(matches!(open_backup(PW, loose), Err(BackupError::Corrupt(_))));
        let short = &env[..12];
        assert!(matches!(open_backup(PW, short), Err(BackupError::Corrupt(_))));
    }

    fn reach_err<T: std::fmt::Debug, E: PartialEq + std::fmt::Debug>(r: Result<T, E>) -> Result<T, E> {
        r
    }

    #[test]
    fn password_policy_boundaries() {
        assert_eq!(seal_backup(&[b'a'; 11], b"{}", SALT, NONCE), Err(BackupError::PasswordPolicy));
        assert!(seal_backup(&[b'a'; 12], b"{}", SALT, NONCE).is_ok());
        assert!(seal_backup(&[b'a'; 1024], b"{}", SALT, NONCE).is_ok());
        assert_eq!(seal_backup(&[b'a'; 1025], b"{}", SALT, NONCE), Err(BackupError::PasswordPolicy));
        // 4 Chinese chars = 12 UTF-8 bytes
        let pw = "四个中文字".as_bytes(); // 5 Chinese chars? use explicit 4
        let pw4 = "中文口令".as_bytes();
        assert_eq!(pw4.len(), 12);
        assert!(seal_backup(pw4, b"{}", SALT, NONCE).is_ok());
        assert_eq!(open_backup(pw4, &seal_backup(pw4, b"{}", SALT, NONCE).unwrap()).unwrap(), b"{}");
        let _ = pw;
    }

    #[test]
    fn payload_schema_validation() {
        let payload = minimal_payload();
        let bytes = serde_json::to_vec(&payload).unwrap();
        let ok = validate_payload(&bytes).unwrap();
        assert_eq!(ok.identity.files["device_key.bin"], vec![3u8; 32]);

        let mut bad = payload.clone();
        bad["source"]["profile_id"] = serde_json::json!("ABCDEF00-0000-0000-0000-000000000000");
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("source.profile_id")));
        let mut bad = payload.clone();
        bad["source"]["profile_id"] = serde_json::json!("01234567-89ab-cdef-0123-456789abcdef");
        bad["identity"]["network_name"] = serde_json::json!("");
        assert!(matches!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload(_))));

        let mut bad = payload.clone();
        bad["connection"]["settings"]["seeded"] = serde_json::json!(false);
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("connection.seeded")));
        let mut bad = payload.clone();
        bad["connection"]["settings"]["relay_candidates"] = serde_json::json!(["https://a.example", "https://a.example"]);
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("connection candidate duplicate")));
        let mut bad = payload.clone();
        bad["connection"]["settings"]["relay_candidates"] = serde_json::json!(["https://A.EXAMPLE"]);
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("connection candidate not canonical")));
        let mut bad = payload.clone();
        bad["identity"]["files"]["extra.bin"] = serde_json::json!(b64_encode(&[1u8; 32]));
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("identity file whitelist")));
        let mut bad = payload.clone();
        bad["identity"]["files"].as_object_mut().unwrap().remove("root_pub.bin");
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("root_key without root_pub")));
        let mut bad = payload.clone();
        bad["connection"]["files"]["connectivity-v1.bin"] = serde_json::json!(b64_encode(&[1u8; 10]));
        assert!(matches!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload(_))));
        let mut bad = payload.clone();
        bad["version"] = serde_json::json!(2);
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::UnsupportedVersion(2)));
        let mut bad = payload.clone();
        bad["source"]["platform"] = serde_json::json!("linux");
        assert_eq!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload("source.platform")));
        let mut bad = payload.clone();
        bad["proxy_engine"]["files"]["config.json"] = serde_json::json!(b64_encode(br#"{"binary_path":"/data/local/tmp/evil","enabled":true}"#));
        // valid schema (binary_path allowed; import layer drops it), unknown field rejected
        assert!(validate_payload(&serde_json::to_vec(&bad).unwrap()).is_ok());
        let evil = serde_json::json!({"binary_path":"/data/local/tmp/evil","evil":1});
        bad["proxy_engine"]["files"]["config.json"] = serde_json::json!(b64_encode(&serde_json::to_vec(&evil).unwrap()));
        assert!(matches!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload(_))));
        let mut bad = payload.clone();
        bad["app_settings"]["bypass_packages"] = serde_json::json!([""]);
        assert!(matches!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload(_))));
        let mut bad = payload.clone();
        bad["app_settings"]["vpn_prefs"] = serde_json::json!({"unknown":"x"});
        assert!(matches!(validate_payload(&serde_json::to_vec(&bad).unwrap()), Err(BackupError::InvalidPayload(_))));
    }

    #[test]
    fn payload_enrollment_rejects_trailing_bytes() {
        let prefix = postcard::to_allocvec(&MirrorEnrollmentState {
            queue: EnrollmentQueue::default(),
            discovery_url: None,
            pinned_ca_sha256: None,
            record_revision: 0,
            outgoing: None,
            membership_grant: None,
        })
        .unwrap();
        let auxiliary = postcard::to_allocvec(&MirrorEnrollmentAuxiliary::default()).unwrap();
        // 当前 runtime 保存格式：兼容前缀 + 恰好一段 auxiliary。
        let mut current = prefix.clone();
        current.extend_from_slice(&auxiliary);
        let mut payload = minimal_payload();
        payload["identity"]["files"]["enrollment-v1.bin"] = serde_json::json!(b64_encode(&current));
        assert!(validate_payload(&serde_json::to_vec(&payload).unwrap()).is_ok());
        // 旧版仅前缀仍可解析。
        payload["identity"]["files"]["enrollment-v1.bin"] = serde_json::json!(b64_encode(&prefix));
        assert!(validate_payload(&serde_json::to_vec(&payload).unwrap()).is_ok());
        // 合法 enrollment 后追加任意字节必须拒绝。
        let mut trailing = current.clone();
        trailing.push(0);
        payload["identity"]["files"]["enrollment-v1.bin"] = serde_json::json!(b64_encode(&trailing));
        assert_eq!(
            validate_payload(&serde_json::to_vec(&payload).unwrap()),
            Err(BackupError::InvalidPayload("enrollment trailing"))
        );
        payload["identity"]["files"]["enrollment-v1.bin"] = serde_json::json!(b64_encode(&prefix));
        let mut prefix_trailing = prefix.clone();
        prefix_trailing.push(0);
        payload["identity"]["files"]["enrollment-v1.bin"] = serde_json::json!(b64_encode(&prefix_trailing));
        assert_eq!(
            validate_payload(&serde_json::to_vec(&payload).unwrap()),
            Err(BackupError::InvalidPayload("enrollment trailing"))
        );
    }

    #[test]
    fn payload_roster_requires_root_pub() {
        use crate::roster::{Device, DeviceRole, Roster};
        let root = SecretKey::from_seed([5u8; 32]);
        let device_pub = SecretKey::from_seed([3u8; 32]).public();
        let roster = Roster {
            root: root.public(),
            version: 1,
            devices: vec![Device { node_id: NodeId(device_pub.0), name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1) }],
            revoked_agents: vec![],
            web_keys: vec![],
            anchor: None,
        }.sign(&root);
        let roster_bytes = postcard::to_allocvec(&roster).unwrap();
        let mut payload = minimal_payload();
        payload["identity"]["files"]["roster.bin"] = serde_json::json!(b64_encode(&roster_bytes));
        // 同时移除 root_pub 与 root_key，只剩 roster 内嵌 root；旧逻辑会自签通过，必须拒绝。
        payload["identity"]["files"].as_object_mut().unwrap().remove("root_pub.bin");
        payload["identity"]["files"].as_object_mut().unwrap().remove("root_key.bin");
        assert_eq!(
            validate_payload(&serde_json::to_vec(&payload).unwrap()),
            Err(BackupError::InvalidPayload("roster without root_pub"))
        );
        // 即使 roster 由任意攻击者 root 自洽签名，缺 root_pub 同样拒绝。
        let other = SecretKey::from_seed([6u8; 32]);
        let evil = Roster {
            root: other.public(),
            version: 1,
            devices: vec![Device { node_id: NodeId(device_pub.0), name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1) }],
            revoked_agents: vec![],
            web_keys: vec![],
            anchor: None,
        }.sign(&other);
        payload["identity"]["files"]["roster.bin"] = serde_json::json!(b64_encode(&postcard::to_allocvec(&evil).unwrap()));
        assert_eq!(
            validate_payload(&serde_json::to_vec(&payload).unwrap()),
            Err(BackupError::InvalidPayload("roster without root_pub"))
        );
    }

    #[test]
    fn payload_app_route_keys_validate_android_package() {
        let mut payload = minimal_payload();
        payload["app_settings"]["vpn_prefs"] = serde_json::json!({
            "app_route:com.example.app": "exit:home",
            "app_route_peer_names": "home=家中",
            "socks5_upstreams": "socks5:127.0.0.1:9050"
        });
        assert!(validate_payload(&serde_json::to_vec(&payload).unwrap()).is_ok());
        for bad in [
            "app_route:../x",
            "app_route:bad pkg",
            "app_route:com..app",
            "app_route:.com.app",
            "app_route:com.app.",
            "app_route:1com.app",
            "app_route:com.app-x",
            "app_route:com/app",
            "app_route:single",
        ] {
            payload["app_settings"]["vpn_prefs"] = serde_json::json!({ bad: "direct" });
            assert_eq!(
                validate_payload(&serde_json::to_vec(&payload).unwrap()),
                Err(BackupError::InvalidPayload("vpn_prefs key")),
                "应拒绝包名键 {bad}"
            );
        }
    }

    #[test]
    fn payload_roster_and_connectivity_validation() {
        use crate::roster::{Device, DeviceRole, Roster};
        let root = SecretKey::from_seed([5u8; 32]);
        let device_seed = [3u8; 32];
        let device_pub = SecretKey::from_seed(device_seed).public();
        let roster = Roster {
            root: root.public(),
            version: 1,
            devices: vec![Device { node_id: NodeId(device_pub.0), name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1) }],
            revoked_agents: vec![],
            web_keys: vec![],
            anchor: None,
        }.sign(&root);
        let roster_bytes = postcard::to_allocvec(&roster).unwrap();
        let connectivity = ConnectivityConfig::empty(root.public(), 1, Timestamp(1)).sign(&root);
        let connectivity_bytes = postcard::to_allocvec(&connectivity).unwrap();
        let mut payload = minimal_payload();
        payload["identity"]["files"]["roster.bin"] = serde_json::json!(b64_encode(&roster_bytes));
        payload["connection"]["files"]["connectivity-v1.bin"] = serde_json::json!(b64_encode(&connectivity_bytes));
        let bytes = serde_json::to_vec(&payload).unwrap();
        let ok = validate_payload(&bytes).unwrap();
        assert_eq!(ok.identity.files["roster.bin"], roster_bytes);
        // rollback/other root rejected
        let other = SecretKey::from_seed([6u8; 32]);
        let bad_conn = ConnectivityConfig::empty(other.public(), 1, Timestamp(1)).sign(&other);
        payload["connection"]["files"]["connectivity-v1.bin"] = serde_json::json!(b64_encode(&postcard::to_allocvec(&bad_conn).unwrap()));
        assert!(matches!(validate_payload(&serde_json::to_vec(&payload).unwrap()), Err(BackupError::InvalidPayload(_))));
    }
}
