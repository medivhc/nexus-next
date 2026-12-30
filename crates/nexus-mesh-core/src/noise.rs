//! 类 `Noise_IKpsk2` 1-RTT 握手（Nexus 自定义 BLAKE3 变体）、Ed25519 零信任成员凭证校验与会话数据面（R401 / F401-1, F401-2）。
//!
//! 关键设计：
//! - 静态 X25519 密钥由节点 Ed25519 种子域分隔派生，并在握手载荷中携带根公钥签署的 `MembershipProof`；
//! - 任何未授权、已过期、低于撤销纪元或签名篡改的节点在握手阶段即 fail-closed 拒绝；
//! - **密码学说明**：当前 KDF 为 Nexus 自定义 `BLAKE3` 变体（并非标准 `Noise_IKpsk2` 规范字节级等价实现），
//!   `derive_network_psk(network_id)` 仅作为公开网络域分隔绑定值而非保密预共享密钥（机密性由 X25519 静态+临时 DH 与 `MembershipProof` 签名共同保证）；
//! - 所有临时熵字节与当前时间戳（毫秒）由调用方显式传入，零系统时钟/零 RNG，100% 确定性；
//! - `SessionKeys` 与 `StaticKeypair` 均实现 `ZeroizeOnDrop`。

use curve25519_dalek::constants::X25519_BASEPOINT;
use curve25519_dalek::montgomery::MontgomeryPoint;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::compress::{lz4_decompress_block, maybe_compress};
use crate::frame::{
    open_frame, seal_frame, FrameError, FrameHeader, FrameType, HopHeader, FLAG_COMPRESSED_LZ4,
    MAX_PAYLOAD_LEN,
};
use crate::replay::{ReplayError, ReplayWindow};
use crate::types::{negotiate_cipher, CipherSuite, HardwareCaps, NetworkId, NodeId, SessionId};

const PROTOCOL_NAME: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE3/nexus-mesh-v2";
const GRANT_DOMAIN: &[u8] = b"nexus/mesh-v2/membership-proof\0";
const X25519_DERIVE_CTX: &str = "nexus/mesh-v2/static-x25519-from-ed25519-seed";
const PSK_DERIVE_CTX: &str = "nexus/mesh-v2/network-psk";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoiseError {
    BadKey,
    BadSignature,
    WrongNetwork,
    NodeIdMismatch,
    GrantExpired,
    GrantRevoked,
    DecryptFailed,
    DecodeFailed,
    InvalidCipher,
    Replay(ReplayError),
    Frame(FrameError),
    DecompressFailed,
}

impl From<ReplayError> for NoiseError {
    fn from(e: ReplayError) -> Self {
        Self::Replay(e)
    }
}

impl From<FrameError> for NoiseError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

/// 节点静态身份（绑定 Ed25519 身份与确定性派生的 X25519 静态密钥）。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StaticKeypair {
    ed_seed: [u8; 32],
    x25519_secret: [u8; 32],
    #[zeroize(skip)]
    node_id: NodeId,
    #[zeroize(skip)]
    x25519_public: [u8; 32],
}

impl StaticKeypair {
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let node_id = NodeId(sk.verifying_key().to_bytes());
        let x25519_secret = blake3::derive_key(X25519_DERIVE_CTX, &seed);
        let x25519_public = X25519_BASEPOINT.mul_clamped(x25519_secret).to_bytes();
        Self {
            ed_seed: seed,
            x25519_secret,
            node_id,
            x25519_public,
        }
    }

    /// 按标准 RFC 7748 双有理映射由真实 Ed25519 节点种子派生静态 X25519 密钥对，
    /// 使任意授权节点仅凭 `SignedRoster` 中的对端 Ed25519 公钥即可推导对端静态 X25519 公钥（R401 / R413）。
    pub fn from_ed25519_seed_rfc7748(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let node_id = NodeId(sk.verifying_key().to_bytes());
        let x25519_secret = sk.to_scalar_bytes();
        let x25519_public = X25519_BASEPOINT.mul_clamped(x25519_secret).to_bytes();
        Self {
            ed_seed: seed,
            x25519_secret,
            node_id,
            x25519_public,
        }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn x25519_public(&self) -> [u8; 32] {
        self.x25519_public
    }

    pub fn dh(&self, peer_x25519_pub: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
        x25519_dh(&self.x25519_secret, peer_x25519_pub)
    }
}

/// 由网络根公钥确定性派生 Mesh v2 `NetworkId`（与 `SignedRoster::root` 唯一绑定）。
pub fn network_id_from_root_pubkey(root_pub: &[u8; 32]) -> NetworkId {
    NetworkId(blake3::derive_key(
        "nexus/mesh-v2/network-id-from-root",
        root_pub,
    ))
}

/// 将 `SignedRoster` 中的 Ed25519 节点公钥按 RFC 7748 转换为对应的静态 X25519 公钥。
/// 拒绝非法编码点、弱（小阶）公钥以及全零 Montgomery 点（fail-closed）。
pub fn x25519_public_from_ed25519_pubkey(ed_pub: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
    let vk = VerifyingKey::from_bytes(ed_pub).map_err(|_| NoiseError::BadKey)?;
    if vk.is_weak() {
        return Err(NoiseError::BadKey);
    }
    let mont = vk.to_montgomery().to_bytes();
    if mont.iter().all(|&b| b == 0) {
        return Err(NoiseError::BadKey);
    }
    Ok(mont)
}

fn x25519_public_from_secret(secret: &[u8; 32]) -> [u8; 32] {
    X25519_BASEPOINT.mul_clamped(*secret).to_bytes()
}

fn x25519_dh(secret: &[u8; 32], peer_pub: &[u8; 32]) -> Result<[u8; 32], NoiseError> {
    let shared = MontgomeryPoint(*peer_pub).mul_clamped(*secret).to_bytes();
    // 拒绝小阶点产生的全零共享密钥（RFC 7748 §6.1）。
    if shared.iter().all(|&b| b == 0) {
        return Err(NoiseError::BadKey);
    }
    Ok(shared)
}

/// 根公钥签发的节点成员授权凭证（在握手加密载荷内交换并强制验证）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipProof {
    pub network_id: NetworkId,
    pub node_id: NodeId,
    pub x25519_public: [u8; 32],
    pub epoch: u64,
    pub expires_at_ms: u64,
    pub sig_lo: [u8; 32],
    pub sig_hi: [u8; 32],
}

impl MembershipProof {
    fn signable_bytes(
        network_id: NetworkId,
        node_id: NodeId,
        x25519_public: [u8; 32],
        epoch: u64,
        expires_at_ms: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(GRANT_DOMAIN.len() + 32 * 3 + 16);
        buf.extend_from_slice(GRANT_DOMAIN);
        buf.extend_from_slice(&network_id.0);
        buf.extend_from_slice(&node_id.0);
        buf.extend_from_slice(&x25519_public);
        buf.extend_from_slice(&epoch.to_be_bytes());
        buf.extend_from_slice(&expires_at_ms.to_be_bytes());
        buf
    }

    pub fn issue(
        root_seed: &[u8; 32],
        network_id: NetworkId,
        node_id: NodeId,
        x25519_public: [u8; 32],
        epoch: u64,
        expires_at_ms: u64,
    ) -> Self {
        let sk = SigningKey::from_bytes(root_seed);
        let msg = Self::signable_bytes(network_id, node_id, x25519_public, epoch, expires_at_ms);
        let sig = sk.sign(&msg).to_bytes();
        let mut sig_lo = [0u8; 32];
        let mut sig_hi = [0u8; 32];
        sig_lo.copy_from_slice(&sig[..32]);
        sig_hi.copy_from_slice(&sig[32..]);
        Self {
            network_id,
            node_id,
            x25519_public,
            epoch,
            expires_at_ms,
            sig_lo,
            sig_hi,
        }
    }

    /// 校验根签名、网络归属、有效期与吊销纪元，以及 X25519 公钥绑定。
    pub fn verify(
        &self,
        root_pub: &[u8; 32],
        expected_network: NetworkId,
        expected_x25519: &[u8; 32],
        now_ms: u64,
        min_epoch: u64,
    ) -> Result<(), NoiseError> {
        if self.network_id != expected_network {
            return Err(NoiseError::WrongNetwork);
        }
        if &self.x25519_public != expected_x25519 {
            return Err(NoiseError::NodeIdMismatch);
        }
        if now_ms >= self.expires_at_ms {
            return Err(NoiseError::GrantExpired);
        }
        if self.epoch < min_epoch {
            return Err(NoiseError::GrantRevoked);
        }
        let vk = VerifyingKey::from_bytes(root_pub).map_err(|_| NoiseError::BadKey)?;
        if vk.is_weak() {
            return Err(NoiseError::BadKey);
        }
        let mut sig_bytes = [0u8; 64];
        sig_bytes[..32].copy_from_slice(&self.sig_lo);
        sig_bytes[32..].copy_from_slice(&self.sig_hi);
        let sig = Signature::from_bytes(&sig_bytes);
        let msg = Self::signable_bytes(
            self.network_id,
            self.node_id,
            self.x25519_public,
            self.epoch,
            self.expires_at_ms,
        );
        vk.verify(&msg, &sig).map_err(|_| NoiseError::BadSignature)
    }
}

/// 握手期间的内部对称状态（Noise SymmetricState）。
#[derive(Zeroize, ZeroizeOnDrop)]
struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize(prologue: &[u8]) -> Self {
        let h = *blake3::hash(PROTOCOL_NAME).as_bytes();
        let ck = h;
        let mut st = Self { ck, h };
        st.mix_hash(prologue);
        st
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&self.h);
        hasher.update(data);
        self.h = *hasher.finalize().as_bytes();
    }

    fn mix_key(&mut self, ikm: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.ck);
        hasher.update(ikm);
        let prk = *hasher.finalize().as_bytes();

        let mut h1 = blake3::Hasher::new_keyed(&prk);
        h1.update(b"\x01");
        self.ck = *h1.finalize().as_bytes();

        let mut h2 = blake3::Hasher::new_keyed(&prk);
        h2.update(&self.ck);
        h2.update(b"\x02");
        *h2.finalize().as_bytes()
    }

    fn mix_key_and_hash(&mut self, ikm: &[u8]) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new_keyed(&self.ck);
        hasher.update(ikm);
        let prk = *hasher.finalize().as_bytes();

        let mut h1 = blake3::Hasher::new_keyed(&prk);
        h1.update(b"\x01");
        self.ck = *h1.finalize().as_bytes();

        let mut h2 = blake3::Hasher::new_keyed(&prk);
        h2.update(&self.ck);
        h2.update(b"\x02");
        let temp_h = *h2.finalize().as_bytes();

        let mut h3 = blake3::Hasher::new_keyed(&prk);
        h3.update(&temp_h);
        h3.update(b"\x03");
        let k = *h3.finalize().as_bytes();

        self.mix_hash(&temp_h);
        k
    }

    fn encrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| NoiseError::DecryptFailed)?;
        let aead = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key([0u8; 12]);
        let mut buf = plaintext.to_vec();
        let tag = aead
            .seal_in_place_separate_tag(nonce, Aad::from(&self.h), &mut buf)
            .map_err(|_| NoiseError::DecryptFailed)?;
        buf.extend_from_slice(tag.as_ref());
        self.mix_hash(&buf);
        Ok(buf)
    }

    fn decrypt_and_hash(
        &mut self,
        key: &[u8; 32],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        let unbound =
            UnboundKey::new(&CHACHA20_POLY1305, key).map_err(|_| NoiseError::DecryptFailed)?;
        let aead = LessSafeKey::new(unbound);
        let nonce = Nonce::assume_unique_for_key([0u8; 12]);
        let mut buf = ciphertext.to_vec();
        let pt = aead
            .open_in_place(nonce, Aad::from(&self.h), &mut buf)
            .map_err(|_| NoiseError::DecryptFailed)?;
        let pt_len = pt.len();
        buf.truncate(pt_len);
        self.mix_hash(ciphertext);
        Ok(buf)
    }

    fn split(&self) -> ([u8; 32], [u8; 32]) {
        let mut h1 = blake3::Hasher::new_keyed(&self.ck);
        h1.update(b"nexus-mesh-v2/i2r");
        let k_i2r = *h1.finalize().as_bytes();

        let mut h2 = blake3::Hasher::new_keyed(&self.ck);
        h2.update(b"nexus-mesh-v2/r2i");
        let k_r2i = *h2.finalize().as_bytes();
        (k_i2r, k_r2i)
    }
}

fn derive_network_psk(network_id: NetworkId) -> [u8; 32] {
    blake3::derive_key(PSK_DERIVE_CTX, &network_id.0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InitPayload {
    caps: HardwareCaps,
    session_id: SessionId,
    proof: MembershipProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RespPayload {
    caps: HardwareCaps,
    session_id: SessionId,
    negotiated_cipher: CipherSuite,
    proof: MembershipProof,
}

/// 握手第 1 条消息（发起方 → 响应方）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeInit {
    pub ephemeral_pub: [u8; 32],
    pub encrypted_static: Vec<u8>,
    pub encrypted_payload: Vec<u8>,
}

/// 握手第 2 条消息（响应方 → 发起方）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeResp {
    pub ephemeral_pub: [u8; 32],
    pub encrypted_payload: Vec<u8>,
}

/// 握手发起方等待第 2 条消息的中间态。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct InitiatorState {
    sym: SymmetricState,
    e_secret: [u8; 32],
    s_secret: [u8; 32],
    #[zeroize(skip)]
    network_id: NetworkId,
    #[zeroize(skip)]
    root_pub: [u8; 32],
    #[zeroize(skip)]
    min_epoch: u64,
    #[zeroize(skip)]
    local_caps: HardwareCaps,
    #[zeroize(skip)]
    local_session: SessionId,
    #[zeroize(skip)]
    responder_x25519: [u8; 32],
}

/// 握手配置参数（双方共享网络标识、根公钥与最低有效吊销纪元）。
#[derive(Debug, Clone, Copy)]
pub struct HandshakePolicy {
    pub network_id: NetworkId,
    pub root_pub: [u8; 32],
    pub min_epoch: u64,
}

/// 发起 `Noise_IKpsk2` 1-RTT 握手，返回 `(InitiatorState, HandshakeInit)`。
#[allow(clippy::too_many_arguments)]
pub fn initiate_handshake(
    policy: HandshakePolicy,
    local_static: &StaticKeypair,
    local_proof: MembershipProof,
    local_caps: HardwareCaps,
    local_session: SessionId,
    responder_x25519_pub: [u8; 32],
    ephemeral_entropy: [u8; 32],
) -> Result<(InitiatorState, HandshakeInit), NoiseError> {
    let mut sym = SymmetricState::initialize(&policy.network_id.0);
    // IK: pre-message <- s (responder static)
    sym.mix_hash(&responder_x25519_pub);

    // -> e
    let e_pub = x25519_public_from_secret(&ephemeral_entropy);
    sym.mix_hash(&e_pub);

    // es = DH(e_i, s_r)
    let es = x25519_dh(&ephemeral_entropy, &responder_x25519_pub)?;
    let k1 = sym.mix_key(&es);

    // s (encrypted initiator static x25519)
    let encrypted_static = sym.encrypt_and_hash(&k1, &local_static.x25519_public())?;

    // ss = DH(s_i, s_r)
    let ss = local_static.dh(&responder_x25519_pub)?;
    let k2 = sym.mix_key(&ss);

    let payload = InitPayload {
        caps: local_caps,
        session_id: local_session,
        proof: local_proof,
    };
    let payload_bytes = postcard::to_allocvec(&payload).map_err(|_| NoiseError::DecodeFailed)?;
    let encrypted_payload = sym.encrypt_and_hash(&k2, &payload_bytes)?;

    let state = InitiatorState {
        sym,
        e_secret: ephemeral_entropy,
        s_secret: local_static.x25519_secret,
        network_id: policy.network_id,
        root_pub: policy.root_pub,
        min_epoch: policy.min_epoch,
        local_caps,
        local_session,
        responder_x25519: responder_x25519_pub,
    };
    Ok((
        state,
        HandshakeInit {
            ephemeral_pub: e_pub,
            encrypted_static,
            encrypted_payload,
        },
    ))
}

/// 响应方处理 `HandshakeInit`，验证成员凭证后返回 `(MeshSession, HandshakeResp)`。
#[allow(clippy::too_many_arguments)]
pub fn respond_handshake(
    policy: HandshakePolicy,
    local_static: &StaticKeypair,
    local_proof: MembershipProof,
    local_caps: HardwareCaps,
    local_session: SessionId,
    init: &HandshakeInit,
    ephemeral_entropy: [u8; 32],
    now_ms: u64,
) -> Result<(MeshSession, HandshakeResp), NoiseError> {
    let mut sym = SymmetricState::initialize(&policy.network_id.0);
    sym.mix_hash(&local_static.x25519_public());

    // <- e
    sym.mix_hash(&init.ephemeral_pub);

    // es = DH(s_r, e_i)
    let es = local_static.dh(&init.ephemeral_pub)?;
    let k1 = sym.mix_key(&es);

    let peer_static_bytes = sym.decrypt_and_hash(&k1, &init.encrypted_static)?;
    if peer_static_bytes.len() != 32 {
        return Err(NoiseError::BadKey);
    }
    let mut peer_x25519 = [0u8; 32];
    peer_x25519.copy_from_slice(&peer_static_bytes);

    // ss = DH(s_r, s_i)
    let ss = local_static.dh(&peer_x25519)?;
    let k2 = sym.mix_key(&ss);

    let pt = sym.decrypt_and_hash(&k2, &init.encrypted_payload)?;
    let init_payload: InitPayload =
        postcard::from_bytes(&pt).map_err(|_| NoiseError::DecodeFailed)?;

    // 强制零信任校验：签名、网络归属、有效期、吊销纪元与静态公钥绑定。
    init_payload.proof.verify(
        &policy.root_pub,
        policy.network_id,
        &peer_x25519,
        now_ms,
        policy.min_epoch,
    )?;

    let negotiated_cipher = negotiate_cipher(local_caps, init_payload.caps);

    // -> e, ee, se, psk
    let e_pub = x25519_public_from_secret(&ephemeral_entropy);
    sym.mix_hash(&e_pub);

    let ee = x25519_dh(&ephemeral_entropy, &init.ephemeral_pub)?;
    let _ = sym.mix_key(&ee);

    let se = x25519_dh(&ephemeral_entropy, &peer_x25519)?;
    let _ = sym.mix_key(&se);

    let psk = derive_network_psk(policy.network_id);
    let k3 = sym.mix_key_and_hash(&psk);

    let resp_payload = RespPayload {
        caps: local_caps,
        session_id: local_session,
        negotiated_cipher,
        proof: local_proof,
    };
    let resp_bytes = postcard::to_allocvec(&resp_payload).map_err(|_| NoiseError::DecodeFailed)?;
    let encrypted_payload = sym.encrypt_and_hash(&k3, &resp_bytes)?;

    let (k_i2r, k_r2i) = sym.split();
    let keys = SessionKeys {
        tx_key: k_r2i,
        rx_key: k_i2r,
        tx_domain: *b"R2I\0",
        rx_domain: *b"I2R\0",
        cipher: negotiated_cipher,
        local_session,
        remote_session: init_payload.session_id,
        peer_node_id: init_payload.proof.node_id,
    };

    Ok((
        MeshSession::with_peer_proof_meta(
            keys,
            init_payload.proof.epoch,
            init_payload.proof.expires_at_ms,
        ),
        HandshakeResp {
            ephemeral_pub: e_pub,
            encrypted_payload,
        },
    ))
}

impl InitiatorState {
    /// 发起方处理 `HandshakeResp`，校验响应方成员凭证并建立 `MeshSession`。
    pub fn finish(mut self, resp: &HandshakeResp, now_ms: u64) -> Result<MeshSession, NoiseError> {
        self.sym.mix_hash(&resp.ephemeral_pub);

        let ee = x25519_dh(&self.e_secret, &resp.ephemeral_pub)?;
        let _ = self.sym.mix_key(&ee);

        let se = x25519_dh(&self.s_secret, &resp.ephemeral_pub)?;
        let _ = self.sym.mix_key(&se);

        let psk = derive_network_psk(self.network_id);
        let k3 = self.sym.mix_key_and_hash(&psk);

        let pt = self.sym.decrypt_and_hash(&k3, &resp.encrypted_payload)?;
        let resp_payload: RespPayload =
            postcard::from_bytes(&pt).map_err(|_| NoiseError::DecodeFailed)?;

        resp_payload.proof.verify(
            &self.root_pub,
            self.network_id,
            &self.responder_x25519,
            now_ms,
            self.min_epoch,
        )?;

        let expected_cipher = negotiate_cipher(self.local_caps, resp_payload.caps);
        if resp_payload.negotiated_cipher != expected_cipher {
            return Err(NoiseError::InvalidCipher);
        }

        let (k_i2r, k_r2i) = self.sym.split();
        let keys = SessionKeys {
            tx_key: k_i2r,
            rx_key: k_r2i,
            tx_domain: *b"I2R\0",
            rx_domain: *b"R2I\0",
            cipher: expected_cipher,
            local_session: self.local_session,
            remote_session: resp_payload.session_id,
            peer_node_id: resp_payload.proof.node_id,
        };
        Ok(MeshSession::with_peer_proof_meta(
            keys,
            resp_payload.proof.epoch,
            resp_payload.proof.expires_at_ms,
        ))
    }
}

/// 已协商的数据面会话密钥（Drop 时自动清零）。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKeys {
    pub tx_key: [u8; 32],
    pub rx_key: [u8; 32],
    #[zeroize(skip)]
    pub tx_domain: [u8; 4],
    #[zeroize(skip)]
    pub rx_domain: [u8; 4],
    #[zeroize(skip)]
    pub cipher: CipherSuite,
    #[zeroize(skip)]
    pub local_session: SessionId,
    #[zeroize(skip)]
    pub remote_session: SessionId,
    #[zeroize(skip)]
    pub peer_node_id: NodeId,
}

/// 端到端加密传输会话（集成 2048-bit 防重放与熵检测智能 LZ4 压缩）。
pub struct MeshSession {
    keys: SessionKeys,
    tx_counter: u64,
    replay: ReplayWindow,
    compression_enabled: bool,
    peer_proof_epoch: u64,
    peer_proof_expires_at_ms: u64,
}

impl MeshSession {
    pub fn new(keys: SessionKeys) -> Self {
        Self::with_peer_proof_meta(keys, 0, u64::MAX)
    }

    fn with_peer_proof_meta(
        keys: SessionKeys,
        peer_proof_epoch: u64,
        peer_proof_expires_at_ms: u64,
    ) -> Self {
        Self {
            keys,
            tx_counter: 0,
            replay: ReplayWindow::new(),
            compression_enabled: true,
            peer_proof_epoch,
            peer_proof_expires_at_ms,
        }
    }

    pub fn set_compression(&mut self, enabled: bool) {
        self.compression_enabled = enabled;
    }

    pub fn cipher(&self) -> CipherSuite {
        self.keys.cipher
    }

    pub fn local_session(&self) -> SessionId {
        self.keys.local_session
    }

    pub fn remote_session(&self) -> SessionId {
        self.keys.remote_session
    }

    pub fn peer_node_id(&self) -> NodeId {
        self.keys.peer_node_id
    }

    pub fn peer_proof_epoch(&self) -> u64 {
        self.peer_proof_epoch
    }

    pub fn peer_proof_expires_at_ms(&self) -> u64 {
        self.peer_proof_expires_at_ms
    }

    /// 封装待发报文：按需熵检测压缩 → 24B 帧头 → AEAD/MAC 加密认证。
    pub fn seal_packet(
        &mut self,
        frame_type: FrameType,
        extra_flags: u8,
        hop: Option<HopHeader>,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, NoiseError> {
        let counter = self.tx_counter;
        self.tx_counter = self.tx_counter.wrapping_add(1);

        let mut flags = extra_flags & !FLAG_COMPRESSED_LZ4;
        let compressed_buf;
        let payload: &[u8] = if self.compression_enabled {
            if let Some(c) = maybe_compress(plaintext) {
                flags |= FLAG_COMPRESSED_LZ4;
                compressed_buf = c;
                &compressed_buf
            } else {
                plaintext
            }
        } else {
            plaintext
        };

        let header = FrameHeader {
            frame_type,
            flags,
            payload_len: 0,
            session_id: self.keys.remote_session,
            counter,
            hop,
        };
        Ok(seal_frame(
            self.keys.cipher,
            &self.keys.tx_key,
            self.keys.tx_domain,
            header,
            payload,
        )?)
    }

    /// 验证并解包：先只读预检防重放 → 再做 AEAD/MAC 验签 → 验签通过后才推进重放窗口 → 按需 LZ4 解压。
    pub fn open_packet(&mut self, packet: &[u8]) -> Result<(FrameHeader, Vec<u8>), NoiseError> {
        let peek = FrameHeader::decode(packet)?;
        self.replay.check(peek.counter)?;

        let (header, mut payload) = open_frame(
            self.keys.cipher,
            &self.keys.rx_key,
            self.keys.rx_domain,
            packet,
        )?;
        self.replay.accept(header.counter)?;

        if (header.flags & FLAG_COMPRESSED_LZ4) != 0 {
            payload = lz4_decompress_block(&payload, MAX_PAYLOAD_LEN)
                .map_err(|_| NoiseError::DecompressFailed)?;
        }
        Ok((header, payload))
    }
}

#[cfg(test)]
mod rfc7748_tests {
    // covers: R401 F401-1
    use super::*;

    #[test]
    fn rfc7748_ed25519_to_x25519_matches_public_conversion_and_handshake() {
        let root_seed = [0x11u8; 32];
        let root_pub = SigningKey::from_bytes(&root_seed).verifying_key().to_bytes();
        let net_id = network_id_from_root_pubkey(&root_pub);

        let seed_a = [0x22u8; 32];
        let seed_b = [0x33u8; 32];
        let kp_a = StaticKeypair::from_ed25519_seed_rfc7748(seed_a);
        let kp_b = StaticKeypair::from_ed25519_seed_rfc7748(seed_b);

        let derived_pub_a = x25519_public_from_ed25519_pubkey(&kp_a.node_id().0).unwrap();
        let derived_pub_b = x25519_public_from_ed25519_pubkey(&kp_b.node_id().0).unwrap();
        assert_eq!(kp_a.x25519_public(), derived_pub_a);
        assert_eq!(kp_b.x25519_public(), derived_pub_b);

        // 双方静态 DH 必须一致
        assert_eq!(kp_a.dh(&derived_pub_b).unwrap(), kp_b.dh(&derived_pub_a).unwrap());

        let proof_a = MembershipProof::issue(
            &root_seed,
            net_id,
            kp_a.node_id(),
            derived_pub_a,
            3,
            9_000_000,
        );
        let proof_b = MembershipProof::issue(
            &root_seed,
            net_id,
            kp_b.node_id(),
            derived_pub_b,
            4,
            9_500_000,
        );
        let policy = HandshakePolicy {
            network_id: net_id,
            root_pub,
            min_epoch: 3,
        };
        let caps = HardwareCaps {
            aes_hw: true,
            allow_plaintext_intra_vpc: false,
        };
        let (init_st, init_msg) = initiate_handshake(
            policy,
            &kp_a,
            proof_a,
            caps,
            SessionId(101),
            derived_pub_b,
            [0x44u8; 32],
        )
        .unwrap();
        let (mut sess_b, resp_msg) = respond_handshake(
            policy,
            &kp_b,
            proof_b,
            caps,
            SessionId(202),
            &init_msg,
            [0x55u8; 32],
            1_000,
        )
        .unwrap();
        let mut sess_a = init_st.finish(&resp_msg, 1_000).unwrap();

        assert_eq!(sess_b.peer_proof_epoch(), 3);
        assert_eq!(sess_b.peer_proof_expires_at_ms(), 9_000_000);
        assert_eq!(sess_a.peer_proof_epoch(), 4);
        assert_eq!(sess_a.peer_proof_expires_at_ms(), 9_500_000);

        let sealed = sess_a
            .seal_packet(FrameType::DataL3, 0, None, b"rfc7748-hello")
            .unwrap();
        let (_, plain) = sess_b.open_packet(&sealed).unwrap();
        assert_eq!(plain, b"rfc7748-hello");
    }

    #[test]
    fn rfc7748_rejects_weak_and_invalid_ed25519_pubkeys() {
        // 小阶单位元（Edwards identity point: y=1, sign=0）
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(
            x25519_public_from_ed25519_pubkey(&identity),
            Err(NoiseError::BadKey)
        );

        // 小阶 4 阶点（y=0）
        assert_eq!(
            x25519_public_from_ed25519_pubkey(&[0u8; 32]),
            Err(NoiseError::BadKey)
        );

        // 非曲线点（y=2 在 Ed25519 上无对应 x 坐标）
        let mut off_curve = [0u8; 32];
        off_curve[0] = 2;
        assert_eq!(
            x25519_public_from_ed25519_pubkey(&off_curve),
            Err(NoiseError::BadKey)
        );
    }

    #[test]
    fn network_id_from_root_pubkey_is_deterministic_and_distinct() {
        let a = network_id_from_root_pubkey(&[0x01u8; 32]);
        let a2 = network_id_from_root_pubkey(&[0x01u8; 32]);
        let b = network_id_from_root_pubkey(&[0x02u8; 32]);
        assert_eq!(a, a2);
        assert_ne!(a, b);
    }
}
