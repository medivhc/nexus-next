//! 恢复码的抄写校验与恢复就绪（R144、R145）。
//!
//! 记录只含网络根公钥、状态和时间，从不保存恢复码本身或它的任何片段。

use crate::{err, internal, load, save, Node};
use nexus_core_proto::{PublicKey, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{ErrorCode, RecoveryCheck, RecoveryReadiness, WireError};
use serde::{Deserialize, Serialize};

pub(crate) const KEY_RECOVERY: &str = "recovery-readiness-v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    /// 记录对应的网络根（公钥）；与当前根不同时记录作废。
    root: PublicKey,
    state: RecoveryCheck,
    generated_at: Option<Timestamp>,
    checked_at: Option<Timestamp>,
}

/// 规范化用户写的恢复码：去掉空白和 `-`，转成小写（与 `nexus recover` 相同）。
pub(crate) fn normalize(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect::<String>().to_ascii_lowercase()
}

/// 把用户写的恢复码解析成根密钥种子；格式不对时为空。
pub(crate) fn parse_code(code: &str) -> Option<[u8; 32]> {
    let cleaned = normalize(code);
    if cleaned.len() != 64 {
        return None;
    }
    nexus_wire::hex_decode(&cleaned).and_then(|b| b.try_into().ok())
}

/// 内容里是否含有这个根密钥的恢复码（R145）：忽略空白、`-` 和大小写后包含恢复码的十六进制文本，
/// 或者原样包含 32 字节的根密钥。
pub(crate) fn contains_recovery_code(value: &[u8], seed: &[u8; 32]) -> bool {
    if value.windows(seed.len()).any(|w| w == seed) {
        return true;
    }
    let code = nexus_wire::hex_encode(seed);
    normalize(&String::from_utf8_lossy(value)).contains(&code)
}

impl<T: Transport, S: System> Node<T, S> {
    /// 本机生成或取得了恢复码：记下新的恢复就绪记录。
    pub(crate) fn recovery_record(
        &self,
        root: PublicKey,
        state: RecoveryCheck,
        generated_at: Option<Timestamp>,
    ) -> std::io::Result<()> {
        let checked_at = (state != RecoveryCheck::Unconfirmed).then(|| self.system.now());
        save(&self.system, KEY_RECOVERY, &Record { root, state, generated_at, checked_at })
    }

    /// 当前的恢复就绪；本机不是管理设备时为空。
    pub(crate) fn recovery_status(&self) -> Result<Option<RecoveryReadiness>, WireError> {
        let (root, is_admin) = {
            let t = self.trust.borrow();
            (t.root, t.root_key.is_some())
        };
        let Some(root) = root.filter(|_| is_admin) else { return Ok(None) };
        let record: Option<Record> = load(&self.system, KEY_RECOVERY).map_err(internal)?;
        Ok(Some(match record.filter(|r| r.root == root) {
            Some(r) => RecoveryReadiness { state: r.state, generated_at: r.generated_at, checked_at: r.checked_at },
            None => RecoveryReadiness { state: RecoveryCheck::Unknown, generated_at: None, checked_at: None },
        }))
    }

    /// 记录抄写校验（R144）：`code` 与本机根密钥一致记为已确认；为空记为显式跳过（已确认的不降级）。
    pub(crate) fn recovery_ack(&self, code: Option<&str>) -> Result<Option<RecoveryReadiness>, WireError> {
        let (root, seed) = {
            let t = self.trust.borrow();
            (t.root, t.root_key)
        };
        let (Some(root), Some(seed)) = (root, seed) else {
            return Err(err(ErrorCode::InvalidState, "只有管理设备能确认恢复码：本机不是管理设备"));
        };
        let current: Option<Record> = load(&self.system, KEY_RECOVERY).map_err(internal)?;
        let current = current.filter(|r| r.root == root);
        let generated_at = current.as_ref().and_then(|r| r.generated_at);
        let state = match code {
            Some(code) => {
                // 回填内容只在内存里比较，错误信息里不回显。
                let given = parse_code(code)
                    .ok_or_else(|| err(ErrorCode::InvalidInput, "恢复码格式不对：应当是 64 个十六进制字符（空格和 - 可有可无）"))?;
                if given != seed {
                    return Err(err(
                        ErrorCode::InvalidInput,
                        "与本网络当前的恢复码不一致：请对照抄写的副本逐段核对（轮换过根密钥的话，旧恢复码已经失效）",
                    ));
                }
                RecoveryCheck::Confirmed
            }
            None if current.as_ref().is_some_and(|r| r.state == RecoveryCheck::Confirmed) => return self.recovery_status(),
            None => RecoveryCheck::Skipped,
        };
        self.recovery_record(root, state, generated_at).map_err(internal)?;
        self.recovery_status()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        s
    }

    #[test]
    fn recognizes_the_code_in_common_forms() {
        let s = seed();
        let code = nexus_wire::hex_encode(&s);
        let grouped: String =
            code.to_uppercase().as_bytes().chunks(8).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join("-");
        for v in [code.clone(), grouped, format!("root={code}\n"), format!("{{\"recovery\":\"{code}\"}}"), format!("face{code}")] {
            assert!(contains_recovery_code(v.as_bytes(), &s), "{v}");
        }
        let mut raw = b"prefix".to_vec();
        raw.extend_from_slice(&s);
        assert!(contains_recovery_code(&raw, &s));
    }

    #[test]
    fn leaves_other_values_alone() {
        let s = seed();
        let code = nexus_wire::hex_encode(&s);
        let mut other = s;
        other[0] ^= 1;
        assert!(!contains_recovery_code(nexus_wire::hex_encode(&other).as_bytes(), &s));
        assert!(!contains_recovery_code(&code.as_bytes()[..63], &s), "少一位不算");
        assert!(!contains_recovery_code(b"sk-secret-999", &s));
        assert!(!contains_recovery_code(b"", &s));
    }

    #[test]
    fn parses_like_recover() {
        let s = seed();
        let code = nexus_wire::hex_encode(&s);
        assert_eq!(parse_code(&format!(" {} ", code.to_uppercase())), Some(s));
        assert_eq!(parse_code(&code[..62]), None);
        assert_eq!(parse_code(&"zz".repeat(32)), None);
    }
}
