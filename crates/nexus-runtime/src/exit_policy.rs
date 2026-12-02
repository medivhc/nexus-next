//! 出口的地域与固定约束（R107，N3.1）：本机记录出口资料和出口策略，命中策略的连接
//! 先用 `select_exit` 决定实际出口身份，再经它出去；没有满足约束的出口就阻断，绝不换地域或直连。

use crate::{err, load, FlowTrace, Node, ProxyFail, SelectedPath};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::Transport;
use nexus_net_core::policy::{select_exit, ExitCandidate, FailureAction, PolicyConstraint, PolicyDecision};
use nexus_net_core::route::Outbound;
use nexus_sys::System;
use nexus_wire::{CtlResponse, ErrorCode, ExitPolicyInfo, ExitTagInfo, WireError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

pub(crate) const KEY_EXIT_POLICY: &str = "exit-policy-v1";
/// 连某出口失败后，这么久之内视为不健康。
pub(crate) const UNHEALTHY_MS: u64 = 30 * 1000;
/// 资料来源：目前只有手工声明。
const SOURCE_MANUAL: &str = "manual";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ExitPolicyConfig {
    /// 设备名 → 资料。
    pub(crate) tags: BTreeMap<String, Tag>,
    /// 策略名 → 约束。
    pub(crate) policies: BTreeMap<String, PolicyConstraint>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Tag {
    region: Option<String>,
    stable: bool,
    source: String,
    recorded_at: Timestamp,
}

#[derive(Default)]
pub(crate) struct ExitPolicyState {
    pub(crate) config: ExitPolicyConfig,
    /// 设备名 → 最近一次连接失败的时间（只在内存里）。
    failed_at: HashMap<String, Timestamp>,
}

impl ExitPolicyState {
    pub(crate) fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        Ok(Self::from_config(load(sys, KEY_EXIT_POLICY)?.unwrap_or_default()))
    }

    pub(crate) fn from_config(config: ExitPolicyConfig) -> Self {
        Self { config, failed_at: HashMap::new() }
    }

    pub(crate) fn has_policy(&self, name: &str) -> bool {
        self.config.policies.contains_key(name)
    }
}

/// 地域码：两个字母，统一成大写。
fn region_code(r: &str) -> Result<String, WireError> {
    let r = r.trim();
    if r.len() == 2 && r.bytes().all(|b| b.is_ascii_alphabetic()) {
        Ok(r.to_ascii_uppercase())
    } else {
        Err(err(ErrorCode::InvalidInput, format!("地域应当是两个字母的代码，例如 JP：{r}")))
    }
}

fn policy_name(name: &str) -> Result<(), WireError> {
    let ok = !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(err(ErrorCode::InvalidInput, format!("策略名只能用字母、数字、- 和 _：{name}")))
    }
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn ctl_exit_tag(&self, device: String, region: Option<String>, stable: bool, clear: bool) -> Result<CtlResponse, WireError> {
        let name = self.resolve(&device)?.name;
        let mut config = self.exit_policy.borrow().config.clone();
        if clear {
            config.tags.remove(&name);
        } else {
            let region = region.as_deref().map(region_code).transpose()?;
            let tag = Tag { region, stable, source: SOURCE_MANUAL.into(), recorded_at: self.system.now() };
            config.tags.insert(name, tag);
        }
        self.replace_local_exit_config(config)?;
        Ok(self.ctl_exit_tags())
    }

    pub(crate) fn ctl_exit_tags(&self) -> CtlResponse {
        let tags = self
            .exit_policy
            .borrow()
            .config
            .tags
            .iter()
            .map(|(device, t)| ExitTagInfo {
                device: device.clone(),
                region: t.region.clone(),
                stable: t.stable,
                source: t.source.clone(),
                recorded_at: t.recorded_at,
            })
            .collect();
        CtlResponse::ExitTags(tags)
    }

    pub(crate) fn normalize_exit_constraint(&self, name: &str, constraint: &mut PolicyConstraint, use_id: bool) -> Result<(), WireError> {
        policy_name(name)?;
        if !constraint.has_hard_constraint() {
            return Err(err(ErrorCode::InvalidInput, "出口策略至少要有一项约束：--region、--fixed 或 --stable"));
        }
        constraint.region = constraint.region.as_deref().map(region_code).transpose()?;
        if let Some(fixed) = &constraint.fixed_exit {
            let device = self.resolve(fixed)?;
            if device.node_id == self.me() {
                return Err(err(ErrorCode::InvalidInput, format!("{fixed} 就是本机：本机出去用 --direct")));
            }
            constraint.fixed_exit = Some(if use_id { device.node_id.to_string() } else { device.name });
        }
        Ok(())
    }

    pub(crate) fn ctl_exit_policy_set(&self, name: String, mut constraint: PolicyConstraint) -> Result<CtlResponse, WireError> {
        self.normalize_exit_constraint(&name, &mut constraint, false)?;
        let mut config = self.exit_policy.borrow().config.clone();
        config.policies.insert(name, constraint);
        self.replace_local_exit_config(config)?;
        Ok(self.ctl_exit_policy_list())
    }

    pub(crate) fn ctl_exit_policy_rm(&self, name: &str) -> Result<CtlResponse, WireError> {
        if !self.exit_policy.borrow().has_policy(name) {
            return Err(err(ErrorCode::NotFound, format!("没有出口策略 {name}")));
        }
        let used = self.routes.borrow().rules.iter().position(|r| r.outbound == Outbound::Policy(name.to_string()));
        if let Some(i) = used {
            return Err(err(ErrorCode::InvalidInput, format!("第 {} 条路由规则还在用出口策略 {name}，先删掉那条规则", i + 1)));
        }
        if self.managed_policy_uses_exit(name) {
            return Err(err(ErrorCode::InvalidInput, "应用规则仍在使用该出口策略"));
        }
        let mut config = self.exit_policy.borrow().config.clone();
        config.policies.remove(name);
        self.replace_local_exit_config(config)?;
        Ok(self.ctl_exit_policy_list())
    }

    pub(crate) fn ctl_exit_policy_list(&self) -> CtlResponse {
        let list = self
            .exit_policy
            .borrow()
            .config
            .policies
            .iter()
            .map(|(name, c)| ExitPolicyInfo { name: name.clone(), constraint: c.clone() })
            .collect();
        CtlResponse::ExitPolicies(list)
    }

    pub(crate) fn ctl_exit_policy_explain(&self, name: &str) -> Result<CtlResponse, WireError> {
        let decision = self.exit_policy_decide(name)?;
        Ok(CtlResponse::ExitPolicyExplained { name: name.to_string(), decision: decision.into() })
    }

    /// 按策略在名册里（本机除外）的设备中选出口。健康度来自本机最近的连接结果。
    pub(crate) fn exit_policy_decide(&self, name: &str) -> Result<PolicyDecision, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let now = self.system.now();
        let st = self.exit_policy.borrow();
        let mut constraint = st.config.policies.get(name).cloned().ok_or_else(|| err(ErrorCode::NotFound, format!("没有出口策略 {name}")))?;
        if let Some(fixed) = &constraint.fixed_exit {
            constraint.fixed_exit = Some(self.resolve(fixed)?.name);
        }
        let candidates: Vec<ExitCandidate> = roster
            .devices
            .iter()
            .filter(|d| d.node_id != self.me())
            .map(|d| {
                let tag = st.config.tags.get(&d.name);
                let failed = st.failed_at.get(&d.name).is_some_and(|t| now.0.saturating_sub(t.0) < UNHEALTHY_MS);
                ExitCandidate {
                    device: d.name.clone(),
                    region: tag.and_then(|t| t.region.clone()),
                    stable_egress: tag.is_some_and(|t| t.stable),
                    healthy: !failed,
                    rtt_ms: None,
                    tags: tag.map(|t| vec![format!("source:{}", t.source)]).unwrap_or_default(),
                }
            })
            .collect();
        Ok(select_exit(&constraint, &candidates, FailureAction::Block))
    }

    pub(crate) fn exit_policy_allows_exit(&self, name: &str, actual: NodeId) -> bool {
        let Some(roster) = self.roster() else { return false };
        let Some(device) = roster.device(actual) else { return false };
        let state = self.exit_policy.borrow();
        let Some(constraint) = state.config.policies.get(name) else { return false };
        let matches_fixed = constraint.fixed_exit.as_ref().is_none_or(|fixed| {
            self.resolve(fixed).is_ok_and(|fixed_device| fixed_device.node_id == actual)
        });
        let tag = state.config.tags.get(&device.name);
        let matches_region = constraint.region.as_ref().is_none_or(|region| {
            tag.and_then(|tag| tag.region.as_ref()) == Some(region)
        });
        matches_fixed && matches_region && (!constraint.require_stable_egress || tag.is_some_and(|tag| tag.stable))
    }

    pub(crate) fn mark_exit_failed(&self, device: &str) {
        let now = self.system.now();
        self.exit_policy.borrow_mut().failed_at.insert(device.to_string(), now);
    }

    fn mark_exit_ok(&self, device: &str) {
        self.exit_policy.borrow_mut().failed_at.remove(device);
    }

    /// 命中出口策略的连接（TCP 和 UDP 共用）：选出口、经它出去；连不上就标为不健康，
    /// 在仍满足约束的候选里重选；没有可选的就阻断。`open` 是经某台设备出去的具体做法。
    pub(crate) async fn via_exit_policy<R, F, Fut>(&self, name: &str, trace: &mut FlowTrace, mut open: F) -> Result<R, ProxyFail>
    where
        F: FnMut(String) -> Fut,
        Fut: std::future::Future<Output = Result<(R, SelectedPath), ProxyFail>>,
    {
        let mut last = None;
        let revision = self.policy_revision.get();
        // 每台设备最多试一次：候选数有限，失败的设备在 30 秒内不会再被选中。
        for _ in 0..=self.roster().map_or(0, |r| r.devices.len()) {
            // 重选时保证同一条流沿用同一版策略。重试和并发编辑冲突时保持阻断。
            if self.policy_revision.get() != revision {
                trace.blocked("policy_changed_during_retry");
                trace.detail("出口重试前策略已更新，请重新连接以应用当前规则");
                return Err(ProxyFail::Unreachable("出口重试前策略已更新".into()));
            }
            let decision = self.exit_policy_decide(name).map_err(|e| {
                trace.blocked("exit_policy_unavailable");
                ProxyFail::Unreachable(e.message)
            })?;
            let device = match decision {
                PolicyDecision::Selected { device, reason, .. } => {
                    trace.detail(&reason);
                    device
                }
                PolicyDecision::Blocked { reason, .. } | PolicyDecision::FallbackDirect { reason, .. } => {
                    trace.detail(&reason);
                    let why = match last {
                        Some(l) => format!("出口策略 {name}：{reason}（最近一次：{l}）"),
                        None => format!("出口策略 {name}：{reason}"),
                    };
                    trace.blocked("exit_policy_blocked");
                    return Err(ProxyFail::Unreachable(why));
                }
            };
            trace.select_exit(self.resolve(&device).ok().as_ref());
            match open(device.clone()).await {
                Ok((value, path)) => {
                    self.mark_exit_ok(&device);
                    trace.overlay(self.system.now().0, path);
                    return Ok(value);
                }
                // 对方不允许（没开出口、没授权）：同样换一台满足约束的。
                Err(ProxyFail::Unreachable(why) | ProxyFail::Denied(why) | ProxyFail::Refused(why) | ProxyFail::Dns(why)) => {
                    self.mark_exit_failed(&device);
                    trace.fallback("eligible_exit_failed");
                    last = Some(format!("{device}：{why}"));
                }
                Err(ProxyFail::Rejected) => return Err(ProxyFail::Rejected),
            }
        }
        trace.blocked("exit_policy_blocked");
        Err(ProxyFail::Unreachable(format!("出口策略 {name}：没有可用的出口")))
    }
}
