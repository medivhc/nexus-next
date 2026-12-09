//! 手机传感器（R141）：手机逐项向指定 agent 开放拍照、短录音和单次定位，默认全部关闭。
//!
//! 一次调用的过程（都在手机的常驻程序里）：
//! 1. agent 经它所在的设备发来 `SensorCapture`（19.24），以 agent 身份签署 `sensor.<项>@<手机>`；
//!    先按证书授权判定（没有 `sensor.<项>@<手机>` 或 `ask.` 形式的授权直接拒绝，并记审计）；
//! 2. 手机本地设置：这一项打开了、而且对这个 agent 开放；采集方（手机 App）最近报到过、报告能采集这一项；
//!    同一时间只处理一次调用。任何一条不满足都**立即失败并说明原因，不排队**；
//! 3. 在手机上开一张按次审批单（`per_call`）：只能在手机本机裁决，只能单次放行或拒绝，不能记住或限时放行；
//! 4. 放行后把任务交给采集方（`SensorHostPoll` 取走、`SensorHostFulfil` 交回），结果原样回给 agent 一次。
//!    常驻程序不保存采集结果；Android 外壳采集完就删掉临时文件。
//!
//! 采集方是可替换的：Android 上是 App（ApprovalNotifier 轮询、SensorCaptureActivity 采集），
//! 测试里是命令行 `nexus sensor host poll/fulfil` 扮演的假传感器，两者走同一条控制通道。

use crate::{err, internal, load, save, Node};
use nexus_core_proto::authz::{Action, DenyReason, Outcome, Principal};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::Timestamp;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    hex_encode, AgentCredential, CtlResponse, ErrorCode, HardwareCapture, HardwareKind, Request, Response, SensorJob,
    SensorKindStatus, SensorStatus, WireError, SENSOR_DEFAULT_AUDIO_MS, SENSOR_MAX_AUDIO_MS, SENSOR_MAX_DATA,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::oneshot;

pub(crate) const KEY_SENSORS: &str = "sensors-v1";
/// 采集方多久没报到就算不在线（Android 每 3 秒问一次）。
pub(crate) const HOST_STALE_MS: u64 = 10_000;
/// 放行后留给采集方的时间（录音另加录音时长）。
pub(crate) const CAPTURE_WAIT_MS: u64 = 45_000;
/// 每项最多对多少个 agent 开放。
const MAX_AGENTS: usize = 16;

pub(crate) const KINDS: [HardwareKind; 3] = [HardwareKind::Camera, HardwareKind::Microphone, HardwareKind::Location];

/// 一项的持久化设置。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SensorRule {
    pub kind: HardwareKind,
    pub enabled: bool,
    pub agents: Vec<String>,
}

/// 持久化的手机传感器设置；没有记录的项都是关闭的。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct SensorConfig {
    pub rules: Vec<SensorRule>,
}

impl SensorConfig {
    fn rule(&self, kind: HardwareKind) -> Option<&SensorRule> {
        self.rules.iter().find(|r| r.kind == kind)
    }
}

struct ActiveJob {
    info: SensorJob,
    approved: bool,
    tx: Option<oneshot::Sender<Result<HardwareCapture, String>>>,
}

#[derive(Default)]
pub(crate) struct SensorState {
    pub config: SensorConfig,
    host_seen: Option<Timestamp>,
    host_available: Vec<HardwareKind>,
    job: Option<ActiveJob>,
}

impl SensorState {
    pub fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        Ok(Self { config: load(sys, KEY_SENSORS)?.unwrap_or_default(), ..Default::default() })
    }
}

/// 给人看的项名。
pub(crate) fn kind_text(kind: HardwareKind) -> &'static str {
    match kind {
        HardwareKind::Camera => "拍照",
        HardwareKind::Microphone => "录音",
        HardwareKind::Location => "定位",
    }
}

/// 审批单上写明要采集什么。
fn detail_text(kind: HardwareKind, max_ms: u32) -> String {
    match kind {
        HardwareKind::Camera => "手机传感器：拍照（一张）".to_string(),
        HardwareKind::Microphone => format!("手机传感器：短录音（最长 {} 秒）", max_ms.div_ceil(1000)),
        HardwareKind::Location => "手机传感器：定位（一次）".to_string(),
    }
}

/// `sensor.<项>@<手机>`：调用方签署、目标判定用同一个动作。
pub(crate) fn sensor_action(node: &str, kind: HardwareKind) -> Result<Action, WireError> {
    Ok(Action {
        capability: Capability::parse(&format!("sensor.{}", kind.as_str())).expect("内置能力名合法"),
        resource: ResourcePath::parse(node).map_err(|_| internal("本机不在名册里"))?,
    })
}

/// 录音时长：0 为默认，其余必须在 1 秒到上限之间；拍照和定位不用。
pub(crate) fn normalize_max_ms(kind: HardwareKind, max_ms: u32) -> Result<u32, WireError> {
    match kind {
        HardwareKind::Microphone => match max_ms {
            0 => Ok(SENSOR_DEFAULT_AUDIO_MS),
            1000..=SENSOR_MAX_AUDIO_MS => Ok(max_ms),
            _ => Err(err(ErrorCode::InvalidInput, format!("录音时长必须在 1 到 {} 秒之间", SENSOR_MAX_AUDIO_MS / 1000))),
        },
        _ => Ok(0),
    }
}

fn valid_agent_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && nexus_core_proto::path::valid_segment(s)
}

/// 交回的结果要和任务一致，大小在上限之内。
fn check_capture(job: &SensorJob, cap: &HardwareCapture) -> Result<(), String> {
    let ok_kind = matches!(
        (job.kind, cap),
        (HardwareKind::Camera, HardwareCapture::Camera { .. })
            | (HardwareKind::Microphone, HardwareCapture::Microphone { .. })
            | (HardwareKind::Location, HardwareCapture::Location { .. })
    );
    if !ok_kind {
        return Err("采集结果与请求的项不一致".into());
    }
    match cap {
        HardwareCapture::Camera { data, mime } | HardwareCapture::Microphone { data, mime, .. } => {
            if data.is_empty() || data.len() > SENSOR_MAX_DATA {
                return Err(format!("采集结果为空或超过 {} KiB", SENSOR_MAX_DATA / 1024));
            }
            if mime.is_empty() || mime.len() > 64 {
                return Err("采集结果的类型不合法".into());
            }
        }
        HardwareCapture::Location { lat_e7, lon_e7, .. } => {
            if lat_e7.abs() > 900_000_000 || lon_e7.abs() > 1_800_000_000 {
                return Err("定位结果超出范围".into());
            }
        }
    }
    if let HardwareCapture::Microphone { duration_ms, .. } = cap {
        if *duration_ms > job.max_ms.saturating_add(1000) {
            return Err("录音超过了这次允许的时长".into());
        }
    }
    Ok(())
}

/// 这次调用占着“正在处理”的位置；调用结束（含 agent 断开）时让出来。
struct JobSlot<'a, T: Transport, S: System> {
    node: &'a Node<T, S>,
    id: String,
}

impl<T: Transport, S: System> Drop for JobSlot<'_, T, S> {
    fn drop(&mut self) {
        let mut st = self.node.sensors.borrow_mut();
        if st.job.as_ref().is_some_and(|j| j.info.id == self.id) {
            st.job = None;
        }
    }
}

impl<T: Transport, S: System> Node<T, S> {
    fn sensor_host_online(&self, kind: HardwareKind) -> bool {
        let st = self.sensors.borrow();
        let now = self.system.now();
        st.host_seen.is_some_and(|t| now.0.saturating_sub(t.0) <= HOST_STALE_MS) && st.host_available.contains(&kind)
    }

    /// 手机本地是否对这个 agent 开放了这一项；不开放时给出原因。
    fn sensor_published(&self, me: &str, kind: HardwareKind, agent: &str) -> Result<(), WireError> {
        let st = self.sensors.borrow();
        match st.config.rule(kind) {
            Some(r) if r.enabled && r.agents.iter().any(|a| a == agent) => Ok(()),
            Some(r) if r.enabled => Err(err(
                ErrorCode::Denied,
                format!("{me} 的{}没有对 agent {agent} 开放（在手机「安全 → 手机传感器」里添加；不会排队到之后执行）", kind_text(kind)),
            )),
            _ => Err(err(
                ErrorCode::Denied,
                format!("{me} 没有开放{}（手机传感器默认全部关闭，在手机「安全 → 手机传感器」里逐项打开；不会排队到之后执行）", kind_text(kind)),
            )),
        }
    }

    /// 处理一次 `SensorCapture`。`peer` 是 agent 所在的设备（agent 就在本机时是本机）。
    pub(crate) async fn serve_sensor(
        &self,
        peer: nexus_core_proto::NodeId,
        principal: &Principal,
        kind: HardwareKind,
        max_ms: u32,
        reason: Option<String>,
    ) -> Result<HardwareCapture, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "本机还没有加入任何网络"))?;
        let me = roster.device(self.me()).map(|d| d.name.clone()).ok_or_else(|| internal("本机不在名册里"))?;
        let action = sensor_action(&me, kind)?;
        let Principal::Agent { cert, .. } = principal else {
            self.audit_agent(&roster, peer, principal, &action, Outcome::Deny(DenyReason::NoMatchingGrant));
            return Err(err(ErrorCode::Denied, "手机传感器只按次借给 agent：设备和网页登录不能调用"));
        };
        let label = cert.cert.label.clone();
        // 证书授权（含撤销、过期、重放）。命中 allow 或 ask 都还要经过下面的本地设置和按次审批。
        self.gate(&roster, peer, principal, &action)?;
        let max_ms = normalize_max_ms(kind, max_ms)?;
        if let Err(e) = self.sensor_published(&me, kind, &label) {
            self.audit_agent(&roster, peer, principal, &action, Outcome::Deny(DenyReason::NoMatchingGrant));
            return Err(e);
        }
        if !self.sensor_host_online(kind) {
            return Err(err(
                ErrorCode::InvalidState,
                format!(
                    "{me} 现在不能{}：手机上的 Nexus App 没有在运行，或这台手机没有可用的{}（不会排队，请稍后重试）",
                    kind_text(kind),
                    match kind {
                        HardwareKind::Camera => "摄像头",
                        HardwareKind::Microphone => "麦克风",
                        HardwareKind::Location => "定位",
                    }
                ),
            ));
        }
        let mut raw = [0u8; 4];
        self.system.random(&mut raw);
        let id = hex_encode(&raw);
        {
            let mut st = self.sensors.borrow_mut();
            if st.job.is_some() {
                return Err(err(ErrorCode::InvalidState, format!("{me} 正在处理另一次传感器调用（不排队，请稍后重试）")));
            }
            let via = roster.device(peer).map(|d| d.name.clone()).unwrap_or_else(|| peer.short());
            st.job = Some(ActiveJob {
                info: SensorJob { id: id.clone(), kind, max_ms, agent_label: label.clone(), via, taken: false },
                approved: false,
                tx: None,
            });
        }
        let _slot = JobSlot { node: self, id: id.clone() };
        self.wait_approval_per_call(peer, principal, &action, detail_text(kind, max_ms), reason).await?;
        // 等待期间本人可能关掉了这一项，或 App 退出了：放行也不采集。
        self.sensor_published(&me, kind, &label)?;
        if !self.sensor_host_online(kind) {
            return Err(err(ErrorCode::InvalidState, format!("{me} 上的 Nexus App 已不在可采集状态，这次调用失败")));
        }
        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.sensors.borrow_mut();
            let job = st.job.as_mut().filter(|j| j.info.id == id).ok_or_else(|| internal("采集任务丢失"))?;
            job.approved = true;
            job.tx = Some(tx);
        }
        let wait = Duration::from_millis(CAPTURE_WAIT_MS + u64::from(max_ms));
        let result = match tokio::time::timeout(wait, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("采集任务被取消".to_string()),
            Err(_) => Err(format!("手机没有在 {} 秒内完成采集", wait.as_secs())),
        };
        match result {
            Ok(cap) => Ok(cap),
            Err(why) => Err(err(ErrorCode::InvalidState, format!("{me} 没能{}：{why}", kind_text(kind)))),
        }
    }

    /// `nexus sensor capture`：agent 按次请一台手机采集。
    pub(crate) async fn ctl_sensor_capture(
        &self,
        agent: Option<&AgentCredential>,
        node: &str,
        kind: HardwareKind,
        max_ms: u32,
    ) -> Result<CtlResponse, WireError> {
        let Some(agent) = agent else {
            return Err(err(ErrorCode::InvalidInput, "手机传感器只按次借给 agent：请以 agent 身份运行（--agent 或 NEXUS_AGENT）"));
        };
        normalize_max_ms(kind, max_ms)?;
        let device = self.resolve_for(node, Some(agent))?;
        let body = Request::SensorCapture { kind, max_ms };
        let capture = if device.node_id == self.me() {
            let principal = self.principal_for(Some(agent), &device, &body)?;
            let reason = crate::ctl_reason();
            Box::pin(self.serve_sensor(self.me(), &principal, kind, max_ms, reason)).await?
        } else {
            match self.call_node(&device, body, Some(agent)).await {
                Ok(Response::HardwareCapture(cap)) => cap,
                Ok(other) => return Err(internal(format!("对方的回应无法理解：{other:?}"))),
                Err(e) if e.code == ErrorCode::UnsupportedVersion => {
                    return Err(err(ErrorCode::UnsupportedVersion, format!("{} 的版本较旧，不支持手机传感器：请升级 {}", device.name, device.name)))
                }
                Err(e) => return Err(e),
            }
        };
        Ok(CtlResponse::SensorCaptured { node: device.name, capture })
    }

    pub(crate) fn sensor_status(&self) -> SensorStatus {
        let now = self.system.now();
        let st = self.sensors.borrow();
        let online = st.host_seen.is_some_and(|t| now.0.saturating_sub(t.0) <= HOST_STALE_MS);
        SensorStatus {
            kinds: KINDS
                .iter()
                .map(|k| {
                    let rule = st.config.rule(*k);
                    SensorKindStatus {
                        kind: *k,
                        enabled: rule.is_some_and(|r| r.enabled),
                        agents: rule.map(|r| r.agents.clone()).unwrap_or_default(),
                        available: online && st.host_available.contains(k),
                    }
                })
                .collect(),
            host_online: online,
            active: st.job.as_ref().map(|j| j.info.clone()),
        }
    }

    pub(crate) fn ctl_sensor_set(&self, kind: HardwareKind, enabled: Option<bool>, agents: Option<Vec<String>>) -> Result<CtlResponse, WireError> {
        if let Some(list) = &agents {
            if list.len() > MAX_AGENTS {
                return Err(err(ErrorCode::InvalidInput, format!("每项最多对 {MAX_AGENTS} 个 agent 开放")));
            }
            if let Some(bad) = list.iter().find(|a| !valid_agent_label(a)) {
                return Err(err(ErrorCode::InvalidInput, format!("agent 名 {bad:?} 不合法：只能用字母、数字、- 和 _")));
            }
        }
        let config = {
            let mut st = self.sensors.borrow_mut();
            let mut config = st.config.clone();
            if !config.rules.iter().any(|r| r.kind == kind) {
                config.rules.push(SensorRule { kind, enabled: false, agents: Vec::new() });
            }
            let rule = config.rules.iter_mut().find(|r| r.kind == kind).expect("刚加过");
            if let Some(on) = enabled {
                rule.enabled = on;
            }
            if let Some(mut list) = agents {
                list.sort();
                list.dedup();
                rule.agents = list;
            }
            st.config = config.clone();
            config
        };
        save(&self.system, KEY_SENSORS, &config).map_err(|e| internal(format!("保存手机传感器设置失败：{e}")))?;
        Ok(CtlResponse::SensorStatus(self.sensor_status()))
    }

    /// 采集方报到并取走已放行、还没取走的任务。
    pub(crate) fn ctl_sensor_host_poll(&self, available: Vec<HardwareKind>) -> CtlResponse {
        let now = self.system.now();
        let mut st = self.sensors.borrow_mut();
        st.host_seen = Some(now);
        let mut available = available;
        available.sort();
        available.dedup();
        st.host_available = available;
        let mut out = Vec::new();
        if let Some(job) = st.job.as_mut() {
            if job.approved && !job.info.taken {
                job.info.taken = true;
                out.push(job.info.clone());
            }
        }
        CtlResponse::SensorJobs(out)
    }

    /// 采集方交回结果：只交给等着的那一次调用，常驻程序不保存。
    pub(crate) fn ctl_sensor_host_fulfil(&self, id: &str, result: Result<HardwareCapture, String>) -> Result<CtlResponse, WireError> {
        let now = self.system.now().0;
        let mut st = self.sensors.borrow_mut();
        let Some(job) = st.job.as_mut().filter(|j| j.info.id == id && j.info.taken) else {
            return Err(err(ErrorCode::NotFound, format!("没有等待结果的采集任务 {id}")));
        };
        let result = match result {
            Ok(HardwareCapture::Location { lat_e7, lon_e7, accuracy_cm, timestamp_ms: 0 }) => {
                let cap = HardwareCapture::Location { lat_e7, lon_e7, accuracy_cm, timestamp_ms: now };
                check_capture(&job.info, &cap).map(|()| cap)
            }
            Ok(cap) => check_capture(&job.info, &cap).map(|()| cap),
            Err(why) => Err(why.chars().filter(|c| !c.is_control()).take(200).collect()),
        };
        let checked = result.as_ref().map(|_| ()).map_err(|e| e.clone());
        if let Some(tx) = job.tx.take() {
            let _ = tx.send(result);
        }
        match checked {
            Ok(()) => Ok(CtlResponse::Ok),
            Err(why) => Err(err(ErrorCode::InvalidInput, why)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audio_length_is_bounded_and_other_kinds_ignore_it() {
        // covers: R141
        assert_eq!(normalize_max_ms(HardwareKind::Microphone, 0).unwrap(), SENSOR_DEFAULT_AUDIO_MS);
        assert_eq!(normalize_max_ms(HardwareKind::Microphone, 5000).unwrap(), 5000);
        assert!(normalize_max_ms(HardwareKind::Microphone, SENSOR_MAX_AUDIO_MS + 1).is_err());
        assert!(normalize_max_ms(HardwareKind::Microphone, 999).is_err());
        assert_eq!(normalize_max_ms(HardwareKind::Camera, 123_456).unwrap(), 0);
    }

    #[test]
    fn fulfilled_capture_must_match_the_job() {
        // covers: R141
        let job = SensorJob { id: "a".into(), kind: HardwareKind::Microphone, max_ms: 5000, agent_label: "ci".into(), via: "x".into(), taken: true };
        let ok = HardwareCapture::Microphone { mime: "audio/mp4".into(), duration_ms: 5000, data: vec![1] };
        assert!(check_capture(&job, &ok).is_ok());
        let long = HardwareCapture::Microphone { mime: "audio/mp4".into(), duration_ms: 9000, data: vec![1] };
        assert!(check_capture(&job, &long).is_err());
        let wrong = HardwareCapture::Camera { mime: "image/jpeg".into(), data: vec![1] };
        assert!(check_capture(&job, &wrong).is_err());
        let big = HardwareCapture::Microphone { mime: "audio/mp4".into(), duration_ms: 1, data: vec![0; SENSOR_MAX_DATA + 1] };
        assert!(check_capture(&job, &big).is_err());
    }
}
