//! R141：管理界面（Android 内嵌页「安全 → 手机传感器」、桌面、`nexus ui`）里本机的手机传感器设置。
//! 只经白名单 `management::Request`：读设置与可采集状态；逐项打开/关闭并设置对哪些 agent 开放。
//! 界面不能扮演采集方，也不能发起采集。

use crate::management::{call_local, Error};
use crate::sensor_cli::{parse_kind, status_value};
use crate::Ctl;
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::Value;

pub(crate) async fn status<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    match call_local(ctl, CtlRequest::SensorStatus).await? {
        CtlResponse::SensorStatus(s) => Ok(status_value(&s)),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回手机传感器设置")),
    }
}

pub(crate) async fn set<C: Ctl>(ctl: &C, kind: String, enabled: bool, agents: Vec<String>) -> Result<Value, Error> {
    let kind = parse_kind(&kind).ok_or_else(|| Error::new("invalid_input", "传感器应为 photo、audio 或 location"))?;
    let agents = agents.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
    match call_local(ctl, CtlRequest::SensorSet { kind, enabled: Some(enabled), agents: Some(agents) }).await? {
        CtlResponse::SensorStatus(s) => Ok(status_value(&s)),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有确认手机传感器设置")),
    }
}
