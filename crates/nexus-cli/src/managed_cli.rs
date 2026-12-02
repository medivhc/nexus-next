//! Remote device management through the owner's local daemon (R124, R125).

use crate::management::{self, Error};
use crate::{call, fail, fail_wire, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT};
use clap::{Subcommand, ValueEnum};
use nexus_wire::management::{
    EventLevel, ManagedRequest, PolicyPreview, PolicyOperationStatus, StateView, MAX_POLICY_BYTES,
};
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ManageCmd {
    /// 查看节点管理能力和本机接管状态
    Capabilities { node: String },
    /// 查看设备或诊断数据
    State {
        node: String,
        #[arg(long, value_enum, default_value = "summary")]
        view: View,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// 连接视图中，读取上一个连接游标之后的新连接
        #[arg(long)]
        cursor: Option<String>,
    },
    /// 按游标读取结构化 Nexus 日志
    Events {
        node: String,
        /// 游标格式为启动编号:事件序号
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, value_enum)]
        level: Option<Level>,
        #[arg(long)]
        module: Option<String>,
        /// 只包含此 Unix 毫秒时间及之后的事件
        #[arg(long)]
        since: Option<u64>,
        /// 只包含此 Unix 毫秒时间之前的事件
        #[arg(long)]
        until: Option<u64>,
    },
    /// 对目标本机已发布的服务发起一次检查
    Probe { node: String, service: String },
    /// 读取有效策略或可用于回滚的历史策略
    Policy {
        node: String,
        #[arg(long)]
        previous: bool,
    },
    /// 在目标上预检候选策略 JSON。可保存回应以便后续应用
    Preview {
        node: String,
        file: PathBuf,
        #[arg(long)]
        expected_revision: u64,
    },
    /// 提交已预检的策略。重试同一预检和文件时沿用同一个操作 ID
    Apply {
        node: String,
        file: PathBuf,
        #[arg(long)]
        preview: PathBuf,
        /// 指定 32 位十六进制操作 ID。省略时从本次预检导出
        #[arg(long)]
        operation_id: Option<String>,
        /// 目标暂时离线时保留已预检的发布
        #[arg(long)]
        queue: bool,
    },
    /// 查询指定发布的实际生效状态
    Operation { node: String, operation_id: String },
    /// 查看本机待确认的 VPN 接管变更
    Pending,
    /// 在本机批准或拒绝一次 VPN 接管变更
    Confirm {
        publisher: String,
        operation_id: String,
        #[arg(value_enum)]
        decision: ConfirmationDecision,
    },
    /// 设置本机对指定管理节点的授权范围
    Grant {
        node: String,
        #[arg(long, value_enum, required = true)]
        scope: Vec<Scope>,
    },
    /// 撤销指定节点的本机管理权限
    Revoke { node: String },
    /// 查看本机已配置的管理节点
    Grants,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ConfirmationDecision {
    Approve,
    Reject,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Scope {
    ReadState,
    ReadDiagnostics,
    Probe,
    ReadPolicy,
    WritePolicy,
}

impl From<Scope> for nexus_wire::management::ManagementScope {
    fn from(scope: Scope) -> Self {
        match scope {
            Scope::ReadState => Self::ReadState,
            Scope::ReadDiagnostics => Self::ReadDiagnostics,
            Scope::Probe => Self::Probe,
            Scope::ReadPolicy => Self::ReadPolicy,
            Scope::WritePolicy => Self::WritePolicy,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum View {
    Summary,
    Network,
    Applications,
    Flows,
    Peers,
    Traffic,
    Services,
    Exits,
}

impl From<View> for StateView {
    fn from(view: View) -> Self {
        match view {
            View::Summary => Self::Summary,
            View::Network => Self::Network,
            View::Applications => Self::Applications,
            View::Flows => Self::Flows,
            View::Peers => Self::Peers,
            View::Traffic => Self::Traffic,
            View::Services => Self::Services,
            View::Exits => Self::Exits,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl From<Level> for EventLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::Info => Self::Info,
            Level::Warning => Self::Warning,
            Level::Error => Self::Error,
        }
    }
}

fn read_file(path: &Path) -> Result<String, Error> {
    let read_error = || Error::new("invalid_input", format!("无法读取文件 {}", path.display()));
    let file = std::fs::File::open(path).map_err(|_| read_error())?;
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| read_error())?;
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(Error::new("invalid_input", "策略文件超过大小上限"));
    }
    String::from_utf8(bytes).map_err(|_| Error::new("invalid_input", "文件须为 UTF-8 JSON"))
}

fn preview_file(path: &Path) -> Result<PolicyPreview, Error> {
    let value: Value = serde_json::from_str(&read_file(path)?)
        .map_err(|_| Error::new("invalid_input", "预检文件须为 JSON"))?;
    serde_json::from_value(value.get("preview").unwrap_or(&value).clone())
        .map_err(|e| Error::new("invalid_input", format!("预检文件格式有误（{e}）")))
}

impl ManageCmd {
    fn request(&self) -> Result<CtlRequest, Error> {
        use ManagedRequest as R;

        let (node, request) = match self {
            Self::Capabilities { node } => (node, R::GetCapabilities),
            Self::State { node, view, limit, cursor } => (node, R::GetState {
                view: (*view).into(),
                limit: *limit,
                flow_cursor: cursor.as_deref().map(management::event_cursor).transpose()?,
            }),
            Self::Events { node, cursor, limit, level, module, since, until } => (
                node,
                R::GetEvents {
                    cursor: cursor.as_deref().map(management::event_cursor).transpose()?,
                    limit: *limit,
                    level: level.map(Into::into),
                    module: module.clone(),
                    since: since.map(nexus_core_proto::Timestamp),
                    until: until.map(nexus_core_proto::Timestamp),
                },
            ),
            Self::Probe { node, service } => (
                node, R::RunProbe { service: management::identifier(service.clone())? },
            ),
            Self::Policy { node, previous } => (node, R::GetPolicy { previous: *previous }),
            Self::Preview { node, file, expected_revision } => (
                node,
                R::PreviewPolicy {
                    expected_revision: *expected_revision,
                    candidate: management::policy_config(&read_file(file)?)?,
                },
            ),
            Self::Apply { node, file, preview, operation_id, queue } => {
                return management::policy_apply(
                    node.clone(), management::policy_config(&read_file(file)?)?, preview_file(preview)?,
                    operation_id.as_deref(), *queue,
                );
            }
            Self::Operation { node, operation_id } => (
                node, R::GetPolicyOperation { operation_id: management::operation_id(operation_id)? },
            ),
            Self::Pending => return Ok(CtlRequest::ManagedPolicyPending),
            Self::Confirm { publisher, operation_id, decision } => {
                return management::confirm_policy(
                    publisher,
                    operation_id,
                    matches!(decision, ConfirmationDecision::Approve),
                );
            }
            Self::Grant { node, scope } => {
                return Ok(CtlRequest::ManagedGrantSet {
                    node: management::identifier(node.clone())?,
                    scopes: scope.iter().copied().map(Into::into).collect(),
                });
            }
            Self::Revoke { node } => {
                return Ok(CtlRequest::ManagedGrantSet {
                    node: management::identifier(node.clone())?, scopes: Vec::new(),
                });
            }
            Self::Grants => return Ok(CtlRequest::ManagedGrantList),
        };
        Ok(CtlRequest::ManagedNode { node: management::managed_node(node.clone())?, request })
    }
}

pub(super) async fn run<C: Ctl, K: Sink>(cmd: &ManageCmd, json_output: bool, ctl: &C, sink: &mut K) -> i32 {
    let request = match cmd.request() {
        Ok(request) => request,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, e.code, &e.message),
    };
    let response = match call(ctl, request).await {
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(response) => response,
        Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &e.to_string()),
    };
    let rejected_locally = matches!(cmd, ManageCmd::Confirm { decision: ConfirmationDecision::Reject, .. });
    let outcome = match &response {
        CtlResponse::Managed(nexus_wire::management::ManagedResponse::Operation(operation))
            if operation.status == PolicyOperationStatus::Rejected && !rejected_locally => operation.error.clone(),
        _ => None,
    };
    let value = match management::managed_json(response) {
        Ok(value) => value,
        Err(e) => return fail(sink, EXIT_INTERNAL, e.code, &e.message),
    };
    let value = if json_output {
        match value {
            Value::Object(mut fields) => {
                fields.insert("schema".into(), json!(crate::JSON_SCHEMA));
                Value::Object(fields)
            }
            other => other,
        }
    } else {
        value
    };
    sink.out(crate::doc(value).as_bytes());
    match outcome {
        Some(e) => fail_wire(sink, &e),
        None => 0,
    }
}

#[cfg(test)]
mod tests {
    // covers: R124, R125
    use super::*;

    #[test]
    fn cli_splits_target_and_scopes() {
        let cmd = ManageCmd::Grant { node: "phone".into(), scope: vec![Scope::ReadState, Scope::WritePolicy] };
        assert!(matches!(cmd.request().unwrap(), CtlRequest::ManagedGrantSet { node, scopes }
            if node == "phone" && scopes.len() == 2));
        let cmd = ManageCmd::Capabilities { node: ".".into() };
        assert!(matches!(cmd.request().unwrap(), CtlRequest::ManagedNode { node, request: ManagedRequest::GetCapabilities }
            if node == "."));
        assert_eq!(management::event_cursor("23:99").unwrap().sequence, 99);
        assert!(management::event_cursor("23:99:2").is_err());
    }
}
