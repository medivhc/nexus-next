use crate::{doc, local_time, parse_ttl, JSON_SCHEMA};
use clap::Subcommand;
use nexus_wire::enrollment::{EnrollmentCommand, EnrollmentReport, EnrollmentRequest, EnrollmentState, ProviderSource};
use nexus_wire::CtlRequest;
use serde_json::json;
use tokio::io::{AsyncRead, AsyncReadExt};

const MAX_INVITATION_BYTES: usize = 8192;

#[derive(Debug, Subcommand)]
pub enum EnrollmentCmd {
    /// 显示当前发现入口和来源
    Provider { #[arg(long)] json: bool },
    /// 为以后签发的邀请更换发现入口
    Configure {
        /// 自建发现服务的 HTTPS 基地址
        #[arg(required_unless_present = "official", conflicts_with = "official")]
        provider: Option<String>,
        /// 恢复发行版配置的官方入口
        #[arg(long)]
        official: bool,
        #[arg(long)]
        json: bool,
    },
    /// 创建短期网络邀请
    Invite {
        /// 仅为此邀请指定发现入口
        #[arg(long)]
        provider: Option<String>,
        #[arg(long, default_value = "15m")]
        ttl: String,
        #[arg(long)]
        json: bool,
    },
    /// 从标准输入读取邀请并提交入网申请
    Request {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 查看本机的申请和入网状态
    Status { #[arg(long)] json: bool },
    /// 查看管理员可审批的申请
    List { #[arg(long)] json: bool },
    /// 核对双方的验证码后批准指定申请
    Approve { id: String, #[arg(long)] json: bool },
    /// 拒绝指定申请
    Reject { id: String, #[arg(long)] json: bool },
    /// 撤销已加入设备的访问权
    Revoke { name: String, #[arg(long)] json: bool },
}

impl EnrollmentCmd {
    pub(crate) async fn request<R: AsyncRead + Unpin>(&self, stdin: &mut R) -> Result<(CtlRequest, bool), &'static str> {
        let (operation, json) = match self {
            Self::Provider { json } => (EnrollmentCommand::Provider, json),
            Self::Configure { provider, json, .. } => (EnrollmentCommand::Configure { provider: provider.clone() }, json),
            Self::Invite { provider, ttl, json } => {
                let ttl_ms = parse_ttl(ttl).ok_or("有效期应使用 30s、15m 等格式")?;
                (EnrollmentCommand::Invite { provider: provider.clone(), ttl_ms }, json)
            }
            Self::Request { name, json } => {
                let mut invitation = String::new();
                stdin.take((MAX_INVITATION_BYTES + 1) as u64).read_to_string(&mut invitation).await
                    .map_err(|_| "无法从标准输入读取邀请")?;
                if invitation.len() > MAX_INVITATION_BYTES || invitation.trim().is_empty() {
                    return Err("请从标准输入提供一条有效长度的邀请");
                }
                (EnrollmentCommand::Request {
                    invitation: invitation.trim().to_owned(), name: name.clone(), platform: std::env::consts::OS.into(),
                }, json)
            }
            Self::Status { json } => (EnrollmentCommand::Status, json),
            Self::List { json } => (EnrollmentCommand::List, json),
            Self::Approve { id, json } | Self::Reject { id, json } =>
                (EnrollmentCommand::Decide { id: id.clone(), approve: matches!(self, Self::Approve { .. }) }, json),
            Self::Revoke { name, json } => (EnrollmentCommand::Revoke { name: name.clone() }, json),
        };
        Ok((CtlRequest::Enrollment(operation), *json))
    }
}

fn request_text(request: &EnrollmentRequest) -> String {
    let state = match request.state {
        EnrollmentState::Pending => "待审批",
        EnrollmentState::Approved => "已批准",
        EnrollmentState::Rejected => "已拒绝",
        EnrollmentState::Expired => "已过期",
        EnrollmentState::Revoked => "已撤销",
    };
    format!("{}  {} ({})  {state}\n  设备指纹 {}  验证码 {}\n  提交 {}  到期 {}  发现入口 {}\n",
            request.id, request.name, request.platform, request.fingerprint, request.verification,
            local_time(request.created_at.0), local_time(request.expires_at.0), request.provider)
}

pub(crate) fn render(report: EnrollmentReport, as_json: bool) -> String {
    if as_json {
        return doc(match report {
            EnrollmentReport::Provider { url, source } => json!({"schema":JSON_SCHEMA,"url":url,"source":source}),
            EnrollmentReport::Invitation { invitation, provider, expires_at } =>
                json!({"schema":JSON_SCHEMA,"invitation":invitation,"provider":provider,"expires_at":expires_at}),
            EnrollmentReport::Status { joined, can_manage, request } =>
                json!({"schema":JSON_SCHEMA,"joined":joined,"can_manage":can_manage,"request":request}),
            EnrollmentReport::Requests { requests } => json!({"schema":JSON_SCHEMA,"requests":requests}),
            EnrollmentReport::Request(request) => json!({"schema":JSON_SCHEMA,"request":request}),
            EnrollmentReport::Revoked { name } => json!({"schema":JSON_SCHEMA,"revoked":name}),
        });
    }
    match report {
        EnrollmentReport::Provider { url, source } => match (url, source) {
            (Some(url), ProviderSource::Official) => format!("官方发现入口 {url}\n"),
            (Some(url), ProviderSource::Custom) => format!("自建发现入口 {url}\n"),
            _ => "尚未配置发现入口，可用 nexus enroll configure <地址> 设置自建服务。\n".into(),
        },
        EnrollmentReport::Invitation { invitation, provider, expires_at } => format!(
            "请通过可信渠道将邀请交给新设备。到期时间 {}，发现入口 {provider}。\n{invitation}\n",
            local_time(expires_at.0),
        ),
        EnrollmentReport::Status { joined, request, .. } => {
            let membership = if joined { "本机已加入网络\n" } else { "本机尚未加入网络\n" };
            format!("{membership}{}", request.as_ref().map_or_else(String::new, request_text))
        }
        EnrollmentReport::Requests { requests } if requests.is_empty() => "暂无入网申请。\n".into(),
        EnrollmentReport::Requests { requests } => requests.iter().map(request_text).collect(),
        EnrollmentReport::Request(request) => request_text(&request),
        EnrollmentReport::Revoked { name } => format!("已撤销设备 {name} 的访问权\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R122, R123
    #[tokio::test]
    async fn invitation_comes_from_bounded_standard_input() {
        let cmd = EnrollmentCmd::Request { name: Some("phone".into()), json: true };
        let mut input = &b"  invitation-from-owner\n"[..];
        let (request, json) = cmd.request(&mut input).await.unwrap();
        assert!(json);
        assert!(matches!(request, CtlRequest::Enrollment(EnrollmentCommand::Request { invitation, name, .. })
            if invitation == "invitation-from-owner" && name.as_deref() == Some("phone")));
        let long = vec![b'a'; MAX_INVITATION_BYTES + 1];
        assert!(cmd.request(&mut long.as_slice()).await.is_err());
    }
}
