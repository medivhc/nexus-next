use clap::Subcommand;
use nexus_wire::{
    CtlRequest, ServiceHealth, ServiceHealthCheck, ServiceHealthError, ServiceHealthState,
};

#[derive(Subcommand, Debug)]
pub enum ServiceCmd {
    /// 显示发布服务的最近一次健康检查（--probe 手动发起一次检查）
    Health {
        /// <设备>/<服务>
        target: String,
        #[arg(long)]
        probe: bool,
        #[arg(long)]
        json: bool,
    },
    /// 为本机已发布的 HTTP/UDP 服务配置只做健康检查的请求
    HealthCheck {
        name: String,
        /// 对这个本站路径使用 HEAD（例如 /health）；不会访问其他业务路径
        #[arg(long)]
        http_path: Option<String>,
        /// UDP 健康检查的请求数据报（十六进制，最多 256 字节）
        #[arg(long, requires = "udp_response_hex")]
        udp_request_hex: Option<String>,
        /// UDP 健康检查必须收到的完整回应数据报（十六进制，最多 256 字节）
        #[arg(long, requires = "udp_request_hex")]
        udp_response_hex: Option<String>,
        /// 移除应用层健康检查（HTTP 回到 TCP 建连，UDP 显示未知）
        #[arg(long)]
        clear: bool,
        #[arg(long)]
        json: bool,
    },
}

impl ServiceCmd {
    pub(crate) fn request(&self) -> Result<(CtlRequest, bool), &'static str> {
        match self {
            Self::Health { target, probe, json } => {
                let (node, name) = target.split_once('/')
                    .filter(|(node, name)| !node.is_empty() && !name.is_empty() && !name.contains('/'))
                    .ok_or("服务的路径应为 <设备>/<服务>")?;
                Ok((CtlRequest::ServiceHealth { node: node.to_string(), name: name.to_string(), probe: *probe }, *json))
            }
            Self::HealthCheck { name, http_path, udp_request_hex, udp_response_hex, clear, json } => {
                let check = match (http_path, udp_request_hex, udp_response_hex, clear) {
                    (Some(path), None, None, false) => Some(ServiceHealthCheck::HttpHead { path: path.clone() }),
                    (None, Some(request), Some(expected), false) => Some(ServiceHealthCheck::UdpExchange {
                        request: decode_payload(request)?,
                        expected: decode_payload(expected)?,
                    }),
                    (None, None, None, true) => None,
                    _ => return Err("请选择 --http-path、UDP 请求和回应这一对选项，或 --clear"),
                };
                Ok((CtlRequest::ServiceHealthConfigure { name: name.clone(), check }, *json))
            }
        }
    }
}

fn decode_payload(text: &str) -> Result<Vec<u8>, &'static str> {
    if !(2..=512).contains(&text.len()) {
        return Err("UDP 请求和回应各需 1–256 字节");
    }
    nexus_wire::hex_decode(text).ok_or("UDP 请求和回应必须是十六进制")
}

fn duration(ms: Option<u64>) -> String {
    ms.map_or_else(|| "未测".into(), |ms| format!("{ms} ms"))
}

fn reason(error: ServiceHealthError) -> &'static str {
    match error {
        ServiceHealthError::CheckUnconfigured => "服务没有配置可验证的健康检查",
        ServiceHealthError::RateLimited => "检查频率或并发超过限额，稍后再试",
        ServiceHealthError::NodeUnreachable => "无法连到发布服务的节点",
        ServiceHealthError::RelayUnavailable => "已观测到发布节点的候选中继均不可用",
        ServiceHealthError::ServiceRefused => "已发布服务的端口拒绝连接",
        ServiceHealthError::ServiceUnreachable => "发布节点到服务的连接失败",
        ServiceHealthError::ConnectTimeout => "建立服务连接超时",
        ServiceHealthError::ResponseTimeout => "等待服务回应超时",
        ServiceHealthError::InvalidResponse => "服务响应格式无效",
        ServiceHealthError::HttpStatus => "HTTP 健康端点返回了非 2xx 状态",
        ServiceHealthError::ReplyMismatch => "UDP 回应与配置值不符",
    }
}

pub(crate) fn describe(report: &ServiceHealth) -> String {
    let state = match (report.state, report.reachable) {
        (ServiceHealthState::Observed, Some(true)) => "可用",
        (ServiceHealthState::Observed, Some(false)) => "检查失败",
        (ServiceHealthState::Stale, _) => "样本已过期",
        _ => "未知",
    };
    let device = &report.device;
    let service = &report.service;
    let protocol = report.protocol.as_deref().unwrap_or("未知协议");
    let time = report.observed_at.map_or_else(|| "未测".into(), |t| format!("{} ms（Unix 时间）", t.0));
    let mut text = format!("{device}/{service} ({protocol})：{state}\n  观测来源：{}，时间：{time}\n", report.source);
    text.push_str(&format!("  服务建连：{}\n", duration(report.connect_ms)));
    if protocol == "http" {
        text.push_str(&format!("  HTTP 首字节：{}，总耗时：{}\n", duration(report.ttfb_ms), duration(report.total_ms)));
    } else if protocol == "udp" {
        text.push_str(&format!("  UDP 请求回应：{}\n", duration(report.total_ms)));
    }
    if let Some(error) = report.error {
        text.push_str(&format!("  原因：{}\n", reason(error)));
    }
    text
}
