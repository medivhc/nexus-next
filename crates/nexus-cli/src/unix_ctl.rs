//! 到本机常驻程序的控制通道：数据目录里的控制套接字（命令行和 Android 应用的界面共用）。

use crate::{ctl_endpoint, Ctl};
use nexus_fabric::{write_msg, FrameReader};
use nexus_runtime::CtlClient;
use nexus_wire::{AgentCredential, CtlHello, CtlRequest, CtlResponse, Input};
use std::io;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

/// 命令行一侧：通过 Unix 套接字连接常驻程序，把套接字两个方向接到会话通道上。
#[derive(Clone)]
pub struct UnixCtl {
    socket: PathBuf,
    agent: Option<AgentCredential>,
    /// 命令行的 `--reason`（M12.4）：每个请求都带上它。
    reason: Option<String>,
    /// 本人入口的数据目录（读连接诊断日志用，R174）。
    data_dir: Option<PathBuf>,
    /// 数据目录（不论身份）：读运行与结束记录用（R250），能否读由文件权限决定。
    records_dir: Option<PathBuf>,
}

impl UnixCtl {
    /// 用户本人用数据目录里的控制入口；带凭据时用 agent 入口（`NEXUS_AGENT_SOCKET` 或数据目录里的 agent.sock）。
    pub fn new(data_dir: &Path, agent: Option<AgentCredential>) -> Self {
        let socket = match &agent {
            None => data_dir.join("ctl.sock"),
            Some(_) => std::env::var_os("NEXUS_AGENT_SOCKET").map(PathBuf::from).unwrap_or_else(|| data_dir.join("agent.sock")),
        };
        let records_dir = Some(data_dir.to_path_buf());
        let data_dir = agent.is_none().then(|| data_dir.to_path_buf());
        Self { socket, agent, reason: None, data_dir, records_dir }
    }

    /// 连接到指定的控制套接字路径（避免依赖进程全局环境变量）。
    pub fn at_socket(socket: PathBuf, agent: Option<AgentCredential>) -> Self {
        Self { socket, agent, reason: None, data_dir: None, records_dir: None }
    }

    /// 每个请求都带上这条理由（`--reason`，R116）。
    pub fn with_reason(mut self, reason: Option<String>) -> Self {
        self.reason = reason;
        self
    }
}

impl Ctl for UnixCtl {
    fn data_dir(&self) -> Option<&std::path::Path> {
        self.data_dir.as_deref()
    }

    fn diag_log(&self) -> Option<PathBuf> {
        self.data_dir.as_ref().map(|d| d.join(nexus_fabric::diag::FILE_NAME))
    }

    fn exit_records_dir(&self) -> Option<PathBuf> {
        self.records_dir.clone()
    }

    async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
        let mut stream = ctl_endpoint::connect(&self.socket).await?;
        let request = crate::with_reason(req, self.reason.as_deref());
        write_msg(&mut stream, &CtlHello { agent: self.agent.clone(), request }).await?;
        let (rd, mut wr) = tokio::io::split(stream);
        let (in_tx, mut in_rx) = mpsc::channel::<Input>(16);
        let (resp_tx, resp_rx) = mpsc::channel::<CtlResponse>(16);
        tokio::spawn(async move {
            while let Some(input) = in_rx.recv().await {
                if write_msg(&mut wr, &input).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        tokio::spawn(async move {
            let mut reader = FrameReader::new(rd);
            while let Ok(Some(resp)) = reader.next::<CtlResponse>().await {
                if resp_tx.send(resp).await.is_err() {
                    break;
                }
            }
        });
        Ok(CtlClient { tx: in_tx, rx: resp_rx })
    }
}

