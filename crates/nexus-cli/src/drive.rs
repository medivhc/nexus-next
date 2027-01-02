//! `nexus drive`：工作区（M4.1）。路径写作 `<工作区>:/<路径>`。

use crate::{doc, fail, fail_wire, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_wire::{CtlRequest, CtlResponse, DriveRequest, DriveResponse, Input, NetWorkspaceReport, NetWorkspaceViewState, NetWorkspacePeerState, WorkspaceInfo};
use serde_json::{json, Value};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt};

#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "drive_delivery.rs"]
mod delivery;

#[derive(Subcommand, Debug)]
pub enum DriveCmd {
    /// 本机所有者批准固定快照的 HTTPS 来源（只登记，不下载）。
    #[cfg(any(target_os = "linux", target_os = "android"))]
    Source {
        #[command(subcommand)]
        cmd: crate::source_authority::SourceCmd,
    },
    /// 创建一个空的工作区
    ///
    /// 例：nexus drive create work
    Create {
        /// 工作区名：小写字母、数字、连字符
        ws: String,
        /// 保存完整副本的设备，可以写多次；不写时用网络里开了 serve 的设备
        #[arg(long = "replica", value_name = "设备")]
        replicas: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 本机作为存储设备：保存登记到这里的工作区的完整副本（锚点通常开着）
    Serve {
        /// on、off 或 status
        #[arg(value_parser = ["on", "off", "status"])]
        state: String,
        #[arg(long)]
        json: bool,
    },
    /// 和存储设备同步：取回新的提交和目录结构（文件内容用到时再取），推送本机的提交，或报告分叉
    ///
    /// 例：nexus drive sync work（新设备上第一次打开工作区也用它）
    Sync {
        ws: String,
        #[arg(long)]
        json: bool,
    },
    /// 分叉时把存储设备上的提交合并进来：两边都改了的文件保留本机的版本，对方的另存为 <文件>.conflict-<设备>
    Merge {
        ws: String,
        #[arg(long)]
        json: bool,
    },
    /// 数据在哪里：副本、是否已同步、未提交的改动、本机有多少内容
    ///
    /// 例：nexus drive where work:/data
    Where {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// 本机所有者无路径时列出已知网络工作区；agent 只列获准的本机工作区。或列工作区目录。
    ///
    /// 例：nexus drive ls；nexus drive ls work:/src
    Ls {
        /// <工作区>:/<路径>；不写时列出工作区
        path: Option<String>,
        /// 看某次提交（提交号或至少 8 位的前缀），默认看还没提交的工作树
        #[arg(long, value_name = "提交号")]
        at: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 发现网络里其他已知存储设备的工作区；只查询，不同步（仅本机所有者）
    Discover {
        #[arg(long)]
        json: bool,
    },
    /// 输出文件内容（可以只读一段）
    ///
    /// 例：nexus drive cat work:/src/main.rs；nexus drive cat work:/big.bin --offset 1048576 --length 4096
    Cat {
        path: String,
        #[arg(long, value_name = "提交号")]
        at: Option<String>,
        /// 从第几个字节开始
        #[arg(long, default_value_t = 0)]
        offset: u64,
        /// 读多少字节，默认读到末尾
        #[arg(long)]
        length: Option<u64>,
    },
    /// 把标准输入写成工作区里的一个文件（新建或覆盖，中间的目录自动建立）
    ///
    /// 例：echo hi | nexus drive put work:/notes/hi.txt
    Put {
        path: String,
        /// 设可执行位
        #[arg(long)]
        exec: bool,
        #[arg(long)]
        json: bool,
    },
    /// 把本地目录或单个普通文件导入工作区（保留可执行位；目录内符号链接不跟随）
    ///
    /// 单文件的目标写完整的新文件路径；work:/ 使用源文件名；操作前检查目标不存在（要求独占工作树）。
    /// 例：nexus drive import ~/src/nexus-next work:/；nexus drive import ./photo.jpg work:/photos/photo.jpg
    Import {
        /// 本地目录或单个普通文件
        dir: String,
        /// 放到工作区的哪里，例如 work:/ 或 work:/vendor/x
        dest: String,
        /// 排除模式（可重复；支持 *、?、**，不支持反选）
        #[arg(long, value_name = "模式")]
        exclude: Vec<String>,
        /// 显式读取排除规则文件（每行一条）
        #[arg(long, value_name = "文件")]
        exclude_from: Option<String>,
        /// 仅本地统计，不联系 daemon，不写工作区
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// 把指定提交里的工作区目录交付到本地专用目录（Linux）
    Deliver {
        /// <工作区>:/<目录>
        path: String,
        dest: std::path::PathBuf,
        /// 要交付的完整提交号
        #[arg(long)]
        at: String,
        /// 现有交付目录对应的完整提交号（增量更新时指定）
        #[arg(long)]
        from: Option<String>,
        /// JSON 文件：按快照相对路径列出可选的 HTTP 或 Workspace 来源
        #[arg(long)]
        sources: Option<std::path::PathBuf>,
        /// 仅对不超过 16 MiB 的相邻 HTTP 候选，首路连续 3 秒无数据时最多两路竞速
        #[arg(long)]
        race: bool,
        /// 同时尝试的文件数（1 到 8；默认串行；仅并行首个 HTTP 来源，不与 --race 同用）
        #[arg(long, default_value_t = 1)]
        jobs: u8,
        /// 并行批次声明的 HTTP 响应体总预算（MiB，1 到 128；--jobs 大于 1 时必填，不是线路流量或内存上限）
        #[arg(long)]
        parallel_body_budget_mib: Option<u16>,
        #[arg(long)]
        json: bool,
    },
    /// 本机所有者显式批准固定来源和网卡的单次目录交付（Linux）
    #[cfg(target_os = "linux")]
    DeliverBound {
        path: String,
        dest: std::path::PathBuf,
        #[arg(long)]
        at: String,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        sources: std::path::PathBuf,
        /// 从本机私有 profile 中读取 bound-egress-<policy>.json
        #[arg(long)]
        policy: String,
        /// 必须显式批准；不能由来源清单或 Agent 授权代替
        #[arg(long)]
        approve_bound_egress: bool,
        #[arg(long)]
        race: bool,
        #[arg(long, default_value_t = 1)]
        jobs: u8,
        #[arg(long)]
        parallel_body_budget_mib: Option<u16>,
        #[arg(long)]
        json: bool,
    },
    /// 把工作区（或其中一个目录）挂到一个空目录上（Linux）；在前台运行，fusermount -u 或 Ctrl-C 卸载
    ///
    /// 挂载里的写入只落本机，用 nexus drive commit 提交。
    /// 例：nexus drive mount work:/ ~/work
    Mount {
        path: String,
        /// 挂载点：已经存在的空目录
        dir: String,
        /// 挂载期间记录读了哪些文件，卸载时保存成这个名字的预读清单
        #[arg(long, value_name = "名字")]
        record: Option<String>,
    },
    /// 记录这台设备读了工作区的哪些文件，得到预读清单（交给存储设备，别的设备可以按它预读）
    ///
    /// 例：nexus drive record work --name build；构建；nexus drive record work --stop
    Record {
        ws: String,
        /// 清单的名字
        #[arg(long, default_value = "default", conflicts_with = "stop")]
        name: String,
        /// 结束记录，保存清单
        #[arg(long)]
        stop: bool,
        #[arg(long)]
        json: bool,
    },
    /// 把文件内容提前取到本机：按预读清单，或者 --all 取整个工作区
    Prefetch {
        ws: String,
        /// 预读清单的名字（默认 default）
        #[arg(long, value_name = "名字", conflicts_with = "all")]
        profile: Option<String>,
        /// 取整个工作区（之后可以离线用）
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// 删除文件（目录要加 -r）
    Rm {
        path: String,
        #[arg(short = 'r', long)]
        recursive: bool,
        #[arg(long)]
        json: bool,
    },
    /// 列出还没提交的改动
    Status {
        ws: String,
        #[arg(long)]
        json: bool,
    },
    /// 把还没提交的改动生成一次提交
    ///
    /// 例：nexus drive commit work -m "整理目录"
    Commit {
        ws: String,
        #[arg(short = 'm', long, default_value = "")]
        message: String,
        #[arg(long)]
        json: bool,
    },
    /// 提交历史，新的在前
    Log {
        ws: String,
        #[arg(long)]
        json: bool,
    },
    /// 改名或移动（同一个工作区里）：目标是非空目录时拒绝
    ///
    /// 例：nexus drive mv work:/a.txt work:/b.txt
    Mv {
        from: String,
        to: String,
        #[arg(long)]
        json: bool,
    },
    /// 复制文件或目录（同一个工作区里）：内容按对象共享，复制目录不搬字节
    ///
    /// 例：nexus drive cp work:/src work:/src-备份
    Cp {
        from: String,
        to: String,
        #[arg(long)]
        json: bool,
    },
    /// 新建空目录（中间的目录自动建立）
    ///
    /// 例：nexus drive mkdir work:/notes/2026/12
    Mkdir {
        path: String,
        #[arg(long)]
        json: bool,
    },
    /// 设文件的可执行位（--off 清掉）
    ///
    /// 例：nexus drive chmod work:/build.sh --exec
    Chmod {
        path: String,
        /// 设上可执行位
        #[arg(long)]
        exec: bool,
        /// 清掉可执行位
        #[arg(long)]
        off: bool,
        #[arg(long)]
        json: bool,
    },
    /// 删除工作区的登记（本机）。存储设备上删掉后，网络里也查不到它了；内容对象不回收
    ///
    /// 例：nexus drive delete bench
    Delete {
        ws: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// 副本：查看、增加、去掉保存完整副本的设备；存储设备之间对齐
    ///
    /// 例：nexus drive replica ls work；nexus drive replica add work nas
    Replica {
        #[command(subcommand)]
        cmd: ReplicaCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum ReplicaCmd {
    /// 每个副本的状态：和本机一致、落后、领先、分叉、连不上；副本不够时提醒
    Ls {
        ws: String,
        #[arg(long)]
        json: bool,
    },
    /// 加一个保存完整副本的设备（要开着 serve）：在它上面登记，把完整的内容交给它
    Add {
        ws: String,
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// 不再把这个设备当副本（它上面已有的内容不删）
    Rm {
        ws: String,
        device: String,
        /// 去掉后只剩本机时也去掉
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// 本机作为存储设备时，马上和其他存储设备对齐（平时每 5 分钟一次）
    Sync {
        #[arg(long)]
        json: bool,
    },
}

/// 一次请求、一次回应。
async fn ask<C: Ctl>(ctl: &C, req: DriveRequest) -> Result<DriveResponse, Failure> {
    let mut s = ctl.open(CtlRequest::Drive(req)).await.map_err(unreachable)?;
    match s.rx.recv().await {
        Some(CtlResponse::Drive(r)) => Ok(r),
        Some(CtlResponse::Error(e)) => Err(Failure::Wire(e)),
        _ => Err(Failure::Other(EXIT_INTERNAL, "internal", "常驻程序的回应无法理解".into())),
    }
}

enum Failure {
    Wire(nexus_wire::WireError),
    Other(i32, &'static str, String),
}

fn unreachable(e: std::io::Error) -> Failure {
    Failure::Other(EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", format!("连不上本机的常驻程序（{e}）"))
}

impl Failure {
    fn report<K: Sink>(self, sink: &mut K) -> i32 {
        match self {
            Failure::Wire(e) => fail_wire(sink, &e),
            Failure::Other(code, kind, msg) => fail(sink, code, kind, &msg),
        }
    }
}

/// 写一个文件的内容从哪里来。本地文件同步读：导入时逐个文件读，不需要后台线程（仿真里也是确定的）。
enum Source<'a, R> {
    Stream(&'a mut R),
    File(std::fs::File),
}

impl<R: AsyncRead + Unpin> Source<'_, R> {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Source::Stream(r) => r.read(buf).await,
            Source::File(f) => std::io::Read::read(f, buf),
        }
    }
}

/// 写一个文件：内容来自 `input`。
async fn put<C: Ctl, R: AsyncRead + Unpin>(ctl: &C, path: &str, exec: bool, mut input: Source<'_, R>) -> Result<DriveResponse, Failure> {
    let mut s = ctl.open(CtlRequest::Drive(DriveRequest::Put { path: path.to_string(), exec })).await.map_err(unreachable)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = input.read(&mut buf).await.map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("读不了输入：{e}")))?;
        let msg = if n == 0 { Input::CloseStdin } else { Input::Stdin(buf[..n].to_vec()) };
        if s.tx.send(msg).await.is_err() || n == 0 {
            break;
        }
    }
    match s.rx.recv().await {
        Some(CtlResponse::Drive(r)) => Ok(r),
        Some(CtlResponse::Error(e)) => Err(Failure::Wire(e)),
        _ => Err(Failure::Other(EXIT_INTERNAL, "internal", "常驻程序的回应无法理解".into())),
    }
}

/// Local binary-only bound delivery entry; generic dispatch always denies it.
#[cfg(target_os = "linux")]
pub async fn run_bound_owner(profile: &Path, cmd: &DriveCmd, as_agent: bool, sink: &mut impl Sink) -> i32 {
    let DriveCmd::DeliverBound { path, dest, at, from, sources, policy, approve_bound_egress,
        race, jobs, parallel_body_budget_mib, json } = cmd else {
        return fail(sink, crate::EXIT_DENIED, "denied", "绑定交付必须走本机所有者入口");
    };
    if as_agent || !*approve_bound_egress {
        return fail(sink, crate::EXIT_DENIED, "denied", "绑定交付需要本机所有者明确批准");
    }
    let (ctx, raw) = match crate::source_authority::PinnedSourceAuthority::open_bound_egress(profile, policy).await {
        Ok(result) => result,
        Err(_) => return fail(sink, crate::EXIT_DENIED, "denied", "本机绑定交付授权未确认"),
    };
    match delivery::deliver_bound_owner((&ctx, raw), path, dest, at, from.as_deref(), sources,
        (*race, *jobs, *parallel_body_budget_mib)).await {
        Ok(report) => {
            let text = if *json {
                let mut value = serde_json::to_value(&report).expect("交付报告可序列化");
                value["schema"] = json!(JSON_SCHEMA);
                doc(value)
            } else {
                report.summary()
            };
            sink.out(text.as_bytes());
            0
        }
        Err(f) => f.report(sink),
    }
}

pub(crate) async fn run<C: Ctl, R: AsyncRead + Unpin, K: Sink>(cmd: &DriveCmd, ctl: &C, stdin: &mut R, sink: &mut K) -> i32 {
    let (result, json) = match cmd {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        DriveCmd::Source { .. } => return fail(sink, crate::EXIT_DENIED, "denied", "来源授权必须走本机所有者入口"),
        #[cfg(target_os = "linux")]
        DriveCmd::DeliverBound { .. } => return fail(sink, crate::EXIT_DENIED, "denied", "绑定交付必须走本机所有者入口"),
        DriveCmd::Cat { path, at, offset, length } => return cat(ctl, path, at.clone(), *offset, *length, sink).await,
        #[cfg(target_os = "linux")]
        DriveCmd::Deliver { path, dest, at, from, sources, race, jobs, parallel_body_budget_mib, json } => {
            return match delivery::deliver_configured(ctl, path, dest, at, from.as_deref(), sources.as_deref(), (*race, *jobs, *parallel_body_budget_mib)).await {
                Ok(report) => {
                    let text = if *json {
                        let mut value = serde_json::to_value(&report).expect("交付报告可序列化");
                        value["schema"] = json!(JSON_SCHEMA);
                        doc(value)
                    } else {
                        report.summary()
                    };
                    sink.out(text.as_bytes());
                    0
                }
                Err(f) => f.report(sink),
            };
        }
        #[cfg(not(target_os = "linux"))]
        DriveCmd::Deliver { .. } => return fail(sink, crate::EXIT_USAGE, "usage", "目录交付只在 Linux 上运行"),
        DriveCmd::Mount { .. } => return fail(sink, crate::EXIT_USAGE, "usage", "挂载只能在真实设备上运行（Linux）"),
        DriveCmd::Import { dir, dest, exclude, exclude_from, dry_run, json } => {
            let mut patterns = exclude.clone();
            if let Some(path) = exclude_from {
                use std::io::Read;
                let mut text = String::new();
                let result = std::fs::File::open(path).and_then(|f| f.take(65_537).read_to_string(&mut text));
                if let Err(e) = result {
                    return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("读不了排除规则文件 {path}：{e}"));
                }
                if text.len() > 65_536 {
                    return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "排除规则文件最多 64 KiB");
                }
                patterns.extend(text.lines().map(str::to_owned));
            }
            let matcher = match nexus_drive_core::exclude::Exclude::new(patterns) {
                Ok(matcher) => matcher,
                Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &e),
            };
            match import(ctl, dir, dest, &matcher, *dry_run).await {
                Ok((files, bytes, excluded)) => {
                    let text = if *json {
                        if exclude.is_empty() && exclude_from.is_none() && !*dry_run {
                            doc(json!({ "schema": JSON_SCHEMA, "files": files, "bytes": bytes }))
                        } else {
                            doc(json!({ "schema": JSON_SCHEMA, "files": files, "bytes": bytes, "excluded_entries": excluded, "dry_run": dry_run }))
                        }
                    } else if *dry_run {
                        format!("将导入 {files} 个文件，{bytes} 字节（跳过 {excluded} 个入口）；没有联系常驻程序或写入工作区\n")
                    } else if matcher.is_empty() {
                        format!("导入了 {files} 个文件，{bytes} 字节（还没提交：nexus drive commit）\n")
                    } else {
                        format!("导入了 {files} 个文件，{bytes} 字节（跳过 {excluded} 个入口；还没提交）\n")
                    };
                    sink.out(text.as_bytes());
                    return 0;
                }
                Err(f) => return f.report(sink),
            }
        }
        DriveCmd::Put { path, exec, json } => (put(ctl, path, *exec, Source::Stream(stdin)).await, *json),
        DriveCmd::Create { ws, replicas, json } => {
            let created = ask(ctl, DriveRequest::Create { ws: ws.clone(), replicas: replicas.clone() }).await;
            if let Ok(DriveResponse::Created { ws }) = &created {
                // 创建后说清楚副本在哪里，副本不够时提醒（R230）。
                if let Ok(DriveResponse::Replicas(r)) = ask(ctl, DriveRequest::Replicas { ws: ws.clone() }).await {
                    sink.out(created_text(&r, *json).as_bytes());
                    return 0;
                }
            }
            (created, *json)
        }
        DriveCmd::Serve { state, json } => {
            let on = match state.as_str() {
                "on" => Some(true),
                "off" => Some(false),
                _ => None,
            };
            (ask(ctl, DriveRequest::Serve { on }).await, *json)
        }
        DriveCmd::Sync { ws, json } => (ask(ctl, DriveRequest::Sync { ws: ws.clone() }).await, *json),
        DriveCmd::Merge { ws, json } => (ask(ctl, DriveRequest::Merge { ws: ws.clone() }).await, *json),
        DriveCmd::Where { path, json } => (ask(ctl, DriveRequest::Where { path: path.clone() }).await, *json),
        DriveCmd::Discover { json } => (ask(ctl, DriveRequest::Discover).await, *json),
        DriveCmd::Ls { path: None, json, .. } => (ask(ctl, DriveRequest::ListNet).await, *json),
        DriveCmd::Ls { path: Some(path), at, json } => {
            (ask(ctl, DriveRequest::Ls { path: path.clone(), at: at.clone() }).await, *json)
        }
        DriveCmd::Rm { path, recursive, json } => {
            (ask(ctl, DriveRequest::Rm { path: path.clone(), recursive: *recursive }).await, *json)
        }
        DriveCmd::Status { ws, json } => (ask(ctl, DriveRequest::Status { ws: ws.clone() }).await, *json),
        DriveCmd::Commit { ws, message, json } => {
            (ask(ctl, DriveRequest::Commit { ws: ws.clone(), message: message.clone() }).await, *json)
        }
        DriveCmd::Log { ws, json } => (ask(ctl, DriveRequest::Log { ws: ws.clone() }).await, *json),
        DriveCmd::Mv { from, to, json } => (ask(ctl, DriveRequest::Rename { from: from.clone(), to: to.clone() }).await, *json),
        DriveCmd::Cp { from, to, json } => (ask(ctl, DriveRequest::Copy { from: from.clone(), to: to.clone() }).await, *json),
        DriveCmd::Mkdir { path, json } => (ask(ctl, DriveRequest::Mkdir { path: path.clone() }).await, *json),
        DriveCmd::Chmod { path, exec, off, json } => {
            (ask(ctl, DriveRequest::Chmod { path: path.clone(), exec: *exec && !*off }).await, *json)
        }
        DriveCmd::Delete { ws, force, json } => (ask(ctl, DriveRequest::Delete { ws: ws.clone(), force: *force }).await, *json),
        DriveCmd::Replica { cmd } => match cmd {
            ReplicaCmd::Ls { ws, json } => (ask(ctl, DriveRequest::Replicas { ws: ws.clone() }).await, *json),
            ReplicaCmd::Add { ws, device, json } => {
                (ask(ctl, DriveRequest::ReplicaAdd { ws: ws.clone(), device: device.clone() }).await, *json)
            }
            ReplicaCmd::Rm { ws, device, force, json } => {
                (ask(ctl, DriveRequest::ReplicaRemove { ws: ws.clone(), device: device.clone(), force: *force }).await, *json)
            }
            ReplicaCmd::Sync { json } => (ask(ctl, DriveRequest::Reconcile).await, *json),
        },
        DriveCmd::Record { ws, name, stop, json } => {
            let name = (!stop).then(|| name.clone());
            (ask(ctl, DriveRequest::Record { ws: ws.clone(), name }).await, *json)
        }
        DriveCmd::Prefetch { ws, profile, all, json } => {
            (ask(ctl, DriveRequest::Prefetch { ws: ws.clone(), profile: profile.clone(), all: *all }).await, *json)
        }
    };
    match result {
        Ok(r) => {
            sink.out(render(&r, json).as_bytes());
            0
        }
        Err(f) => f.report(sink),
    }
}

fn local_workspace_json(list:&[WorkspaceInfo])->Vec<Value> {
    list.iter().map(|w|json!({
        "name": w.name, "head": w.head, "changes": w.changes,
        "agents": w.agents.iter().map(|a|json!({ "agent": a.agent, "agent_key": a.agent_key, "changes": a.changes })).collect::<Vec<_>>(),
    })).collect()
}

fn render_net_workspaces(report:&NetWorkspaceReport)->String {
    let status=match report.state {
        NetWorkspaceViewState::Complete=>"本次名册内均已回应",
        NetWorkspaceViewState::Partial=>"部分结果，未回应或超出预算的设备状态未知",
        NetWorkspaceViewState::NotJoined=>"尚未入网，仅本机",
        NetWorkspaceViewState::RosterChanged=>"查询时名册改变，已丢弃远端结果，请重试",
    };
    let mut text=format!("网络工作区（{status}；仅登记元数据，不证明完整副本）\n");
    for w in &report.workspaces {
        let heads=w.holders.iter().map(|h|h.head.as_deref()).collect::<std::collections::BTreeSet<_>>();
        text.push_str(&format!("{}{}\n",w.name,if heads.len()>1 {"（各设备已知头不同；不判定最新）"} else {""}));
        for h in &w.holders {
            let head=h.head.as_deref().map_or("（没有提交）",|head|head.get(..12).unwrap_or(head));
            let device=if h.local {format!("本机 ({})",h.device)} else {h.device.clone()};
            text.push_str(&format!("  {device}{}  {head}\n",if h.serving {"（存储已开启）"}else{""}));
        }
        if let Some(local)=report.local.iter().find(|l|l.name==w.name) {
            text.push_str(&format!("  本机未提交的改动 {}\n",local.changes));
            for a in &local.agents {text.push_str(&format!("    agent {} 未提交的改动 {}\n",a.agent,a.changes));}
        }
    }
    if report.workspaces.is_empty() {
        text.push_str("本次未发现已知工作区。\n");
    }
    for p in &report.peers {
        let label=match p.state {
            NetWorkspacePeerState::Observed=>continue,
            NetWorkspacePeerState::Unreachable=>"未能联系",
            NetWorkspacePeerState::Error=>"查询失败或回应无效",
            NetWorkspacePeerState::BudgetExceeded=>"查询预算耗尽",
            NetWorkspacePeerState::InventoryLimit=>"工作区数量超出预算",
        };
        text.push_str(&format!("{}：{label}（状态未知）\n",p.device));
    }
    if report.omitted_peers>0 {text.push_str(&format!("另有 {} 台设备未列出（状态未知）\n",report.omitted_peers));}
    if report.omitted_local>0 {
        text.push_str("部分本机工作区未纳入网络视图；本机列表：\n");
        // Preserve the original local text if the combined network frame was bounded.
        text.push_str(&render(&DriveResponse::Workspaces(report.local.clone()),false));
    }
    text
}

fn render(r: &DriveResponse, json: bool) -> String {
    let v: Value = match r {
        DriveResponse::Created { ws } => {
            if !json {
                return format!("已创建工作区 {ws}\n");
            }
            json!({ "workspace": ws })
        }
        DriveResponse::Workspaces(list) => {
            if !json {
                if list.is_empty() {
                    return "没有工作区（nexus drive create <名字>）\n".into();
                }
                return list
                    .iter()
                    .map(|w| {
                        let head = w.head.as_deref().map_or("（没有提交）".to_string(), |h| h[..12].to_string());
                        let mut line = format!("{:<20} {:<14} 未提交的改动 {}\n", w.name, head, w.changes);
                        for a in &w.agents {
                            line.push_str(&format!("  agent {} 未提交的改动 {}\n", a.agent, a.changes));
                        }
                        line
                    })
                    .collect();
            }
            json!({ "workspaces": local_workspace_json(list) })
        }
        DriveResponse::NetWorkspaces(report) => {
            if !json { return render_net_workspaces(report); }
            // Legacy clients and MCP can still consume the exact local rows.
            json!({
                "workspaces": local_workspace_json(&report.local),
                "network_workspaces": report.workspaces,
                "network_view": {
                    "state": report.state, "roster_version": report.roster_version,
                    "peers": report.peers, "omitted_peers": report.omitted_peers, "omitted_local": report.omitted_local,
                }
            })
        }
        DriveResponse::Discovered(nodes) => {
            if !json {
                use nexus_wire::DriveDiscoveryState;
                if nodes.is_empty() {
                    return "名册里没有其他设备；未查询本机工作区（nexus drive ls）\n".into();
                }
                let mut text = String::new();
                for node in nodes {
                    let state = match node.state {
                        DriveDiscoveryState::Serving if node.workspaces.is_empty() => "在线，没有可发现的工作区",
                        DriveDiscoveryState::Serving => "在线，提供工作区副本",
                        DriveDiscoveryState::NotServing => "在线，未开启存储服务",
                        DriveDiscoveryState::Unreachable => "未能联系（结果未知）",
                        DriveDiscoveryState::Error => "查询失败（结果未知）",
                    };
                    text.push_str(&format!("{}：{}\n", node.device, state));
                    for ws in &node.workspaces {
                        let head = ws.head.as_deref().unwrap_or("（没有提交）");
                        text.push_str(&format!("  {}  {}\n", ws.name, head));
                    }
                }
                return text;
            }
            json!({ "nodes": nodes })
        }
        DriveResponse::Entries { path, entries } => {
            if !json {
                return entries
                    .iter()
                    .map(|e| match e.kind.as_str() {
                        "dir" => format!("{}/\n", e.name),
                        "symlink" => format!("{} -> {}\n", e.name, e.target.as_deref().unwrap_or_default()),
                        _ => format!("{:<40} {:>12}{}\n", e.name, e.size, if e.exec { "  可执行" } else { "" }),
                    })
                    .collect();
            }
            let entries: Vec<Value> = entries
                .iter()
                .map(|e| {
                    let mut v = json!({ "name": e.name, "kind": e.kind, "size": e.size, "exec": e.exec });
                    if let Some(t) = &e.target {
                        v["target"] = json!(t);
                    }
                    if let Some(content) = e.content {
                        v["content"] = json!(nexus_drive_core::Hash(content).to_string());
                    }
                    v
                })
                .collect();
            json!({ "path": path, "entries": entries })
        }
        DriveResponse::Written { path, size } => {
            if !json {
                return format!("已写入 {path}（{size} 字节，还没提交）\n");
            }
            json!({ "path": path, "size": size })
        }
        DriveResponse::Removed { path } => {
            if !json {
                return format!("已删除 {path}（还没提交）\n");
            }
            json!({ "removed": path })
        }
        // 只有挂载用这两个请求。
        DriveResponse::Done { path } => {
            if !json {
                return format!("{path}（还没提交）\n");
            }
            json!({ "path": path })
        }
        DriveResponse::Stamp { tree } => json!({ "tree": nexus_drive_core::Hash(*tree).to_string() }),
        DriveResponse::Recording { name } => {
            if !json {
                return format!("开始记录预读清单 {name}；读完后 nexus drive record <工作区> --stop\n");
            }
            json!({ "recording": name })
        }
        DriveResponse::Profile { name, files, saved_to } => {
            if !json {
                let place = if saved_to.is_empty() { "只在本机（没有交给存储设备）".to_string() } else { format!("已交给 {}", saved_to.join("、")) };
                return format!("预读清单 {name}：{} 个文件，{place}\n", files.len());
            }
            json!({ "profile": name, "files": files, "saved_to": saved_to })
        }
        DriveResponse::Prefetched(p) => {
            if !json {
                return format!(
                    "{} 个文件，{} 字节；这次取到 {} 字节，现在都在本机\n",
                    p.files, p.total_bytes, p.fetched_bytes
                );
            }
            json!({ "files": p.files, "fetched_bytes": p.fetched_bytes, "total_bytes": p.total_bytes, "local_bytes": p.local_bytes })
        }
        DriveResponse::Changes(list) => {
            if !json {
                if list.is_empty() {
                    return "没有未提交的改动\n".into();
                }
                let mark = |k: &str| match k {
                    "added" => "新增",
                    "modified" => "修改",
                    _ => "删除",
                };
                return list.iter().map(|c| format!("{}  {}\n", mark(&c.kind), c.path)).collect();
            }
            json!({ "changes": list.iter().map(|c| json!({ "kind": c.kind, "path": c.path })).collect::<Vec<_>>() })
        }
        DriveResponse::Committed { commit, sync } => {
            if !json {
                return format!("已提交 {}；{}", &commit[..12], sync_text(sync));
            }
            json!({ "commit": commit, "sync": sync_json(sync) })
        }
        DriveResponse::Serving { on } => {
            if !json {
                return if *on { "本机是存储设备：保存登记到这里的工作区的完整副本\n".into() } else { "本机不是存储设备\n".into() };
            }
            json!({ "serving": on })
        }
        DriveResponse::Synced(r) => {
            if !json {
                return sync_text(r);
            }
            sync_json(r)
        }
        DriveResponse::Merged { commit, conflicts, sync } => {
            if !json {
                let mut t = format!("已合并 {}", &commit[..12]);
                if !conflicts.is_empty() {
                    t.push_str(&format!("；冲突（本机的版本保留，对方的另存为 .conflict-*）：{}", conflicts.join("、")));
                }
                return format!("{t}；{}", sync_text(sync));
            }
            json!({ "commit": commit, "conflicts": conflicts, "sync": sync_json(sync) })
        }
        DriveResponse::Where(w) => {
            if !json {
                let place = if w.replicas.is_empty() {
                    "只在本机（没有存储设备）".to_string()
                } else if w.synced {
                    format!("已同步到 {}", w.replicas.join("、"))
                } else {
                    format!("还没同步到 {}：最新的提交只在本机", w.replicas.join("、"))
                };
                let pct = (w.local_bytes * 100).checked_div(w.total_bytes).unwrap_or(100);
                return format!(
                    "{}\n  {place}\n  未提交的改动 {}\n  内容 {} 字节，本机有 {} 字节（{pct}%）\n",
                    w.path, w.uncommitted, w.total_bytes, w.local_bytes
                );
            }
            json!({
                "path": w.path, "replicas": w.replicas, "synced": w.synced, "uncommitted": w.uncommitted,
                "total_bytes": w.total_bytes, "local_bytes": w.local_bytes,
            })
        }
        DriveResponse::Deleted { ws } => {
            if !json {
                return format!("已删除工作区 {ws}（内容对象还在对象存储里，暂不回收）\n");
            }
            json!({ "deleted": ws })
        }
        DriveResponse::Log(list) => {
            if !json {
                return list
                    .iter()
                    .map(|c| {
                        // 作者：设备，agent 提交的再写上是哪个 agent（R199）。
                        let who = match &c.agent {
                            Some(a) => format!("{}/{a}", c.device),
                            None => c.device.clone(),
                        };
                        format!("{}  {:<12} {}\n", &c.commit[..12], who, c.message)
                    })
                    .collect();
            }
            json!({ "commits": list.iter().map(|c| json!({
                "commit": c.commit, "message": c.message, "device": c.device, "time_ms": c.time_ms,
                "agent": c.agent, "agent_key": c.agent_key,
            })).collect::<Vec<_>>() })
        }
        DriveResponse::Replicas(r) => {
            if !json {
                return replicas_text(r);
            }
            replicas_json(r)
        }
        DriveResponse::Reconciled(list) => {
            if !json {
                if list.is_empty() {
                    return "没有要对齐的：本机不是存储设备，或者没有其他存储设备登记了同样的工作区\n".into();
                }
                return list
                    .iter()
                    .map(|r| {
                        let what = match r.state.as_str() {
                            "same" => "一致",
                            "pulled" => "已取到对方更新的提交",
                            "pushed" => "已补给对方",
                            "diverged" => "分叉",
                            _ => "连不上",
                        };
                        if r.message.is_empty() || r.state == "pulled" || r.state == "pushed" {
                            format!("{}  {:<12} {what}\n", r.ws, r.device)
                        } else {
                            format!("{}  {:<12} {what}：{}\n", r.ws, r.device, r.message)
                        }
                    })
                    .collect();
            }
            json!({ "results": list.iter().map(|r| json!({ "ws": r.ws, "device": r.device, "state": r.state, "message": r.message })).collect::<Vec<_>>() })
        }
    };
    let mut v = v;
    v["schema"] = json!(JSON_SCHEMA);
    doc(v)
}

fn replicas_json(r: &nexus_wire::DriveReplicas) -> Value {
    json!({
        "ws": r.ws, "head": r.head, "candidates": r.candidates, "warning": r.warning,
        "replicas": r.replicas.iter().map(|x| json!({ "device": x.device, "state": x.state, "head": x.head })).collect::<Vec<_>>(),
    })
}

fn replica_state_text(state: &str) -> &'static str {
    match state {
        "same" => "和本机一致",
        "behind" => "比本机旧（下次同步补齐）",
        "ahead" => "有本机没有的提交（nexus drive sync）",
        "diverged" => "和本机分叉（sync 后 merge）",
        "empty" => "还没有提交",
        "missing" => "没有登记这个工作区",
        "not_serving" => "没有开 serve",
        _ => "连不上",
    }
}

fn replicas_text(r: &nexus_wire::DriveReplicas) -> String {
    let mut t = format!("{} 的副本\n", r.ws);
    for x in &r.replicas {
        t.push_str(&format!("  {:<12} {}\n", x.device, replica_state_text(&x.state)));
    }
    if r.replicas.is_empty() {
        t.push_str("  （没有）\n");
    }
    if !r.candidates.is_empty() {
        t.push_str(&format!("  可以加为副本的设备：{}\n", r.candidates.join("、")));
    }
    if !r.warning.is_empty() {
        t.push_str(&format!("提醒：{}\n", r.warning));
    }
    t
}

/// 创建后：工作区、副本、提醒。
fn created_text(r: &nexus_wire::DriveReplicas, json: bool) -> String {
    let devices: Vec<&str> = r.replicas.iter().map(|x| x.device.as_str()).collect();
    if json {
        return doc(json!({ "schema": JSON_SCHEMA, "workspace": r.ws, "replicas": devices, "warning": r.warning }));
    }
    let mut t = if devices.is_empty() {
        format!("已创建工作区 {}\n", r.ws)
    } else {
        format!("已创建工作区 {}，副本：{}\n", r.ws, devices.join("、"))
    };
    if !r.warning.is_empty() {
        t.push_str(&format!("提醒：{}\n", r.warning));
    }
    t
}

fn sync_json(r: &nexus_wire::DriveSyncReport) -> Value {
    json!({ "state": r.state, "head": r.head, "remote": r.remote, "message": r.message })
}

fn sync_text(r: &nexus_wire::DriveSyncReport) -> String {
    let what = match r.state.as_str() {
        "local" => "只在本机（没有存储设备）",
        "same" => "和存储设备一致",
        "pulled" => "已取回存储设备上的提交",
        "pushed" => "已推送到存储设备",
        "diverged" => "分叉",
        "missing" => "存储设备上已经没有这个工作区",
        _ => "存储设备连不上",
    };
    if r.message.is_empty() || r.state == "local" {
        format!("{what}\n")
    } else {
        format!("{what}：{}\n", r.message)
    }
}

async fn cat<C: Ctl, K: Sink>(ctl: &C, path: &str, at: Option<String>, offset: u64, length: Option<u64>, sink: &mut K) -> i32 {
    let req = DriveRequest::Cat { path: path.to_string(), at, offset, length };
    let mut s = match ctl.open(CtlRequest::Drive(req)).await {
        Ok(s) => s,
        Err(e) => return unreachable(e).report(sink),
    };
    loop {
        match s.rx.recv().await {
            Some(CtlResponse::Ok) => {}
            Some(CtlResponse::PipeData(b)) => sink.out(&b),
            Some(CtlResponse::PipeEnd) => return 0,
            Some(CtlResponse::Error(e)) => return fail_wire(sink, &e),
            _ => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        }
    }
}

/// 把本地目录导入：先确认工作区存在，再逐个写入文件和符号链接。返回（文件数，字节数）。
async fn import<C: Ctl>(
    ctl: &C, dir: &str, dest: &str, matcher: &nexus_drive_core::exclude::Exclude, dry_run: bool,
) -> Result<(u64, u64, u64), Failure> {
    let base: nexus_drive_core::path::DrivePath =
        dest.parse().map_err(|m: String| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", m))?;
    let root = Path::new(dir);
    if root.is_file() {
        let md = std::fs::symlink_metadata(root).map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("{}：{e}", root.display())))?;
        if !md.is_file() {
            return Err(Failure::Other(EXIT_INVALID_INPUT, "invalid_input", "单文件导入不跟随符号链接".into()));
        }
        let name = root.file_name().and_then(|n| n.to_str()).filter(|n| nexus_drive_core::path::valid_part(n))
            .ok_or_else(|| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", "无效或非 UTF-8 的工作区文件名".into()))?;
        if matcher.matches(name, false) {
            return Ok((0, 0, 1));
        }
        let mut target = base;
        if target.parts.is_empty() {
            target.parts.push(name.to_owned());
        }
        if !dry_run {
            ask(ctl, DriveRequest::Ls { path: format!("{}:/", target.ws), at: None }).await?;
            match ask(ctl, DriveRequest::Ls { path: target.to_string(), at: None }).await {
                Ok(_) => return Err(Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("目标已经存在：{target}；单文件导入不覆盖"))),
                Err(Failure::Wire(e)) if e.code == nexus_wire::ErrorCode::NotFound => {},
                Err(e) => return Err(e),
            }
            #[cfg(unix)]
            let exec = { use std::os::unix::fs::PermissionsExt; md.permissions().mode() & 0o111 != 0 };
            #[cfg(windows)]
            let exec = false;
            let f = std::fs::File::open(root).map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("{}：{e}", root.display())))?;
            put::<C, tokio::io::Empty>(ctl, &target.to_string(), exec, Source::File(f)).await?;
        }
        return Ok((1, md.len(), 0));
    }
    if !root.is_dir() {
        return Err(Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("不是本地目录或普通文件：{dir}")));
    }
    let mut files = Vec::new();
    let excluded = walk(root, matcher, &mut files).map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("读不了 {dir}：{e}")))?;
    if !dry_run {
        ask(ctl, DriveRequest::Ls { path: format!("{}:/", base.ws), at: None }).await?;
    }
    let (mut count, mut bytes) = (0u64, 0u64);
    for rel in files {
        let local = root.join(&rel);
        let mut target = base.clone();
        target.parts.extend(rel.iter().map(|c| c.to_string_lossy().into_owned()));
        let path = target.to_string();
        let md = std::fs::symlink_metadata(&local).map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("{}：{e}", local.display())))?;
        if dry_run {
            if md.is_file() {
                bytes = bytes.checked_add(md.len()).ok_or_else(|| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", "文件总长度溢出".into()))?;
            } else if !md.file_type().is_symlink() {
                return Err(Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("导入时文件类型发生变化：{}", local.display())));
            }
            count += 1;
            continue;
        }
        if md.file_type().is_symlink() {
            let to = std::fs::read_link(&local).map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", e.to_string()))?;
            ask(ctl, DriveRequest::Symlink { path, target: to.to_string_lossy().into_owned() }).await?;
        } else {
            let exec = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    md.permissions().mode() & 0o111 != 0
                }
                #[cfg(windows)]
                {
                    false
                }
            };
            if !md.is_file() {
                return Err(Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("导入时文件类型发生变化：{}", local.display())));
            }
            let f = std::fs::File::open(&local)
                .map_err(|e| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", format!("{}: {e}", local.display())))?;
            put::<C, tokio::io::Empty>(ctl, &path, exec, Source::File(f)).await?;
            bytes = bytes.checked_add(md.len()).ok_or_else(|| Failure::Other(EXIT_INVALID_INPUT, "invalid_input", "文件总长度溢出".into()))?;
        }
        count += 1;
    }
    Ok((count, bytes, excluded))
}

/// Sorted paths; excluded directory entries are pruned without reading their children.
fn walk(root: &Path, matcher: &nexus_drive_core::exclude::Exclude, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<u64> {
    let mut stack = vec![root.to_path_buf()];
    let mut excluded = 0u64;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let ft = entry.file_type()?;
            let p = entry.path();
            let rel = p.strip_prefix(root).expect("在根下面");
            let parts: Vec<&str> = rel.iter().map(|part| {
                part.to_str().filter(|p| nexus_drive_core::path::valid_part(p))
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "无效或非 UTF-8 的工作区文件名"))
            }).collect::<Result<_,_>>()?;
            if matcher.matches(&parts.join("/"), ft.is_dir()) {
                excluded += 1;
            } else if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() || ft.is_symlink() {
                out.push(rel.to_path_buf());
            }
        }
    }
    out.sort();
    Ok(excluded)
}

/// Download to the caller's app-private root, never changing the pinned snapshot.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn download_private<C: Ctl>(ctl: &C, root: &Path, job: &str, path: &str, at: &str) -> serde_json::Value {
    match delivery::private_download(ctl, root, job, path, at).await {
        Ok(value) => value,
        Err(Failure::Wire(e)) => json!({"ok": false, "error": e.message}),
        Err(Failure::Other(_, _, message)) => json!({"ok": false, "error": message}),
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use delivery::{PrivateSourceIdentity, PrivateSourceRequest, PrivateStreamSource};

/// Native integration seam for a trusted in-process scoped source. This is not
/// an authenticated source mapping or a user-facing Android download API.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn download_private_from_source<C: Ctl, S: PrivateStreamSource>(
    ctl: &C, root: &Path, job: &str, path: &str, at: &str, source: &S,
) -> serde_json::Value {
    match delivery::private_download_with_source(ctl, root, job, path, at, Some(source)).await {
        Ok(value) => value,
        Err(Failure::Wire(e)) => json!({"ok": false, "error": e.message}),
        Err(Failure::Other(_, _, message)) => json!({"ok": false, "error": message}),
    }
}

#[cfg(test)]
mod import_tests {
    use super::*;

    struct NoCtl;
    impl Ctl for NoCtl {
        async fn open(&self, _: CtlRequest) -> std::io::Result<crate::CtlClient> {
            panic!("dry-run must not contact daemon");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bound_delivery_cannot_use_generic_ctl_or_agent_entry() {
        for approve in [false, true] {
            let cmd = crate::Cmd::Drive { cmd: DriveCmd::DeliverBound {
                path: "work:/".into(), dest: "/unused".into(), at: "00".repeat(32),
                from: None, sources: "/unused-sources.json".into(), policy: "unused".into(),
                approve_bound_egress: approve, race: false, jobs: 1,
                parallel_body_budget_mib: None, json: true,
            }};
            let mut sink = crate::Captured::default();
            assert_eq!(crate::run_client(&cmd, &NoCtl, &mut tokio::io::empty(), &mut sink).await,
                crate::EXIT_DENIED);
            assert!(sink.stdout.is_empty());
            let crate::Cmd::Drive { cmd } = &cmd else { unreachable!() };
            let mut sink = crate::Captured::default();
            assert_eq!(run_bound_owner(Path::new("/unused-profile"), cmd, true, &mut sink).await,
                crate::EXIT_DENIED);
            if !approve {
                let mut sink = crate::Captured::default();
                assert_eq!(run_bound_owner(Path::new("/unused-profile"), cmd, false, &mut sink).await,
                    crate::EXIT_DENIED);
            }
        }
    }

    #[tokio::test]
    async fn single_file_dry_run_preserves_exclude_and_no_daemon_contract() {
        // covers: R283
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keep.txt");
        std::fs::write(&p, b"hello").unwrap();
        let file = p.to_str().unwrap();
        let empty = nexus_drive_core::exclude::Exclude::new(vec![]).unwrap();
        assert!(matches!(import(&NoCtl, file, "work:/out.txt", &empty, true).await, Ok((1, 5, 0))));
        let ex = nexus_drive_core::exclude::Exclude::new(vec!["*.txt".into()]).unwrap();
        assert!(matches!(import(&NoCtl, file, "work:/", &ex, true).await, Ok((0, 0, 1))));
        #[cfg(unix)]
        {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&p, &link).unwrap();
            assert!(import(&NoCtl, link.to_str().unwrap(), "work:/", &empty, true).await.is_err());
        }
    }

    #[tokio::test]
    async fn dry_run_is_local_and_prunes_directory_before_descent() {
        // covers: R283
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("target")).unwrap();
        std::fs::write(dir.path().join("target/large"), b"ignored").unwrap();
        #[cfg(unix)]
        {
            // A descendant that cannot be converted to a Workspace path proves
            // that the excluded directory is not traversed at all.
            use std::os::unix::ffi::OsStringExt;
            let invalid = std::ffi::OsString::from_vec(vec![0xff]);
            std::fs::write(dir.path().join("target").join(invalid), b"ignored").unwrap();
        }
        std::fs::write(dir.path().join("keep"), b"ok").unwrap();
        let ex = nexus_drive_core::exclude::Exclude::new(vec!["target/".into()]).unwrap();
        let result = import(&NoCtl, dir.path().to_str().unwrap(), "work:/", &ex, true).await;
        assert!(matches!(result, Ok((1, 2, 1))));
        assert!(import(&NoCtl, dir.path().to_str().unwrap(), "bad name:/", &ex, true).await.is_err());
        assert_eq!(std::fs::read(dir.path().join("target/large")).unwrap(), b"ignored");
    }
}

#[cfg(test)]
mod r414_tests {
    use super::*;
    use nexus_wire::{NetWorkspaceInfo,NetWorkspaceHolder,NetWorkspacePeer};

    fn report()->NetWorkspaceReport {
        NetWorkspaceReport {
            local:vec![WorkspaceInfo {name:"local".into(),head:None,changes:7,agents:vec![]}],
            workspaces:vec![NetWorkspaceInfo {name:"remote".into(),holders:vec![
                NetWorkspaceHolder {device:"anchor".into(),local:false,serving:true,head:Some("a".repeat(64))},
                NetWorkspaceHolder {device:"laptop".into(),local:false,serving:false,head:Some("b".repeat(64))},
            ]}],
            peers:vec![NetWorkspacePeer {device:"offline".into(),state:NetWorkspacePeerState::Unreachable,serving:None}],
            roster_version:Some(8),state:NetWorkspaceViewState::Partial,omitted_peers:0,omitted_local:0,
        }
    }

    /// covers: R414
    #[test]
    fn r414_owner_network_json_keeps_legacy_local_fields() {
        let r=report();
        let old:Value=serde_json::from_str(&render(&DriveResponse::Workspaces(r.local.clone()),true)).unwrap();
        let new:Value=serde_json::from_str(&render(&DriveResponse::NetWorkspaces(r),true)).unwrap();
        assert_eq!(old["workspaces"],new["workspaces"]);
        assert_eq!(old["schema"],new["schema"]);
        assert_eq!(new["network_workspaces"][0]["name"],"remote");
        assert_eq!(new["network_view"]["state"],"partial");
        assert_eq!(new["network_view"]["peers"][0]["state"],"unreachable");
        assert!(new["network_view"]["peers"][0]["serving"].is_null());
        assert!(old.get("network_workspaces").is_none()&&old.get("network_view").is_none());
    }

    /// covers: R414
    #[test]
    fn r414_text_labels_partial_and_each_head_not_latest_or_complete_replica() {
        let r=report();let text=render_net_workspaces(&r);
        for expected in ["部分结果","offline","状态未知","aaaaaaaaaaaa","bbbbbbbbbbbb","各设备已知头不同","不判定最新","存储已开启","不证明完整副本"] {
            assert!(text.contains(expected),"{expected}: {text}");
        }
        let mut r=report();r.state=NetWorkspaceViewState::RosterChanged;r.workspaces.clear();r.peers.clear();
        let text=render_net_workspaces(&r);assert!(text.contains("名册改变"));assert!(!text.contains("网络里还没有工作区"));
    }
}
