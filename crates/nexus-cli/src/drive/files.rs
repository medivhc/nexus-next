//! `nexus drive` 的文件操作补齐（R240）：没有挂载的系统（Windows、macOS）上，靠命令行也能整理工作区里的文件。
//!
//! - `chmod`、`ln`：协议里早就有 `Chmod`、`Symlink`（挂载在用），这里接到命令行。
//! - `cp`：在工作区里（或两个工作区之间）复制文件、链接、目录；内容经 `Cat` 读出、`Put` 写入，块按内容去重，
//!   不会多占存储。
//! - `export`：把工作区里的文件或目录导出到本地（`import` 的反方向），可以按某次提交导出。
//!   不经过 shell 重定向，Windows PowerShell 也不会改动二进制内容。
//!
//! 都只改本机工作树，之后照常 `nexus drive commit`。`mkdir`、`mv` 由 R198 补齐，不在这里。
//! 功能点见 docs/feature-points/drive-cross-platform.md（R240）。

use super::{ask, put, unreachable, Failure, Source};
use crate::{Ctl, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_INVALID_STATE};
use nexus_drive_core::path::DrivePath;
use nexus_wire::{CtlRequest, CtlResponse, DriveEntryInfo, DriveRequest, DriveResponse, ErrorCode, Input};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// 一次操作的结果：给人看的一行和给脚本的 JSON。
pub(super) struct Done {
    pub text: String,
    pub json: Value,
}

fn input(msg: String) -> Failure {
    Failure::Other(EXIT_INVALID_INPUT, "invalid_input", msg)
}

fn state(msg: String) -> Failure {
    Failure::Other(EXIT_INVALID_STATE, "invalid_state", msg)
}

fn parse(path: &str) -> Result<DrivePath, Failure> {
    path.parse().map_err(|m: String| input(m))
}

fn child(base: &DrivePath, name: &str) -> DrivePath {
    let mut p = base.clone();
    p.parts.push(name.to_string());
    p
}

/// 设或清可执行位：`mode` 是 `+x` 或 `-x`。
pub(super) async fn chmod<C: Ctl>(ctl: &C, path: &str, mode: &str) -> Result<Done, Failure> {
    let exec = match mode {
        "+x" => true,
        "-x" => false,
        _ => return Err(input(format!("只支持 +x 或 -x：{mode}"))),
    };
    let p = parse(path)?;
    match stat(ctl, &p, None).await? {
        Some(e) if e.kind == "file" => {}
        Some(e) => return Err(input(format!("{p} 是{}，只有文件有可执行位", kind_name(&e.kind)))),
        None => return Err(not_found(&p)),
    }
    ask(ctl, DriveRequest::Chmod { path: p.to_string(), exec }).await?;
    let text = format!("{p} {}（还没提交）\n", if exec { "设为可执行" } else { "不再可执行" });
    Ok(Done { text, json: json!({ "path": p.to_string(), "exec": exec }) })
}

/// 建符号链接 `path`，指向 `target`（和 `ln -s 目标 链接` 的顺序相同）。目标只是一段文字，不检查是否存在。
pub(super) async fn ln<C: Ctl>(ctl: &C, target: &str, path: &str, force: bool) -> Result<Done, Failure> {
    let p = parse(path)?;
    if p.parts.is_empty() {
        return Err(input("链接不能放在工作区的根上，要写完整的路径".into()));
    }
    if target.is_empty() {
        return Err(input("链接的目标不能为空".into()));
    }
    if let Some(e) = stat(ctl, &p, None).await? {
        if e.kind == "dir" || !force {
            return Err(state(format!("{p} 已经存在（{}）；要替换文件或链接加 --force", kind_name(&e.kind))));
        }
    }
    ask(ctl, DriveRequest::Symlink { path: p.to_string(), target: target.to_string() }).await?;
    Ok(Done { text: format!("{p} -> {target}（还没提交）\n"), json: json!({ "path": p.to_string(), "target": target }) })
}

/// 复制：`from` 可以是文件、链接或目录（目录要 `-r`）；`to` 写完整的新路径，已经存在时拒绝，加 `--force` 才覆盖。
/// `at` 从某次提交里复制（例如把旧版本拿回来另存一份）。
pub(super) async fn cp<C: Ctl>(ctl: &C, from: &str, to: &str, at: Option<String>, recursive: bool, force: bool) -> Result<Done, Failure> {
    let src = parse(from)?;
    let dst = parse(to)?;
    if dst.parts.is_empty() {
        return Err(input("目标要写完整的新路径（不能是工作区的根）".into()));
    }
    if src.ws == dst.ws && dst.parts.starts_with(&src.parts) {
        return Err(input(format!("不能把 {src} 复制到它自己里面：{dst}")));
    }
    let Some(entry) = stat(ctl, &src, at.clone()).await? else { return Err(not_found(&src)) };
    if entry.kind == "dir" && !recursive {
        return Err(input(format!("{src} 是目录，复制目录要加 -r")));
    }
    if let Some(e) = stat(ctl, &dst, None).await? {
        if !force {
            return Err(state(format!("{dst} 已经存在（{}）；要覆盖加 --force", kind_name(&e.kind))));
        }
        if e.kind != entry.kind {
            return Err(state(format!("{dst} 是{}，不能用{}覆盖", kind_name(&e.kind), kind_name(&entry.kind))));
        }
    }
    let mut n = Count::default();
    copy_entry(ctl, &src, &dst, &entry, at.as_deref(), &mut n).await?;
    let text = format!("已复制 {src} 到 {dst}：{} 个文件，{} 字节（还没提交）\n", n.files, n.bytes);
    Ok(Done { text, json: json!({ "from": src.to_string(), "to": dst.to_string(), "files": n.files, "bytes": n.bytes }) })
}

#[derive(Default)]
struct Count {
    files: u64,
    bytes: u64,
}

async fn copy_entry<C: Ctl>(ctl: &C, src: &DrivePath, dst: &DrivePath, e: &DriveEntryInfo, at: Option<&str>, n: &mut Count) -> Result<(), Failure> {
    match e.kind.as_str() {
        "file" => {
            n.bytes += copy_file(ctl, src, dst, at, e.exec).await?;
            n.files += 1;
        }
        "symlink" => {
            let target = e.target.clone().unwrap_or_default();
            ask(ctl, DriveRequest::Symlink { path: dst.to_string(), target }).await?;
            n.files += 1;
        }
        _ => {
            ask(ctl, DriveRequest::Mkdir { path: dst.to_string() }).await.or_else(already_dir)?;
            for c in list(ctl, src, at).await? {
                Box::pin(copy_entry(ctl, &child(src, &c.name), &child(dst, &c.name), &c, at, n)).await?;
            }
        }
    }
    Ok(())
}

/// 目录已经存在（覆盖目录时）不算错。
fn already_dir(f: Failure) -> Result<DriveResponse, Failure> {
    match f {
        Failure::Wire(e) if e.code == ErrorCode::InvalidState || e.message.contains("已经存在") => {
            Ok(DriveResponse::Done { path: String::new() })
        }
        other => Err(other),
    }
}

/// 复制一个文件的内容：边读（`Cat`）边写（`Put`）。读失败时取消写入，不留半个文件。返回字节数。
async fn copy_file<C: Ctl>(ctl: &C, src: &DrivePath, dst: &DrivePath, at: Option<&str>, exec: bool) -> Result<u64, Failure> {
    let req = DriveRequest::Cat { path: src.to_string(), at: at.map(str::to_string), offset: 0, length: None };
    let mut from = ctl.open(CtlRequest::Drive(req)).await.map_err(unreachable)?;
    match from.rx.recv().await {
        Some(CtlResponse::Ok) => {}
        Some(CtlResponse::Error(e)) => return Err(Failure::Wire(e)),
        _ => return Err(garbled()),
    }
    let mut to = ctl.open(CtlRequest::Drive(DriveRequest::Put { path: dst.to_string(), exec })).await.map_err(unreachable)?;
    let mut bytes = 0u64;
    loop {
        match from.rx.recv().await {
            Some(CtlResponse::PipeData(b)) => {
                bytes += b.len() as u64;
                if to.tx.send(Input::Stdin(b)).await.is_err() {
                    break;
                }
            }
            Some(CtlResponse::PipeEnd) => {
                let _ = to.tx.send(Input::CloseStdin).await;
                break;
            }
            Some(CtlResponse::Error(e)) => {
                let _ = to.tx.send(Input::Cancel).await;
                return Err(Failure::Wire(e));
            }
            _ => {
                let _ = to.tx.send(Input::Cancel).await;
                return Err(garbled());
            }
        }
    }
    match to.rx.recv().await {
        Some(CtlResponse::Drive(_)) => Ok(bytes),
        Some(CtlResponse::Error(e)) => Err(Failure::Wire(e)),
        _ => Err(garbled()),
    }
}

/// 导出到本地：文件写成本地文件（`local` 是已有目录时放进去，名字不变）；目录在 `local` 下重建
/// （`local` 不存在时新建；已存在且不空时要 `--force`，同名文件被覆盖）。链接在类 Unix 系统上照样建成链接，
/// Windows 上建链接要特别权限，跳过并列出来。可执行位在类 Unix 系统上保留。
pub(super) async fn export<C: Ctl>(ctl: &C, from: &str, local: &str, at: Option<String>, force: bool) -> Result<Done, Failure> {
    let src = parse(from)?;
    let Some(entry) = stat(ctl, &src, at.clone()).await? else { return Err(not_found(&src)) };
    let local = PathBuf::from(local);
    let mut out = Exported::default();
    match entry.kind.as_str() {
        "dir" => {
            if local.is_file() {
                return Err(state(format!("{} 是本地文件，导出目录要给一个目录", local.display())));
            }
            let empty = std::fs::read_dir(&local).map(|mut d| d.next().is_none()).unwrap_or(true);
            if !empty && !force {
                return Err(state(format!("{} 不是空目录；要导出到这里（同名文件被覆盖）加 --force", local.display())));
            }
            std::fs::create_dir_all(&local).map_err(|e| local_err(&local, e))?;
            export_dir(ctl, &src, &local, at.as_deref(), &mut out).await?;
        }
        _ => {
            let name = src.parts.last().cloned().unwrap_or_default();
            let dest = if local.is_dir() { local.join(&name) } else { local.clone() };
            if dest.symlink_metadata().is_ok() && !force {
                return Err(state(format!("{} 已经存在；要覆盖加 --force", dest.display())));
            }
            export_one(ctl, &src, &dest, &entry, at.as_deref(), &mut out).await?;
        }
    }
    let mut text = format!("已导出 {src} 到 {}：{} 个文件，{} 字节\n", local.display(), out.files, out.bytes);
    if !out.skipped.is_empty() {
        text.push_str(&format!("这台系统上建不了符号链接，跳过了：{}\n", out.skipped.join("、")));
    }
    let json = json!({ "from": src.to_string(), "to": local.display().to_string(), "files": out.files, "bytes": out.bytes, "skipped_links": out.skipped });
    Ok(Done { text, json })
}

#[derive(Default)]
struct Exported {
    files: u64,
    bytes: u64,
    skipped: Vec<String>,
}

async fn export_dir<C: Ctl>(ctl: &C, src: &DrivePath, local: &Path, at: Option<&str>, out: &mut Exported) -> Result<(), Failure> {
    for e in list(ctl, src, at).await? {
        let s = child(src, &e.name);
        let d = local.join(&e.name);
        if e.kind == "dir" {
            std::fs::create_dir_all(&d).map_err(|err| local_err(&d, err))?;
            Box::pin(export_dir(ctl, &s, &d, at, out)).await?;
        } else {
            export_one(ctl, &s, &d, &e, at, out).await?;
        }
    }
    Ok(())
}

async fn export_one<C: Ctl>(ctl: &C, src: &DrivePath, dest: &Path, e: &DriveEntryInfo, at: Option<&str>, out: &mut Exported) -> Result<(), Failure> {
    if e.kind == "symlink" {
        let target = e.target.clone().unwrap_or_default();
        if !make_link(&target, dest)? {
            out.skipped.push(src.to_string());
        } else {
            out.files += 1;
        }
        return Ok(());
    }
    // 先写到旁边的临时文件，读完再改名：中途失败不会留下半个文件、也不会弄坏原来的文件。
    let tmp = dest.with_file_name(format!(".{}.nexus-export", dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()));
    let mut file = std::fs::File::create(&tmp).map_err(|err| local_err(&tmp, err))?;
    let req = DriveRequest::Cat { path: src.to_string(), at: at.map(str::to_string), offset: 0, length: None };
    let result = async {
        let mut s = ctl.open(CtlRequest::Drive(req)).await.map_err(unreachable)?;
        let mut bytes = 0u64;
        loop {
            match s.rx.recv().await {
                Some(CtlResponse::Ok) => {}
                Some(CtlResponse::PipeData(b)) => {
                    std::io::Write::write_all(&mut file, &b).map_err(|err| local_err(&tmp, err))?;
                    bytes += b.len() as u64;
                }
                Some(CtlResponse::PipeEnd) => return Ok(bytes),
                Some(CtlResponse::Error(e)) => return Err(Failure::Wire(e)),
                _ => return Err(garbled()),
            }
        }
    }
    .await;
    let bytes = match result {
        Ok(b) => b,
        Err(f) => {
            drop(file);
            let _ = std::fs::remove_file(&tmp);
            return Err(f);
        }
    };
    file.sync_all().map_err(|err| local_err(&tmp, err))?;
    drop(file);
    set_exec(&tmp, e.exec)?;
    if dest.symlink_metadata().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        let _ = std::fs::remove_file(dest);
    }
    std::fs::rename(&tmp, dest).map_err(|err| local_err(dest, err))?;
    out.files += 1;
    out.bytes += bytes;
    Ok(())
}

#[cfg(unix)]
fn make_link(target: &str, dest: &Path) -> Result<bool, Failure> {
    if dest.symlink_metadata().is_ok() {
        std::fs::remove_file(dest).map_err(|e| local_err(dest, e))?;
    }
    std::os::unix::fs::symlink(target, dest).map_err(|e| local_err(dest, e))?;
    Ok(true)
}

/// Windows 上建符号链接要管理员或开发者模式：不建，由调用方列为跳过。
#[cfg(not(unix))]
fn make_link(_target: &str, _dest: &Path) -> Result<bool, Failure> {
    Ok(false)
}

#[cfg(unix)]
fn set_exec(path: &Path, exec: bool) -> Result<(), Failure> {
    use std::os::unix::fs::PermissionsExt;
    let mode = if exec { 0o755 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| local_err(path, e))
}

#[cfg(not(unix))]
fn set_exec(_path: &Path, _exec: bool) -> Result<(), Failure> {
    Ok(())
}

/// 导入一个本地文件（`import` 给的是文件而不是目录时）：`dest` 是工作区里完整的新路径，或者已有的目录
/// （放进去，名字不变）。
pub(super) async fn import_file<C: Ctl>(ctl: &C, local: &Path, dest: &str) -> Result<(u64, u64), Failure> {
    let mut p = parse(dest)?;
    let name = local.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    match stat(ctl, &p, None).await? {
        Some(e) if e.kind == "dir" => p.parts.push(name),
        _ if p.parts.is_empty() => p.parts.push(name),
        _ => {}
    }
    let md = std::fs::metadata(local).map_err(|e| input(format!("{}：{e}", local.display())))?;
    let exec = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            md.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    let f = std::fs::File::open(local).map_err(|e| input(format!("{}：{e}", local.display())))?;
    put::<C, tokio::io::Empty>(ctl, &p.to_string(), exec, Source::File(f)).await?;
    Ok((1, md.len()))
}

/// 路径上的那一项（看工作树，或 `at` 那次提交）；根目录算目录。不存在时为 `None`。
async fn stat<C: Ctl>(ctl: &C, p: &DrivePath, at: Option<String>) -> Result<Option<DriveEntryInfo>, Failure> {
    let Some((name, parent)) = p.parts.split_last() else {
        // 工作区的根：确认工作区存在（不存在时 Ls 报错）。
        ask(ctl, DriveRequest::Ls { path: p.to_string(), at }).await?;
        return Ok(Some(DriveEntryInfo { name: String::new(), kind: "dir".into(), size: 0, exec: false, target: None, content: None }));
    };
    let parent = DrivePath { ws: p.ws.clone(), parts: parent.to_vec() };
    match ask(ctl, DriveRequest::Ls { path: parent.to_string(), at }).await {
        Ok(DriveResponse::Entries { entries, .. }) => Ok(entries.into_iter().find(|e| &e.name == name)),
        Ok(_) => Err(garbled()),
        Err(Failure::Wire(e)) if e.code == ErrorCode::NotFound && !e.message.contains("工作区") => Ok(None),
        Err(f) => Err(f),
    }
}

async fn list<C: Ctl>(ctl: &C, dir: &DrivePath, at: Option<&str>) -> Result<Vec<DriveEntryInfo>, Failure> {
    match ask(ctl, DriveRequest::Ls { path: dir.to_string(), at: at.map(str::to_string) }).await? {
        DriveResponse::Entries { entries, .. } => Ok(entries),
        _ => Err(garbled()),
    }
}

fn kind_name(kind: &str) -> &'static str {
    match kind {
        "dir" => "目录",
        "symlink" => "链接",
        _ => "文件",
    }
}

fn not_found(p: &DrivePath) -> Failure {
    Failure::Wire(nexus_wire::WireError::new(ErrorCode::NotFound, format!("{p} 不存在")))
}

fn garbled() -> Failure {
    Failure::Other(EXIT_INTERNAL, "internal", "常驻程序的回应无法理解".into())
}

fn local_err(p: &Path, e: std::io::Error) -> Failure {
    input(format!("{}：{e}", p.display()))
}
