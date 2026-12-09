//! R175：本机的 SOCKS5 上游名单。先添加并测试（无认证握手 + 经它连接公网目标），通过才加入；
//! 给应用选 SOCKS5 时只能从测试通过的里选（与 Android 的 R168 一致）。
//! 测试由本机（也就是实际经它转发流量的这台）发起。名单存在数据目录的 `socks5-upstreams.json`。

use crate::management::Error;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) const FILE: &str = "socks5-upstreams.json";
pub(crate) const PROBE_HOST: &str = "www.gstatic.com";
pub(crate) const PROBE_PORT: u16 = 80;
const TIMEOUT: Duration = Duration::from_secs(6);
const MAX_UPSTREAMS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Upstream {
    pub address: String,
    pub ok: bool,
    /// 最近一次测试的时间（毫秒）；0 表示还没测过。
    pub checked_at: u64,
    #[serde(default)]
    pub error: String,
}

/// `主机:端口`，端口 1–65535；IPv6 写成 `[::1]:1080`。
pub(crate) fn valid_address(address: &str) -> bool {
    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    !host.is_empty()
        && host.len() <= 253
        && !host
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == '@')
        && port.parse::<u16>().is_ok_and(|p| p > 0)
}

pub(crate) fn load(dir: &Path) -> Vec<Upstream> {
    std::fs::read(dir.join(FILE))
        .ok()
        .and_then(|raw| serde_json::from_slice::<Vec<Upstream>>(&raw).ok())
        .unwrap_or_default()
        .into_iter()
        .filter(|u| valid_address(&u.address))
        .collect()
}

fn save(dir: &Path, list: &[Upstream]) -> Result<(), Error> {
    let bytes = serde_json::to_vec_pretty(list)
        .map_err(|_| Error::new("internal", "无法编码 SOCKS5 名单"))?;
    let path = dir.join(FILE);
    let tmp = dir.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, bytes)
        .and_then(|_| std::fs::rename(&tmp, &path))
        .map_err(|e| Error::new("io", format!("保存 SOCKS5 名单失败：{e}")))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 新结果替换同地址的旧结果，新地址追加在后。
pub(crate) fn upsert(list: &mut Vec<Upstream>, item: Upstream) {
    match list.iter_mut().find(|u| u.address == item.address) {
        Some(old) => *old = item,
        None => list.push(item),
    }
}

fn reply_text(rep: u8) -> String {
    match rep {
        1 => "代理内部错误".into(),
        2 => "代理规则不允许".into(),
        3 => "网络不可达".into(),
        4 => "主机不可达".into(),
        5 => "连接被拒绝".into(),
        6 => "超时".into(),
        7 => "不支持的命令".into(),
        8 => "不支持的地址类型".into(),
        n => format!("错误码 {n}"),
    }
}

/// 测试一个 SOCKS5 上游：无认证握手，再经它连接 `target:port`。成功返回 `Ok(())`，失败返回给人看的原因。
pub(crate) async fn probe(address: &str, target: &str, port: u16) -> Result<(), String> {
    if !valid_address(address) {
        return Err("地址要写成 主机:端口（端口 1–65535）".into());
    }
    let (host, p) = address.rsplit_once(':').unwrap_or_default();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let run = async {
        let mut s = TcpStream::connect((host, p.parse::<u16>().unwrap_or(0)))
            .await
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::ConnectionRefused => {
                    "连接被拒绝（代理没在运行或端口不对）".to_string()
                }
                _ => format!("连不上代理：{e}"),
            })?;
        s.write_all(&[5, 1, 0])
            .await
            .map_err(|e| format!("连接失败：{e}"))?;
        let mut hello = [0u8; 2];
        s.read_exact(&mut hello)
            .await
            .map_err(|_| "对方提前关闭了连接".to_string())?;
        if hello[0] != 5 {
            return Err("对方不是 SOCKS5 代理".to_string());
        }
        match hello[1] {
            0 => {}
            0xff => return Err("代理要求用户名密码，暂不支持".to_string()),
            _ => return Err("代理要求的认证方式暂不支持".to_string()),
        }
        let mut req = vec![5, 1, 0, 3, target.len() as u8];
        req.extend_from_slice(target.as_bytes());
        req.extend_from_slice(&port.to_be_bytes());
        s.write_all(&req)
            .await
            .map_err(|e| format!("连接失败：{e}"))?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head)
            .await
            .map_err(|_| "对方提前关闭了连接".to_string())?;
        if head[0] != 5 {
            return Err("代理回应格式不对".to_string());
        }
        if head[1] != 0 {
            return Err(format!("代理连不上 {target}：{}", reply_text(head[1])));
        }
        Ok(())
    };
    tokio::time::timeout(TIMEOUT, run)
        .await
        .unwrap_or_else(|_| Err("超时没有回应".into()))
}

fn view(list: &[Upstream]) -> Value {
    json!({ "upstreams": list, "probeTarget": format!("{PROBE_HOST}:{PROBE_PORT}") })
}

pub(crate) fn list(dir: &Path) -> Value {
    view(&load(dir))
}

/// 测试一个地址。`add` 时只有通过才加入；已在名单里的记下最新结果。
pub(crate) async fn test(dir: &Path, address: String, add: bool) -> Result<Value, Error> {
    let address = address.trim().to_string();
    if !valid_address(&address) {
        return Err(Error::new(
            "invalid_input",
            "地址要写成 主机:端口（端口 1–65535）",
        ));
    }
    let result = probe(&address, PROBE_HOST, PROBE_PORT).await;
    let mut all = load(dir);
    let known = all.iter().any(|u| u.address == address);
    if !known && add && all.len() >= MAX_UPSTREAMS {
        return Err(Error::new("invalid_input", "SOCKS5 名单已满"));
    }
    if known || (add && result.is_ok()) {
        upsert(
            &mut all,
            Upstream {
                address: address.clone(),
                ok: result.is_ok(),
                checked_at: now_ms(),
                error: result.as_ref().err().cloned().unwrap_or_default(),
            },
        );
        save(dir, &all)?;
    }
    let mut out = view(&all);
    out["address"] = json!(address);
    out["ok"] = json!(result.is_ok());
    out["error"] = json!(result.err());
    Ok(out)
}

pub(crate) fn remove(dir: &Path, address: &str) -> Result<Value, Error> {
    let mut all = load(dir);
    all.retain(|u| u.address != address);
    save(dir, &all)?;
    Ok(view(&all))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 只回固定字节的假 SOCKS5；记下 CONNECT 的目标。
    async fn fake(
        hello: [u8; 2],
        reply: Option<u8>,
    ) -> (String, tokio::task::JoinHandle<Option<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let task = tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.ok()?;
            let mut greet = [0u8; 3];
            c.read_exact(&mut greet).await.ok()?;
            c.write_all(&hello).await.ok()?;
            let rep = reply?;
            let mut head = [0u8; 5];
            c.read_exact(&mut head).await.ok()?;
            let mut rest = vec![0u8; head[4] as usize + 2];
            c.read_exact(&mut rest).await.ok()?;
            let port = u16::from_be_bytes([rest[rest.len() - 2], rest[rest.len() - 1]]);
            let name = String::from_utf8_lossy(&rest[..rest.len() - 2]).to_string();
            c.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
            Some(format!("{name}:{port}"))
        });
        (addr, task)
    }

    // covers: R175
    #[tokio::test]
    async fn probe_reports_each_failure_and_reaches_the_target_through_a_working_proxy() {
        let (addr, task) = fake([5, 0], Some(0)).await;
        assert_eq!(probe(&addr, PROBE_HOST, PROBE_PORT).await, Ok(()));
        assert_eq!(task.await.unwrap().as_deref(), Some("www.gstatic.com:80"));

        let (addr, _t) = fake([5, 0xff], None).await;
        assert!(probe(&addr, PROBE_HOST, PROBE_PORT)
            .await
            .unwrap_err()
            .contains("用户名密码"));
        let (addr, _t) = fake([5, 0], Some(5)).await;
        assert!(probe(&addr, PROBE_HOST, PROBE_PORT)
            .await
            .unwrap_err()
            .contains("连接被拒绝"));
        let (addr, _t) = fake([b'H', b'T'], None).await;
        assert!(probe(&addr, PROBE_HOST, PROBE_PORT)
            .await
            .unwrap_err()
            .contains("不是 SOCKS5"));
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap().to_string();
        drop(closed);
        assert!(probe(&dead, PROBE_HOST, PROBE_PORT)
            .await
            .unwrap_err()
            .contains("连接被拒绝"));
        assert!(probe("bad", PROBE_HOST, PROBE_PORT).await.is_err());
    }

    #[test]
    fn addresses() {
        for ok in ["127.0.0.1:7890", "proxy.lan:1080", "[::1]:1080"] {
            assert!(valid_address(ok), "{ok}");
        }
        for bad in [
            "127.0.0.1",
            ":80",
            "h:0",
            "h:70000",
            "h:x",
            "a b:80",
            "u@h:80",
            "",
        ] {
            assert!(!valid_address(bad), "{bad}");
        }
    }

    // covers: R175
    #[tokio::test]
    async fn only_passing_addresses_are_added_and_retests_update_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = closed.local_addr().unwrap().to_string();
        drop(closed);
        let out = test(dir.path(), dead.clone(), true).await.unwrap();
        assert_eq!(out["ok"], false);
        assert!(
            load(dir.path()).is_empty(),
            "a failing address is not added"
        );

        let (good, _t) = fake([5, 0], Some(0)).await;
        let out = test(dir.path(), good.clone(), true).await.unwrap();
        assert_eq!(out["ok"], true);
        let list = load(dir.path());
        assert_eq!(list.len(), 1);
        assert!(list[0].ok && list[0].checked_at > 0);

        // 代理停了以后重测：记下失败，不删除。
        let out = test(dir.path(), good.clone(), false).await.unwrap();
        assert_eq!(out["ok"], false);
        let list = load(dir.path());
        assert_eq!(list.len(), 1);
        assert!(!list[0].ok && !list[0].error.is_empty());

        // 只测不加的新地址不进名单。
        let (other, _t) = fake([5, 0], Some(0)).await;
        test(dir.path(), other, false).await.unwrap();
        assert_eq!(load(dir.path()).len(), 1);

        remove(dir.path(), &good).unwrap();
        assert!(load(dir.path()).is_empty());
        assert!(test(dir.path(), "nope".into(), true).await.is_err());
    }
}
