//! 连接诊断日志（R174）：一行一个 JSON 事件，写到数据目录里的 `diag.jsonl`。
//!
//! 记录连接为什么建立、走哪条路径、为什么断开，以及设备在线/离线的变化和原因；
//! 不记请求内容、密钥、名册签名之类的东西。`nexus doctor` 与 Android 应用的「诊断日志」页读取它。
//!
//! 没有初始化文件时事件只进内存里的环形缓冲（测试与浏览器节点）。浏览器里（wasm）不记录：那里没有系统时钟。
//! 文件超过 [`MAX_FILE_BYTES`] 时轮换成 `diag.1.jsonl`（只留一份旧文件），总占用不超过两倍上限。

use serde::{Deserialize, Serialize};
pub use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

/// 单个日志文件的上限。
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// 内存里保留的最近事件数。
pub const MEMORY_EVENTS: usize = 512;
/// 日志文件名。
pub const FILE_NAME: &str = "diag.jsonl";

/// 一条诊断事件。
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// 毫秒级 Unix 时间。
    pub t: u64,
    /// 来源：`core`（核心）或 `shell`（Android 外壳）。
    #[serde(default = "core_src")]
    pub src: String,
    /// 事件种类，如 `conn.open`、`conn.close`、`peer.offline`。
    pub kind: String,
    /// 其余字段。
    #[serde(flatten)]
    pub fields: Map<String, Value>,
}

fn core_src() -> String {
    "core".into()
}

impl Event {
    pub fn str(&self, key: &str) -> Option<&str> {
        self.fields.get(key).and_then(Value::as_str)
    }

    /// 给人看的一行：`时间 种类 key=value ...`（时间为 UTC）。
    pub fn human(&self) -> String {
        let mut line = format!("{} {}", utc_time(self.t), self.kind);
        for (k, v) in &self.fields {
            match v {
                Value::String(s) => line.push_str(&format!(" {k}={s}")),
                other => line.push_str(&format!(" {k}={other}")),
            }
        }
        line
    }
}

/// `YYYY-MM-DD HH:MM:SS.mmmZ`。
pub fn utc_time(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // 公历换算（Howard Hinnant 的 civil_from_days）。
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}.{:03}Z", rem / 3600, rem % 3600 / 60, rem % 60, ms % 1000)
}

#[cfg(not(target_arch = "wasm32"))]
mod imp {
    use super::*;
    use std::collections::VecDeque;
    use std::io::Write;
    use std::sync::Mutex;

    pub(super) struct Journal {
        pub(super) file: Option<PathBuf>,
        pub(super) size: u64,
        pub(super) echo: bool,
        pub(super) memory: VecDeque<Event>,
    }

    pub(super) static JOURNAL: Mutex<Journal> =
        Mutex::new(Journal { file: None, size: 0, echo: false, memory: VecDeque::new() });

    pub(super) fn now_ms() -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }

    pub(super) fn record(event: Event) {
        let mut j = JOURNAL.lock().unwrap_or_else(|e| e.into_inner());
        if j.echo {
            eprintln!("nexus diag: {}", event.human());
        }
        if let Some(path) = j.file.clone() {
            if let Ok(mut line) = serde_json::to_vec(&event) {
                line.push(b'\n');
                if j.size + line.len() as u64 > MAX_FILE_BYTES {
                    let _ = std::fs::rename(&path, rotated(&path));
                    j.size = 0;
                }
                if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
                    if f.write_all(&line).is_ok() {
                        j.size += line.len() as u64;
                    }
                }
            }
        }
        if j.memory.len() >= MEMORY_EVENTS {
            j.memory.pop_front();
        }
        j.memory.push_back(event);
    }
}

/// 轮换出去的旧文件：`diag.jsonl` → `diag.1.jsonl`。
pub fn rotated(path: &Path) -> PathBuf {
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("diag");
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("jsonl");
    path.with_file_name(format!("{stem}.1.{ext}"))
}

/// 从此把事件也写到 `path`（通常是 `<数据目录>/diag.jsonl`）。`echo` 时同时把可读的一行写到标准错误。
pub fn init(path: PathBuf, echo: bool) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let mut j = imp::JOURNAL.lock().unwrap_or_else(|e| e.into_inner());
        j.file = Some(path);
        j.size = size;
        j.echo = echo;
    }
    #[cfg(target_arch = "wasm32")]
    let _ = (path, echo);
}

/// 记一条核心事件。`fields` 应为 JSON 对象；其他值放进 `value` 字段。
pub fn emit(kind: &str, fields: Value) {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let fields = match fields {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            other => Map::from_iter([("value".to_string(), other)]),
        };
        imp::record(Event { t: imp::now_ms(), src: core_src(), kind: kind.to_string(), fields });
    }
    #[cfg(target_arch = "wasm32")]
    let _ = (kind, fields);
}

/// 内存里最近的事件（最旧的在前）。
pub fn recent_in_memory() -> Vec<Event> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        imp::JOURNAL.lock().unwrap_or_else(|e| e.into_inner()).memory.iter().cloned().collect()
    }
    #[cfg(target_arch = "wasm32")]
    Vec::new()
}

/// 核心线程崩溃（panic）时也记一条，带位置与调用栈；之后照常交给原来的处理。
pub fn install_panic_hook() {
    #[cfg(not(target_arch = "wasm32"))]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let message = info
                    .payload()
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| info.payload().downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                let location = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
                let thread = std::thread::current().name().unwrap_or("?").to_string();
                let backtrace = std::backtrace::Backtrace::force_capture().to_string();
                let backtrace: String = backtrace.chars().take(8000).collect();
                emit(
                    "panic",
                    serde_json::json!({ "message": message, "location": location, "thread": thread, "backtrace": backtrace }),
                );
                previous(info);
            }));
        });
    }
}

/// 读日志文件（连同轮换出去的旧文件）里最近的 `limit` 条，最旧的在前。坏行跳过。
pub fn read(path: &Path, limit: usize) -> Vec<Event> {
    let mut events = Vec::new();
    for file in [rotated(path), path.to_path_buf()] {
        if let Ok(text) = std::fs::read_to_string(&file) {
            events.extend(parse(&text));
        }
    }
    if events.len() > limit {
        events.drain(..events.len() - limit);
    }
    events
}

/// 解析 JSONL 文本，坏行跳过。
pub fn parse(text: &str) -> Vec<Event> {
    text.lines().filter_map(|l| serde_json::from_str::<Event>(l.trim()).ok()).collect()
}

/// 一台对端最近的断开情况（给 `nexus doctor` 和手机诊断页的摘要用）。
#[derive(Clone, Debug, PartialEq)]
pub struct PeerDrops {
    /// 对端（名字或节点号前 8 位）。
    pub peer: String,
    /// 时间窗内连接断开与离线的次数。
    pub drops: usize,
    /// 时间窗内最短的连接存活时间（毫秒），没有时为空。
    pub shortest_ms: Option<u64>,
    /// 最后一次的原因。
    pub last_reason: String,
    /// 最后一次的时间。
    pub last_t: u64,
}

/// 汇总 `since_ms` 之后每台对端的断开：`conn.close`（排除本机主动关闭的）与 `peer.offline`（排除启动后第一次探测就不在线的）。
pub fn summarize_drops(events: &[Event], since_ms: u64) -> Vec<PeerDrops> {
    let mut out: Vec<PeerDrops> = Vec::new();
    for e in events.iter().filter(|e| e.t >= since_ms) {
        let reason = match e.kind.as_str() {
            "conn.close" if e.str("by") != Some("local") => e.str("reason").unwrap_or("").to_string(),
            "peer.offline" if e.fields.get("first_probe") != Some(&Value::Bool(true)) => e.str("reason").unwrap_or("").to_string(),
            _ => continue,
        };
        let peer = e.str("peer_name").or(e.str("peer")).unwrap_or("?").to_string();
        let lived = e.fields.get("lived_ms").and_then(Value::as_u64);
        match out.iter_mut().find(|p| p.peer == peer) {
            Some(p) => {
                p.drops += 1;
                p.shortest_ms = match (p.shortest_ms, lived) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                p.last_reason = reason;
                p.last_t = e.t;
            }
            None => out.push(PeerDrops { peer, drops: 1, shortest_ms: lived, last_reason: reason, last_t: e.t }),
        }
    }
    out.sort_by(|a, b| b.drops.cmp(&a.drops).then(a.peer.cmp(&b.peer)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(t: u64, kind: &str, fields: Value) -> Event {
        Event { t, src: "core".into(), kind: kind.into(), fields: fields.as_object().cloned().unwrap_or_default() }
    }

    #[test]
    fn utc_time_formats_known_instants() {
        assert_eq!(utc_time(0), "1970-01-01 00:00:00.000Z");
        // 2026-12-09 15:04:12.345 UTC
        assert_eq!(utc_time(1_796_828_652_345), "2026-12-09 15:04:12.345Z");
        assert_eq!(utc_time(951_782_400_000), "2000-02-29 00:00:00.000Z");
    }

    #[test]
    fn events_roundtrip_with_flattened_fields_and_bad_lines_are_skipped() {
        let e = ev(5, "conn.close", json!({ "peer": "abcd1234", "lived_ms": 120 }));
        let line = serde_json::to_string(&e).unwrap();
        assert!(line.contains("\"peer\":\"abcd1234\""), "{line}");
        let text = format!("{line}\nnot json\n{{\"t\":6,\"kind\":\"shell.x\",\"src\":\"shell\"}}\n");
        let parsed = parse(&text);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], e);
        assert_eq!(parsed[1].src, "shell");
        assert!(e.human().contains("conn.close lived_ms=120 peer=abcd1234"), "{}", e.human());
    }

    #[test]
    fn file_rotates_and_read_returns_newest_across_both_files() {
        let dir = std::env::temp_dir().join(format!("nexus-diag-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        init(path.clone(), false);
        let filler = "x".repeat(4096);
        for i in 0..400 {
            emit("test.fill", json!({ "i": i, "pad": filler }));
        }
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size <= MAX_FILE_BYTES, "{size}");
        assert!(rotated(&path).exists());
        let events = read(&path, 10);
        assert_eq!(events.len(), 10);
        assert_eq!(events.last().unwrap().fields["i"], json!(399));
        let all = read(&path, usize::MAX);
        let firsts: Vec<_> = all.iter().filter(|e| e.kind == "test.fill").map(|e| e.fields["i"].as_u64().unwrap()).collect();
        assert!(firsts.windows(2).all(|w| w[0] + 1 == w[1]), "旧文件在前、新文件在后，序号连续");
        assert!(recent_in_memory().iter().any(|e| e.kind == "test.fill"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drops_summary_counts_remote_closes_and_offlines_per_peer() {
        let events = vec![
            ev(1, "conn.close", json!({ "peer": "aaaa", "reason": "old", "lived_ms": 10 })),
            ev(10, "conn.open", json!({ "peer": "aaaa" })),
            ev(11, "conn.close", json!({ "peer": "aaaa", "reason": "timed out", "lived_ms": 900 })),
            ev(12, "conn.close", json!({ "peer": "aaaa", "reason": "closed by peer: 0", "lived_ms": 300 })),
            ev(13, "conn.close", json!({ "peer": "bbbb", "reason": "本机关闭", "by": "local" })),
            ev(14, "peer.offline", json!({ "peer": "cccc", "peer_name": "laptop", "reason": "超时" })),
            ev(15, "peer.offline", json!({ "peer": "dddd", "reason": "超时", "first_probe": true })),
        ];
        let s = summarize_drops(&events, 5);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].peer, "aaaa");
        assert_eq!(s[0].drops, 2);
        assert_eq!(s[0].shortest_ms, Some(300));
        assert_eq!(s[0].last_reason, "closed by peer: 0");
        assert_eq!(s[1].peer, "laptop");
        assert_eq!(s[1].shortest_ms, None);
    }
}
