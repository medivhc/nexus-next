// covers: R287 F287-2
use nexus_net_core::publish_host::{parse_publish_host, PublishHostError};
use std::net::IpAddr;

// 极简 JSON 读取：夹具只含 input/accepted/canonical/error/message 字符串与布尔。
fn field(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":");
    let start = obj.find(&pat)? + pat.len();
    let rest = obj[start..].trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = stripped.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next()? {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    c => out.push(c),
                },
                c => out.push(c),
            }
        }
        Some(out)
    } else if rest.startswith("true") || rest.starts_with("false") {
        Some(rest.split(',').next().unwrap().trim().to_string())
    } else {
        None
    }
}
trait StartsWith {
    fn startswith(&self, s: &str) -> bool;
}
impl StartsWith for str {
    fn startswith(&self, s: &str) -> bool { self.starts_with(s) }
}

fn error_name(e: PublishHostError) -> &'static str {
    match e {
        PublishHostError::Syntax => "Syntax",
        PublishHostError::Unspecified => "Unspecified",
        PublishHostError::BroadcastOrMulticast => "BroadcastOrMulticast",
        PublishHostError::LinkLocalOrMetadata => "LinkLocalOrMetadata",
        PublishHostError::NotPrivate => "NotPrivate",
    }
}

#[test]
fn shared_publish_host_vectors_match_rust_and_ts_contract() {
    let raw = include_str!("fixtures/publish_host_vectors.json");
    let body = raw.trim().trim_start_matches('[').trim_end_matches(']').trim();
    // 按顶层对象拆分（夹具字符串里没有 }{ 以外的转义干扰）。
    let mut objects: Vec<&str> = Vec::new();
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    let mut start = None;
    for (i, c) in body.char_indices() {
        if in_str {
            if escape { escape = false; }
            else if c == '\\' { escape = true; }
            else if c == '"' { in_str = false; }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => { if depth == 0 { start = Some(i); } depth += 1; }
            '}' => { depth -= 1; if depth == 0 { objects.push(&body[start.unwrap()..=i]); } }
            _ => {}
        }
    }
    assert!(objects.len() >= 50, "夹具太少：{}", objects.len());
    for obj in objects {
        let input = field(obj, "input").expect("input");
        let accepted = field(obj, "accepted").expect("accepted") == "true";
        match parse_publish_host(&input) {
            Ok(ip) => {
                assert!(accepted, "{input:?} 应被拒绝却通过：{ip}");
                let canonical = field(obj, "canonical").expect("canonical");
                assert_eq!(ip.to_string(), canonical, "{input:?}");
            }
            Err(err) => {
                assert!(!accepted, "{input:?} 应被接受却报 {err:?}");
                assert_eq!(error_name(err), field(obj, "error").unwrap(), "{input:?}");
                assert_eq!(err.message(), field(obj, "message").unwrap(), "{input:?}");
            }
        }
    }
    // 关键向量：IPv4 映射 IPv6 不自动转换；显式钉住 NotPrivate
    assert_eq!(parse_publish_host("::FFFF:127.0.0.1"), Err(PublishHostError::NotPrivate));
    assert_eq!(parse_publish_host("::ffff:169.254.169.254"), Err(PublishHostError::NotPrivate));
    assert_eq!(parse_publish_host("0:0:0:0:0:0:0:1").unwrap(), IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]));
}
