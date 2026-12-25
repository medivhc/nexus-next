//! Phase 2 M2.3 单进程代理规则引擎 10 万条规则 p99 延迟与常驻 VmRSS 基准（R406 / R410）。
//! 输出 JSON 直接兼容 `tools/bench_vs_easytier_mihomo.py --evaluate`。

use std::time::Instant;

use nexus_proxy_core::rules::{
    Cidr4, CompiledRuleEngine, MatchContext, NetworkProto, ProxyRule, RuleMatcher,
};

fn read_vm_rss_mib() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status").ok()?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                let kb: f64 = rest.split_whitespace().next()?.parse().ok()?;
                return Some(kb / 1024.0);
            }
        }
    }
    None
}

fn main() {
    // 构造 100,000 条混合域名/后缀/关键词/CIDR 规则
    let mut rules = Vec::with_capacity(100_000);
    for i in 0..50_000u32 {
        rules.push(ProxyRule {
            matcher: RuleMatcher::DomainSuffix(format!("s{i}.example.net")),
            action: "PROXY".to_string(),
            no_resolve: false,
        });
    }
    for i in 0..40_000u32 {
        rules.push(ProxyRule {
            matcher: RuleMatcher::DomainExact(format!("exact-{i}.svc.test")),
            action: "DIRECT".to_string(),
            no_resolve: false,
        });
    }
    for i in 0..9_900u32 {
        let b1 = ((i >> 8) & 0xff) as u8;
        let b2 = (i & 0xff) as u8;
        rules.push(ProxyRule {
            matcher: RuleMatcher::IpCidr4(Cidr4::parse(&format!("10.{b1}.{b2}.0/24")).unwrap()),
            action: "MESH".to_string(),
            no_resolve: true,
        });
    }
    for i in 0..100u32 {
        rules.push(ProxyRule {
            matcher: RuleMatcher::DomainKeyword(format!("keyword-{i}")),
            action: "REJECT".to_string(),
            no_resolve: false,
        });
    }

    let t_compile = Instant::now();
    let engine = CompiledRuleEngine::compile(rules);
    let compile_ms = t_compile.elapsed().as_secs_f64() * 1000.0;

    let domains = [
        "sub.s49999.example.net",
        "exact-39999.svc.test",
        "hit-keyword-77.cdn.test",
        "miss.unknown-domain.org",
    ];
    let mut samples_ns = Vec::with_capacity(20_000);
    for i in 0..20_000usize {
        let dom = domains[i & 3];
        let ctx = MatchContext {
            domain: Some(dom),
            dst_ip4: (i & 3 == 3).then_some([10, 20, 30, 40]),
            dst_ip6: None,
            dst_port: 443,
            src_ip4: None,
            network: Some(NetworkProto::Tcp),
            process_name: None,
            app_package: None,
            geo_site_tags: &[],
            geo_ip_code: None,
        };
        let t0 = Instant::now();
        let _ = std::hint::black_box(engine.match_request(&ctx));
        samples_ns.push(t0.elapsed().as_nanos() as f64);
    }
    samples_ns.sort_by(|a, b| a.total_cmp(b));
    let p50_us = samples_ns[samples_ns.len() / 2] / 1000.0;
    let p99_us = samples_ns[(samples_ns.len() * 99) / 100] / 1000.0;
    let rss_mib = read_vm_rss_mib().unwrap_or(0.0);

    println!(
        "{{\"env\":\"host\",\"metrics\":{{\"proxy_rule_match_us\":{{\"value\":{p99_us:.3},\"env\":\"host\"}}}},\"details\":{{\"rules\":100000,\"compile_ms\":{compile_ms:.2},\"p50_us\":{p50_us:.3},\"p99_us\":{p99_us:.3},\"vm_rss_mib\":{rss_mib:.2}}}}}"
    );
}
