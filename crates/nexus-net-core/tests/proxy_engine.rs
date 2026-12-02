//! 本地代理引擎订阅清洗与默认公网出站纯逻辑测试。
// covers: R142

use nexus_net_core::proxy_engine::{
    redact_subscription_url, sanitize_clash_subscription, SanitizeOptions,
};
use nexus_net_core::route::{
    decide_with_default, validate_default_outbound, Decision, Matcher, Outbound, Rule,
};
use nexus_net_core::Target;

fn opts() -> SanitizeOptions {
    SanitizeOptions {
        socks_port: 17891,
        controller_port: 19091,
        controller_secret: "a1b2c3d4e5f6g7h8i9j0".into(),
        allow_ipv6: false,
    }
}

#[test]
fn default_outbound_never_overrides_internal_or_explicit_rules() {
    let rules = vec![
        Rule {
            matcher: Matcher::parse_domain("blocked.example").unwrap(),
            outbound: Outbound::Reject,
        },
        Rule {
            matcher: Matcher::parse_domain("jp.example").unwrap(),
            outbound: Outbound::Policy("fixed-jp".into()),
        },
    ];
    let default = Outbound::Socks5("127.0.0.1:17891".into());

    assert_eq!(
        decide_with_default(&Target::parse("web.home.internal:80").unwrap(), &rules, &default),
        Decision::Service {
            device: "home".into(),
            service: "web".into(),
        }
    );
    assert_eq!(
        decide_with_default(&Target::parse("bad.internal:80").unwrap(), &rules, &default),
        Decision::BadInternalName
    );
    assert_eq!(
        decide_with_default(&Target::parse("api.blocked.example:443").unwrap(), &rules, &default),
        Decision::Rule {
            index: 0,
            outbound: Outbound::Reject,
        }
    );
    assert_eq!(
        decide_with_default(&Target::parse("app.jp.example:443").unwrap(), &rules, &default),
        Decision::Rule {
            index: 1,
            outbound: Outbound::Policy("fixed-jp".into()),
        }
    );
    assert_eq!(
        decide_with_default(&Target::parse("www.example.com:443").unwrap(), &rules, &default),
        Decision::Default(default.clone())
    );
    assert_eq!(
        decide_with_default(&Target::parse("1.1.1.1:443").unwrap(), &rules, &default),
        Decision::Default(default)
    );
}

#[test]
fn default_outbound_validation_rejects_invalid_values() {
    assert!(validate_default_outbound(&Outbound::Direct).is_ok());
    assert!(validate_default_outbound(&Outbound::Reject).is_ok());
    assert!(validate_default_outbound(&Outbound::Exit("vps".into())).is_ok());
    assert!(validate_default_outbound(&Outbound::Policy("jp".into())).is_ok());
    assert!(validate_default_outbound(&Outbound::Socks5("127.0.0.1:17891".into())).is_ok());

    assert!(validate_default_outbound(&Outbound::Exit("  ".into())).is_err());
    assert!(validate_default_outbound(&Outbound::Policy("".into())).is_err());
    assert!(validate_default_outbound(&Outbound::Socks5("not-a-host".into())).is_err());
    assert!(validate_default_outbound(&Outbound::Socks5("127.0.0.1:0".into())).is_err());
    assert!(validate_default_outbound(&Outbound::Adaptive(vec!["vps".into()])).is_err());
}

#[test]
fn sanitize_strips_dangerous_sections_and_preserves_subscription_nodes() {
    let raw = "\u{feff}---
mixed-port: 7890
port: 7891
socks-port: 7892
allow-lan: true
bind-address: '*'
external-controller: 0.0.0.0:9090
secret: 'weak-airport-secret'
'tun':
  enable: true
  stack: system
  auto-route: true
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
script:
  code: |
    def main(ctx, metadata):
      return 'DIRECT'
mitm:
  enable: true
listeners:
  - name: rogue
    type: mixed
    port: 9999
mode: rule
proxies:
  - name: node-a
    type: socks5
    server: 127.0.0.1
    port: 1080
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - node-a
      - DIRECT
rules:
  - DOMAIN-SUFFIX,local.test,DIRECT
  - MATCH,Proxy
";
    let report = sanitize_clash_subscription(raw, &opts()).expect("valid subscription");
    assert!(report.has_proxies);
    assert!(report.has_proxy_groups);
    assert!(report.has_rules);
    for stripped in [
        "mixed-port",
        "port",
        "socks-port",
        "allow-lan",
        "bind-address",
        "external-controller",
        "secret",
        "tun",
        "dns",
        "script",
        "mitm",
        "listeners",
    ] {
        assert!(
            report.stripped_keys.contains(&stripped.to_string()),
            "expected {stripped} to be stripped, got {:?}",
            report.stripped_keys
        );
    }
    let yaml = &report.sanitized_yaml;
    assert!(yaml.contains("socks-port: 17891\n"));
    assert!(yaml.contains("allow-lan: false\n"));
    assert!(yaml.contains("bind-address: \"127.0.0.1\"\n"));
    assert!(yaml.contains("external-controller: \"127.0.0.1:19091\"\n"));
    assert!(yaml.contains("secret: \"a1b2c3d4e5f6g7h8i9j0\"\n"));
    assert!(yaml.contains("tun:\n  enable: false\n"));
    assert!(yaml.contains("dns:\n  enable: false\n"));
    assert!(!yaml.contains("weak-airport-secret"));
    assert!(!yaml.contains("0.0.0.0:9090"));
    assert!(!yaml.contains("auto-route: true"));
    assert!(!yaml.contains("def main"));
    assert!(!yaml.contains("name: rogue"));
    assert!(yaml.contains("name: node-a"));
    assert!(yaml.contains("MATCH,Proxy"));
}

#[test]
fn sanitize_rejects_html_multi_document_and_missing_proxies() {
    assert!(sanitize_clash_subscription("", &opts()).is_err());
    assert!(sanitize_clash_subscription("<!DOCTYPE html><html><body>502</body></html>", &opts()).is_err());
    assert!(sanitize_clash_subscription("mode: rule\nrules:\n  - MATCH,DIRECT\n", &opts()).is_err());

    let multi_doc = "proxies:\n  - name: a\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\n---\nallow-lan: true\n";
    let err = sanitize_clash_subscription(multi_doc, &opts()).unwrap_err();
    assert!(err.contains("---"));
}

#[test]
fn redact_subscription_url_hides_tokens_and_credentials() {
    assert_eq!(
        redact_subscription_url("https://user:pass@sub.airport.test/api/v1/client/subscribe?token=secret123#tag"),
        "https://sub.airport.test/api/v1/client/subscribe?<redacted>"
    );
    assert_eq!(
        redact_subscription_url("https://sub.example.com/clash.yaml"),
        "https://sub.example.com/clash.yaml"
    );
    assert_eq!(redact_subscription_url("not-a-url"), "<invalid-url>");
}
