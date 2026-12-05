// Fast L2 feedback reuses the normal scenarios; no fixtures or assertions are forked.
// Build only via the opt-in ci-l2-bundle feature.
#[path = "../tests/scenarios.rs"]
mod scenarios;
#[path = "../tests/terminal.rs"]
mod terminal;
#[path = "../tests/agent.rs"]
mod agent;
#[path = "../tests/web.rs"]
mod web;
#[path = "../tests/anchor.rs"]
mod anchor;
#[path = "../tests/services.rs"]
mod services;
#[path = "../tests/proxy.rs"]
mod proxy;
#[path = "../tests/exit.rs"]
mod exit;
#[path = "../tests/drive.rs"]
mod drive;
#[path = "../tests/drive_sync.rs"]
mod drive_sync;
#[path = "../tests/drive_prefetch.rs"]
mod drive_prefetch;
#[path = "../tests/join_short.rs"]
mod join_short;
#[path = "../tests/recover.rs"]
mod recover;
#[path = "../tests/root_rotate.rs"]
mod root_rotate;
#[path = "../tests/mcp.rs"]
mod mcp;
#[path = "../tests/versions.rs"]
mod versions;
#[path = "../tests/web_drive.rs"]
mod web_drive;
#[path = "../tests/vault.rs"]
mod vault;
#[path = "../tests/share.rs"]
mod share;
#[path = "../tests/web_service.rs"]
mod web_service;
#[path = "../tests/web_hardware.rs"]
mod web_hardware;
#[path = "../tests/network_runtime.rs"]
mod network_runtime;
#[path = "../tests/n3_dns_diag.rs"]
mod n3_dns_diag;
#[path = "../tests/n6_http_rewrite.rs"]
mod n6_http_rewrite;
#[path = "../tests/approval.rs"]
mod approval;
#[path = "../tests/web_approval.rs"]
mod web_approval;
#[path = "../tests/web_desktop.rs"]
mod web_desktop;
#[path = "../tests/exit_policy.rs"]
mod exit_policy;
#[path = "../tests/adaptive_path.rs"]
mod adaptive_path;
