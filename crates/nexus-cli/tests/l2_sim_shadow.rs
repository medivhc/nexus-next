// Experimental: share test linkage without changing any fixture or assertion.
// Only on the shadow branch; production tests are unchanged.
#[path = "scenarios.rs"]
mod scenarios;
#[path = "terminal.rs"]
mod terminal;
#[path = "agent.rs"]
mod agent;
#[path = "web.rs"]
mod web;
#[path = "anchor.rs"]
mod anchor;
#[path = "services.rs"]
mod services;
#[path = "proxy.rs"]
mod proxy;
#[path = "exit.rs"]
mod exit;
#[path = "drive.rs"]
mod drive;
#[path = "drive_sync.rs"]
mod drive_sync;
#[path = "drive_prefetch.rs"]
mod drive_prefetch;
#[path = "join_short.rs"]
mod join_short;
#[path = "recover.rs"]
mod recover;
#[path = "root_rotate.rs"]
mod root_rotate;
#[path = "mcp.rs"]
mod mcp;
#[path = "versions.rs"]
mod versions;
#[path = "web_drive.rs"]
mod web_drive;
#[path = "vault.rs"]
mod vault;
#[path = "share.rs"]
mod share;
#[path = "web_service.rs"]
mod web_service;
#[path = "web_hardware.rs"]
mod web_hardware;
#[path = "network_runtime.rs"]
mod network_runtime;
#[path = "n3_dns_diag.rs"]
mod n3_dns_diag;
#[path = "n6_http_rewrite.rs"]
mod n6_http_rewrite;
#[path = "approval.rs"]
mod approval;
#[path = "web_approval.rs"]
mod web_approval;
#[path = "web_desktop.rs"]
mod web_desktop;
#[path = "exit_policy.rs"]
mod exit_policy;
#[path = "adaptive_path.rs"]
mod adaptive_path;
