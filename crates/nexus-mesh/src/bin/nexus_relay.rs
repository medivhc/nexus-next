//! 单二进制 443 复用无状态中继入口（`nexus-relay`，R403 / F403-3；接入 `nexus-dataplane` R411/R412）。
//!
//! 用法：`nexus-relay [bind_addr] [--listen ADDR] [--sni NAME]... [--workers N] [--reuseport] [--gso] [--gro] [--nonce-state-file PATH] [--public-listen]`
//! 默认 `127.0.0.1:443`（仅回环；绑定非回环需显式传入 `--public-listen`，且永久强制 Ed25519 签名注册）。

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use nexus_mesh::relay::{RelayConfig, RelayServer};

#[derive(Debug)]
enum CliCommand {
    Help,
    Run(RelayConfig),
}

fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    let mut bind_addr: SocketAddr = "127.0.0.1:443"
        .parse()
        .map_err(|e| format!("invalid default addr: {e}"))?;
    let mut positional_seen = false;
    let mut sni_names: Vec<String> = Vec::new();
    let mut workers: usize = 1;
    let mut reuseport = false;
    let mut enable_gso = false;
    let mut enable_gro = false;
    let mut public_listen = false;
    let mut nonce_state_file: Option<PathBuf> = None;

    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        let take_val = |flag: &str, idx: &mut usize| -> Result<String, String> {
            *idx += 1;
            args.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match arg {
            "-h" | "--help" => return Ok(CliCommand::Help),
            "--listen" => {
                let raw = take_val("--listen", &mut i)?;
                bind_addr = raw
                    .parse()
                    .map_err(|e| format!("invalid --listen address '{raw}': {e}"))?;
            }
            "--sni" => {
                let raw = take_val("--sni", &mut i)?;
                for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    sni_names.push(part.to_string());
                }
            }
            "--workers" => {
                let raw = take_val("--workers", &mut i)?;
                workers = raw
                    .parse()
                    .map_err(|_| format!("invalid --workers value '{raw}'"))?;
                if workers == 0 {
                    return Err("--workers must be >= 1".to_string());
                }
            }
            "--reuseport" => reuseport = true,
            "--gso" => enable_gso = true,
            "--gro" => enable_gro = true,
            "--public-listen" => public_listen = true,
            "--nonce-state-file" => {
                let raw = take_val("--nonce-state-file", &mut i)?;
                nonce_state_file = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            positional => {
                if positional_seen {
                    return Err(format!(
                        "unexpected extra positional argument: {positional}"
                    ));
                }
                bind_addr = positional
                    .parse()
                    .map_err(|e| format!("invalid bind address '{positional}': {e}"))?;
                positional_seen = true;
            }
        }
        i += 1;
    }

    let mut cfg = RelayConfig::loopback(bind_addr);
    if !sni_names.is_empty() {
        cfg.sni_names = sni_names;
    }
    cfg.workers = workers;
    cfg.reuseport = reuseport;
    cfg.enable_gso = enable_gso;
    cfg.enable_gro = enable_gro;
    cfg.public_listen = public_listen;
    cfg.require_signed_registration = true;
    cfg.nonce_state_file = nonce_state_file;
    Ok(CliCommand::Run(cfg))
}

fn print_usage() {
    eprintln!(
        "Usage: nexus-relay [bind_addr] [--listen ADDR] [--sni NAME]... [--workers N] [--reuseport] [--gso] [--gro] [--nonce-state-file PATH] [--public-listen]"
    );
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = match parse_cli_args(&args) {
        Ok(CliCommand::Help) => {
            print_usage();
            return Ok(());
        }
        Ok(CliCommand::Run(cfg)) => cfg,
        Err(msg) => {
            eprintln!("nexus-relay: {msg}");
            print_usage();
            std::process::exit(2);
        }
    };

    let mut server = RelayServer::start_with_config(cfg).await?;
    let caps = server.offload_caps();
    let mode = if server.is_public_listen() {
        "public-listen"
    } else {
        "loopback-only"
    };
    eprintln!(
        "nexus-relay listening on UDP {} and TCP/TLS+WSS {} (mode={}, signed_registration=required, workers={}, reuseport={}, batch_mmsg={}, udp_gso_send_enabled={}, udp_gro_recv_enabled={})",
        server.udp_addr(),
        server.tcp_addr(),
        mode,
        server.worker_count(),
        caps.reuseport_enabled,
        caps.batch_mmsg,
        caps.udp_gso_send_enabled,
        caps.udp_gro_recv_enabled,
    );

    wait_for_shutdown().await?;
    server.shutdown_async().await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        res = tokio::signal::ctrl_c() => { res?; }
        _ = sigterm.recv() => {}
    }
    Ok(())
}

#[cfg(not(unix))]
async fn wait_for_shutdown() -> Result<(), Box<dyn std::error::Error>> {
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_args(slice: &[&str]) -> Vec<String> {
        slice.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn cli_backward_compat_default_and_positional_addr() {
        match parse_cli_args(&[]).unwrap() {
            CliCommand::Run(cfg) => {
                assert_eq!(
                    cfg.bind_addr,
                    "127.0.0.1:443".parse::<SocketAddr>().unwrap()
                );
                assert!(!cfg.public_listen);
                assert!(cfg.require_signed_registration);
                assert_eq!(cfg.workers, 1);
            }
            CliCommand::Help => panic!("unexpected help"),
        }

        match parse_cli_args(&to_args(&["127.0.0.1:8443"])).unwrap() {
            CliCommand::Run(cfg) => {
                assert_eq!(
                    cfg.bind_addr,
                    "127.0.0.1:8443".parse::<SocketAddr>().unwrap()
                );
            }
            CliCommand::Help => panic!("unexpected help"),
        }
    }

    #[test]
    fn cli_parses_all_dataplane_and_public_listen_flags() {
        let args = to_args(&[
            "--listen",
            "0.0.0.0:443",
            "--workers",
            "2",
            "--reuseport",
            "--gso",
            "--gro",
            "--nonce-state-file",
            "/tmp/nexus-relay.nonce",
            "--public-listen",
            "--sni",
            "relay.example.com,cdn.example.com",
        ]);
        match parse_cli_args(&args).unwrap() {
            CliCommand::Run(cfg) => {
                assert_eq!(cfg.bind_addr, "0.0.0.0:443".parse::<SocketAddr>().unwrap());
                assert_eq!(cfg.workers, 2);
                assert!(cfg.reuseport);
                assert!(cfg.enable_gso);
                assert!(cfg.enable_gro);
                assert!(cfg.public_listen);
                assert!(cfg.require_signed_registration);
                assert_eq!(
                    cfg.nonce_state_file,
                    Some(PathBuf::from("/tmp/nexus-relay.nonce"))
                );
                assert_eq!(cfg.sni_names, vec!["relay.example.com", "cdn.example.com"]);
                assert!(cfg.validate().is_ok());
            }
            CliCommand::Help => panic!("unexpected help"),
        }
    }

    #[test]
    fn cli_rejects_public_bind_without_public_listen_and_invalid_flags() {
        match parse_cli_args(&to_args(&["0.0.0.0:443"])).unwrap() {
            CliCommand::Run(cfg) => {
                assert_eq!(
                    cfg.validate().err().map(|e| e.kind()),
                    Some(std::io::ErrorKind::PermissionDenied)
                );
            }
            CliCommand::Help => panic!("unexpected help"),
        }

        assert!(parse_cli_args(&to_args(&["--workers", "0"])).is_err());
        assert!(parse_cli_args(&to_args(&["--unknown-flag"])).is_err());
        assert!(parse_cli_args(&to_args(&["--listen"])).is_err());
        assert!(parse_cli_args(&to_args(&["--nonce-state-file"])).is_err());
    }
}
