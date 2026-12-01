//! A managed service is identified by its exclusively attached network namespace.
//! Egress sockets and node-to-node RPC stay in the daemon's original namespace.

use crate::tun::{self, AppRouter, TunRouting};
use nexus_core_proto::Timestamp;
use nexus_net_core::fakeip::FakePool;
use nexus_runtime::node_management::{ManagedPlatform, ManagedPlatformSnapshot};
use nexus_runtime::TunInbound;
use nexus_wire::management::{
    Activation, AppAction, AppSelector, AppSelectorKind, ApplicationCapability,
    ApplicationObservation, ManagedAppRule, NetworkLink, NetworkType, Platform, Readiness,
};
use nexus_wire::{ErrorCode, WireError};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;

const TUN_NAME: &str = "nexus-managed";

/// One boot-time binding established by the local administrator. The namespace must be
/// dedicated to the named service and contain no interface beside loopback at startup.
#[derive(Clone, Debug)]
pub struct ServiceBinding {
    name: String,
    namespace: PathBuf,
}

impl ServiceBinding {
    pub fn parse(value: &str) -> Result<Self, String> {
        let usage = "受管服务应写成 UNIT.service=/绝对/路径/网络命名空间".to_owned();
        let (name, namespace) = value.split_once('=').ok_or_else(|| usage.clone())?;
        if name.len() > 255
            || name == ".service"
            || !name.ends_with(".service")
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_@".contains(&byte))
        {
            return Err(usage);
        }
        let namespace = PathBuf::from(namespace);
        if !namespace.is_absolute() {
            return Err(usage);
        }
        Ok(Self {
            name: name.to_owned(),
            namespace,
        })
    }
}

#[derive(Default)]
struct NamespaceRegistry {
    names: BTreeSet<String>,
    namespaces: BTreeSet<(u64, u64)>,
}

impl NamespaceRegistry {
    fn register(&mut self, name: &str, identity: (u64, u64), host: (u64, u64)) -> io::Result<()> {
        if identity == host {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} 的网络命名空间与常驻程序相同"),
            ));
        }
        if !self.names.insert(name.to_owned()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("受管服务 {name} 重复登记"),
            ));
        }
        if !self.namespaces.insert(identity) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{name} 必须使用独立的网络命名空间"),
            ));
        }
        Ok(())
    }
}

fn namespace_identity(file: &File) -> io::Result<(u64, u64)> {
    let metadata = file.metadata()?;
    Ok((metadata.dev(), metadata.ino()))
}

struct Capture(tokio::task::JoinHandle<()>);

impl Capture {
    fn ready(&self) -> bool {
        !self.0.is_finished()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) fn platform(
    bindings: Vec<ServiceBinding>,
    stack: Option<(&FakePool, mpsc::UnboundedSender<TunInbound>)>,
) -> io::Result<ManagedPlatform> {
    let mut captures = BTreeMap::new();
    if let Some((pool, entry)) = stack {
        let host = namespace_identity(&File::open("/proc/self/ns/net")?)?;
        let mut registry = NamespaceRegistry::default();
        let mut verified = Vec::with_capacity(bindings.len());
        for binding in bindings {
            let namespace = File::open(&binding.namespace)?;
            registry.register(&binding.name, namespace_identity(&namespace)?, host)?;
            verified.push((binding.name, namespace));
        }
        for (name, namespace) in verified {
            let device = open_managed_tun(namespace, pool.clone())
                .map_err(|e| io::Error::other(format!("受管服务 {name} 无法接管：{e}")))?;
            let unit = name.clone();
            let router: AppRouter = Arc::new(move |_, _, _| {
                Some(TunRouting::Application {
                    outbound: None,
                    app_id: Some(unit.clone()),
                })
            });
            let task = tun::spawn_stack(device, pool, entry.clone(), Some(router), None)?;
            captures.insert(name, Capture(task));
        }
    }
    let captures = Arc::new(captures);
    let observed = captures.clone();
    Ok(ManagedPlatform::new(
        move || snapshot(&observed),
        move |rule| {
            let ready = |unit: &str| captures.get(unit).is_some_and(Capture::ready);
            validate_rule(rule, ready)
        },
    ))
}

fn validate_rule(
    rule: &ManagedAppRule,
    ready: impl FnOnce(&str) -> bool,
) -> Result<Activation, WireError> {
    let AppSelector::LinuxService(unit) = &rule.selector else {
        return Err(WireError::new(
            ErrorCode::InvalidInput,
            "Linux 按应用规则需要受管服务标识",
        ));
    };
    if !ready(unit) {
        return Err(WireError::new(
            ErrorCode::InvalidState,
            format!("服务 {unit} 没有可用的受管入口"),
        ));
    }
    match rule.action {
        AppAction::Route(_) => Ok(Activation::HotUpdate),
        AppAction::BypassCapture => Err(WireError::new(
            ErrorCode::InvalidInput,
            "独立网络命名空间不支持绕过接管",
        )),
    }
}

fn snapshot(captures: &BTreeMap<String, Capture>) -> ManagedPlatformSnapshot {
    let links = network_links().ok();
    let network_observed_at = links.as_ref().and_then(|_| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
            .map(Timestamp)
    });
    let ready = captures.values().any(Capture::ready);
    ManagedPlatformSnapshot {
        platform: Platform::Linux,
        vpn_active: None,
        network_links: links.unwrap_or_default(),
        network_observed_at,
        apps: captures
            .keys()
            .cloned()
            .map(AppSelector::LinuxService)
            .collect(),
        app_routing: ApplicationCapability {
            readiness: if ready {
                Readiness::Ready
            } else {
                Readiness::PrerequisiteMissing
            },
            selectors: vec![AppSelectorKind::LinuxService],
            capture_scope: "isolated_service_network_namespace".to_owned(),
            tcp: ready,
            udp: ready,
            activation: if ready {
                vec![Activation::HotUpdate]
            } else {
                Vec::new()
            },
        },
    }
}

fn network_links() -> io::Result<Vec<NetworkLink>> {
    // procfs reports the calling namespace's links; an inherited sysfs mount can
    // otherwise list interfaces from the namespace where that mount was made.
    let inventory = fs::read_to_string("/proc/net/dev")?;
    let mut links = Vec::new();
    for name in inventory
        .lines()
        .skip(2)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim()))
    {
        if name == "lo" {
            continue;
        }
        let path = Path::new("/sys/class/net").join(name);
        let transport = if path.join("wireless").exists() || path.join("phy80211").exists() {
            Some(NetworkType::Wifi)
        } else if fs::read_to_string(path.join("uevent"))
            .is_ok_and(|info| info.lines().any(|line| line == "DEVTYPE=wwan"))
        {
            Some(NetworkType::Cellular)
        } else if path.join("device").exists()
            && fs::read_to_string(path.join("type")).is_ok_and(|kind| kind.trim() == "1")
        {
            Some(NetworkType::Ethernet)
        } else {
            None
        };
        links.push(NetworkLink {
            name: name.to_owned(),
            transport,
            metered: None,
            validated: None,
            active: None,
        });
    }
    links.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(links)
}

fn open_managed_tun(namespace: File, pool: FakePool) -> io::Result<tun_rs::AsyncDevice> {
    // Socket namespace is fixed at creation. A dedicated thread leaves the async runtime
    // and all its other threads in the original namespace, even if a setup step fails.
    let device = std::thread::Builder::new()
        .name("nexus-netns-setup".to_string())
        .spawn(move || open_namespaced_device(&namespace, &pool))?
        .join()
        .map_err(|_| io::Error::other("受管网络命名空间的初始化线程中止"))??;
    tun_rs::AsyncDevice::new(device)
}

#[derive(Deserialize)]
struct Interface {
    ifname: String,
}

fn open_namespaced_device(namespace: &File, pool: &FakePool) -> io::Result<tun_rs::SyncDevice> {
    // SAFETY: the owned descriptor stays open for this syscall. CLONE_NEWNET restricts
    // the namespace type and the kernel checks the caller's capabilities.
    if unsafe { libc::setns(namespace.as_raw_fd(), libc::CLONE_NEWNET) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let interfaces: Vec<Interface> =
        serde_json::from_slice(&ip(&["-j", "link", "show"])?).map_err(io::Error::other)?;
    if interfaces.len() != 1 || interfaces[0].ifname != "lo" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "受管网络命名空间在启动前只能有回环接口",
        ));
    }

    let (_, prefix) = pool.network();
    let mut builder =
        tun_rs::DeviceBuilder::new()
            .name(TUN_NAME)
            .mtu(1500)
            .ipv4(pool.gateway(), prefix, None);
    // Hosts can disable IPv6 entirely. Such namespaces have no IPv6 egress.
    let ipv6 = fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6")
        .is_ok_and(|value| value.trim() == "0");
    if ipv6 {
        builder = builder.ipv6("fd00:198:18::1", 64);
    }
    let device = builder.build_sync()?;
    ip(&["-4", "route", "add", "default", "dev", TUN_NAME])?;
    if ipv6 {
        ip(&["-6", "route", "add", "default", "dev", TUN_NAME])?;
    }
    Ok(device)
}

fn ip(args: &[&str]) -> io::Result<Vec<u8>> {
    let out = Command::new("ip").args(args).output()?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(io::Error::other(format!(
            "ip {}：{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    // covers: R124, R125
    use super::*;
    use nexus_net_core::route::Outbound;

    #[test]
    fn identifies_only_explicitly_bound_live_service_names() {
        let opts = ServiceBinding::parse("my-worker@blue.service=/run/netns/work").unwrap();
        assert_eq!(opts.name, "my-worker@blue.service");
        assert!(ServiceBinding::parse("my-worker.service=work").is_err());
        assert!(ServiceBinding::parse("my-worker.scope=/run/netns/work").is_err());
        assert!(ServiceBinding::parse("../worker.service=/run/netns/work").is_err());
        let rule = ManagedAppRule {
            selector: AppSelector::LinuxService(opts.name.clone()),
            action: AppAction::Route(Outbound::Exit("office".into())),
        };
        assert_eq!(
            validate_rule(&rule, |unit| unit == opts.name).unwrap(),
            Activation::HotUpdate
        );
        assert_eq!(
            validate_rule(&rule, |_| false).unwrap_err().code,
            ErrorCode::InvalidState
        );
        let bypass = ManagedAppRule {
            action: AppAction::BypassCapture,
            ..rule
        };
        assert_eq!(
            validate_rule(&bypass, |_| true).unwrap_err().code,
            ErrorCode::InvalidInput
        );
    }

    #[test]
    fn service_names_and_namespaces_must_both_be_unique() {
        let mut registry = NamespaceRegistry::default();
        registry.register("one.service", (2, 1), (1, 1)).unwrap();
        assert!(registry
            .register("same-host.service", (1, 1), (1, 1))
            .is_err());
        assert!(registry.register("alias.service", (2, 1), (1, 1)).is_err());
        assert!(registry.register("one.service", (2, 2), (1, 1)).is_err());
        registry.register("two.service", (2, 3), (1, 1)).unwrap();
    }
}
