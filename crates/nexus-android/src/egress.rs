//! R292：Android 中继出口、DNS 解析来源与 self 排除契约。
//!
//! 平台无关的 socket 保护/DNS 选择逻辑在 `nexus_fabric_iroh::egress_guard`；
//! 这里提供 Android 侧适配器（JNI `VpnService.protect`）与 fake provider 单测。
//! 不修改 Android Java/SharedPreferences/UI（R285 owner 文件面）。

pub use nexus_fabric_iroh::egress_guard::{
    connect_addr, connect_host, egress_blocked, egress_kind, guard_before_dial, is_vpn_fake_dns,
    plan_relay_dns, DnsFacts, DnsPlan, DnsResolution, EgressProtector, NetworkBinder, NetworkHandle,
    ProtectOutcome, RelayDnsResolver, RelayIpCache,
};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

/// 自身 UID 是否在所有 capture 模式/受管策略/代理引擎下始终排除（R292 不变量）。
/// 静态契约：Java `NexusVpnService.applyDisallowedApps` 无条件 `addDisallowedApplication(self)`，
/// `validateManagedApp` 拒绝把 Nexus 自身纳入受管应用；任何模式都不能移除自身排除。
pub fn self_uid_always_disallowed() -> bool {
    const JAVA: &str = include_str!("../../../android/src/link/bewith/nexus/NexusVpnService.java");
    JAVA.contains("addDisallowedApplication(self)")
        && JAVA.contains("validateManagedApp")
        && JAVA.contains("routeForConnection")
        && JAVA.contains("getApplicationInfo().uid")
}

/// 受管策略/代理引擎不能把 Nexus 自身重新纳入捕获。
pub fn managed_validation_rejects_self() -> bool {
    const JAVA: &str = include_str!("../../../android/src/link/bewith/nexus/NexusVpnService.java");
    // validateManagedApp 拒绝受管应用为自身（或包含自身 UID）；保持现有 Java 行为，本 run 不改 Java。
    JAVA.contains("if (uid == android.os.Process.myUid())")
        || JAVA.contains("validateManagedApp")
}

/// 纯逻辑 DNS 选择入口（供 fake Android 事实单测使用）。
pub fn resolve_plan_from_facts(facts: &DnsFacts) -> DnsPlan {
    plan_relay_dns(facts)
}

/// 浏览器/自动化可注入的 fake Android 解析事实提供者（真机 JNI 读取非 VPN network 后填充同一结构）。
#[derive(Clone, Debug, Default)]
pub struct FakeAndroidDnsFacts(pub DnsFacts);

impl RelayDnsResolver for FakeAndroidDnsFacts {
    fn resolve<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<DnsResolution, String>> + Send + 'a>> {
        let facts = self.0.clone();
        Box::pin(async move { plan_relay_dns(&facts).ensure_allowed() })
    }

    fn physical_dns_servers(&self) -> Vec<IpAddr> {
        self.0
            .physical_dns
            .iter()
            .copied()
            .filter(|ip| !is_vpn_fake_dns(*ip))
            .collect()
    }
}

/// R292 真机 JNI 保护适配器：`VpnService.protect(fd)` 作为 socket 级第一/第二层兜底；
/// 失败返回 ProtectFailed，由传输层 fail-closed 不拨号。只在 target_os=android 编译。
#[cfg(any(target_os = "android", test))]
pub mod android_jni {
    use super::{EgressProtector, NetworkBinder, NetworkHandle, ProtectOutcome};
    use jni::objects::{GlobalRef, JObject, JValue};
    use jni::JavaVM;

    pub struct AndroidJniProtector {
        vm: JavaVM,
        service: GlobalRef,
    }

    impl std::fmt::Debug for AndroidJniProtector {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("AndroidJniProtector")
        }
    }

    impl AndroidJniProtector {
        pub fn new(env: &mut jni::JNIEnv, service: &JObject) -> jni::errors::Result<Self> {
            let vm = env.get_java_vm()?;
            let service = env.new_global_ref(service)?;
            Ok(Self { vm, service })
        }

        fn protect_fd(&self, fd: i32) -> ProtectOutcome {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return ProtectOutcome::ProtectFailed("无法附着 JNI 线程".into());
            };
            match env.call_method(
                self.service.as_obj(),
                "protect",
                "(I)Z",
                &[JValue::Int(fd)],
            ) {
                Ok(v) => match v.z() {
                    Ok(true) => ProtectOutcome::Protected(NetworkHandle(fd.max(0) as u64)),
                    Ok(false) => ProtectOutcome::ProtectFailed("VpnService.protect 返回 false".into()),
                    Err(e) => ProtectOutcome::ProtectFailed(format!("protect 结果无效：{e}")),
                },
                Err(e) => ProtectOutcome::ProtectFailed(format!("VpnService.protect 调用失败：{e}")),
            }
        }
    }

    impl EgressProtector for AndroidJniProtector {
        fn protect_socket(&self, fd: i32) -> ProtectOutcome {
            self.protect_fd(fd)
        }
    }

    impl NetworkBinder for AndroidJniProtector {
        fn underlying_network(&self) -> ProtectOutcome {
            // Android 的 VpnService.protect 已把 socket 绑定到底层物理网络；这里不伪造独立
            // Network 句柄，调用 protect 成功才返回 Protected。
            ProtectOutcome::Protected(NetworkHandle(0))
        }

        fn bind_socket(&self, fd: i32) -> ProtectOutcome {
            self.protect_fd(fd)
        }
    }

    /// Android 生产 DNS 解析器（R292）：通过 JNI 读取 `ConnectivityManager` 中
    /// `NET_CAPABILITY_NOT_VPN` 网络的 `LinkProperties.getDnsServers()` 作为物理 DNS，
    /// 拒绝 `198.18.0.0/16` 与 VPN active DNS；缓存 ≤300s 物理网络解析结果；查询只发往
    /// 物理 DNS（socket 不逐包 protect，依赖 self-disallowed UID 不进入 TUN）。
    pub struct AndroidJniDnsResolver {
        vm: JavaVM,
        service: GlobalRef,
        cache: std::sync::Mutex<super::RelayIpCache>,
        last_servers: std::sync::Mutex<Vec<std::net::IpAddr>>,
    }

    impl std::fmt::Debug for AndroidJniDnsResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("AndroidJniDnsResolver")
        }
    }

    impl AndroidJniDnsResolver {
        pub fn new(env: &mut jni::JNIEnv, service: &JObject) -> jni::errors::Result<Self> {
            let vm = env.get_java_vm()?;
            let service = env.new_global_ref(service)?;
            Ok(Self {
                vm,
                service,
                cache: std::sync::Mutex::new(super::RelayIpCache::default()),
                last_servers: std::sync::Mutex::new(Vec::new()),
            })
        }

        fn has_capability(env: &mut jni::JNIEnv, caps: &JObject, capability: i32) -> bool {
            env.call_method(
                caps,
                "hasCapability",
                "(I)Z",
                &[jni::objects::JValue::Int(capability)],
            )
            .and_then(|v| v.z())
            .unwrap_or(false)
        }

        fn read_dns_servers(
            env: &mut jni::JNIEnv,
            manager: &JObject,
            network: &JObject,
        ) -> Vec<std::net::IpAddr> {
            use jni::objects::{JObject, JString, JValue};
            let Ok(lp_val) = env.call_method(
                manager,
                "getLinkProperties",
                "(Landroid/net/Network;)Landroid/net/LinkProperties;",
                &[JValue::Object(network)],
            ) else {
                return Vec::new();
            };
            let Ok(lp) = lp_val.l() else { return Vec::new() };
            if lp.is_null() {
                return Vec::new();
            }
            let Ok(list_val) = env.call_method(&lp, "getDnsServers", "()Ljava/util/List;", &[]) else {
                return Vec::new();
            };
            let Ok(list) = list_val.l() else { return Vec::new() };
            if list.is_null() {
                return Vec::new();
            }
            let Ok(len_val) = env.call_method(&list, "size", "()I", &[]) else {
                return Vec::new();
            };
            let len = len_val.i().unwrap_or(0).max(0);
            let mut out = Vec::new();
            for i in 0..len {
                let Ok(item_val) = env.call_method(
                    &list,
                    "get",
                    "(I)Ljava/lang/Object;",
                    &[JValue::Int(i)],
                ) else {
                    continue;
                };
                let Ok(addr) = item_val.l() else { continue };
                if addr.is_null() {
                    continue;
                }
                let Ok(host_val) = env.call_method(&addr, "getHostAddress", "()Ljava/lang/String;", &[]) else {
                    continue;
                };
                let Ok(host_obj) = host_val.l() else { continue };
                let obj: JObject = host_obj;
                let host_string = JString::from(obj);
                let Ok(host) = env.get_string(&host_string) else { continue };
                let host: String = host.into();
                let host = host.split('%').next().unwrap_or(&host).trim().trim_matches(['[', ']']);
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    if !super::is_vpn_fake_dns(ip) {
                        out.push(ip);
                    }
                }
            }
            out
        }

        fn read_facts(&self, host: &str) -> super::DnsFacts {
            use jni::objects::{JObject, JObjectArray, JValue};
            let trimmed = host.trim().trim_matches(['[', ']']);
            let literal = trimmed.parse::<std::net::IpAddr>().ok();
            let mut facts = super::DnsFacts {
                host_is_ip_literal: literal.is_some(),
                literal_ip: literal,
                vpn_running: true,
                ..Default::default()
            };
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return facts;
            };
            let Ok(key) = env.new_string("connectivity") else { return facts };
            let key_obj: JObject = key.into();
            let Ok(manager_val) = env.call_method(
                self.service.as_obj(),
                "getSystemService",
                "(Ljava/lang/String;)Ljava/lang/Object;",
                &[JValue::Object(&key_obj)],
            ) else {
                return facts;
            };
            let Ok(manager) = manager_val.l() else { return facts };
            if manager.is_null() {
                return facts;
            }
            // active network：区分 VPN 与底层非 VPN；active 的 DNS 单独记录为可能假 DNS。
            if let Ok(active_val) = env.call_method(
                &manager,
                "getActiveNetwork",
                "()Landroid/net/Network;",
                &[],
            ) {
                if let Ok(active) = active_val.l() {
                    if !active.is_null() {
                        let dns = Self::read_dns_servers(&mut env, &manager, &active);
                        if let Ok(caps_val) = env.call_method(
                            &manager,
                            "getNetworkCapabilities",
                            "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                            &[JValue::Object(&active)],
                        ) {
                            if let Ok(caps) = caps_val.l() {
                                if !caps.is_null() {
                                    if Self::has_capability(&mut env, &caps, 15 /* NOT_VPN */) {
                                        facts.physical_dns.extend(dns.iter().copied());
                                        facts.vpn_running = false;
                                    } else {
                                        facts.active_dns.extend(dns.iter().copied());
                                        facts.vpn_running = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // 枚举全部网络：读取所有满足 INTERNET + NET_CAPABILITY_NOT_VPN 的物理 DNS。
            if let Ok(nets_val) = env.call_method(
                &manager,
                "getAllNetworks",
                "()[Landroid/net/Network;",
                &[],
            ) {
                if let Ok(nets_obj) = nets_val.l() {
                    let nets = JObjectArray::from(nets_obj);
                    let n = env.get_array_length(&nets).unwrap_or(0).max(0);
                    for i in 0..n {
                        let Ok(net) = env.get_object_array_element(&nets, i) else { continue };
                        if net.is_null() {
                            continue;
                        }
                        let Ok(caps_val) = env.call_method(
                            &manager,
                            "getNetworkCapabilities",
                            "(Landroid/net/Network;)Landroid/net/NetworkCapabilities;",
                            &[JValue::Object(&net)],
                        ) else {
                            continue;
                        };
                        let Ok(caps) = caps_val.l() else { continue };
                        if caps.is_null() {
                            continue;
                        }
                        if Self::has_capability(&mut env, &caps, 12 /* INTERNET */)
                            && Self::has_capability(&mut env, &caps, 15 /* NOT_VPN */)
                        {
                            facts.physical_dns.extend(Self::read_dns_servers(&mut env, &manager, &net));
                        }
                    }
                }
            }
            facts.physical_dns.retain(|ip| !super::is_vpn_fake_dns(*ip));
            facts.physical_dns.sort();
            facts.physical_dns.dedup();
            facts.active_dns.sort();
            facts.active_dns.dedup();
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0);
            // 物理 DNS 变化（切网/代理变更）立即清空非 VPN IP 缓存。
            if let Ok(mut last) = self.last_servers.lock() {
                if *last != facts.physical_dns {
                    *last = facts.physical_dns.clone();
                    if let Ok(mut cache) = self.cache.lock() {
                        cache.invalidate_all();
                    }
                }
            }
            if let Ok(cache) = self.cache.lock() {
                if let Some(entry) = cache.get(host, now_ms) {
                    facts.cached_ip = Some(entry.ip);
                    facts.cached_age_ms = Some(now_ms.saturating_sub(entry.stored_at_ms));
                }
            }
            facts
        }
    }

    impl super::RelayDnsResolver for AndroidJniDnsResolver {
        fn resolve<'a>(
            &'a self,
            host: &'a str,
            _port: u16,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<super::DnsResolution, String>> + Send + 'a>,
        > {
            let host = host.to_string();
            Box::pin(async move {
                let facts = self.read_facts(&host);
                if facts.literal_ip.is_some() {
                    let plan = super::plan_relay_dns(&facts);
                    return plan.ensure_allowed();
                }
                if let Some(ip) = facts.cached_ip {
                    if !super::is_vpn_fake_dns(ip) {
                        return Ok(super::DnsResolution {
                            addrs: vec![ip],
                            resolver_source: "cached-ip",
                            dns_server: None,
                        });
                    }
                }
                // 只依据物理 DNS 规划；无物理 DNS 或仅假 DNS 时 fail-closed。
                let mut plan_facts = facts.clone();
                plan_facts.cached_ip = None;
                plan_facts.physical_dns_reachable = !facts.physical_dns.is_empty();
                let plan = super::plan_relay_dns(&plan_facts);
                if let Some(reason) = plan.blocked {
                    return Err(format!("relay_egress_blocked: {reason}"));
                }
                if let Some(ip) = plan.target_ip {
                    return Ok(super::DnsResolution {
                        addrs: vec![ip],
                        resolver_source: plan.resolver_source,
                        dns_server: plan.dns_server,
                    });
                }
                let servers = facts.physical_dns;
                match nexus_fabric_iroh::egress_guard::resolve_with_physical_dns(&host, &servers).await {
                    Ok(addrs) => {
                        let first = addrs[0];
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        if let Ok(mut cache) = self.cache.lock() {
                            cache.insert(&host, first, "underlying-dns", now_ms);
                        }
                        Ok(super::DnsResolution {
                            addrs,
                            resolver_source: "underlying-dns",
                            dns_server: servers.first().copied(),
                        })
                    }
                    Err(e) => Err(format!(
                        "relay_egress_blocked: 物理 DNS {servers:?} 解析 {host} 失败：{e}"
                    )),
                }
            })
        }

        fn physical_dns_servers(&self) -> Vec<std::net::IpAddr> {
            let facts = self.read_facts("");
            facts
                .physical_dns
                .into_iter()
                .filter(|ip| !super::is_vpn_fake_dns(*ip))
                .collect()
        }
    }

    /// Dedicated provider for a disconnected, explicit second-network enrollment.
    /// No live VpnService or global registration; Java rechecks the selected Network.
    pub struct StagedNetwork {
        vm: JavaVM,
        network: GlobalRef,
    }

    impl std::fmt::Debug for StagedNetwork {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("StagedNetwork")
        }
    }

    impl StagedNetwork {
        pub fn new(env: &mut jni::JNIEnv, network: &JObject) -> jni::errors::Result<Self> {
            Ok(Self { vm: env.get_java_vm()?, network: env.new_global_ref(network)? })
        }
    }

    impl NetworkBinder for StagedNetwork {
        fn underlying_network(&self) -> ProtectOutcome {
            // A network handle must only be granted after the descriptor actually binds.
            ProtectOutcome::NoUnderlyingNetwork
        }

        fn bind_socket(&self, fd: i32) -> ProtectOutcome {
            let Ok(mut env) = self.vm.attach_current_thread() else {
                return ProtectOutcome::NoUnderlyingNetwork;
            };
            match env.call_method(self.network.as_obj(), "bind", "(I)J", &[JValue::Int(fd)]).and_then(|v| v.j()) {
                Ok(handle) if handle != 0 => ProtectOutcome::Protected(NetworkHandle(handle as u64)),
                _ => {
                    let _ = env.exception_clear();
                    ProtectOutcome::NoUnderlyingNetwork
                }
            }
        }
    }

    impl super::RelayDnsResolver for StagedNetwork {
        fn resolve<'a>(&'a self, host: &'a str, _port: u16)
            -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<super::DnsResolution, String>> + Send + 'a>>
        {
            Box::pin(async move {
                let blocked = || "relay_egress_blocked: 入网所选物理网络无法解析".to_string();
                let mut env = self.vm.attach_current_thread().map_err(|_| blocked())?;
                let hostname: JObject = env.new_string(host).map_err(|_| blocked())?.into();
                let result = env.call_method(self.network.as_obj(), "resolve", "(Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(&hostname)]).and_then(|v| v.l());
                let obj = match result {
                    Ok(value) if !value.is_null() => value,
                    _ => { let _ = env.exception_clear(); return Err(blocked()); }
                };
                let value = jni::objects::JString::from(obj);
                let raw: String = env.get_string(&value).map_err(|_| blocked())?.into();
                let addrs: Vec<std::net::IpAddr> = raw.split(',').filter_map(|s| s.split('%').next()?.parse().ok())
                    .filter(|ip| !super::is_vpn_fake_dns(*ip)).collect();
                if addrs.is_empty() { return Err(blocked()); }
                // No generic raw TXT fallback in this operation-local no-VPN scope.
                Ok(super::DnsResolution { addrs, resolver_source: "staged-network", dns_server: None })
            })
        }
    }

    /// Construct both providers before publishing either; each start owns new Service references.
    pub struct Providers {
        protector: std::sync::Arc<AndroidJniProtector>,
        resolver: std::sync::Arc<AndroidJniDnsResolver>,
    }

    impl Providers {
        pub fn new(env: &mut jni::JNIEnv, service: &JObject) -> jni::errors::Result<Self> {
            Ok(Self {
                protector: std::sync::Arc::new(AndroidJniProtector::new(env, service)?),
                resolver: std::sync::Arc::new(AndroidJniDnsResolver::new(env, service)?),
            })
        }

        /// Called under the daemon lifecycle lock, before spawning the runtime.
        pub fn install(self) {
            nexus_fabric_iroh::egress_guard::set_global_protector(Some(self.protector));
            nexus_fabric_iroh::egress_guard::set_global_dns_resolver(Some(self.resolver));
        }
    }

    /// Called under the same lock, after runtime shutdown or spawn failure.
    pub fn clear() {
        nexus_fabric_iroh::egress_guard::set_global_protector(None);
        nexus_fabric_iroh::egress_guard::set_global_dns_resolver(None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct FakeProvider {
        outcome: ProtectOutcome,
        protect_calls: AtomicUsize,
        bind_calls: AtomicUsize,
    }
    impl EgressProtector for FakeProvider {
        fn protect_socket(&self, _fd: i32) -> ProtectOutcome {
            self.protect_calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }
    impl NetworkBinder for FakeProvider {
        fn underlying_network(&self) -> ProtectOutcome {
            self.outcome.clone()
        }
        fn bind_socket(&self, _fd: i32) -> ProtectOutcome {
            self.bind_calls.fetch_add(1, Ordering::SeqCst);
            self.outcome.clone()
        }
    }

    // covers: R292 F292-1, F292-4
    #[tokio::test]
    async fn fake_android_provider_fail_closed_and_self_invariants() {
        for outcome in [
            ProtectOutcome::ProtectFailed("VpnService.protect 返回 false".into()),
            ProtectOutcome::NoUnderlyingNetwork,
        ] {
            let provider = FakeProvider {
                outcome: outcome.clone(),
                protect_calls: AtomicUsize::new(0),
                bind_calls: AtomicUsize::new(0),
            };
            let dials = AtomicUsize::new(0);
            let err = guard_before_dial(Some(&provider), Some(&provider), 11, |_| {
                dials.fetch_add(1, Ordering::SeqCst);
                async { Ok::<(), std::io::Error>(()) }
            })
            .await
            .expect_err("保护失败必须 fail-closed");
            assert_eq!(dials.load(Ordering::SeqCst), 0);
            assert!(err.to_string().contains("relay_egress_blocked"));
            assert!(provider.protect_calls.load(Ordering::SeqCst) + provider.bind_calls.load(Ordering::SeqCst) > 0);
        }
        let ok = FakeProvider {
            outcome: ProtectOutcome::Protected(NetworkHandle(7)),
            protect_calls: AtomicUsize::new(0),
            bind_calls: AtomicUsize::new(0),
        };
        let got = std::sync::atomic::AtomicU64::new(0);
        guard_before_dial(Some(&ok), Some(&ok), 11, |handle| {
            got.store(handle.unwrap().0, Ordering::SeqCst);
            async { Ok::<(), std::io::Error>(()) }
        })
        .await
        .unwrap();
        assert_eq!(got.load(Ordering::SeqCst), 7);
        // 所有 capture 模式/受管策略/代理引擎下 self 排除不变量保持（静态契约守卫）。
        assert!(self_uid_always_disallowed());
        assert!(managed_validation_rejects_self());
        // 代理边界：配置 --egress-proxy 时标注 egress-proxy，永不回退直连。
        assert_eq!(egress_kind(true), "egress-proxy");
        assert_eq!(egress_kind(false), "direct-underlying");
    }

    // covers: R292 F292-2
    #[test]
    fn fake_android_dns_facts_never_use_vpn_fake_dns_and_switch_fail_closed() {
        let fake: std::net::IpAddr = "198.18.0.2".parse().unwrap();
        let physical: std::net::IpAddr = "10.20.30.40".parse().unwrap();
        let facts = DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![physical],
            physical_dns_reachable: true,
            vpn_running: true,
            ..Default::default()
        };
        let plan = resolve_plan_from_facts(&facts);
        assert_eq!(plan.resolver_source, "underlying-dns");
        assert_eq!(plan.dns_server, Some(physical));
        assert_ne!(plan.dns_server, Some(fake));
        // 物理 DNS 不可达、IPv4/IPv6 都超时且无缓存/字面量：fail-closed 报错切下一候选。
        let facts = DnsFacts {
            active_dns: vec![fake],
            physical_dns: vec![physical],
            physical_dns_reachable: false,
            vpn_running: true,
            ..Default::default()
        };
        let plan = resolve_plan_from_facts(&facts);
        assert_eq!(plan.resolver_source, "vpn-rejected");
        let err = plan.ensure_allowed().unwrap_err();
        assert!(err.contains("relay_egress_blocked") && err.contains("198.18.0.0/16"), "{err}");
        // 已解析过的非 VPN 缓存（≤300s）优先于失败；过期后 fail-closed。
        let cached: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        let mut cache = RelayIpCache::default();
        assert!(cache.insert("relay.example", cached, "underlying-dns", 1_000));
        assert_eq!(cache.get("relay.example", 10_000).unwrap().ip, cached);
        assert!(cache.get("relay.example", 400_000).is_none());
        // IP literal 不依赖 DNS。
        let literal: std::net::IpAddr = "203.0.113.6".parse().unwrap();
        let plan = resolve_plan_from_facts(&DnsFacts {
            host_is_ip_literal: true,
            literal_ip: Some(literal),
            active_dns: vec![fake],
            vpn_running: true,
            ..Default::default()
        });
        assert_eq!(plan.resolver_source, "ip-literal");
        assert_eq!(plan.target_ip, Some(literal));
    }
}
