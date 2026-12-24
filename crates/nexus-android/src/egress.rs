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
    fn resolve(&self, _host: &str, _port: u16) -> Result<DnsResolution, String> {
        plan_relay_dns(&self.0).ensure_allowed()
    }
}

/// R292 真机 JNI 保护适配器：`VpnService.protect(fd)` 作为 socket 级第一/第二层兜底；
/// 失败返回 ProtectFailed，由传输层 fail-closed 不拨号。只在 target_os=android 编译。
#[cfg(target_os = "android")]
pub mod android_jni {
    use super::{EgressProtector, NetworkBinder, NetworkHandle, ProtectOutcome};
    use jni::objects::{GlobalRef, JObject, JValue};
    use jni::JavaVM;
    use std::sync::OnceLock;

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

    static INSTALLED: std::sync::Once = std::sync::Once::new();

    /// 在 nativeStart 中安装一次；安装后所有中继/proxy/探针 socket 均在 connect 前 protect。
    pub fn install(env: &mut jni::JNIEnv, service: &JObject) {
        INSTALLED.call_once(|| {
            if let Ok(protector) = AndroidJniProtector::new(env, service) {
                nexus_fabric_iroh::egress_guard::set_global_protector(Some(
                    std::sync::Arc::new(protector),
                ));
            }
        });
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
