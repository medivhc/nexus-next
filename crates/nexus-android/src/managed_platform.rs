//! Android's observation and application-binding hooks for the shared management runtime.

use jni::objects::{GlobalRef, JObject, JObjectArray, JString, JValue};
use jni::{JNIEnv, JavaVM};
use nexus_core_proto::Timestamp;
use nexus_runtime::node_management::{
    AndroidCapture, AndroidCaptureObservation, ManagedPlatform, ManagedPlatformSnapshot,
};
use nexus_wire::management::{
    Activation, AppAction, AppSelector, AppSelectorKind, ApplicationCapability, ManagedAppRule,
    NetworkLink, Platform, Readiness,
};
use nexus_wire::{ErrorCode, WireError};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
struct Snapshot {
    vpn_active: bool,
    full_capture: bool,
    /// 按应用归因（未知归属拒绝）。旧外壳不报此字段时按 false 处理：
    /// 旧外壳的 full_capture 本身就是 full&&strict 的合并值，full 非 strict 时上报 false，
    /// 新 core 仍会报 fake_ip（与旧行为一致）；外壳与 native 同 APK 原子更新，
    /// 该 skew 只在跨版本混装时出现，readiness 保守停在 PrerequisiteMissing。
    #[serde(default)]
    strict_apps: bool,
    #[serde(default)]
    protected_rebuild: bool,
    api_level: u32,
    network_observed_at: Option<u64>,
    links: Vec<NetworkLink>,
    apps: Vec<String>,
}

impl Snapshot {
    fn into_platform(self) -> ManagedPlatformSnapshot {
        // readiness 回答的是「按应用规则能否热更新」：需要全量接管 + 按应用归因（strict）。
        // 代理引擎模式是全量接管但不做按应用归因（未知归属走默认出站），
        // 此时 readiness 仍为 PrerequisiteMissing，但 capture_scope 必须如实报全量接管，
        // 不能与只接管 fake_ip 网段混为一谈，否则远程诊断会误判流量没被接管。
        let full_capture = self.vpn_active && self.full_capture;
        let strict_apps = full_capture && self.strict_apps;
        let (readiness, selectors) = if self.api_level < 29 {
            (Readiness::Unsupported, Vec::new())
        } else if strict_apps {
            (Readiness::Ready, vec![AppSelectorKind::AndroidPackage])
        } else {
            (Readiness::PrerequisiteMissing, vec![AppSelectorKind::AndroidPackage])
        };
        let mut activation = Vec::new();
        if strict_apps && readiness != Readiness::Unsupported {
            activation.push(Activation::HotUpdate);
        }
        if self.vpn_active && self.protected_rebuild && readiness != Readiness::Unsupported {
            activation.push(Activation::VpnRebuild);
        }
        ManagedPlatformSnapshot {
            platform: Platform::Android,
            vpn_active: Some(self.vpn_active),
            network_links: self.links,
            network_observed_at: self.network_observed_at.map(Timestamp),
            apps: self.apps.into_iter().map(AppSelector::AndroidPackage).collect(),
            app_routing: ApplicationCapability {
                readiness,
                selectors,
                capture_scope: if strict_apps {
                    "vpn_captured_apps"
                } else if full_capture {
                    "vpn_full_capture"
                } else if self.vpn_active {
                    "fake_ip"
                } else {
                    "none"
                }
                .into(),
                tcp: full_capture && self.api_level >= 29,
                udp: full_capture && self.api_level >= 29,
                activation,
            },
        }
    }
}

pub(super) struct AndroidService {
    vm: JavaVM,
    service: GlobalRef,
}

impl AndroidService {
    fn with_service<T>(
        &self,
        f: impl FnOnce(&mut JNIEnv<'_>, &JObject<'_>) -> jni::errors::Result<T>,
    ) -> Option<T> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let result = env.with_local_frame(10, |env| f(env, self.service.as_obj()));
        if result.is_err() && env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        result.ok()
    }

    fn snapshot(&self) -> ManagedPlatformSnapshot {
        let raw: Option<String> = self.with_service(|env, service| {
            let raw = env
                .call_method(service, "managementSnapshot", "()Ljava/lang/String;", &[])?
                .l()?;
            let raw = JString::from(raw);
            let value: String = env.get_string(&raw)?.into();
            Ok(value)
        });
        raw.as_deref()
            .and_then(|raw| serde_json::from_str::<Snapshot>(raw).ok())
            .map_or_else(
                || ManagedPlatformSnapshot { platform: Platform::Android, ..Default::default() },
                Snapshot::into_platform,
            )
    }

    fn observe_capture(&self) -> Option<AndroidCaptureObservation> {
        let raw: String = self.with_service(|env, service| {
            let raw = env
                .call_method(
                    service,
                    "managedCaptureObservation",
                    "()Ljava/lang/String;",
                    &[],
                )?
                .l()?;
            let raw = JString::from(raw);
            let value: String = env.get_string(&raw)?.into();
            Ok(value)
        })?;
        serde_json::from_str(&raw).ok()
    }

    fn rebuild_capture(
        &self,
        previous: &AndroidCapture,
        desired: &AndroidCapture,
    ) -> Result<(), WireError> {
        let scopes = serde_json::to_string(&[previous, desired])
            .map_err(|error| WireError::new(ErrorCode::InvalidInput, error.to_string()))?;
        let result: Option<String> = self.with_service(|env, service| {
            let scopes = env.new_string(scopes)?;
            let result = env
                .call_method(
                    service,
                    "prepareManagedCapture",
                    "(Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(scopes.as_ref())],
                )?
                .l()?;
            let result = JString::from(result);
            let message: String = env.get_string(&result)?.into();
            Ok(message)
        });
        match result {
            Some(message) if message.is_empty() => Ok(()),
            Some(message) => Err(WireError::new(ErrorCode::InvalidState, message)),
            None => Err(WireError::new(
                ErrorCode::InvalidState,
                "Android 无法准备新的 VPN 接管范围",
            )),
        }
    }

    pub(super) fn capture_start_failed(&self, generation: i64, error: &str) {
        let _: Option<()> = self.with_service(|env, service| {
            let message = env.new_string(error)?;
            env.call_method(
                service,
                "managedCaptureStartFailed",
                "(JLjava/lang/String;)V",
                &[JValue::Long(generation), JValue::Object(message.as_ref())],
            )?;
            Ok(())
        });
    }

    fn validate(&self, rule: &ManagedAppRule) -> Result<Activation, WireError> {
        let AppSelector::AndroidPackage(name) = &rule.selector else {
            return Err(WireError::new(ErrorCode::InvalidInput, "此节点按 Android 包名识别应用"));
        };
        let bypass = matches!(rule.action, AppAction::BypassCapture);
        let decision: Option<(String, String)> = self.with_service(|env, service| {
            let name = env.new_string(name)?;
            let result = env
                .call_method(
                    service,
                    "validateManagedApp",
                    "(Ljava/lang/String;Z)[Ljava/lang/String;",
                    &[JValue::Object(name.as_ref()), JValue::Bool(u8::from(bypass))],
                )?
                .l()?;
            let result = JObjectArray::from(result);
            let status = JString::from(env.get_object_array_element(&result, 0)?);
            let reason = JString::from(env.get_object_array_element(&result, 1)?);
            let code: String = env.get_string(&status)?.into();
            let message: String = env.get_string(&reason)?.into();
            Ok((code, message))
        });
        match decision {
            Some((status, reason)) => match status.as_str() {
                "hot_update" => Ok(Activation::HotUpdate),
                "vpn_rebuild" => Ok(Activation::VpnRebuild),
                "invalid_input" => Err(WireError::new(ErrorCode::InvalidInput, reason)),
                "unsupported" => Err(WireError::new(ErrorCode::UnsupportedVersion, reason)),
                _ => Err(WireError::new(ErrorCode::InvalidState, reason)),
            },
            None => Err(WireError::new(ErrorCode::InvalidState, "无法确认 Android 应用接管状态")),
        }
    }
}

pub(super) fn platform(
    env: &mut JNIEnv<'_>,
    service: &JObject<'_>,
) -> jni::errors::Result<(ManagedPlatform, Arc<AndroidService>)> {
    let service = Arc::new(AndroidService {
        vm: env.get_java_vm()?,
        service: env.new_global_ref(service)?,
    });
    let observer = service.clone();
    let validator = service.clone();
    let capture = service.clone();
    let rebuild = service.clone();
    let platform = ManagedPlatform::new(
        move || observer.snapshot(),
        move |rule| validator.validate(rule),
    )
    .with_android_capture(
        move || capture.observe_capture(),
        move |previous, desired| rebuild.rebuild_capture(previous, desired),
    );
    Ok((platform, service))
}

#[cfg(test)]
mod tests {
    // covers: R124, R125
    use super::*;

    #[test]
    fn snapshot_preserves_network_age_and_unknown_active_link() {
        let snapshot: Snapshot = serde_json::from_str(r#"{
            "vpn_active": true,
            "full_capture": true,
            "strict_apps": true,
            "api_level": 34,
            "network_observed_at": 1700000000000,
            "links": [{"name": "wlan0", "transport": "wifi", "metered": false, "validated": true}],
            "apps": ["com.example.work"]
        }"#).unwrap();
        let observed = snapshot.into_platform();
        assert_eq!(observed.network_observed_at, Some(Timestamp(1_700_000_000_000)));
        let network = &observed.network_links[0];
        assert_eq!(network.transport, Some(nexus_wire::management::NetworkType::Wifi));
        assert_eq!(network.metered, Some(false));
        assert_eq!(network.validated, Some(true));
        assert_eq!(network.active, None);
        assert_eq!(observed.apps, vec![AppSelector::AndroidPackage("com.example.work".into())]);
        assert_eq!(observed.app_routing.readiness, Readiness::Ready);
        assert!(observed.app_routing.activation.contains(&Activation::HotUpdate));
    }

    #[test]
    fn fake_ip_or_old_android_never_advertises_app_hot_update() {
        for (api_level, full_capture, readiness) in [
            (34, false, Readiness::PrerequisiteMissing),
            (28, true, Readiness::Unsupported),
        ] {
            let snapshot = Snapshot {
                vpn_active: true,
                full_capture,
                strict_apps: full_capture,
                protected_rebuild: false,
                api_level,
                network_observed_at: None,
                links: Vec::new(),
                apps: Vec::new(),
            }.into_platform();
            assert_eq!(snapshot.app_routing.readiness, readiness);
            assert!(!snapshot.app_routing.tcp && !snapshot.app_routing.udp);
            assert!(!snapshot.app_routing.activation.contains(&Activation::HotUpdate));
        }
    }

    #[test]
    fn proxy_engine_full_capture_without_strict_apps_is_not_reported_as_fake_ip() {
        // k60 实测形态：代理引擎全量接管（0.0.0.0/0）但未开按应用归因。
        // 流量确实被接管并转发，capture_scope/tcp/udp 必须如实；
        // readiness 仍为 PrerequisiteMissing，因为按应用规则不能热更新。
        let snapshot = Snapshot {
            vpn_active: true,
            full_capture: true,
            strict_apps: false,
            protected_rebuild: false,
            api_level: 34,
            network_observed_at: None,
            links: Vec::new(),
            apps: Vec::new(),
        }.into_platform();
        assert_eq!(snapshot.app_routing.readiness, Readiness::PrerequisiteMissing);
        assert_eq!(snapshot.app_routing.capture_scope, "vpn_full_capture");
        assert!(snapshot.app_routing.tcp && snapshot.app_routing.udp);
        assert!(!snapshot.app_routing.activation.contains(&Activation::HotUpdate));
    }

    #[test]
    fn legacy_shell_without_strict_apps_field_still_parses() {
        let snapshot: Snapshot = serde_json::from_str(r#"{
            "vpn_active": true,
            "full_capture": true,
            "api_level": 34,
            "network_observed_at": null,
            "links": [],
            "apps": []
        }"#).unwrap();
        assert!(!snapshot.strict_apps);
        let observed = snapshot.into_platform();
        assert_eq!(observed.app_routing.capture_scope, "vpn_full_capture");
        assert_eq!(observed.app_routing.readiness, Readiness::PrerequisiteMissing);
    }
}
