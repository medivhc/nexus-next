//! 网页节点核心在浏览器里的绑定。页面（web/）通过这些接口登记、登录、打开终端；
//! 通行密钥由页面调用浏览器的 WebAuthn 接口完成，这里只处理协议。
//!
//! 浏览器里只能经中继通信：每个浏览器启动时生成一个只在内存里的临时身份，页面关闭即消失。
#![forbid(unsafe_code)]

use js_sys::Function;
use nexus_core_proto::webauthn::WebAuthnAssertion;
use nexus_core_proto::{PathKind, Timestamp};
use nexus_fabric::Transport;
use nexus_fabric_iroh::{Config, IrohTransport, Relay};
use nexus_web_core::{
    rfb, DesktopInput, DesktopUi, EnrollLink, EntryHandle, GuestShare, HardwareCapture, HardwareKind, HardwareProvider, HardwareState, Notice, ShareLink, TerminalEnd,
    TerminalUi, UiEvent, WebHttpRequest, WebHttpStream, WebNode, WebSocketUi, WsInput, WsMessage,
};
use nexus_wire::{ErrorCode, NewCredential, Size, WireError};
use std::cell::RefCell;
use std::future::Future;
use std::rc::Rc;
use std::task::Poll;
use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

fn js_err(e: WireError) -> JsError {
    JsError::new(&e.message)
}

fn web_push_text(r: nexus_web_core::WebPushResult) -> String {
    match r {
        nexus_web_core::WebPushResult::Refused(why) => "refused:".to_owned() + &why,
        other => other.kind().to_string(),
    }
}

impl Session {
    /// 登记通行密钥与签名裁决（R172）共用一个异步状态机（WebAssembly 体积预算）：取挑战、让页面签名、交回断言。
    /// 登记的结果是 undefined，裁决的结果是结局。
    fn web_sign(&self, device: String, purpose: nexus_wire::WebSignPurpose, sign: Function) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let c = node.sign_prepare(&device, purpose.clone()).await.map_err(js_err)?;
            let assertion = js_sign(&sign, &c.challenge).await?;
            match purpose {
                nexus_wire::WebSignPurpose::Enroll => {
                    node.signer_enroll(&device, &c, assertion).await.map_err(js_err)?;
                    Ok(JsValue::UNDEFINED)
                }
                nexus_wire::WebSignPurpose::Verdict { id, decision } => {
                    let outcome = node.approval_decide_web_signed(&device, &id, decision, &c, assertion).await.map_err(js_err)?;
                    Ok(JsValue::from_str(outcome.kind()))
                }
            }
        })
    }

    /// 两个网页推送绑定共用一个异步状态机（WebAssembly 体积预算）。
    fn web_push(&self, device: String, body: nexus_wire::Request) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move { Ok(JsValue::from_str(&web_push_text(node.web_push(&device, body).await))) })
    }
}

fn diagnostic_error(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Denied | ErrorCode::ApprovalDenied | ErrorCode::ApprovalTimeout => "denied",
        ErrorCode::UnknownNode | ErrorCode::NotFound => "unavailable",
        ErrorCode::Unreachable => "unreachable",
        ErrorCode::UnsupportedVersion => "unsupported_version",
        _ => "unknown",
    }
}

fn share_relay(hint: &str, default_relay: String) -> String {
    nexus_fabric_iroh::hint_relay(hint).unwrap_or(default_relay)
}

fn parse_http_headers(headers_json: &str) -> Result<Vec<(String, String)>, String> {
    serde_json::from_str(headers_json).map_err(|e| format!("请求头 JSON 无效：{e}"))
}

fn encode_http_headers(headers: &[(String, String)]) -> js_sys::Array {
    let out = js_sys::Array::new();
    for (k, v) in headers {
        let pair = js_sys::Array::new();
        pair.push(&JsValue::from_str(k));
        pair.push(&JsValue::from_str(v));
        out.push(&pair);
    }
    out
}

fn terminal_end_result(res: Result<TerminalEnd, WireError>) -> (i32, String) {
    match res {
        Ok(TerminalEnd::Exited(code)) => (code.unwrap_or(0), String::new()),
        Ok(TerminalEnd::Left) => (0, String::new()),
        Err(e) => (-1, e.message),
    }
}

/// 页面加载后调用一次。
#[wasm_bindgen(start)]
pub fn start() {
    #[cfg(target_arch = "wasm32")]
    console_error_panic_hook::set_once();
}

/// 这个浏览器：一个只在内存里的临时身份。先签名再连接：签名时页面还不知道该经哪个中继，
/// 中继来自登记链接或通行密钥里的入口信息，所以连接（建立端点）推迟到登记或登录时。
#[wasm_bindgen]
pub struct Browser {
    seed: [u8; 32],
    /// 用过之后（登录过）不能再用。
    used: Rc<RefCell<bool>>,
    /// 入口信息里没有中继时使用的中继（通常是页面所在的站点）。
    default_relay: String,
}

/// 等中继连上的时限（R179 载入进度：超过就停在“连接中继”并说明）。
const RELAY_WAIT_MS: u32 = 15_000;

async fn connect(seed: [u8; 32], relay: String) -> Result<IrohTransport, JsError> {
    let config = Config { relay: Relay::Custom(relay), discovery: false, bind: None, direct: false, scheduling: true, rendezvous: None, allow_virtual_direct: false };
    let t = IrohTransport::bind(seed, config).await.map_err(|e| JsError::new(&format!("连不上中继：{e}")))?;
    // 两个里先完成的那个；不用 tokio::select!（为它要开 tokio 的 macros，WebAssembly 会变大）。
    let online = {
        let mut online = std::pin::pin!(t.relay_online());
        let mut timeout = std::pin::pin!(sleep_ms(RELAY_WAIT_MS));
        std::future::poll_fn(|cx| match online.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(true),
            Poll::Pending => timeout.as_mut().poll(cx).map(|()| false),
        })
        .await
    };
    if online {
        return Ok(t);
    }
    Err(JsError::new(&match t.relay_error() {
        Some(e) => format!("连接中继超时（{} 秒）：{e}", RELAY_WAIT_MS / 1000),
        None => format!("连接中继超时（{} 秒）", RELAY_WAIT_MS / 1000),
    }))
}

/// 浏览器的定时器（网页节点里没有 tokio 的计时）。
async fn sleep_ms(ms: u32) {
    let p = js_sys::Promise::new(&mut |resolve, _| {
        let set_timeout = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|f| f.dyn_into::<Function>().ok());
        if let Some(f) = set_timeout {
            let _ = f.call2(&JsValue::NULL, &resolve, &JsValue::from(ms));
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(p).await;
}

/// 载入进度（R179）：页面可选地传入 `on_stage(stage, detail)`，在连接中继（detail 为中继地址）
/// 与连上之后的下一步时调用。只是通知，不影响协议。
fn stage(on_stage: &Option<Function>, name: &str, detail: &str) {
    if let Some(f) = on_stage {
        let _ = f.call2(&JsValue::NULL, &JsValue::from_str(name), &JsValue::from_str(detail));
    }
}

fn entry_of(link: &EnrollLink) -> EntryHandle {
    EntryHandle { node: link.node, relay: nexus_fabric_iroh::hint_relay(&link.hint) }
}

#[wasm_bindgen]
impl Browser {
    /// 生成临时身份。`default_relay` 例如 https://bewith.link。
    #[wasm_bindgen(constructor)]
    pub fn new(default_relay: String) -> Result<Browser, JsError> {
        let mut seed = [0u8; 32];
        getrandom_fill(&mut seed)?;
        Ok(Browser { seed, used: Rc::new(RefCell::new(false)), default_relay })
    }

    /// 签名时间为 `issued_at_ms` 的登录挑战：交给 `navigator.credentials.get` 签名。
    pub fn challenge(&self, issued_at_ms: f64) -> Vec<u8> {
        let me = nexus_fabric_iroh::node_id_from_seed(&self.seed);
        nexus_core_proto::webauthn::login_challenge(Timestamp(issued_at_ms as u64), me).to_vec()
    }

    /// 登记链接（或其中 `#` 之后的部分）对应的入口信息，作为新通行密钥的用户标识。
    pub fn user_handle(link: String) -> Result<Vec<u8>, JsError> {
        let link = EnrollLink::parse(&link).map_err(|m| JsError::new(&m))?;
        entry_of(&link).encode().map_err(|m| JsError::new(&m))
    }

    /// 把新建的通行密钥交给管理设备登记。Promise 的结果是它在网络里的名字。
    pub fn enroll(&self, link: String, credential_id: Vec<u8>, spki: Vec<u8>, rp_id: String) -> js_sys::Promise {
        let (seed, default_relay) = (self.seed, self.default_relay.clone());
        future_to_promise(async move {
            let link = EnrollLink::parse(&link).map_err(|m| JsError::new(&m))?;
            let relay = entry_of(&link).relay.unwrap_or(default_relay);
            let t = connect(seed, relay).await?;
            let label = nexus_web_core::enroll(&t, &link, NewCredential { credential_id, spki, rp_id }).await.map_err(js_err)?;
            Ok(JsValue::from(label))
        })
    }

    /// 打开一条临时分享链接（M9.1）：不需要通行密钥，校验令牌后返回 GuestSession。
    /// `on_stage`（可选）：`("relay", 中继地址)`、`("open", "")`。
    pub fn open_share(&self, link: String, on_stage: Option<Function>) -> js_sys::Promise {
        let (seed, default_relay, used) = (self.seed, self.default_relay.clone(), self.used.clone());
        future_to_promise(async move {
            if used.replace(true) {
                return Err(JsError::new("这个浏览器实例已经使用过").into());
            }
            let parsed = ShareLink::parse(&link).map_err(|e| JsError::new(&e))?;
            let relay = share_relay(&parsed.hint, default_relay);
            stage(&on_stage, "relay", &relay);
            let t = connect(seed, relay).await?;
            stage(&on_stage, "open", "");
            let guest = GuestShare::open(t, &parsed).await.map_err(js_err)?;
            Ok(JsValue::from(GuestSession { guest: Rc::new(guest) }))
        })
    }

    /// 用通行密钥的签名登录，Promise 的结果是 [`Session`]。`on_stage`（可选）：`("relay", 中继地址)`、`("login", "")`。`user_handle` 是通行密钥返回的用户标识。
    /// 无论成败，之后这个浏览器都不能再登录（换一个新的）。
    #[allow(clippy::too_many_arguments)]
    pub fn login(
        &self,
        user_handle: Vec<u8>,
        issued_at_ms: f64,
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        authenticator_data: Vec<u8>,
        signature: Vec<u8>,
        on_stage: Option<Function>,
    ) -> js_sys::Promise {
        let (seed, default_relay, used) = (self.seed, self.default_relay.clone(), self.used.clone());
        future_to_promise(async move {
            if used.replace(true) {
                return Err(JsError::new("这个浏览器已经登录过").into());
            }
            let entry = EntryHandle::decode(&user_handle).ok_or_else(|| JsError::new("这个通行密钥不是 Nexus 的"))?;
            let relay = entry.relay.unwrap_or(default_relay);
            let hint = nexus_fabric_iroh::relay_hint(entry.node, &relay).map_err(|e: String| JsError::new(&e))?;
            stage(&on_stage, "relay", &relay);
            let t = connect(seed, relay).await?;
            stage(&on_stage, "login", "");
            t.add_hint(entry.node, &hint);
            let assertion = WebAuthnAssertion { credential_id, client_data_json, authenticator_data, signature };
            let node = WebNode::login(t, entry.node, Timestamp(issued_at_ms as u64), assertion).await.map_err(js_err)?;
            Ok(JsValue::from(Session { node: Rc::new(node), hardware: HardwareState::new(), hardware_stop: RefCell::new(None) }))
        })
    }
}

fn getrandom_fill(buf: &mut [u8]) -> Result<(), JsError> {
    #[cfg(target_arch = "wasm32")]
    {
        getrandom::fill(buf).map_err(|e| JsError::new(&e.to_string()))
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = buf;
        Err(JsError::new("只在浏览器里运行"))
    }
}

/// 登录之后。
#[wasm_bindgen]
pub struct Session {
    node: Rc<WebNode<IrohTransport>>,
    hardware: HardwareState,
    /// 硬件能力服务在运行时，停止它用的发送端（M8.3）。
    hardware_stop: RefCell<Option<tokio::sync::oneshot::Sender<()>>>,
}

/// 调用页面的 `sign(challenge)`（R172），把结果换成 WebAuthn 断言。页面的错误（例如用户取消）原样交回，页面按 `name` 判断。
async fn js_sign(sign: &Function, challenge: &[u8]) -> Result<WebAuthnAssertion, JsValue> {
    let promise = sign.call1(&JsValue::NULL, &js_sys::Uint8Array::from(challenge))?;
    let v = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&promise)).await?;
    let bytes = |key: &str| -> Result<Vec<u8>, JsValue> {
        let d = js_field(&v, key);
        if d.is_undefined() || d.is_null() {
            return Err(JsError::new(&format!("通行密钥断言缺少 {key}")).into());
        }
        Ok(js_sys::Uint8Array::new(&d).to_vec())
    };
    Ok(WebAuthnAssertion {
        credential_id: bytes("credential_id")?,
        client_data_json: bytes("client_data_json")?,
        authenticator_data: bytes("authenticator_data")?,
        signature: bytes("signature")?,
    })
}

/// 由页面提供的硬件采集：调用页面给的 `capture(kind)`，它返回 Promise。
struct JsHardware {
    capture: Function,
}

fn js_field(v: &JsValue, key: &str) -> JsValue {
    js_sys::Reflect::get(v, &JsValue::from_str(key)).unwrap_or(JsValue::UNDEFINED)
}

/// 把页面的采集结果换成协议里的 [`HardwareCapture`]。
fn parse_capture(kind: HardwareKind, v: &JsValue) -> Result<HardwareCapture, String> {
    let num = |key: &str| js_field(v, key).as_f64().ok_or_else(|| format!("采集结果缺少 {key}"));
    let bytes = |key: &str| {
        let d = js_field(v, key);
        if d.is_undefined() || d.is_null() {
            return Err(format!("采集结果缺少 {key}"));
        }
        Ok(js_sys::Uint8Array::new(&d).to_vec())
    };
    let mime = || js_field(v, "mime").as_string().ok_or_else(|| "采集结果缺少 mime".to_string());
    Ok(match kind {
        HardwareKind::Camera => HardwareCapture::Camera { mime: mime()?, data: bytes("data")? },
        HardwareKind::Microphone => {
            HardwareCapture::Microphone { mime: mime()?, duration_ms: num("duration_ms")? as u32, data: bytes("data")? }
        }
        HardwareKind::Location => HardwareCapture::Location {
            lat_e7: (num("lat")? * 1e7).round() as i64,
            lon_e7: (num("lon")? * 1e7).round() as i64,
            accuracy_cm: (num("accuracy")? * 100.0).round().max(0.0) as u32,
            timestamp_ms: num("timestamp")?.max(0.0) as u64,
        },
    })
}

impl HardwareProvider for JsHardware {
    async fn capture(&self, kind: HardwareKind) -> Result<HardwareCapture, WireError> {
        let fail = |m: String| WireError::new(ErrorCode::Internal, format!("浏览器采集 {} 失败：{m}", kind.as_str()));
        let promise = self.capture.call1(&JsValue::NULL, &JsValue::from_str(kind.as_str())).map_err(|e| fail(format!("{e:?}")))?;
        let value = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&promise))
            .await
            .map_err(|e| fail(e.as_string().unwrap_or_else(|| format!("{e:?}"))))?;
        parse_capture(kind, &value).map_err(fail)
    }
}

#[wasm_bindgen]
impl Session {
    /// 通行密钥在网络里的名字。
    pub fn label(&self) -> String {
        self.node.label().to_string()
    }

    /// 登录到期的时间（毫秒）。
    pub fn expires_at_ms(&self) -> f64 {
        self.node.expires_at().0 as f64
    }

    /// 显式开启一项硬件能力（M8.3：camera / microphone / location）。
    pub fn hardware_enable(&self, kind: String) -> Result<(), JsError> {
        let k = HardwareKind::parse(&kind).ok_or_else(|| JsError::new(&format!("未知的硬件能力：{kind}")))?;
        self.hardware.enable(k);
        Ok(())
    }

    /// 关闭一项硬件能力（M8.3）。
    pub fn hardware_disable(&self, kind: String) -> Result<(), JsError> {
        let k = HardwareKind::parse(&kind).ok_or_else(|| JsError::new(&format!("未知的硬件能力：{kind}")))?;
        self.hardware.disable(k);
        Ok(())
    }

    /// 清空全部硬件授权并停止响应硬件请求（离开或关闭页面时调用，R32）。
    pub fn hardware_clear(&self) {
        self.hardware.clear();
        if let Some(stop) = self.hardware_stop.borrow_mut().take() {
            let _ = stop.send(());
        }
    }

    /// 开始响应名册里的设备对硬件能力的请求（M8.3）；已经在响应时什么都不做。
    /// `capture(kind)` 返回 Promise：摄像头、麦克风解析为 `{ mime, data: Uint8Array }`（麦克风另有 `duration_ms`），
    /// 位置解析为 `{ lat, lon, accuracy（米）, timestamp（毫秒） }`。
    /// `on_usage(caller, kind, active)` 在每次开始（true）和结束（false）采集时调用，页面据此显示谁在用。
    pub fn hardware_serve(&self, capture: Function, on_usage: Function) {
        if self.hardware_stop.borrow().is_some() {
            return;
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        *self.hardware_stop.borrow_mut() = Some(tx);
        let (node, state) = (self.node.clone(), self.hardware.clone());
        wasm_bindgen_futures::spawn_local(async move {
            node.serve_hardware(state, JsHardware { capture }, rx, move |ev| {
                let _ = on_usage.call3(
                    &JsValue::NULL,
                    &JsValue::from_str(&ev.caller),
                    &JsValue::from_str(ev.kind.as_str()),
                    &JsValue::from_bool(ev.active),
                );
            })
            .await;
        });
    }

    /// 设备上取用硬件能力的命令，页面原样显示给用户复制（M8.3）：不给 `kind` 时列出开放了哪几项。
    pub fn hardware_command(&self, kind: Option<String>) -> Result<String, JsError> {
        let kind = match kind {
            None => None,
            Some(k) => Some(HardwareKind::parse(&k).ok_or_else(|| JsError::new(&format!("未知的硬件能力：{k}")))?),
        };
        Ok(self.node.hardware_command(kind))
    }

    /// 返回当前已显式同意开放的硬件能力（JSON 数组）。
    pub fn hardware_enabled(&self) -> String {
        let list: Vec<&str> = self.hardware.enabled_list().into_iter().map(HardwareKind::as_str).collect();
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())
    }

    /// 返回当前正在使用硬件的调用方（JSON 数组，每项有 caller、kind）。
    pub fn hardware_active(&self) -> String {
        let list: Vec<_> = self
            .hardware
            .active_users()
            .into_iter()
            .map(|(caller, k)| serde_json::json!({ "caller": caller, "kind": k.as_str() }))
            .collect();
        serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())
    }

    /// 能看到的设备的名字（JSON 数组）。
    pub fn devices(&self) -> String {
        let names: Vec<&str> = self.node.devices().iter().map(|d| d.name.as_str()).collect();
        serde_json::to_string(&names).expect("名字总能编码")
    }

    /// 只查询已获授权的设备。路径来自网页节点这次连接，不提供原生设备的 RTT。
    pub fn diagnostic_path(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let report = match node.diagnostic_path(&device).await {
                Ok(path) => serde_json::json!({
                    "reachable": true,
                    "kind": path.map(|p| match p { PathKind::Direct => "direct", PathKind::Relay => "relay" }),
                    "observed_at": js_sys::Date::now(),
                    "error": null,
                }),
                Err(e) => serde_json::json!({ "reachable": null, "kind": null, "observed_at": null, "error": diagnostic_error(e.code) }),
            };
            Ok(JsValue::from(report.to_string()))
        })
    }

    /// 同设备列表的授权服务，查询失败或超时时以可展示的错误返回。
    pub fn diagnostic_services(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let report = match node.diagnostic_services(&device).await {
                Ok(list) => {
                    let list: Vec<_> = list.iter().map(|s| serde_json::json!({ "name": s.name, "proto": s.proto })).collect();
                    serde_json::json!({ "services": list, "error": null })
                }
                Err(e) => serde_json::json!({ "services": null, "error": diagnostic_error(e.code) }),
            };
            Ok(JsValue::from(report.to_string()))
        })
    }

    /// 获取发布设备上已存在的服务观测。只给页面呈现字段，不返回协议状态或探测配置。
    pub fn service_health(&self, device: String, service: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let report = match node.service_health(&device, &service).await {
                Ok(health) => serde_json::json!({
                    "health": {
                        "probe_type": health.probe_type,
                        "reachable": health.reachable,
                        "connect_ms": health.connect_ms,
                        "ttfb_ms": health.ttfb_ms,
                        "total_ms": health.total_ms,
                        "observed_at": health.observed_at.map(|at| at.0),
                        "state": health.state,
                        "error": health.error,
                        "source": health.source,
                    },
                    "error": null,
                }),
                Err(e) => serde_json::json!({ "health": null, "error": diagnostic_error(e.code) }),
            };
            Ok(JsValue::from(report.to_string()))
        })
    }

    /// 一台设备上的会话：Promise 的结果是 JSON 数组，每项有 name、clients。
    pub fn sessions(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let list = node.session_list(&device).await.map_err(js_err)?;
            let list: Vec<_> = list.iter().map(|s| serde_json::json!({ "name": s.name, "clients": s.clients })).collect();
            Ok(JsValue::from(serde_json::Value::Array(list).to_string()))
        })
    }

    /// 各设备上的待审批单（M12.2）：Promise 的结果是 JSON 对象 `{ approvals: [...], unreachable: [...] }`，
    /// 每张单子有 id、node、agent、via、capability、resource、detail、reason、created_at_ms、deadline_ms。
    /// 这把通行密钥没有某台设备的审批授权时，那台设备略过。
    pub fn approvals(&self) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let (list, unreachable) = node.approvals().await;
            let list: Vec<_> = list
                .iter()
                .map(|a| {
                    serde_json::json!({
                        "id": a.id, "node": a.node, "agent": a.agent_label, "via": a.via,
                        "capability": a.capability, "resource": a.resource, "detail": a.detail, "reason": a.reason,
                        "created_at_ms": a.created_at.0, "deadline_ms": a.deadline.0,
                    })
                })
                .collect();
            Ok(JsValue::from(serde_json::json!({ "approvals": list, "unreachable": unreachable }).to_string()))
        })
    }

    /// 裁决一张审批单（M12.2）：`decision` 是 `once`、`ttl`（放行 `ttl_ms` 毫秒）或 `deny`（`note` 为说明，可为空）。
    /// Promise 的结果是结局：approved_once、approved_ttl、denied_by_user 等。
    pub fn approval_decide(&self, device: String, id: String, decision: String, ttl_ms: f64, note: String) -> js_sys::Promise {
        use nexus_core_proto::approval::Decision;
        let node = self.node.clone();
        future_to_promise(async move {
            let decision = match decision.as_str() {
                "once" => Decision::Once,
                "ttl" => Decision::Ttl { ttl_ms: ttl_ms.max(0.0) as u64 },
                "deny" => Decision::Deny { note },
                other => return Err(JsError::new(&format!("不认识的裁决 {other}")).into()),
            };
            let outcome = node.approval_decide(&device, &id, decision).await.map_err(js_err)?;
            Ok(JsValue::from_str(outcome.kind()))
        })
    }

    /// 网页推送（R173）：把浏览器的 Web Push 订阅登记到一台设备。参数都是页面从 `PushSubscription` 与 WebCrypto
    /// 拿到的 base64url 文本和十六进制句柄（见 web/push.mjs），由设备校验。Promise 的结果是
    /// `registered`、`unreachable`、`outdated` 或 `refused:<说明>`（不会 reject）。
    pub fn web_push_register(&self, device: String, endpoint: String, p256dh: String, auth: String, vapid_key: String, handle: String) -> js_sys::Promise {
        self.web_push(device, nexus_web_core::web_push_body(&endpoint, Some([&p256dh, &auth, &vapid_key, &handle])))
    }

    /// 网页推送（R173）：取消这把通行密钥在一台设备上这个推送地址的登记。结果同 `web_push_register`。
    pub fn web_push_unregister(&self, device: String, endpoint: String) -> js_sys::Promise {
        self.web_push(device, nexus_web_core::web_push_body(&endpoint, None))
    }

    /// 各设备上等待本人回答的问题（R139）：Promise 的结果是 JSON 对象 `{ questions: [...], unreachable: [...] }`，
    /// 每个问题有 id、node、agent、type（confirm、single、multi、text）、prompt、options、reason、created_at_ms、deadline_ms。
    /// 这把通行密钥没有某台设备的审批授权时，那台设备略过。
    pub fn questions(&self) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let (list, unreachable) = node.questions().await;
            let list: Vec<_> = list
                .iter()
                .map(|q| {
                    serde_json::json!({
                        "id": q.id, "node": q.node, "agent": q.agent_label, "type": q.spec.kind.as_str(),
                        "prompt": q.spec.prompt, "options": q.spec.options, "reason": q.reason,
                        "created_at_ms": q.created_at.0, "deadline_ms": q.deadline.0,
                    })
                })
                .collect();
            Ok(JsValue::from(serde_json::json!({ "questions": list, "unreachable": unreachable }).to_string()))
        })
    }

    /// 回答或拒答一个问题（R139）：`reply` 是 JSON，`{"kind":"confirm","value":true}`、`{"kind":"single","index":1}`、
    /// `{"kind":"multi","indices":[0,2]}`、`{"kind":"text","text":"…"}` 或 `{"kind":"decline","note":"…"}`。
    /// Promise 的结果是结局：answered 或 declined。
    pub fn question_answer(&self, device: String, id: String, reply: String) -> js_sys::Promise {
        use nexus_core_proto::question::{Answer, Reply};
        let node = self.node.clone();
        future_to_promise(async move {
            let v: serde_json::Value = serde_json::from_str(&reply).map_err(|_| JsError::new("回答的格式不对"))?;
            let index = |x: &serde_json::Value| x.as_u64().and_then(|n| u8::try_from(n).ok());
            let reply = match v["kind"].as_str() {
                Some("confirm") => v["value"].as_bool().map(|b| Reply::Answer(Answer::Confirm(b))),
                Some("single") => index(&v["index"]).map(|i| Reply::Answer(Answer::Single(i))),
                Some("multi") => v["indices"]
                    .as_array()
                    .and_then(|a| a.iter().map(index).collect::<Option<Vec<u8>>>())
                    .map(|p| Reply::Answer(Answer::Multi(p))),
                Some("text") => v["text"].as_str().map(|t| Reply::Answer(Answer::Text(t.to_string()))),
                Some("decline") => Some(Reply::Decline { note: v["note"].as_str().unwrap_or_default().to_string() }),
                _ => None,
            };
            let reply = reply.ok_or_else(|| JsError::new("回答的格式不对"))?;
            let outcome = node.question_answer(&device, &id, reply).await.map_err(js_err)?;
            Ok(JsValue::from_str(outcome.kind()))
        })
    }

    /// 收件箱（R171）：Promise 的结果是 JSON 对象 `{ devices: [...], unreachable: [...], outdated: [...] }`。
    /// 每台设备有 node、approver（这把通行密钥有它的审批授权）、approvals（同 `approvals()` 的单子，另有
    /// signature_required）、questions（同 `questions()`）、recent（kind、id、node、agent、summary、outcome、at_ms）、
    /// sessions（node、name、agent、clients、created_at_ms、cols、rows）。可见范围由各设备按授权判定。
    pub fn inbox(&self) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let inbox = node.inbox().await;
            let devices: Vec<_> = inbox
                .devices
                .iter()
                .map(|d| {
                    let approver = d.digest.approver.as_ref();
                    let approvals: Vec<_> = approver
                        .map(|a| a.approvals.as_slice())
                        .unwrap_or_default()
                        .iter()
                        .map(|a| {
                            serde_json::json!({
                                "id": a.id, "node": a.node, "agent": a.agent_label, "via": a.via,
                                "capability": a.capability, "resource": a.resource, "detail": a.detail, "reason": a.reason,
                                "created_at_ms": a.created_at.0, "deadline_ms": a.deadline.0,
                                "signature_required": d.signature_required.contains(&a.id),
                            })
                        })
                        .collect();
                    let questions: Vec<_> = approver
                        .map(|a| a.questions.as_slice())
                        .unwrap_or_default()
                        .iter()
                        .map(|q| {
                            serde_json::json!({
                                "id": q.id, "node": q.node, "agent": q.agent_label, "type": q.spec.kind.as_str(),
                                "prompt": q.spec.prompt, "options": q.spec.options, "reason": q.reason,
                                "created_at_ms": q.created_at.0, "deadline_ms": q.deadline.0,
                            })
                        })
                        .collect();
                    let recent: Vec<_> = approver
                        .map(|a| a.recent.as_slice())
                        .unwrap_or_default()
                        .iter()
                        .map(|r| {
                            serde_json::json!({
                                "kind": r.kind, "id": r.id, "node": r.node, "agent": r.agent_label,
                                "summary": r.summary, "outcome": r.outcome, "at_ms": r.at.0,
                            })
                        })
                        .collect();
                    let sessions: Vec<_> = d
                        .digest
                        .sessions
                        .iter()
                        .map(|s| {
                            serde_json::json!({
                                "node": s.node, "name": s.name, "agent": s.agent_label, "clients": s.clients,
                                "created_at_ms": s.created_at.0, "cols": s.size.cols, "rows": s.size.rows,
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "node": d.node, "approver": approver.is_some(), "approvals": approvals,
                        "questions": questions, "recent": recent, "sessions": sessions,
                    })
                })
                .collect();
            let v = serde_json::json!({ "devices": devices, "unreachable": inbox.unreachable, "outdated": inbox.outdated });
            Ok(JsValue::from(v.to_string()))
        })
    }

    /// 结束一台设备上的终端会话（R171）。由目标设备按授权判定并记审计。
    pub fn session_kill(&self, device: String, session: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            node.session_kill(&device, &session).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// 这把通行密钥是否已登记为 `device` 的签名审批设备（R172）：Promise 的结果是 true / false。
    /// 旧版本设备的错误说明含“需升级该设备”。
    pub fn signer_status(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move { Ok(JsValue::from_bool(node.signer_status(&device).await.map_err(js_err)?)) })
    }

    /// 把这把通行密钥登记为 `device` 的签名审批设备（R172）。`sign(challenge)` 由页面提供：对挑战做一次带用户验证的
    /// `navigator.credentials.get`，返回 Promise，结果有 credential_id、client_data_json、authenticator_data、signature（字节）。
    /// 验签全在目标设备上。
    pub fn signer_enroll(&self, device: String, sign: Function) -> js_sys::Promise {
        self.web_sign(device, nexus_wire::WebSignPurpose::Enroll, sign)
    }

    /// 取消这把通行密钥在 `device` 上的签名审批登记（R172）。
    pub fn signer_remove(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            node.signer_remove(&device).await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// 用登记的通行密钥签名裁决一张需签名的审批单（R172）：`decision` 是 `once` 或 `ttl`（放行 `ttl_ms` 毫秒），
    /// `sign` 同 [`Session::signer_enroll`]。Promise 的结果是结局（approved_once、approved_ttl）。
    pub fn approval_decide_signed(&self, device: String, id: String, decision: String, ttl_ms: f64, sign: Function) -> js_sys::Promise {
        use nexus_core_proto::approval::Decision;
        let decision = match decision.as_str() {
            "once" => Decision::Once,
            "ttl" => Decision::Ttl { ttl_ms: ttl_ms.max(0.0) as u64 },
            _ => return js_sys::Promise::reject(&JsError::new("不认识的签名裁决").into()),
        };
        self.web_sign(device, nexus_wire::WebSignPurpose::Verdict { id, decision }, sign)
    }

    /// 能读的工作区（M8.1）：Promise 的结果是 JSON 数组，每项有 name、device（保存它的存储设备）。
    pub fn workspaces(&self) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let list = node.drive_workspaces().await.map_err(js_err)?;
            let list: Vec<_> = list.iter().map(|w| serde_json::json!({ "name": w.name, "device": w.device })).collect();
            Ok(JsValue::from(serde_json::Value::Array(list).to_string()))
        })
    }

    /// 工作区里的一个目录：Promise 的结果是 JSON 数组，每项有 name、kind（file、dir、symlink）、size、target。
    pub fn list(&self, ws: String, path: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let list = node.drive_list(&ws, &path).await.map_err(js_err)?;
            let list: Vec<_> =
                list.iter().map(|e| serde_json::json!({ "name": e.name, "kind": e.kind, "size": e.size, "target": e.target })).collect();
            Ok(JsValue::from(serde_json::Value::Array(list).to_string()))
        })
    }

    /// 读工作区里文件开头的最多 `max` 字节：Promise 的结果是 [`FileData`]。
    pub fn read(&self, ws: String, path: String, max: f64) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let f = node.drive_read(&ws, &path, max as u64).await.map_err(js_err)?;
            Ok(JsValue::from(FileData { size: f.size, truncated: f.truncated, bytes: f.bytes }))
        })
    }

    /// 从第 `offset` 个字节起读最多 `max` 字节（R241：预览“显示更多”、分段下载）：Promise 的结果是 [`FileData`]。
    pub fn read_range(&self, ws: String, path: String, offset: f64, max: f64) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let f = node.drive_read_range(&ws, &path, offset.max(0.0) as u64, max.max(0.0) as u64).await.map_err(js_err)?;
            Ok(JsValue::from(FileData { size: f.size, truncated: f.truncated, bytes: f.bytes }))
        })
    }

    /// 这把通行密钥能不能往工作区里写（R178）：Promise 的结果是 true / false。存储设备按 `drive.write` 判定并记审计。
    pub fn can_upload(&self, ws: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move { Ok(JsValue::from_bool(node.drive_can_write(&ws).await.map_err(js_err)?)) })
    }

    /// 上传一个文件到工作区 `ws` 的目录 `dir`（R178）。`on_progress(已发送字节, 总字节)` 报告进度。
    /// Promise 的结果是 JSON：`{"status":"committed","commit":"<64 位十六进制>","retried":false}`，
    /// 或同名文件已存在且没有要求覆盖时 `{"status":"exists"}`。失败时 Promise 被拒绝，提交没有生效。
    pub fn upload(&self, ws: String, dir: String, name: String, bytes: Vec<u8>, overwrite: bool, on_progress: Function) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let up = nexus_web_core::DriveUpload { ws: &ws, dir: &dir, name: &name, bytes: &bytes, overwrite, now_ms: js_sys::Date::now() as u64 };
            let progress = |sent: u64, total: u64| {
                let _ = on_progress.call2(&JsValue::NULL, &JsValue::from(sent as f64), &JsValue::from(total as f64));
            };
            let v = match node.drive_upload(&up, progress).await.map_err(js_err)? {
                nexus_web_core::UploadOutcome::Committed { commit, retried } => {
                    serde_json::json!({ "status": "committed", "commit": commit, "retried": retried })
                }
                nexus_web_core::UploadOutcome::Exists => serde_json::json!({ "status": "exists" }),
            };
            Ok(JsValue::from(v.to_string()))
        })
    }

    /// 分段读文件上传（R242）：浏览器不用把整个文件读进内存。`read(offset, len)` 返回
    /// `Promise<Uint8Array>`（页面里是 `file.slice(offset, offset + len).arrayBuffer()`），内容读两遍：
    /// 先切块（`on_read(已读, 总共)`），再只读存储设备缺的块（`on_progress(已发送, 总共)`）。
    /// Promise 的结果与 [`Session::upload`] 相同。
    #[allow(clippy::too_many_arguments)]
    pub fn upload_file(
        &self,
        ws: String,
        dir: String,
        name: String,
        size: f64,
        read: Function,
        overwrite: bool,
        on_read: Function,
        on_progress: Function,
    ) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let to = nexus_web_core::UploadTarget { ws: &ws, dir: &dir, name: &name, overwrite, now_ms: js_sys::Date::now() as u64 };
            let source = JsFileSource { size: size.max(0.0) as u64, read };
            let call = |f: &Function, done: u64, total: u64| {
                let _ = f.call2(&JsValue::NULL, &JsValue::from(done as f64), &JsValue::from(total as f64));
            };
            let reading = |d, t| call(&on_read, d, t);
            let sending = |d, t| call(&on_progress, d, t);
            let v = match node.drive_upload_from(&to, &source, reading, sending).await.map_err(js_err)? {
                nexus_web_core::UploadOutcome::Committed { commit, retried } => {
                    serde_json::json!({ "status": "committed", "commit": commit, "retried": retried })
                }
                nexus_web_core::UploadOutcome::Exists => serde_json::json!({ "status": "exists" }),
            };
            Ok(JsValue::from(v.to_string()))
        })
    }

    /// 分段上传时单个文件的上限（字节，R242），页面据此在本地拒绝。
    pub fn upload_file_limit() -> f64 {
        nexus_web_core::MAX_STREAM_UPLOAD as f64
    }

    /// 单个上传文件的上限（字节），页面在读文件之前据此在本地拒绝（R178）。
    pub fn upload_limit() -> f64 {
        nexus_web_core::MAX_UPLOAD as f64
    }

    /// 设备上能用的服务（M8.2）：Promise 的结果是 JSON 数组，每项有 name、proto。
    pub fn services(&self, device: String) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let list = node.services(&device).await.map_err(js_err)?;
            let list: Vec<_> = list.iter().map(|s| serde_json::json!({ "name": s.name, "proto": s.proto })).collect();
            Ok(JsValue::from(serde_json::Value::Array(list).to_string()))
        })
    }

    /// 经 Nexus 向设备上的网页服务发一个 HTTP 请求：`headers` 是 JSON 的 [[名字, 值], ...]。
    /// Promise 的结果是 [`HttpResult`]。
    pub fn http(&self, device: String, service: String, method: String, path: String, headers: String, body: Vec<u8>) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let headers = parse_http_headers(&headers).map_err(|e| JsValue::from_str(&e))?;
            let r = node.http(&device, &service, &method, &path, &headers, &body).await.map_err(js_err)?;
            Ok(JsValue::from(HttpResult { status: r.status, reason: r.reason, headers: r.headers, body: r.body }))
        })
    }

    /// 同 [`Session::http`]，但回应流式取（M13.1，R115）：Promise 的结果是 [`HttpStream`]，头已经到了，
    /// 正文用 `next()` 一段一段取。不再取时调用 `free()` 关掉到服务的连接。
    pub fn http_stream(&self, device: String, service: String, method: String, path: String, headers: String, body: Vec<u8>) -> js_sys::Promise {
        let node = self.node.clone();
        future_to_promise(async move {
            let headers = parse_http_headers(&headers).map_err(|e| JsValue::from_str(&e))?;
            let s = node.http_stream(&device, &service, &method, &path, &headers, &body).await.map_err(js_err)?;
            Ok(JsValue::from(HttpStream { inner: Rc::new(RefCell::new(Some(s))) }))
        })
    }

    /// 打开设备上网页服务的一个 WebSocket（M13.1，R114）。`headers`、`protocols` 是 JSON；`seed` 是 16 字节随机数。
    ///
    /// `on_open(protocol)` 打开时调用；`on_message(data, is_text)` 收到消息时调用（文字是字符串，二进制是 Uint8Array）；
    /// `on_close(code, reason, clean)` 结束时调用一次（打不开时 code 是 1006，reason 是原因）。
    #[allow(clippy::too_many_arguments)]
    pub fn websocket(
        &self,
        device: String,
        service: String,
        path: String,
        headers: String,
        protocols: String,
        seed: Vec<u8>,
        on_open: Function,
        on_message: Function,
        on_close: Function,
    ) -> WebSocketHandle {
        let (tx, rx) = mpsc::unbounded_channel();
        let node = self.node.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let close = |code: u16, reason: &str, clean: bool| {
                let _ = on_close.call3(&JsValue::NULL, &JsValue::from(code), &JsValue::from_str(reason), &JsValue::from(clean));
            };
            let headers = match parse_http_headers(&headers) {
                Ok(h) => h,
                Err(e) => return close(1006, &e, false),
            };
            let protocols: Vec<String> = serde_json::from_str(&protocols).unwrap_or_default();
            let Ok(seed) = <[u8; 16]>::try_from(seed.as_slice()) else { return close(1006, "随机种子应当是 16 字节", false) };
            match node.websocket(&device, &service, &path, &headers, &protocols, seed).await {
                Err(e) => close(1006, &e.message, false),
                Ok(ws) => {
                    let _ = on_open.call1(&JsValue::NULL, &JsValue::from_str(&ws.protocol));
                    let mut ui = JsWebSocket { on_message, rx };
                    let end = ws.run(&mut ui).await;
                    close(end.code, &end.reason, end.clean);
                }
            }
        });
        WebSocketHandle { tx }
    }

    /// 打开一台设备上的终端会话（不存在时创建）。
    ///
    /// `on_output(Uint8Array)` 显示输出；`on_notice(string)` 在连接中断（"reconnecting"）和恢复（"reconnected"）时调用；
    /// `on_end(code, message)` 在终端结束时调用一次：会话退出时 code 是退出码，用户离开时是 0，出错时是 -1 并带原因。
    #[allow(clippy::too_many_arguments)]
    pub fn open(&self, device: String, session: String, cols: u16, rows: u16, on_output: Function, on_notice: Function, on_end: Function) -> Terminal {
        let (tx, rx) = mpsc::unbounded_channel();
        let node = self.node.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut ui = JsUi { on_output, on_notice, rx };
            let size = Size { cols, rows };
            let (code, message) = terminal_end_result(node.run_terminal(&device, &session, size, &mut ui).await);
            let _ = on_end.call2(&JsValue::NULL, &JsValue::from(code), &JsValue::from(message));
        });
        Terminal { tx }
    }

    /// 只读查看一台设备上已有的会话（R171）：按 `cols`×`rows`（会话当前的尺寸）附着、不新建；返回的终端上的
    /// `keys`、`resize` 不发给会话，只有 `leave` 有效。回调同 `open`。
    #[allow(clippy::too_many_arguments)]
    pub fn watch(&self, device: String, session: String, cols: u16, rows: u16, on_output: Function, on_notice: Function, on_end: Function) -> Terminal {
        let (tx, rx) = mpsc::unbounded_channel();
        let node = self.node.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut ui = JsUi { on_output, on_notice, rx };
            let size = Size { cols, rows };
            let (code, message) = terminal_end_result(node.watch_session(&device, &session, size, &mut ui).await);
            let _ = on_end.call2(&JsValue::NULL, &JsValue::from(code), &JsValue::from(message));
        });
        Terminal { tx }
    }

    /// 打开设备上的 VNC 远程桌面（M11.6，R78）。`password` 为空字符串表示不给密码。
    ///
    /// `on_frame(event)` 收到画面事件：`{kind: "ready", width, height, name}`、`{kind: "pixels", x, y, width, height, rgba}`
    /// （rgba 是 Uint8ClampedArray，可以直接做成 ImageData）、`{kind: "copy", x, y, width, height, src_x, src_y}`、
    /// `{kind: "resize", width, height}`、`{kind: "bell"}`、`{kind: "cut", text}`；`on_notice(string)` 同终端；
    /// `on_end(code, message)` 结束时调用一次：用户离开时 code 是 0，出错时是 -1 并带原因。
    pub fn desktop(&self, device: String, service: String, password: String, on_frame: Function, on_notice: Function, on_end: Function) -> Desktop {
        let (tx, rx) = mpsc::unbounded_channel();
        let node = self.node.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut ui = JsDesktop { on_frame, on_notice, rx };
            let password = (!password.is_empty()).then_some(password);
            let (code, message) = match node.run_desktop(&device, &service, password.as_deref(), &mut ui).await {
                Ok(()) => (0, String::new()),
                Err(e) => (-1, e.message),
            };
            let _ = on_end.call2(&JsValue::NULL, &JsValue::from(code), &JsValue::from(message));
        });
        Desktop { tx }
    }
}

/// 一个打开的远程桌面：把键盘、鼠标和离开送给网页节点核心。
#[wasm_bindgen]
pub struct Desktop {
    tx: mpsc::UnboundedSender<DesktopInput>,
}

#[wasm_bindgen]
impl Desktop {
    /// X11 键码，按下或松开。
    pub fn key(&self, keysym: u32, down: bool) {
        let _ = self.tx.send(DesktopInput::Key { keysym, down });
    }

    /// 鼠标：按下的键（第 0 位左键，1 中键，2 右键，3、4 滚轮上下）和画面坐标。
    pub fn pointer(&self, buttons: u8, x: u16, y: u16) {
        let _ = self.tx.send(DesktopInput::Pointer { buttons, x, y });
    }

    pub fn leave(&self) {
        let _ = self.tx.send(DesktopInput::Leave);
    }
}

struct JsDesktop {
    on_frame: Function,
    on_notice: Function,
    rx: mpsc::UnboundedReceiver<DesktopInput>,
}

fn js_object(fields: &[(&str, JsValue)]) -> JsValue {
    let o = js_sys::Object::new();
    for (k, v) in fields {
        let _ = js_sys::Reflect::set(&o, &JsValue::from_str(k), v);
    }
    o.into()
}

impl DesktopUi for JsDesktop {
    fn frame(&mut self, ev: rfb::RfbEvent) {
        use rfb::RfbEvent as E;
        let n = |v: u16| JsValue::from(v);
        let obj = match ev {
            E::Ready { width, height, name } => js_object(&[("kind", "ready".into()), ("width", n(width)), ("height", n(height)), ("name", name.into())]),
            E::Pixels { x, y, width, height, rgba } => js_object(&[
                ("kind", "pixels".into()),
                ("x", n(x)),
                ("y", n(y)),
                ("width", n(width)),
                ("height", n(height)),
                ("rgba", js_sys::Uint8ClampedArray::from(rgba.as_slice()).into()),
            ]),
            E::Copy { x, y, width, height, src_x, src_y } => js_object(&[
                ("kind", "copy".into()),
                ("x", n(x)),
                ("y", n(y)),
                ("width", n(width)),
                ("height", n(height)),
                ("src_x", n(src_x)),
                ("src_y", n(src_y)),
            ]),
            E::Resize { width, height } => js_object(&[("kind", "resize".into()), ("width", n(width)), ("height", n(height))]),
            E::Bell => js_object(&[("kind", "bell".into())]),
            E::CutText(text) => js_object(&[("kind", "cut".into()), ("text", text.into())]),
            E::UpdateDone | E::Send(_) => return,
        };
        let _ = self.on_frame.call1(&JsValue::NULL, &obj);
    }

    fn notice(&mut self, notice: Notice) {
        let text = match notice {
            Notice::Reconnecting => "reconnecting",
            Notice::Reconnected => "reconnected",
        };
        let _ = self.on_notice.call1(&JsValue::NULL, &JsValue::from_str(text));
    }

    async fn event(&mut self) -> DesktopInput {
        self.rx.recv().await.unwrap_or(DesktopInput::Leave)
    }
}

/// 流式回应（M13.1，R115）。
#[wasm_bindgen]
pub struct HttpStream {
    inner: Rc<RefCell<Option<WebHttpStream<<IrohTransport as Transport>::Conn>>>>,
}

#[wasm_bindgen]
impl HttpStream {
    pub fn status(&self) -> u16 {
        self.inner.borrow().as_ref().map_or(0, |s| s.head.status)
    }

    pub fn reason(&self) -> String {
        self.inner.borrow().as_ref().map_or_else(String::new, |s| s.head.reason.clone())
    }

    /// JSON 的 [[名字, 值], ...]。
    pub fn headers(&self) -> String {
        self.inner.borrow().as_ref().map_or_else(|| "[]".into(), |s| serde_json::to_string(&s.head.headers).unwrap_or_else(|_| "[]".into()))
    }

    /// 下一段正文：Promise 的结果是 Uint8Array，正文结束时是 undefined。不要同时调用两次。
    pub fn next(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let Some(mut s) = inner.borrow_mut().take() else { return Ok(JsValue::UNDEFINED) };
            let r = s.next().await;
            match r {
                Ok(Some(part)) => {
                    *inner.borrow_mut() = Some(s);
                    Ok(js_sys::Uint8Array::from(part.as_slice()).into())
                }
                Ok(None) => Ok(JsValue::UNDEFINED),
                Err(e) => Err(js_err(e).into()),
            }
        })
    }

    /// 不再取：关掉到服务的连接。
    pub fn cancel(&self) {
        self.inner.borrow_mut().take();
    }
}

/// 一个打开的 WebSocket：把要发的消息和关闭交给网页节点核心。丢掉它（`free()`）相当于以 1001 关闭。
#[wasm_bindgen]
pub struct WebSocketHandle {
    tx: mpsc::UnboundedSender<WsInput>,
}

#[wasm_bindgen]
impl WebSocketHandle {
    pub fn send_text(&self, text: String) {
        let _ = self.tx.send(WsInput::Send(WsMessage::Text(text)));
    }

    pub fn send_binary(&self, data: Vec<u8>) {
        let _ = self.tx.send(WsInput::Send(WsMessage::Binary(data)));
    }

    pub fn close(&self, code: u16, reason: String) {
        let _ = self.tx.send(WsInput::Close(code, reason));
    }
}

struct JsWebSocket {
    on_message: Function,
    rx: mpsc::UnboundedReceiver<WsInput>,
}

impl WebSocketUi for JsWebSocket {
    fn message(&mut self, msg: WsMessage) {
        let (data, is_text): (JsValue, bool) = match msg {
            WsMessage::Text(t) => (JsValue::from_str(&t), true),
            WsMessage::Binary(b) => (js_sys::Uint8Array::from(b.as_slice()).into(), false),
        };
        let _ = self.on_message.call2(&JsValue::NULL, &data, &JsValue::from(is_text));
    }

    async fn event(&mut self) -> WsInput {
        self.rx.recv().await.unwrap_or(WsInput::Close(1001, String::new()))
    }
}

/// 网页服务的回应。
#[wasm_bindgen]
pub struct HttpResult {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[wasm_bindgen]
impl HttpResult {
    pub fn status(&self) -> u16 {
        self.status
    }

    pub fn reason(&self) -> String {
        self.reason.clone()
    }

    /// JSON 的 [[名字, 值], ...]。
    pub fn headers(&self) -> String {
        serde_json::to_string(&self.headers).unwrap_or_else(|_| "[]".into())
    }

    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
}

/// 分段上传的内容来源：页面给的 `read(offset, len) -> Promise<Uint8Array>`（R242）。
struct JsFileSource {
    size: u64,
    read: Function,
}

impl nexus_web_core::UploadSource for JsFileSource {
    fn size(&self) -> u64 {
        self.size
    }

    async fn read(&self, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        let text = |e: JsValue| e.as_string().or_else(|| js_sys::Error::from(e).message().as_string()).unwrap_or_else(|| "读文件失败".into());
        let p = self.read.call2(&JsValue::NULL, &JsValue::from(offset as f64), &JsValue::from(len as f64)).map_err(text)?;
        let v = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&p)).await.map_err(text)?;
        Ok(js_sys::Uint8Array::new(&v).to_vec())
    }
}

/// 读到的文件：总大小、是否没读完、读到的内容。
#[wasm_bindgen]
pub struct FileData {
    size: u64,
    truncated: bool,
    bytes: Vec<u8>,
}

#[wasm_bindgen]
impl FileData {
    pub fn size(&self) -> f64 {
        self.size as f64
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }
}

/// 一个打开的终端：把按键、尺寸变化和离开送给网页节点核心。
#[wasm_bindgen]
pub struct Terminal {
    tx: mpsc::UnboundedSender<UiEvent>,
}

#[wasm_bindgen]
impl Terminal {
    /// 用户的输入（已编码成终端的字节，xterm.js 的 onData 给出的字符串按 UTF-8 编码）。
    pub fn keys(&self, data: Vec<u8>) {
        let _ = self.tx.send(UiEvent::Keys(data));
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        let _ = self.tx.send(UiEvent::Resize(Size { cols, rows }));
    }

    /// 离开：会话继续运行。
    pub fn leave(&self) {
        let _ = self.tx.send(UiEvent::Leave);
    }
}

/// 访客临时分享会话（M9.1）。
#[wasm_bindgen]
pub struct GuestSession {
    guest: Rc<GuestShare<IrohTransport>>,
}

#[wasm_bindgen]
impl GuestSession {
    /// 分享元信息（JSON）。
    pub fn info(&self) -> String {
        let i = self.guest.info();
        serde_json::to_string(i).unwrap_or_else(|_| "{}".into())
    }

    /// 列出分享目录下的内容（JSON 数组）。
    pub fn drive_list(&self, path: String) -> js_sys::Promise {
        let g = self.guest.clone();
        future_to_promise(async move {
            let list = g.drive_list(&path).await.map_err(js_err)?;
            Ok(JsValue::from(serde_json::to_string(&list).unwrap_or_else(|_| "[]".into())))
        })
    }

    /// 读取分享文件。
    pub fn drive_read(&self, path: String, max: f64) -> js_sys::Promise {
        let g = self.guest.clone();
        future_to_promise(async move {
            let (size, bytes, truncated) = g.drive_read(&path, max as u64).await.map_err(js_err)?;
            let obj = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("size"), &JsValue::from(size as f64));
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("truncated"), &JsValue::from(truncated));
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("bytes"), &js_sys::Uint8Array::from(bytes.as_slice()));
            Ok(obj.into())
        })
    }

    /// 访问被分享的 HTTP 服务：返回 `{ status, reason, headers, body }`。
    pub fn http_fetch(&self, method: String, path: String, headers_json: String, body: Vec<u8>) -> js_sys::Promise {
        let g = self.guest.clone();
        future_to_promise(async move {
            let headers = parse_http_headers(&headers_json).map_err(|e| JsError::new(&e))?;
            let resp = g.http_fetch(&WebHttpRequest { method, path, headers, body }).await.map_err(js_err)?;
            let obj = js_sys::Object::new();
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("status"), &JsValue::from(resp.status));
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("reason"), &JsValue::from_str(&resp.reason));
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("headers"), &encode_http_headers(&resp.headers));
            let _ = js_sys::Reflect::set(&obj, &JsValue::from_str("body"), &js_sys::Uint8Array::from(resp.body.as_slice()));
            Ok(obj.into())
        })
    }

    /// 在页面里看被分享的 VNC 远程桌面（R160）。回调与 [`Session::desktop`] 相同；`password` 为空字符串表示不给密码。
    /// 只读分享时页面不发送输入，分享设备也会拦下；分享被撤销、过期后 `on_end(-1, 原因)`。
    pub fn desktop(&self, password: String, on_frame: Function, on_notice: Function, on_end: Function) -> Desktop {
        let (tx, rx) = mpsc::unbounded_channel();
        let guest = self.guest.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut ui = JsDesktop { on_frame, on_notice, rx };
            let password = (!password.is_empty()).then_some(password);
            let (code, message) = match guest.run_desktop(password.as_deref(), &mut ui).await {
                Ok(()) => (0, String::new()),
                Err(e) => (-1, e.message),
            };
            let _ = on_end.call2(&JsValue::NULL, &JsValue::from(code), &JsValue::from(message));
        });
        Desktop { tx }
    }

    /// 经分享令牌打开到被分享 TCP 服务的字节流（R164 网页 SSH 终端）：字节经端到端加密的连接直达分享设备，
    /// 页面里的 SSH 客户端（单独的 `nexus_web_ssh` 模块）在这条流上握手和加密。读到的字节交给 `on_data(Uint8Array)`，
    /// 流结束时调用一次 `on_end()`。返回 [`TcpStream`]，供页面写入和关闭。分享无效时 Promise 以设备给的原因失败。
    pub fn tcp_stream(&self, on_data: Function, on_end: Function) -> js_sys::Promise {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let guest = self.guest.clone();
        future_to_promise(async move {
            let (conn, stream) = guest.service_stream().await.map_err(js_err)?;
            let (mut rd, mut wr) = tokio::io::split(stream);
            let (tx, mut rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
            wasm_bindgen_futures::spawn_local(async move {
                while let Some(Some(bytes)) = rx.recv().await {
                    if wr.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
            });
            wasm_bindgen_futures::spawn_local(async move {
                let _conn = conn;
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match rd.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let _ = on_data.call1(&JsValue::NULL, &js_sys::Uint8Array::from(&buf[..n]));
                        }
                    }
                }
                let _ = on_end.call0(&JsValue::NULL);
            });
            Ok(JsValue::from(TcpStream { tx }))
        })
    }

    /// 服务连接断了以后问分享设备这项分享是否仍然有效：有效时 Promise 成功，被撤销、过期等以原因失败（R164）。
    pub fn check_service(&self) -> js_sys::Promise {
        let guest = self.guest.clone();
        future_to_promise(async move {
            guest.service_check().await.map_err(js_err)?;
            Ok(JsValue::UNDEFINED)
        })
    }

    /// 只读观看被分享的终端会话：输出喂给 `on_output(Uint8Array)`，状态变化通知 `on_notice(string)`，
    /// 结束或出错时调用 `on_end(code, message)`。返回 [`Terminal`] 句柄供页面在离开时调用 `leave()`。
    pub fn watch_terminal(
        &self,
        cols: u16,
        rows: u16,
        on_output: Function,
        on_notice: Function,
        on_end: Function,
    ) -> Terminal {
        let (tx, rx) = mpsc::unbounded_channel();
        let guest = self.guest.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut ui = JsUi { on_output, on_notice, rx };
            let size = Size { cols, rows };
            let (code, message) = terminal_end_result(guest.watch_terminal(size, &mut ui).await);
            let _ = on_end.call2(&JsValue::NULL, &JsValue::from(code), &JsValue::from(message));
        });
        Terminal { tx }
    }
}

/// 访客到被分享 TCP 服务的字节流（R164），见 [`GuestSession::tcp_stream`]。
#[wasm_bindgen]
pub struct TcpStream {
    tx: mpsc::UnboundedSender<Option<Vec<u8>>>,
}

#[wasm_bindgen]
impl TcpStream {
    pub fn write(&self, bytes: Vec<u8>) {
        let _ = self.tx.send(Some(bytes));
    }

    /// 结束发送；分享设备随后关闭到服务的连接。
    pub fn close(&self) {
        let _ = self.tx.send(None);
    }
}

struct JsUi {
    on_output: Function,
    on_notice: Function,
    rx: mpsc::UnboundedReceiver<UiEvent>,
}

impl TerminalUi for JsUi {
    fn output(&mut self, bytes: &[u8]) {
        let _ = self.on_output.call1(&JsValue::NULL, &js_sys::Uint8Array::from(bytes));
    }

    fn notice(&mut self, notice: Notice) {
        let text = match notice {
            Notice::Reconnecting => "reconnecting",
            Notice::Reconnected => "reconnected",
        };
        let _ = self.on_notice.call1(&JsValue::NULL, &JsValue::from_str(text));
    }

    async fn event(&mut self) -> UiEvent {
        // 页面没了（终端对象被丢弃）就是离开。
        self.rx.recv().await.unwrap_or(UiEvent::Leave)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_wire::ErrorCode;

    #[test]
    fn terminal_end_maps_exit_leave_and_error() {
        assert_eq!(terminal_end_result(Ok(TerminalEnd::Exited(Some(42)))), (42, String::new()));
        assert_eq!(terminal_end_result(Ok(TerminalEnd::Exited(None))), (0, String::new()));
        assert_eq!(terminal_end_result(Ok(TerminalEnd::Left)), (0, String::new()));
        assert_eq!(
            terminal_end_result(Err(WireError::new(ErrorCode::Denied, "这项分享已被撤销"))),
            (-1, "这项分享已被撤销".to_string())
        );
    }

    #[test]
    fn parse_http_headers_validates_json_pairs() {
        let parsed = parse_http_headers(r#"[["Accept","text/html"],["X-Test","1"]]"#).unwrap();
        assert_eq!(parsed, vec![("Accept".into(), "text/html".into()), ("X-Test".into(), "1".into())]);
        assert!(parse_http_headers("not-json").is_err());
    }

    #[test]
    fn share_relay_prefers_hint_and_falls_back_to_default() {
        let node = nexus_fabric_iroh::node_id_from_seed(&[7; 32]);
        let hint = nexus_fabric_iroh::relay_hint(node, "https://anchor.example").unwrap();
        assert_eq!(share_relay(&hint, "https://fallback.example".into()), "https://anchor.example/");
        assert_eq!(share_relay("127.0.0.1:1999", "https://fallback.example".into()), "https://fallback.example");
    }
}
