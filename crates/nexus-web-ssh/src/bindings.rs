//! 给页面用的绑定（只在 WebAssembly 里编译）。字节流两头都在页面里：
//! 网页节点读到的字节用 `feed` 交进来，要发出去的字节经 `on_send(Uint8Array)` 交给网页节点；
//! `on_send(null)` 表示这一头已经关闭。

use crate::client::{HostKey, Login, Output, Pending, Shell, ShellInput, Ssh};
use js_sys::{Function, Object, Reflect, Uint8Array};
use std::cell::RefCell;
use std::rc::Rc;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::mpsc;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{future_to_promise, spawn_local};

#[wasm_bindgen(start)]
fn start() {
    console_error_panic_hook::set_once();
}

#[derive(Default)]
struct Inner {
    stream: Option<DuplexStream>,
    pending: Option<Pending>,
    ssh: Option<Ssh>,
    input: Option<Rc<ShellInput>>,
}

/// 浏览器里的一条 SSH 连接。
#[wasm_bindgen]
pub struct SshTerminal {
    feed: mpsc::UnboundedSender<Option<Vec<u8>>>,
    inner: Rc<RefCell<Inner>>,
}

fn err(message: impl std::fmt::Display) -> JsValue {
    JsError::new(&message.to_string()).into()
}

fn host_key_object(key: &HostKey) -> JsValue {
    let obj = Object::new();
    let _ = Reflect::set(&obj, &"algorithm".into(), &key.algorithm.as_str().into());
    let _ = Reflect::set(&obj, &"fingerprint".into(), &key.fingerprint.as_str().into());
    obj.into()
}

#[wasm_bindgen]
impl SshTerminal {
    #[wasm_bindgen(constructor)]
    pub fn new(on_send: Function) -> SshTerminal {
        let (ours, theirs) = tokio::io::duplex(256 * 1024);
        let (mut rd, mut wr) = tokio::io::split(ours);
        let (feed, mut rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        spawn_local(async move {
            while let Some(Some(bytes)) = rx.recv().await {
                if wr.write_all(&bytes).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });
        spawn_local(async move {
            let mut buf = vec![0u8; 32 * 1024];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let _ = on_send.call1(&JsValue::NULL, &Uint8Array::from(&buf[..n]));
                    }
                }
            }
            let _ = on_send.call1(&JsValue::NULL, &JsValue::NULL);
        });
        SshTerminal { feed, inner: Rc::new(RefCell::new(Inner { stream: Some(theirs), ..Default::default() })) }
    }

    /// 网页节点从分享设备读到的字节。
    pub fn feed(&self, bytes: Vec<u8>) {
        let _ = self.feed.send(Some(bytes));
    }

    /// 网页节点那一头关闭了。
    pub fn feed_end(&self) {
        let _ = self.feed.send(None);
    }

    /// 开始握手；服务端亮出主机密钥后得到 `{ algorithm, fingerprint }`。
    pub fn start(&self) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let stream = inner.borrow_mut().stream.take().ok_or_else(|| err("已经开始握手"))?;
            let pending = Ssh::connect(stream, |f| spawn_local(f)).await.map_err(err)?;
            let key = host_key_object(&pending.host_key);
            inner.borrow_mut().pending = Some(pending);
            Ok(key)
        })
    }

    /// 访客核对过主机密钥指纹：`accept` 为假时取消连接。
    pub fn decide(&self, accept: bool) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let pending = inner.borrow_mut().pending.take().ok_or_else(|| err("没有等待核对的主机密钥"))?;
            let ssh = pending.decide(accept).await.map_err(err)?;
            inner.borrow_mut().ssh = Some(ssh);
            Ok(JsValue::UNDEFINED)
        })
    }

    /// 密码登录：成功 `true`，用户名或密码不对 `false`（可以再试）。密码不保存。
    pub fn login_password(&self, user: String, password: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let mut ssh = inner.borrow_mut().ssh.take().ok_or_else(|| err("连接还没有建立"))?;
            let r = ssh.login_password(&user, &password).await;
            drop(password);
            inner.borrow_mut().ssh = Some(ssh);
            Ok(JsValue::from(r.map_err(err)? == Login::Ok))
        })
    }

    /// 私钥登录：`pem` 是私钥文本，`passphrase` 为空表示没有口令。私钥不保存。
    pub fn login_key(&self, user: String, pem: String, passphrase: String) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let mut ssh = inner.borrow_mut().ssh.take().ok_or_else(|| err("连接还没有建立"))?;
            let pass = (!passphrase.is_empty()).then_some(passphrase.as_str());
            let r = ssh.login_key(&user, &pem, pass).await;
            drop((pem, passphrase));
            inner.borrow_mut().ssh = Some(ssh);
            Ok(JsValue::from(r.map_err(err)? == Login::Ok))
        })
    }

    /// 打开交互 shell。输出交给 `on_output(Uint8Array)`；结束时 `on_end(kind, code)`：
    /// `kind` 是 `"exited"`（远端程序退出，`code` 是退出码或 `null`）或 `"lost"`（连接断了）。
    pub fn open_shell(&self, cols: u32, rows: u32, on_output: Function, on_end: Function) -> js_sys::Promise {
        let inner = self.inner.clone();
        future_to_promise(async move {
            let ssh = inner.borrow_mut().ssh.take().ok_or_else(|| err("还没有登录"))?;
            let r = ssh.shell(cols, rows).await;
            inner.borrow_mut().ssh = Some(ssh);
            let (mut shell, input): (Shell, ShellInput) = r.map_err(err)?;
            inner.borrow_mut().input = Some(Rc::new(input));
            spawn_local(async move {
                loop {
                    match shell.output().await {
                        Output::Data(bytes) => {
                            let _ = on_output.call1(&JsValue::NULL, &Uint8Array::from(bytes.as_slice()));
                        }
                        Output::Exited(code) => {
                            let code = code.map_or(JsValue::NULL, |c| JsValue::from(c));
                            let _ = on_end.call2(&JsValue::NULL, &"exited".into(), &code);
                            break;
                        }
                        Output::Lost => {
                            let _ = on_end.call2(&JsValue::NULL, &"lost".into(), &JsValue::NULL);
                            break;
                        }
                    }
                }
            });
            Ok(JsValue::UNDEFINED)
        })
    }

    /// 键盘输入。
    pub fn write(&self, bytes: Vec<u8>) {
        if let Some(input) = self.inner.borrow().input.clone() {
            spawn_local(async move {
                let _ = input.write(&bytes).await;
            });
        }
    }

    pub fn resize(&self, cols: u32, rows: u32) {
        if let Some(input) = self.inner.borrow().input.clone() {
            spawn_local(async move {
                let _ = input.resize(cols, rows).await;
            });
        }
    }

    /// 结束连接（访客点“断开”或离开页面）。
    pub fn close(&self) {
        let inner = self.inner.clone();
        spawn_local(async move {
            let ssh = inner.borrow_mut().ssh.take();
            inner.borrow_mut().input = None;
            if let Some(ssh) = ssh {
                ssh.close().await;
            }
        });
        let _ = self.feed.send(None);
    }
}
