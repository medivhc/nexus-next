//! 网页 SSH 终端（R164）：访客浏览器里的 SSH 客户端。
//!
//! 单独编译成按需加载的 WebAssembly 模块（`web/ssh-pkg/`），只在访客点“在浏览器里打开 SSH 终端”时下载，
//! 不占网页节点主模块的体积预算。网页节点（`nexus-web`）的 `GuestSession::tcp_stream` 经端到端加密的
//! 连接把字节搬到分享设备上的 SSH 服务；这里在页面里完成 SSH 握手、主机密钥核对、登录和加密。
//! 锚点和分享设备只看到 SSH 密文；密码、私钥只在页面内存里经过，不上传、不保存。

pub mod client;

#[cfg(target_arch = "wasm32")]
mod bindings;

#[cfg(all(feature = "test-server", not(target_arch = "wasm32")))]
pub mod test_server;
