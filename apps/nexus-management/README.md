# Nexus 本机管理界面

界面经当前用户的控制套接字或命名管道访问 Nexus 常驻程序。它使用与 CLI 相同的数据目录，常驻程序独立于窗口运行。

## 桌面

先用已有入口创建或加入 Nexus 网络，并保持 `nexus daemon` 运行。管理界面使用默认数据目录，也可以继承与 daemon 相同的 `NEXUS_DATA_DIR`。

安装 Node.js 22.12 或更高版本及 Rust 工具链。Ubuntu 安装 `libgtk-3-dev libwebkit2gtk-4.1-dev libssl-dev libxdo-dev build-essential pkg-config`。Windows 使用 MSVC Rust、Visual Studio C++ Build Tools 和 WebView2。

```sh
cd apps/nexus-management
npm ci
npm run tauri build -- --no-bundle
```

从 `src-tauri/target/release/` 启动 `nexus-management`（Windows 上为 `nexus-management.exe`）。选择在线设备后可以查看链路、查看获准的服务、按需检查健康状态，并打开服务。HTTP 和远程桌面交给系统应用，TCP 返回本机转发地址。转发使用回环地址，最长保留 30 分钟，退出管理程序时释放。UDP 服务使用现有完整节点访问方式。

实际连接页按目标、应用或协议筛选，分别显示授权出口和已观察到的传输路径。规则页可预览新规则、确认添加并恢复上一次可用规则。链路未提供采样时间时，界面只会显示读取时间和未记录状态。

**入网审批页（R122、R123）**复用与 CLI 同一套白名单管理接口，支持：
- 管理员生成私有网络签名邀请（`nxi1-...`），配置发现服务地址与有效期；
- 新设备提交私钥持有证明（PoP）入网申请，可选沿用邀请中的发现地址或填写自定义自建发现地址，并一键检查本机审批状态自动完成入网；
- 查看五态入网队列（`待审批`/`已批准`/`已拒绝`/`已过期`/`已撤销`），展示设备名、平台、公钥指纹、创建/过期时间、发现提供方与 8 位 SAS 校验串，执行批准、拒绝与二次确认撤销；
- 查看发现服务状态（明确提示官方生产默认发现服务尚未部署）并执行发现迁移（可选固定 CA SHA-256 指纹，不改变 `network_id`），以及查看完整入网与迁移审计日志。

## Android

运行仓库的 `tools/build-android.sh`（如 `tools/build-android.sh arm64-v8a x86_64` 生成通用 APK），安装 APK，再从 Nexus 首页打开「设备与服务」。系统 VPN 授权、启停和按应用路由仍在原生界面。管理 Activity 只加载随 APK 打包的页面（含设备与服务、入网审批、实际连接与规则诊断四个标签页），退出页面会释放页面桥接，VPN 仍由前台服务持有。打开 HTTP 或远程桌面时交给 Android 上可用的系统应用。

## 无头主机（`nexus ui`，R158）

没有桌面的主机先构建页面（`npm ci && npm run build`），再运行 `nexus ui --dir apps/nexus-management/dist`。它只监听回环地址，终端打印一次性登录链接，
页面改走同源 `POST /api/query`（服务端在 `index.html` 注入 `<meta name="nexus-transport" content="http">`），会话凭据是 HttpOnly Cookie。
`Host`/`Origin` 校验、令牌与权限隔离见 [需求与验收](../../docs/feature-points/management-ui-completion.md)。

## 验证

```sh
npm --prefix apps/nexus-management ci
npm --prefix apps/nexus-management test
cargo test --locked -p nexus-cli --test management --test enrollment --test management_settings
python3 tools/nexus_ui_check.py --bin target/debug/nexus --chrome /usr/bin/chromium   # R157/R158 产品路径：真实 nexus ui + 无头浏览器
```

浏览器测试使用 Chromium 和受控消息数据检查移动布局、用户操作、未测状态、探测限于显式操作、规则确认，以及入网审批五态队列、邀请/申请/审批/拒绝/撤销/审计与发现迁移。用 `CHROMIUM` 指定非默认浏览器路径。Rust 场景使用真实 OS 控制端点检查 CLI 与管理接口的一致性、服务授权、转发、规则回滚以及 R122/R123 审批入网闭环；Android 14 容器端到端测试见 `tools/android_management_e2e.py` 与 `tools/android_enrollment_e2e.py`。
