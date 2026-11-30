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

## Android

运行仓库的 `tools/build-android.sh`，安装 APK，再从 Nexus 首页打开「设备与服务」。系统 VPN 授权、启停和按应用路由仍在原生界面。管理 Activity 只加载随 APK 打包的页面，退出页面会释放页面桥接，VPN 仍由前台服务持有。打开 HTTP 或远程桌面时交给 Android 上可用的系统应用。

## 验证

```sh
npm --prefix apps/nexus-management ci
npm --prefix apps/nexus-management test
cargo test --locked -p nexus-cli --test management
```

浏览器测试使用 Chromium 和受控消息数据检查移动布局、用户操作、未测状态、探测限于显式操作及规则确认。用 `CHROMIUM` 指定非默认浏览器路径。Rust 场景使用真实 OS 控制端点、两个节点和本机目标检查 CLI 与管理数据的一致性、服务授权、转发和规则回滚。
