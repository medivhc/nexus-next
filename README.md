# Nexus

把一个人的所有设备组成一个整体，让这个人和他的 agent 用同一套身份使用其中任何一台设备上的终端、服务、网络和文件。
每台设备运行一个常驻程序；设备之间按名字互相访问，不需要配地址、端口或 SSH 密钥。

**用法见 [用户手册](docs/manual.md)。** 让 AI agent 代你安装：把 [docs/install-for-agents.md](docs/install-for-agents.md) 交给它。

## 现在能做什么

`FEATURES.md` 中已登记的 **210 条需求**（R00–R112、R114–R197、R209、R250–R254、R255、R256、R257、R258、R259、R260、R261；R113 未使用）均已实现并有自动化测试覆盖，已合入 `main`：

| 阶段 / 里程碑 | 内容 |
| --- | --- |
| 1 | 组网（加入码 + 管理设备批准）、常驻终端会话、结构化执行、agent 身份与授权、审计、对本机表现为 SSH、MCP |
| 2 | 网页节点：浏览器用通行密钥登录后进入任一设备的终端；锚点（中继 + 页面 + 自动证书） |
| 3 | 发布和使用服务、本机统一入口（SOCKS5 / HTTP）、路由规则、出口、完整节点（虚拟网卡）、流量调度、Android |
| 4 | 文件：版本化工作区、跨设备同步与分叉合并、Linux 挂载、预读 |
| 5 | 多条网络：断一条不断会话、交互流量冗余、批量分摊、计费网络 |
| 6 | 易用性：短加入码（`7KQ4M-9XZ21`，经碰头服务）、更短的长加入码；用恢复码恢复管理设备 |
| 7 | 日常可用：新旧版本互通（设备可以一台一台升级）；终端会话在常驻程序重启后保留；`nexus upgrade`（自动换回、推给其他设备）；`nexus open` |
| 8 | 网页节点补齐：浏览工作区、新标签页打开网页服务、逐项同意后开放摄像头/麦克风/位置 |
| 9 | 分享与凭据：临时分享（文件/目录、网页服务、只读终端，访客免登录打开 `#share=...`）；Vault（秘密加密后只同步到授权设备，按条目授权，取用有记录） |
| M10–M11 | 根密钥轮换（R75）、完整 MCP、`nexus desktop` 远程桌面（R77）与网页 VNC（R78）、Android 应用内扫码/短码加入与多路径（R79–R80、R85–R88）、macOS / Windows 构建与虚拟网卡（R81–R84）、一键体检 `nexus doctor`（R94） |
| M12–M13.1 | 跨设备随需审批（R95–R99、R116–R118：CLI / MCP / 网页卡片 / Android 通知、操作理由、`nexus run --secret`）；网页服务支持 WebSocket 与流式回应（R114–R115） |
| N1–N6 | 精确域名规则与审计、Clash/Mihomo 导入与回滚、经出口/SOCKS5 转发公网 UDP、Android 按应用绕过/按应用出口与电源模式、DNS 改写与脱敏连接记录、固定地域/出口约束（R107）、按实测自适应选路（R108）、HTTP 调试与 agent 只读网络诊断 |
| Product V1 | 已发布服务可达性与首字节延迟检查（R119）、单条连接的规则/出口/路径追溯（R120）、跨平台本机管理界面 `apps/nexus-management`（R121，Linux / Windows / Android 复用） |
| 审批入网与发现 | 设备主动提交 PoP 申请 + 8 位 SAS 校验 + 管理员审批自动入网与五态/审计（R122，保留 R62/R63 长短码）；官方兼容托管模式与用户自建发现服务及迁移（R123，同端口兼容 `/pkarr/*`） |

**当前仍未覆盖的环境与边界（诚实标注）：**
- **官方生产托管发现服务尚未部署**（`official_default_deployed: false`）；R122/R123 当前使用自建或托管兼容实例验证（见 [自建发现服务指南](docs/discovery-self-hosted.md)）。
- 跨网络仅在 GitHub Linux/macOS runner 之间经公共中继验证过（见 `docs/real-network-check.md`）；**真实用户硬件**（家庭宽带、蜂窝直连打洞、Android 真机功耗与后台驻留、macOS/Windows 真机与原生远程桌面）仍为 `NOT_RUN`。详情见 [需求追踪矩阵](docs/requirements-matrix.md) 与手册第 19 节。

## 上手

当前支持 Linux、Windows 和 Android，官方预编译包在 Releases 页面。macOS 暂不受支持，不再构建、验证或发布新的 macOS 包；历史版本仍可下载。

也可以从源码构建：

```sh
cargo build --release -p nexus-cli       # target/release/nexus

nexus daemon &                           # 每台设备
nexus init --name laptop                 # 第一台设备（管理设备）
nexus join                               # 新设备：输出短加入码，例如 7KQ4M-9XZ21
nexus device approve <加入码> --name home # 管理设备：批准

# 或使用审批入网 + 自建发现服务（R122/R123）：
# nexus discovery serve --listen 0.0.0.0:8080 --mode self-hosted
# nexus enroll invite --discovery http://<发现服务>:8080
# nexus enroll request <邀请码> --name home && nexus enroll status --wait

nexus ls                                 # 所有设备及状态
nexus ssh home                           # 常驻终端，Ctrl-] 断开，会话继续运行
nexus exec home -- uname -a              # 结构化执行，--json 输出
nexus ssh-config >> ~/.ssh/config        # 之后 ssh/scp/git 用 home.nexus
```

## 文档

| 文档 | 内容 |
| --- | --- |
| [docs/manual.md](docs/manual.md) | 用户手册：怎么工作、从零开始的三台设备、所有命令、维护和排查 |
| [SECURITY.md](SECURITY.md) | 安全边界与威胁模型：资产、明确不防、强制点与漏洞报告现状 |
| [docs/routines.md](docs/routines.md) | 定时维护 Routines 方案（死代码清理/模糊测试/依赖与 CI 巡检；当前仅文档，未接入 workflow） |
| [docs/approval-rules.md](docs/approval-rules.md) | 审批规则（A 自动放行/B 模型裁判/C 用户拍板；2026-12-25 生效，D1-D4 启用状态见文内） |
| [docs/drive-security.md](docs/drive-security.md) | Drive 信任边界、授权限制、静态明文与删除留存 |
| [docs/install-for-agents.md](docs/install-for-agents.md) | 给 AI agent 的安装手册：各系统的下载→校验→安装→常驻→建网/加入→验证，含失败分支与需要本人的步骤 |
| [FEATURES.md](FEATURES.md) | 需求（共 210 条：R00–R112、R114–R197、R209、R250–R254、R255、R256、R257、R258、R259、R260、R261）和权威实现状态 |
| [docs/requirements-matrix.md](docs/requirements-matrix.md) | 210 条需求的 Issue、PR 和环境验收追踪快照 |
| [apps/nexus-management/README.md](apps/nexus-management/README.md) | 跨平台本机管理界面（桌面 Tauri 与 Android WebView，含设备/服务/入网审批/连接/规则） |
| [docs/discovery-self-hosted.md](docs/discovery-self-hosted.md) | 自建发现服务部署（Docker Compose / CLI）、TLS 反代与迁移指南（R123） |
| [docs/anchor.md](docs/anchor.md) | 在 VPS 上部署锚点 |
| [docs/unified-entry.md](docs/unified-entry.md) | 统一入口、路由规则、出口、`nexus run`、完整节点的细节 |
| [docs/android.md](docs/android.md) | Android 应用的构建、安装、加入与模拟器实测 |
| [docs/real-network-check.md](docs/real-network-check.md) | 在两台真实设备上验证的清单 |
| [docs/roadmap.md](docs/roadmap.md) | 开发计划与里程碑现状 |
| [docs/protocol.md](docs/protocol.md) | 协议与版本兼容：改协议时的规则（开发者） |
| [web/README.md](web/README.md) | 网页节点的页面：构建、本机试用、浏览器端到端测试 |
| [vendor/README.md](vendor/README.md) | iroh 和 noq 的分支：改了什么、为什么（多路径） |
| `docs/feature-points/` | 每个里程碑的功能点（Given / When / Then）与验收记录 |
| `docs/measurements/` | 测量记录：流量调度（M3.5）、文件（M4.4）、多路径（M5）、中继（M11.4） |

## 升级兼容性

当前协议：主版本 19、次版本 9（连接的协议名 `nexus/rpc/5`、`nexus/join/5`、`nexus/web/4`）。
同一主版本内新旧版本互通，设备可以一台一台升级；改协议的规则见 [docs/protocol.md](docs/protocol.md)。
升级保留已有的设备密钥、名册和工作区，浏览器需要重新登录。

## 开发

```sh
tools/ci.sh                       # 每次提交都要通过的全部检查（L0–L3）
tools/ci-fast.sh [包…]            # 日常迭代的快车道
tools/nightly.sh                  # 大量种子与变异测试
cargo test --test scenarios sim   # 只跑仿真后端的验收场景
NEXUS_SIM_SEED=7 cargo test --test scenarios node_sees_peer_status::sim   # 复现某个种子
```

`tools/manual_check.py` 在本机起几台设备，照着用户手册里带设备名的代码块从上到下执行一遍（CI 的「L3 用户手册」）：
改了命令的行为或输出，要同时改手册。

真实网络/容器端到端脚本位于 `tools/`（部分需 root / Docker / adb）：`tools/sched_bench.py`（流量调度）、
`tools/multipath_check.py`（多路径）、`tools/adaptive_netem.py`（自适应选路）、`tools/drive_bench.py`（文件）、
`tools/enrollment_netns_e2e.py` 与 `tools/enrollment_docker_e2e.py`（R122/R123 审批入网与发现服务）、
`tools/web-e2e`（浏览器端到端）、`apps/nexus-management/tests/ui.test.mjs`（本机管理界面 Chromium 自动化），
以及 `tools/android_e2e.py`、`tools/android_join_e2e.py`、`tools/android_proxy_e2e.py`、
`tools/android_management_e2e.py`、`tools/android_enrollment_e2e.py`（Android 容器/模拟器验收）。

发布：改根目录 `Cargo.toml` 的 `version`，CI 通过后打标签 `v<版本>` 并推送；`.github/workflows/release.yml` 构建
Linux / Windows 预编译包和 Android APK 发布到 Releases。不带标签手动运行这个工作流只构建、不发布。

开发按「功能文档 → 功能点 → 验收场景 → 实现」的顺序：先在 `FEATURES.md` 写需求，在 `docs/feature-points/` 写功能点，
再写失败的验收场景，最后实现。

### 代码结构

| 层 | crate | 规则 |
|---|---|---|
| 纯逻辑 | `nexus-core-proto`、`nexus-wire`、`nexus-term-proto`、`nexus-net-core`、`nexus-drive-core` | 不读时间、不碰网络和文件、不用异步运行时 |
| 接缝 | `nexus-sys`、`nexus-fabric` | 两个 trait，是运行时接触外界的唯一入口 |
| 驱动 | `nexus-sys-real`、`nexus-sys-sim`、`nexus-fabric-iroh`、`nexus-fabric-sim` | 接缝的真实实现和仿真实现 |
| 运行时 | `nexus-runtime` | 只依赖接缝，不依赖任何具体驱动 |
| 外壳 | `nexus-cli`（`nexus` 二进制）、`nexus-android`（JNI 库）、`nexus-web`（WASM 包装） | |
| 网页核心 | `nexus-web-core` | 浏览器里的节点：协议、会话、重连 |
| 测试 | `nexus-testkit` | 同一份验收场景跑在仿真和真实两种后端上 |

这些规则由 `tools/check.py` 强制执行。传输层用 iroh 和 noq 的分支（`vendor/`），通过根目录 `Cargo.toml` 的
`[patch.crates-io]` 替换。

### 写一个验收场景

场景放在 `crates/nexus-cli/tests/`，只通过命令行操作节点：

```rust
scenario! {
    name: node_sees_peer_status,
    covers: "R03, R22",            // FEATURES.md 里的需求编号
    nodes: ["laptop", "home"],
    real: yes,                      // 或 (pending "原因")
    run: |w: World| async move {
        let out = w.cli("laptop", &["status", "home", "--json"]).await;
        assert_eq!(out.code, 0);
    },
}
```

它会生成 `sim` 和 `real` 两个测试。仿真后端里每个种子跑两遍，两遍的事件轨迹必须相同。
要真实内核的场景（例如挂载）写 `sim: (pending "原因")` 只跑真实后端；要 root 的检查写成 `tools/` 下的脚本，
在文件开头标 `# covers: R..`。

## 许可证

Apache-2.0，见 `LICENSE`。`vendor/` 里的 iroh 和 noq 是 MIT OR Apache-2.0。
