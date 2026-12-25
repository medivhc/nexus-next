# Android

Android 上的 Nexus 是一个应用（`link.bewith.nexus`）：系统的 VPN 是入口，核心和命令行的常驻程序是同一份代码，
在应用进程里运行。功能点和已知限制见 `docs/feature-points/M3.6.md`。

## 连接设置（R298）

新装首次启动时预置本机连接候选（普通可编辑配置，可清空）：
- 中继候选按序：`https://signal.bewith.link`
- 碰头候选按序：`https://signal.bewith.link/pkarr`、`http://124.221.50.187:3341/pkarr`
- 中继公共后备（iroh 公共中继）默认开启，碰头公共后备（`dns.iroh.link`）默认关闭（R291）；开启后核心把 `default` 追加在后备，用户可单独关闭，已保存的显式 `false` 不会被默认值覆盖。

首页「我的网络」卡入口为「中继与碰头：<摘要>（更改）」，打开「中继与碰头」设置页可添加/编辑/删除/清空两类候选、单独开关公共后备并保存（`commit()` 同步写 `nexus_connection` 的 `config_v1`）。设置页提供「恢复预置候选」按钮：点击只把默认中继 `https://signal.bewith.link` 与两条默认碰头地址填入表单（保留公共后备开关），不自动保存，仍需用户点「保存并应用」才落盘生效。候选为空且公共后备关闭时显示「不使用中继（仅能直连）」/「不使用碰头服务（短加入码不可用）」，核心收到 `disabled`，绝不偷偷回退默认。`http://` 候选有非阻断风险提示。既有 `nexus_relay` prefs 或已入网/已有身份文件的 profile 升级时不注入新默认，分别迁移旧行为或保持空候选 + 公共后备，并一次性写 `seeded=true`；之后清空不再重种。损坏的 `config_v1` 不覆写原值、显示损坏横幅并临时以公共后备启动（核心仍拒绝直接传入的非法 JSON）。

## 构建

需要 JDK 17+（JDK 21 建议使用 `build-tools;35.0.0` 及以上）、Android SDK（`platforms;android-34`、`build-tools`、NDK）、Node.js 22+ / npm（用于构建内嵌的 `apps/nexus-management` 前端）以及 rustup 的 Android 目标：

```sh
rustup target add aarch64-linux-android x86_64-linux-android
ANDROID_HOME=~/android-sdk tools/build-android.sh arm64-v8a          # 真机；redroid / 模拟器用 x86_64
ANDROID_HOME=~/android-sdk tools/build-android.sh arm64-v8a x86_64   # 同时包含真机与模拟器的通用 APK
```

产物：`target/android/nexus-debug.apk`（调试密钥签名，默认只用于本地调试/测试），以及 `target/android/<abi>/nexus`（Android 上的命令行，调试用）。

发布签名使用 `NEXUS_ANDROID_SIGNING=release`，输出 `target/android/nexus-release.apk`，缺少外部签名材料会硬失败，绝不回退 debug；完整密钥生成、离线备份、GitHub secrets/变量、验证与丢失/泄露处置见 [Android 发布签名交付清单](android-release-signing.md)。

**一次性卸载说明**：0.6.12 及之前是临时 debug 签名；升级到第一个固定 release 签名版本前必须先卸载旧版（会清空身份与配置，且 0.6.12 无法先导出备份）。首个固定签名版发布前必须先递增 `Cargo.toml` 版本号（例如 0.6.13），不得重发 `v0.6.12`；面向用户的卸载/清空数据/无法先备份/之后可覆盖升级说明必须按 [发布公告模板](android-upgrade-announcement.md) 发到下载页或群公告等渠道。此后同一发布密钥签名的版本才可覆盖安装；从包含 R299 的版本起可用应用内“身份与配置备份”加密导出/导入。

## 装到手机上并加入网络

```sh
adb install -r target/android/nexus-debug.apk
adb shell am start -n link.bewith.nexus/.Automation --es name phone   # 第一次会弹出 VPN 授权
```

打开应用、同意 VPN 授权后，支持两种加入网络方式：

1. **短加入码 / 二维码 / 长加入码（R62/R63/R79/R80，M11.2，`docs/feature-points/M11.2.md`）**：还没加入网络的手机直接在首页显示：
   - 短加入码（大字）和要在管理设备上运行的命令：`nexus device approve XXXXX-XXXXX`；
   - 加入码的二维码：里面是大写的长加入码，用任何扫码工具读出文字交给 `nexus device approve`，不依赖碰头服务；
   - 长加入码（点一下复制）和「换一个加入码」按钮。加入码快过期时自动换新。
   管理设备批准后，几秒内屏幕变成「已加入网络」，列出网络里的设备。不需要 root，也不需要在手机上运行命令行。
2. **审批入网与发现服务（R122/R123）**：点击首页右上角 **「设备与服务」** 打开跨平台管理界面（`ManagementActivity`），切换到 **「入网审批」** 标签页，可粘贴管理员签发的私有网络邀请（`nxi1-...`）、选择邀请默认或自定义自建发现地址提交 PoP 申请，核对 8 位 SAS 校验串后点击「检查本机审批状态」自动校验授权并入网（亦可通过同页管理待审批队列、撤销设备与发现迁移；官方生产默认发现服务尚未部署）。管理界面详见 [apps/nexus-management/README.md](../apps/nexus-management/README.md)。

调试时仍然可以用命令行（要 root 读应用的数据目录）：

```sh
adb push target/android/arm64-v8a/nexus /data/local/tmp/nexus
adb shell "NEXUS_DATA_DIR=/data/data/link.bewith.nexus/files /data/local/tmp/nexus status"
```

之后手机上的任何应用都能按名字访问服务（`http://web.home.internal/`），规则里送去出口的域名经出口设备出去
（`nexus route add --domain example.com --via anchor`），其余流量照常走手机自己的网络。

DNS 引流的公网域名同时支持 TCP 和 UDP。设备出口的 UDP 要求协议 19.6，并沿用 `nexus exit on` 的开放设置。
使用 `--socks5` 时，UDP 要求上游接受无认证的 `UDP ASSOCIATE`。协商失败、出口拒绝和中继断开会在
`daemon.log` 中显示原因，数据报只会发往规则指定的出口。已发布的私有 UDP 服务仍可按 `.internal` 名称访问。

启动时的参数：`--es name <设备名>`、`--es relay default|disabled|<中继地址>`、`--ez discovery true|false`、
`--ez multipath true|false`（默认 true：请求蜂窝网络在有 Wi-Fi 时也保持在线，见下）。
`--es rendezvous default|disabled|<碰头服务地址>`（短加入码用；自建网络里是 `https://<锚点>/pkarr`）。
停止：`adb shell am start -n link.bewith.nexus/.Automation --es action stop`。
这些参数只从 `.Automation` 入口生效：它要求 `android.permission.DUMP`，adb shell 有、第三方应用没有。
从图标或其他应用打开 `MainActivity` 时带的这些参数一律忽略，别的应用不能停掉 VPN、改电源模式或换中继。
核心的日志在 `/data/data/link.bewith.nexus/files/daemon.log`；数据目录里放一个名为 `trace` 的文件，
下次启动时各个库的调试日志也会写进去。

通知栏里的 Nexus 常驻通知显示真实连接状态（R147，`docs/feature-points/android-vpn-state.md`）：正在连接、未入网、已连接（其他设备在线数，直连/中继各几台）、
没有可用网络或连接已断开正在重连；从已连接变为断开时另发一条提醒，说明发生了什么、Nexus 正在自动重连还是在等网络（技术原因只在第二行）。核心运行时异常退出后 VPN 网卡保留（流量不外漏），
按 1、2、4…60 秒退避自动重启运行时，网络恢复时马上重试。系统设置里开了“始终开启的 VPN”时由系统拉起；
开机和应用升级后只在上次停在“已启用”且已授权 VPN 时自动启动；在应用里停用或被其他 VPN 取代后不再自启。
手动验证开机自启：`adb shell su 0 am broadcast --include-stopped-packages -a android.intent.action.BOOT_COMPLETED -p link.bewith.nexus`；升级自启：开着 VPN 时 `adb install -r`。`tools/android_n1_n2_e2e.py` 已包含通知文字、开机自启/不自启和升级自启的检查。

手机上可用「停用 VPN」恢复系统原来的网络，再用「启用 VPN」连接。停用状态和「绕过 VPN 的应用」列表会保存。绕过设置在下次启用时生效。Android 用系统网络处理被排除应用的连接和 DNS，这些应用无法通过 Nexus VPN 访问 `.internal` 服务。
「代理失败记录」显示核心最近记录的 TCP 和 UDP 转发失败。默认仅接管 `198.18.0.0/16` 临时地址。

「分流 → 应用分流」是一个应用列表（R168）：每个应用显示一种走法——按规则（默认）、直连（绕过 VPN）、某台设备出口或 SOCKS5。点应用打开「走哪里？」面板单选，点选即保存，VPN 运行中会立刻按新设置重建；出口设备从网络里的其他设备中选（VPN 连上后列出，在线在前），也可手填设备名。设备出口和 SOCKS5 需要 Android 10 及以后。有应用设了出口时，未直连的应用纳入 IPv4 和 IPv6 接管。已设置出口的应用经指定出口连接公网域名和字面 IP，私有服务及拒绝规则优先。可确认归属、没有指定出口的连接遵循现有规则。Android 无法确认应用归属或共享 UID 的策略冲突时关闭连接。

小米/HyperOS、OPPO、vivo 等系统另有「读取应用列表」权限，没授予时 Nexus 只能看到系统应用（R167）。这时「应用分流」顶部会说明，点「授权读取应用列表」或「打开系统设置 → 权限」允许后回到 Nexus，列表会自动重读。

按应用接管开启时，VPN 内的普通 TCP/UDP DNS 查询使用本地解析。`.internal` 由 Nexus 处理，公网 A 查询返回临时地址，实际解析由选定出口负责。AAAA 和其他查询类型返回空应答，端口 853 关闭。应用自行通过 HTTPS 发送的 DNS 内容仍是应用流量的一部分。绕过应用使用系统网络及其 DNS。

「代理规则」可查看、添加和删除域名规则，并选择 Nexus 设备出口或 SOCKS5 上游。也可以粘贴 Clash/Mihomo 的 `rules` 或 `payload` 中的 `DOMAIN-SUFFIX` 条目。`DIRECT` 和 `REJECT` 保持原义，一个命名策略及未写策略的条目使用所填出口。导入按原顺序追加，已有规则先匹配。遇到其他规则类型、多个命名策略或无等价行为的内置策略，界面标出原因，整批保留原来的配置。

## 身份与配置加密备份（R299）

安全设置原生卡片中有「身份与配置备份」入口（`BackupActivity`，不导出、不接收外部 Intent 数据）。它只备份**当前选中网络 profile**，导出为单个 `NEXUSBKP` v1 加密文件（Argon2id 19 MiB/2 轮/1 并行 + AES-256-GCM，口令按 UTF-8 字节 12..1024，不 trim/不规范化），建议文件名 `nexus-backup-YYYYMMDD-HHmmss.nxbak`；通过系统 SAF 选择位置，不申请存储权限，不经过分享 Provider，导出/导入都不写明文临时文件（导入的 payload 只在进程内存中处理并清零）。备份口令丢失无法恢复，没有后门。

**备份文件可恢复本机设备身份、网络根材料、代理订阅等秘密，等同于身份私钥**；只应保存在可信离线位置，不要发给不可信的人。不包含 Vault、工作区/下载任务、诊断日志、Android Keystore 签名审批硬件密钥、推送登记、`VPN_ENABLED`、快捷开关标记、测速历史、`proxy-engine/runtime.*`/`controller.secret`/`hits.json`/`engine.log` 以及其他网络 profile。导入不自动启动 VPN，`VPN_ENABLED` 不恢复；其他 profile 不变。代理 `config.json` 中的 `binary_path` 在导入时被丢弃，只使用应用私有 bundled 引擎。

导出要求当前 profile 已有 `device_key.bin`（32 字节）且 VPN/核心完全停止、无待处理入网申请、无未恢复导入事务；这些前置检查在打开系统 SAF 文件选择器之前完成，页面顶部持续显示 VPN 状态与「导出/导入前需先停止 VPN」提示，并提供一键停止 VPN；否则报 `not_initialized`/`vpn_running`/`pending_enrollment` 等固定错误且不生成文件。任何导出失败路径都会 best-effort 删除/截断已创建的 SAF 目标，避免留下 0 字节 `.nxbak`。导出成功提示会明确“口令遗失无法恢复、保存到可信离线位置、建议实际导入验证一次恢复”；导入成功后提示手动重启 VPN，并核对旧设备已停用或清除数据，避免两台设备共用同一身份。导入先完整解密/校验并展示摘要：未入网目标确认一次，已入网目标显示覆盖警告（不会撤销管理员端记录，旧身份未备份无法恢复）并连续确认两次；导入采用 `staging/backup/journal` 事务与原子替换，失败或进程被杀后下次启动自动回滚，损坏 journal 或回滚失败会阻塞 VPN/备份入口并提示保留证据。失败恢复时旧的可选文件（如旧 `root_key.bin`/`connectivity-v1.bin`/代理订阅）必须被删除或恢复，不留下半状态。旧手机应停用或清除 Nexus 数据，避免两台设备共用同一已恢复身份。

## 信息架构、日夜主题与 UI 美化（2026-12-25）

界面按任务重组为 5 个底栏页 **连接 / 设备 / 路由 / 安全 / 诊断**，右上角 **⚙ 设置** 承载低频系统配置（外观、后台与权限、通知与唤醒、工具、帮助与关于）；旧的「总览 / 设备终端 / 分流规则 / 诊断 / 安全设置」及其重复入口已迁移（详见 `docs/design/android-primary-navigation.md`）。

- 主题：`NexusTheme`（`android/src/link/bewith/nexus/NexusTheme.java`）提供 `SYSTEM / LIGHT / DARK` 偏好（`nexus_theme` SharedPreferences）与统一 light/dark token（对齐 `docs/design/DESIGN.md`）；所有 Activity 在 `onCreate` 前 `NexusTheme.apply(this)` 统一设置主题、状态栏/导航栏颜色与图标明暗。
- WebView 同步：`MainActivity` 在 `onResume` 经 `nexus-native-theme` 事件通知内嵌管理页，`apps/nexus-management` 的 `theme.ts` 监听并同步 `data-theme`。
- 卡片 16dp 圆角/16dp 内边距、按钮 RippleDrawable 与 48dp 最小触控高度、浮动圆角底栏（5 个标签等宽不换行）、输入框统一主题边框与字号；深色主色 `#3B9EFF`、画布 `#0B0F17`。
- 回归：`python3 tools/android_ia_theme_e2e.py --serial <serial> --shots target/android-ia-shots` 覆盖新底栏、五页内容/旧入口迁移、设置页、浅/深主题与 WebView 同步、杀进程持久化、SYSTEM 跟随系统、旋转重建保留当前 tab、320dp 窄屏不溢出，并产出浅/深/320dp 截图（9:16 比例一致；320dp 用 `wm density 360` 逻辑宽测量）。在 Android 14 容器（InstaBox redroid，x86_64）上单轮 9 组用例全部 PASS（`PASS(android-container)`，不等同真机实测）；代理订阅分段加载独立 `#mobile-proxy`（只放代理订阅），与 `android_proxy_e2e.py` 的「统一分流预检」断言一致。

## 实测

- `tools/android_join_e2e.py`：只通过原生界面加入网络（读短码或 `--no-rendezvous` 读二维码，管理员批准后确认已加入）。
- `tools/android_e2e.py`：装应用并验证内网访问、出口和其余流量（需要免密 sudo 临时改 `/etc/hosts`）。
- `tools/android_management_e2e.py`：验证 Android `ManagementActivity` WebView 打开已发布 HTTP 服务与服务健康诊断（R119/R121）。
- `tools/android_enrollment_e2e.py`：验证 Android 14 容器（redroid）安装 APK 后提交 PoP 申请、在 WebView 「入网审批」页经 JNI 展示 SAS 并一键自动入网、跨容器服务探测与撤销 fail-closed（R122/R123，标记为 `PASS(android-container)`，不等同于真机实测）。

脚本会临时调高虚拟屏幕高度，确保加入卡片或管理 WebView 控件在 `uiautomator` 可视范围内；装好后还会 `pm grant` 通知权限（Android 13 起一启动就弹窗，会挡住界面）。

- 2026-11-30 在 `main@b868d5a` 上，redroid（Android 13，x86_64）重跑：`android_e2e.py` 29 项、`android_join_e2e.py` 12 项、`android_approval_e2e.py` 8 项全部通过（`PASS(redroid)`）。
- 2026-12-01 在 `main@c150f07`（PR #67）上，redroid（Android 14，x86_64）运行 `tools/android_enrollment_e2e.py` 8/8 通过（`PASS(android-container)`，详见 `docs/feature-points/device-enrollment-discovery.md`）。真机功耗、真实蜂窝/Wi-Fi 切换与 Doze/OEM 后台仍为 `NOT_RUN`。

### 模拟器代理和切网回归

在独立 Linux 沙箱检出包含 `tools/android_proxy_e2e.py` 的同一个提交。安装 JDK 17、rustup 和
Android SDK Command-line Tools 后，准备 SDK、x86_64 APK 和专用 AVD。使用 AOSP Android 14（API 34）
x86_64 `userdebug` 镜像、默认开放的 `AndroidWifi` 和模拟蜂窝，要求 `adb root`。已验证的版本为
Emulator `37.4.2`（构建号 `16982698`）、系统镜像修订版 `2`、Build Tools `34.0.0` 和 NDK `27.3.13750724`。
`sdkmanager` 安装当前可用版本，复现时可用各组件目录里的 `source.properties` 核对修订号。
需要固定 Emulator 版本时，使用 [Android Emulator 官方归档](https://developer.android.com/studio/emulator_archive)。

```sh
export ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
export ANDROID_AVD_HOME="${ANDROID_AVD_HOME:-$HOME/.android/avd}"
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$PATH"
mkdir -p "$ANDROID_AVD_HOME"

sdkmanager --sdk_root="$ANDROID_HOME" \
  'platform-tools' 'emulator' 'platforms;android-34' 'build-tools;34.0.0' \
  'ndk;27.3.13750724' 'system-images;android-34;default;x86_64'
export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/27.3.13750724"
rustup target add x86_64-linux-android
printf 'no\n' | avdmanager create avd -n Nexus_API34 -k 'system-images;android-34;default;x86_64'
tools/build-android.sh x86_64
```

优先使用有 `/dev/kvm` 的宿主机。在设置了相同环境变量的终端运行以下命令。

```sh
"$ANDROID_HOME/emulator/emulator" -avd Nexus_API34 -port 5554 -no-window -no-snapshot
```

没有 KVM 的沙箱可用软件模拟。先完成 APK 构建，再启动模拟器，给 Android 系统服务留出启动时间。

```sh
ANDROID_I_WANT_MY_TCG=yes "$ANDROID_HOME/emulator/emulator" \
  -avd Nexus_API34 -port 5554 -accel off -gpu swiftshader_indirect \
  -cores 2 -memory 2560 -no-window -noaudio -no-boot-anim -no-snapshot -feature -Vulkan
```

在项目目录打开另一个终端，沿用相同的环境变量。ADB 可连接后，等 `sys.boot_completed` 返回 `1` 再启动测试。

```sh
adb -s emulator-5554 wait-for-device
adb -s emulator-5554 shell getprop sys.boot_completed
python3 tools/android_proxy_e2e.py --serial emulator-5554
```

脚本启动宿主机本地回声端点和两个 SOCKS5 上游，生成并安装两个独立 UID 的探针应用。它先在 Wi-Fi 下检查
启动 VPN 前的 TCP/UDP 连通性，再验证按应用选路、绕过、域名和 IPv6。切换 Wi-Fi → 蜂窝 → Wi-Fi 时，脚本核对
系统默认网络和 VPN 会话 ID，并用新建的 TCP/UDP 连接验证恢复。拒绝 `UDP ASSOCIATE` 的上游用于检查核心失败
记录和目标端是否收到回退流量。脚本使用 `app_bypass.txt` 配置绕过应用，切网时使用 `balanced` 电源模式。
最后停用 VPN 并确认两个协议恢复直连，随后恢复原来的 VPN 偏好、绕过文件、电源模式和无线开关，卸载探针应用。
请使用可供覆盖安装 Nexus APK 的测试 AVD。

若宿主机的 HTTP 代理拒绝虚拟 Wi-Fi 到 `10.0.2.2` 的 TCP 请求，启动 AVD 时给 `netsimd` 指定本地转发器，
运行测试时带上对应端口。转发器只把本次的测试端口（默认 `19180`–`19182`）接到本机，其余请求沿用
`http_proxy` 或 `HTTP_PROXY`（无认证的 HTTP 代理地址）。

```sh
# 在另一个终端启动 AVD，等待系统就绪
"$ANDROID_HOME/emulator/emulator" -avd Nexus_API34 -port 5554 -no-window -no-snapshot \
  -netsim-args '--http-proxy=http://127.0.0.1:19185'
python3 tools/android_proxy_e2e.py --serial emulator-5554 --local-http-port 19185
```

软件模拟时，在对应的启动命令末尾追加同一个 `-netsim-args` 参数。

#### 持久化与跨沙箱复用

在同一个沙箱里，把 `ANDROID_HOME` 和 `ANDROID_AVD_HOME` 放在该实例的持久存储。要保留 Android 内的应用与设置，
以可写模式启动同一个 AVD 并正常关机。`-read-only` 模式下本次更改会在退出时丢弃，`-no-snapshot` 只关闭快速启动快照。
独立沙箱按上面的步骤创建自己的 AVD。若平台支持发布可复用的环境模板，可以在模板中预装 SDK、NDK 和系统镜像，
让每个沙箱生成自己的 ADB 密钥和 AVD 用户数据。

独立 Nexus 节点的私有服务和设备出口可继续用 `tools/android_e2e.py` 验证。真机切网、后台恢复和功耗见
[真实异网验收清单](real-network-check.md)。

`tools/android_multipath.py`（M11.4）检查多路径和计费网络识别：在 redroid 的网络命名空间里加两条 veth 链路连到
另一个命名空间里的 home，看两条直连路径、断一条时会话不断，以及系统报告的网络和 `nexus iface` 一致。需要 root。

## 多条网络和计费网络（M11.4）

- 应用用 ConnectivityManager 跟踪系统的每个网络（不含 VPN），把接口名和「是否计费」交给核心
  （没有 `NET_CAPABILITY_NOT_METERED`、也不是运营商临时不计费的就算计费）。`nexus iface` 里这些接口的自动识别按系统的；
  系统没报告的接口仍按名字识别。手动设置（`nexus iface <接口> --metered on|off|auto`）照样优先。
- 系统在有 Wi-Fi 时会关掉移动数据。应用请求蜂窝网络（`CHANGE_NETWORK_STATE`），让它一直在线；
  计费的蜂窝网络只承担交互流量和故障接管，平时只有心跳和交互冗余的流量。`--ez multipath false` 时不请求。
- 可在手机上打开「按需保持蜂窝备用链路」，下次启用 VPN 时生效。此模式在 Wi-Fi 可用且虚拟网卡有应用出站流量时请求蜂窝网络，连续 90 秒未检测到流量便释放请求。核心自身的组网包不经过虚拟网卡，因而不延长这段时间。
- 核心的多路径和 Linux 是同一份代码：每个接口的地址都打洞，包从源地址所在的接口发出（`IP_PKTINFO`）。
  真机上这依赖 Android 按出口接口选路由表的规则，还没有在有 Wi-Fi 和 5G 的真机上验证。
