# real-device-matrix — 真机 Android 路径与现网 pairwise 矩阵

本文件补齐“在真实手机上跑什么、在现网怎么测两两连通”。验收标签与证据门槛见
[acceptance-and-environment](./acceptance-and-environment.md)；环境隔离、沙盒快车道与真机分工也在该文件。

## Sub-features
- Android 真机覆盖安装：在已安装旧版的物理手机上 `adb install -r`，保留旧数据目录或记录 clean install。
- Android 入网：应用内短码/长码/二维码加入，或审批入网（邀请 + PoP + SAS）；最终由管理设备批准。
- 终端 pairwise 矩阵：每台在线设备（含手机）到其他每台在线设备的终端/结构化执行与路径记录。
- ADB 发布配对：手机把无线调试的**配对端口**与**连接端口**分步发布为 `adb` 服务，另一台已入网设备先 `adb pair` 配对、再 `adb connect` 连接（两个端口不同，不可混用）。
- 现网矩阵观测：用 `status` / `path` / `doctor` / `service health` / `relay ls` / `transit status` / `transit reachability` 记录。

## How to get to it (user POV)

### 0. 前置与共同证据

- 用同一提交构建要测的 `nexus` 和 APK；先记录提交与工作树：
  `git rev-parse HEAD`、`git status --short`、手机型号/Android 版本、管理设备与各节点系统/网络类型。
- 手机真机（`arm64-v8a`）用 `tools/build-android.sh arm64-v8a` 构建；模拟器/redroid 不能用于本页的
  `PASS(real-device)`，只能标 `PASS(redroid)` 或 `PASS(AOSP)`。
- 所有命令加 `--json`，输出存进本次运行目录；不要把恢复码、agent 凭据、Vault 明文或完整日志贴进公开记录。

```sh
export RUN_ROOT="/tmp/nexus-real-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$RUN_ROOT/evidence" "$RUN_ROOT/laptop" "$RUN_ROOT/home"
export NEXUS_BIN="target/release/nexus"
# 管理/成员节点 laptop、home 用如下隔离数据目录（启动 daemon 的方式见 acceptance-and-environment 的隔离片段；
# 首次启动 daemon 会创建数据目录）。手机用自己的应用数据目录。
export NODE="${NODE:-laptop}"                      # 当前执行命令的节点名：laptop/home/vps/phone
export NODE_DATA="${NODE_DATA:-$RUN_ROOT/$NODE/data}"
export ADMIN_DATA="${ADMIN_DATA:-$RUN_ROOT/laptop/data}"
git rev-parse HEAD > "$RUN_ROOT/evidence/commit.txt"
git status --short >> "$RUN_ROOT/evidence/commit.txt"
adb devices -l > "$RUN_ROOT/evidence/adb-devices-before.txt"
```

### 1. Android 真机覆盖安装

```sh
adb install -r target/android/nexus.apk 2>&1 | tee "$RUN_ROOT/evidence/adb-install.txt"
adb shell dumpsys package link.bewith.nexus | grep -E 'versionName|versionCode' \
  > "$RUN_ROOT/evidence/apk-version.txt"
# 从 adb 的自动化入口启动第一次安装/覆盖安装（需要 DUMP 权限，adb shell 有，第三方应用没有）
adb shell am start -n link.bewith.nexus/.Automation --es name phone
```

- 如果手机是首次启用 VPN，由本人在弹窗中授权；记录弹窗出现的截图/时间。
- 覆盖安装后如果开着“始终开启的 VPN”，记录旧 VPN 是否自动恢复、版本号是否更新；没有验证就写
  `NOT_RUN`，不要用模拟器结果代替。
- 停止测试 VPN：`adb shell am start -n link.bewith.nexus/.Automation --es action stop`。

### 2. Android 入网

1. 应用首页显示短加入码/长加入码/二维码（R79/R80）。在管理设备上批准其中一个码：
   `nexus device approve <加入码> --name phone`（短码走碰头服务；长码/二维码不依赖碰头服务）。
2. 若测审批入网（R122/R123）：管理设备生成私有邀请（`nexus enroll invite ...`，需可用的自建或托管兼容
   发现服务——**官方生产托管发现服务尚未部署**），手机在“设备与服务 → 入网审批”提交申请；管理员核对
   8 位 SAS 与公钥指纹后批准，手机点“检查本机审批状态”自动入网。
3. 批准后在管理设备上核对，输出存证：

```sh
"$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" ls --json > "$RUN_ROOT/evidence/ls-after-join.json"
"$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" status phone --json > "$RUN_ROOT/evidence/phone-status.json"
"$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" doctor --node phone --json > "$RUN_ROOT/evidence/phone-doctor.json"  # 诊断对象是 phone，证据归属与文件名一致
```

调试版本需要核对手机侧数据时（只在专用测试机、需 root）：

```sh
adb push target/android/arm64-v8a/nexus /data/local/tmp/nexus
adb shell "NEXUS_DATA_DIR=/data/data/link.bewith.nexus/files /data/local/tmp/nexus status --json"
```

### 3. 终端 pairwise 矩阵（真机）

对每个在线节点对（发起方 → 目标）分别记录，至少包含：
`phone → home/laptop/vps` 和 `home/laptop/vps → phone`。手机作为发起方走管理界面用户路径：

1. 打开手机“设备与服务 → 终端”，刷新设备列表，选目标设备，附着已有会话或“附着或新建”，
   输入 `echo matrix-<发起>-<目标>-ok`，确认回显后断开（会话保持运行，不点“结束会话”）。
2. 在目标设备/管理设备上核对会话仍在：

```sh
NEXUS_BIN="${NEXUS_BIN:-target/release/nexus}"
# 以 home 的隔离数据目录为例；每台节点换成自己的 NEXUS_DATA_DIR 或 --data-dir
"$NEXUS_BIN" --data-dir "$RUN_ROOT/home/data" session ls phone --json \
  > "$RUN_ROOT/evidence/pair-home-phone-session.json"
"$NEXUS_BIN" --data-dir "$RUN_ROOT/home/data" exec phone --json -- \
  sh -c 'printf "matrix-home-phone-ok\n"' > "$RUN_ROOT/evidence/pair-home-phone-exec.json"
```

3. 从其他节点发起终端/执行（同样跑一轮 `phone` 目标和其余目标）：

```sh
for peer in home laptop vps phone; do
  [ "$peer" = "laptop" ] && continue
  "$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" status "$peer" --json \
    > "$RUN_ROOT/evidence/pair-laptop-$peer-status.json"
  "$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" path "$peer" --json \
    > "$RUN_ROOT/evidence/pair-laptop-$peer-path.json"
  "$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" exec "$peer" --json -- \
    sh -c 'printf "matrix-ok\n"' > "$RUN_ROOT/evidence/pair-laptop-$peer-exec.json" || true
done
```

**矩阵记录模板（每个有序对一行）**

| 发起方 | 目标 | 终端/执行结果 | `status.path` | `status.rtt_ms` | `path` 关键字段 | 证据文件 |
| --- | --- | --- | --- | --- | --- | --- |
| phone | home | 回显 `matrix-phone-home-ok`；会话断开后仍在 | `direct`/`relay` | 实测值或 `null` | `local`/`remote`/`kind`/`rtt_ms` | UI 截图 + `pair-*.json` |
| home | phone | `exec` `exit_code: 0`，`stdout` 含 `matrix-ok` | 同上 | 同上 | 同上 | `pair-home-phone-*.json` |

- 真机 UI 路径（管理界面终端）必须有人工/截图证据；根调试 CLI 只能作为补充，不替代 UI 截图。
- `status.path`、`path[].kind` 是节点/链路级证据，**不是** HTTP 首字节延迟；不要把 `rtt_ms` 写成服务响应时间。
  它们只有 `direct`/`relay` 两值，**不呈现 transit**；若某对走 `relay` 或可能经转接，需另跑 `transit status`/`transit reachability` 判定并把 `direct`/`relay` 与实际转接设备分开记录，不能把 transit 直接记成 relay。需要原连接/原流连续性时另按
  [公网原流连续性验收](../../../../docs/feature-points/relay-field-acceptance.md) 执行，不能用重新执行成功冒充。

### 4. ADB 发布配对（真机）

前提：手机已入网并在线；手机开启“无线调试”；另一台已入网设备（例如 laptop）能运行 `nexus` 和 `adb`。
注意：**发布 ADB 端口意味着获授权设备可以调试手机**，只在验收期间发布，结束后取消。

**配对端口 ≠ 连接端口（2026-12-24 真机实测教训）**：无线调试有两个不同的端口——
“使用配对码配对设备”弹窗显示的是**配对端口**（配对码只对它有效），无线调试主页面显示的是
**连接端口**。首次连接必须先对配对端口 `adb pair`，之后才对连接端口 `adb connect`；
未配对过的机器直接 `adb connect` 必然失败，不得把这种失败记成产品问题。
另注意配对监听绑手机的**局域网 IP**、不绑 loopback：发布目标只填 `127.0.0.1:<配对端口>` 够不着它
（真机实测连接被拒）。配对一步的发布目标须填手机局域网 IP，依赖“发布服务可填局域网 IP”
（PR #276，未合并前此步标 `BLOCKED(real-device)`，不要用 loopback 发布冒充已验）。

1. 配对（仅首次/换机器时；已配对过的 laptop 跳到第 2 步）：
   - 手机打开“无线调试 → 使用配对码配对设备”，记下配对端口与配对码，保持弹窗打开；
   - 手机“设备与服务 → 发布本机服务”：服务名 `adb`，目标主机填手机局域网 IP、端口填配对端口，
     协议 `TCP`，预览核对后“确认发布”；
   - laptop 转发后配对（`connect` 保持前台，另开终端执行 pair）：

```sh
"$NEXUS_BIN" --data-dir "$RUN_ROOT/laptop/data" connect phone/adb --listen 127.0.0.1:15555
# 另开终端：
adb pair 127.0.0.1:15555 <配对码> | tee "$RUN_ROOT/evidence/adb-pair.txt"
```

2. 连接：手机把 `adb` 服务改发布到无线调试**连接端口**（主页面显示的端口；目标主机按实际监听填写，
   loopback 可达时用 `127.0.0.1`），laptop 重新转发后连接并保存证据：

```sh
adb connect 127.0.0.1:15555 | tee "$RUN_ROOT/evidence/adb-connect.txt"
adb devices -l | tee "$RUN_ROOT/evidence/adb-devices-after.txt"
adb -s 127.0.0.1:15555 shell echo nexus-adb-ok | tee "$RUN_ROOT/evidence/adb-shell.txt"
```

3. 结束：先在手机面板点该服务行的“取消发布”，再“确认取消发布”；在 laptop 上终止 `nexus connect`
   并执行 `adb disconnect 127.0.0.1:15555`。记录取消发布后新连接失败（服务不存在/被拒）。
4. 验收证据：面板发布/取消截图、配对成功输出（首次时）、`adb devices -l` 显示 `127.0.0.1:15555 device`、shell 回显 `nexus-adb-ok`、
   取消后连接失败的结果。只有模拟器/redroid 的 ADB 结果时标 `PASS(redroid)`/`PASS(AOSP)`，不标真机。

### 5. 现网 pairwise 连通矩阵（所有在线节点）

在每台节点上执行（每台节点的数据目录用 `--data-dir` 或 `NEXUS_DATA_DIR` 隔离；每换一台节点就更新 `NODE`/`NODE_DATA`，例如 `NODE=home NODE_DATA="$RUN_ROOT/home/data"`）：

```sh
: "${NODE:?先设置 NODE}"; : "${NODE_DATA:?先设置 NODE_DATA}"  # §0 已给出赋值示例
"$NEXUS_BIN" --data-dir "$NODE_DATA" ls --json > "$RUN_ROOT/evidence/${NODE}-ls.json"
"$NEXUS_BIN" --data-dir "$NODE_DATA" status --json > "$RUN_ROOT/evidence/${NODE}-status.json"
"$NEXUS_BIN" --data-dir "$NODE_DATA" doctor --json > "$RUN_ROOT/evidence/${NODE}-doctor.json"
"$NEXUS_BIN" --data-dir "$NODE_DATA" relay ls --json > "$RUN_ROOT/evidence/${NODE}-relay.json"
"$NEXUS_BIN" --data-dir "$NODE_DATA" transit status --json > "$RUN_ROOT/evidence/${NODE}-transit.json"

for peer in $(jq -r '.devices[] | select(.self == false) | .name' "$RUN_ROOT/evidence/${NODE}-ls.json"); do
  "$NEXUS_BIN" --data-dir "$NODE_DATA" status "$peer" --json > "$RUN_ROOT/evidence/${NODE}-${peer}-status.json"
  "$NEXUS_BIN" --data-dir "$NODE_DATA" path "$peer" --json > "$RUN_ROOT/evidence/${NODE}-${peer}-path.json"
  "$NEXUS_BIN" --data-dir "$NODE_DATA" exec "$peer" --json -- sh -c 'printf "ok\n"' \
    > "$RUN_ROOT/evidence/${NODE}-${peer}-exec.json" || true
done
```

管理设备另跑（需要管理设备身份/管理诊断权限）：

```sh
"$NEXUS_BIN" --data-dir "$ADMIN_DATA" doctor --node <成员设备> --json > "$RUN_ROOT/evidence/doctor-node.json"
"$NEXUS_BIN" --data-dir "$ADMIN_DATA" doctor --events 20 > "$RUN_ROOT/evidence/doctor-events.txt"
"$NEXUS_BIN" --data-dir "$ADMIN_DATA" transit reachability --json > "$RUN_ROOT/evidence/reachability.json"
```

**服务健康**：只有已发布且本人/设备有 `svc.connect` 授权的服务可测；`--probe` 会真实发起一次检查并受限频约束，
不带 `--probe` 只读已有观测（超过 5 分钟的样本视为过期/未知）：

```sh
peer="${peer:-phone}"           # 目标设备名（按实际替换）
service="${service:-web}"       # 已发布的服务名（按实际替换）
"$NEXUS_BIN" --data-dir "$NODE_DATA" service health "$peer/$service" --json \
  > "$RUN_ROOT/evidence/${NODE}-${peer}-${service}-health.json"
"$NEXUS_BIN" --data-dir "$NODE_DATA" service health "$peer/$service" --probe --json \
  > "$RUN_ROOT/evidence/${NODE}-${peer}-${service}-probe.json"
```

- 记录 `state`、`reachable`、`source`、`observed_at`、`connect_ms`；HTTP 另记 `ttfb_ms`/`total_ms`，UDP 另记
  `total_ms`/错误原因。没有配置探针（例如未登记 HTTP 路径或 UDP 请求/回应）会显示未知，不得写成 0ms。
- 中继准入：在提供 `--serve-relay` 的设备上跑 `nexus relay ls --json`（`member_relay` 字段/文本行）或看
  `nexus doctor --events` 的 `relay.admission.denied`；`doctor --node <成员中继>` 暂不含该字段。

## Driving it with verify-nexus
本页以直接命令和手机管理界面为准。早期 `helpers/launch-daemons.sh`/`doctor.sh`/`cli-drive.sh` 与当前 CLI
存在字段漂移（详见 `../SKILL.md`），修正前不要依赖它们产出 `PASS`；`web-drive.mjs` 仍可用于隔离的网页验收。
执行后在 `$RUN_ROOT/evidence/` 保留：提交/脏状态、设备信息、每条命令及 JSON、截图/日志、时间戳和结果标签。

## Gotchas
- **真机标签只给物理手机**：redroid、AOSP 模拟器、Linux netns、GitHub runner、`PASS(real)` 的本地多进程都不是
  `PASS(real-device)`；模拟器结果不能清掉真机未验项（尤其功耗、蜂窝切换、Doze/OEM 后台、无线调试配对）。
- **WebAuthn 开发锚点页面用 localhost**：`--anchor-dev` 的页面、`anchor set` 与登记 URL 要用
  `http://localhost:<端口>`；`http://127.0.0.1` 虽是浏览器安全上下文，但通行密钥 RP ID 会变成 `127.0.0.1`，
  而 HTTP 开发锚点只接受 RP ID `localhost`，仪式会失败。`--relay` 与 `curl` 仍可用 `http://127.0.0.1:<端口>`
  与 `--anchor-dev` 的监听地址保持一致（避免 `localhost` 先解析 `::1`）。
- **status 没有 `code` 字段**：当前 `status --json` 用 `online`/`path`/`rtt_ms`/`roster_version`/`last_seen_ms`；
  旧脚本里的 `.code == 0` 判断已过时。
- **无线调试端口会变**：每次重新打开无线调试端口都可能不同，必须在手机上重新“确认发布”；取消发布只撤回
  登记，不停止应用，已建立连接也不会被主动断开。
- **ADB 配对是授权面**：发布 `adb` 后所有获现有规则授权的设备都能调试手机；验收结束必须取消发布。
- **`service health --probe` 是显式操作**：会真实发包并受发布节点/发起侧的频控与计费限制；移动端省电模式
  下不要循环探测。`--probe` 失败时按退出码与 JSON 错误分类记录，不把未知写成失败或成功。
- **路径 RTT ≠ 服务延迟**：`path --json` 的 `rtt_ms` 是节点/路径往返；`service health` 的 `connect_ms`、
  `ttfb_ms`、`total_ms` 是服务级观测，来源与时间必须一起记录。
- **不要贴秘密**：恢复码、agent 凭据、Vault 值、短加入码的记录和完整原始日志只放本地证据，公开报告用脱敏摘要。
