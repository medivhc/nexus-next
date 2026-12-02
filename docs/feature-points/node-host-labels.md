# 节点同机归属、运行时能力标签与本机网段自检（R148 / R149）

来源：[实测需求收集](../requirements-from-field-testing.md) B3。实测中多次误判源于运行时元数据不透明：
`198.18.x.x` 被当成 Clash fake-ip（实为 Nexus TUN 默认网段）；同一台物理主机上跑着锚点、自建发现服务和普通成员几个
常驻程序时，`nexus ls` 看不出它们同机。

## 模型

### 不进名册

`Roster`（根签名）只保存低频的信任身份与信任角色 `DeviceRole::{Admin, Member}`。同机归属与能力标签是**节点对自己的说法**，
随运行状态变化，不签名、不写进名册，也不改变名册版本。显示时信任角色（管理设备 / 成员）与能力徽章分开。

### 节点自述补充 `NodeProfile`（协议 19.12）

`NodeInfo` 是已有消息，postcard 位置编码不能追加字段，所以新增一对请求/回应：

- `Request::NodeProfile` → `Response::NodeProfile(NodeProfile)`，授权与 `NodeInfo` 相同（`node.info`）。
- `NodeProfile { node_id, host: HostAffinity, capabilities: Vec<String>, observed_at }`：
  - `HostAffinity::Manual(标签)`：用户用 `nexus host-group <标签>` 或 `daemon --host-group <标签>` 设置（保存在数据目录，`--clear` 清除）。
    标签 1–32 个字符，只能是字母、数字、`-`、`_`、`.`。
  - `HostAffinity::Machine(摘要)`：Linux 读 `/etc/machine-id`（或 `/var/lib/dbus/machine-id`），
    摘要 = `blake3::derive_key("nexus/v1/host-group", 网络根公钥 ‖ machine-id)` 的前 8 字节十六进制。
    加盐用网络根公钥：同一网络里同一台机器得到相同摘要，不同网络之间无法关联；原始 machine-id 不离开本机。
  - `HostAffinity::Unknown { reason }`：取不到（Android、macOS、Windows、容器里没有 machine-id、还没有加入网络）时明确写原因，**不伪造**。
  - 优先级：手工标签 > machine-id 摘要 > 未知。手工标签与摘要是两个命名空间，互不相等。
  - `capabilities` 用字符串而不是枚举，以后加新标签不会让旧版本解不出整条回应。按本机**实际开启**的功能推导：
    `anchor`（`daemon --anchor/--anchor-dev`）、`relay`（`daemon --serve-relay` 成员中继）、`gateway`（LAN Gateway 打开）、
    `storage`（`nexus drive serve on`，本机提供工作区存储）、`exit`（`nexus exit on`）。
- 网页节点（wasm32）不编译这对变体（理由见下文「协议」）。

### 同机判定

`nexus ls` 对每个在线设备并发发 `NodeInfo` 和 `NodeProfile`；两台设备的 `host` 都不是 `Unknown` 且完全相等时互为同机。
对方版本较旧（回应 `UnsupportedVersion`）或离线时 `host` 为未知、`capabilities` 为未知（JSON 为 `null`，与“已知为空” `[]` 区分）。

### 本机网段与监听端口自检（R149）

新增本机控制请求 `CtlRequest::LocalNetwork` → `CtlResponse::LocalNetwork(LocalNetworkReport)`（本机控制通道不进节点间协议）：

- `tun`：是否启用完整节点；启用时网卡名、网段（默认 `198.18.0.0/16`）、名字服务地址（网段第三个地址，默认 `198.18.0.2`）。
- `listeners`：常驻程序实际监听的入口：`control`（本人控制入口）、`agent`（agent 入口）、`unified_entry`（统一入口，SOCKS5 与 HTTP 代理同一端口）、
  `member_relay`（成员中继）、`anchor`（锚点页面与中继）。没有监听的不列出；只在内存里的测试后端没有套接字，列表为空。
- `notes`：说明文字。TUN 启用时说明“`198.18.x.x` 是 Nexus 自己的完整节点（TUN）网段、`198.18.0.2` 是 Nexus 的名字服务，不是 Clash fake-ip；
  若同时运行 Clash 且 fake-ip 也用 198.18.0.0/16 会冲突，用 `--tun-net` 换网段”；未启用时说明本机 Nexus 没有分配 198.18.x.x。

`nexus status`（本机）在原有输出后追加「本机网络自检」一节，`--json` 增加 `local_network` 对象；`nexus status <设备>` 不含此节
（远端监听端口属于远端本机信息，不经节点间协议暴露）。

## 功能点

### R148 节点同机归属与运行时能力标签

- **FP-R148-01 手工同机标签**
  - Given laptop（管理设备）、home、office 组网；laptop 与 home 都执行 `nexus host-group rack1`。
  - When 在 laptop 上 `nexus ls --json` 与 `nexus ls`。
  - Then laptop、home 的 `host` 为 `{source: "manual", id: "rack1"}`，`same_host_as` 互相包含对方；office 不与它们同机；
    文本输出在 laptop、home 行上显示 `同机：…`。
  - Negative：`nexus host-group "bad label!"` 以输入错误退出（退出码 107，`invalid_input`），不改变已有标签；
    `--clear` 之后 home 不再与 laptop 同机。
- **FP-R148-02 machine-id 加盐摘要**
  - Given 同一 machine-id、两个不同的网络根公钥。
  - Then 同一根公钥下摘要相同；换根公钥摘要不同；摘要里不含原始 machine-id；未入网（无根公钥）为未知。
  - 真实后端：同一台机器上未设手工标签的节点（例如 office）若系统有 machine-id，`host.source` 为 `machine`。
- **FP-R148-03 取不到就标未知**
  - sim 后端没有 machine-id：未设标签的设备 `host.source` 为 `unknown`，`reason` 非空，`same_host_as` 为空；
    对方版本较旧或离线时同样为未知，`capabilities` 为 `null`。
- **FP-R148-04 运行时能力标签按实际功能推导**
  - Given home 执行 `nexus exit on`，office 执行 `nexus gateway on` 与 `nexus drive serve on`。
  - Then `ls --json` 中 home 的 `capabilities` 含 `exit`，office 含 `gateway`、`storage`；laptop 不含这些；关闭（`exit off`）后标签消失。
  - 信任角色与能力分开：laptop `role` 为 `admin`、home 为 `member`，`capabilities` 中永不出现 `admin`/`member`；文本输出能力显示为 `[exit]` 这样的徽章，角色仍在原列。
- **FP-R148-05 不进名册**
  - 设置/清除同机标签、开关能力前后，各设备的 `roster_version` 不变。
- **FP-R148-06 只有本人能改**
  - agent 凭据调用同机标签设置被拒绝（管理操作，退出码 105）。
- **FP-R148-07 管理页**
  - 管理接口 `devices` 结果每项新增 `role`、`host`、`sameHostAs`、`capabilities`，管理页设备列表与设备详情显示信任角色、能力徽章与同机提示。

### R149 本机网段与监听端口自检

- **FP-R149-01 结构化自检**
  - When 在设备上 `nexus status --json`。
  - Then 含 `local_network`：`tun.enabled`（布尔）、启用时 `tun.net`、`tun.dns`；`listeners` 为 `{kind, addr, protocols}` 数组；`notes` 非空。
  - 真实后端（测试夹具用 `--proxy 127.0.0.1:<端口>` 启动）：`listeners` 含 `kind: "unified_entry"`、`addr` 为该地址、`protocols` 含 `socks5` 与 `http`，并含 `control` 入口。
- **FP-R149-02 198.18 说明**
  - TUN 启用（单测：`enable_tun` 用 `198.18.0.0/16`）：`tun.net` 为 `198.18.0.0/16`、`tun.dns` 为 `198.18.0.2`，notes 说明不是 Clash fake-ip。
  - 未启用：notes 说明本机 Nexus 没有分配 198.18.x.x。
  - 文本输出含「本机网络自检」一节。
- **FP-R149-03 只在本机**
  - `nexus status <其他设备> --json` 不含 `local_network`。

## 测试方式

- 端到端：`crates/nexus-cli/tests/node_host_labels.rs`（`scenario!`，`covers: "R148"` / `"R149"`，sim 与 real 双跑）。
- 单测：`nexus-core-proto` 的摘要函数；`nexus-runtime` 的 `NodeProfile` 推导与 `LocalNetwork`（含 TUN 198.18 说明）；
  `nexus-cli` 的 `ls` JSON 渲染（对方版本较旧 → 未知）。
- 协议：`nexus-wire` 的 `tests/compat.rs` 加 `request.node_profile` / `response.node_profile` 样例，fixtures `19.12.txt`。

## 协议

- `WIRE_MINOR` 11 → 12，`Request::NodeProfile`、`Response::NodeProfile` 追加在末尾。
- `Request`/`Response` 的最后一个变体 `Connectivity` 在 wasm32 上被 cfg 掉；新变体放在它之后，若网页节点照常编译就会少一个序号、错位。
  因此新变体同样 `#[cfg(not(target_arch = "wasm32"))]`：网页节点既不发也不收（它不在名册设备里，`ls` 不会探测它）。
  **之后再追加的变体都要遵守同样的规则**（或者给网页节点放一个占位变体）。
- 不选 R124 管理 RPC：`ManagedState` 也是 postcard 定长结构，同样不能加字段；而且它要求管理授权（`ReadState`），
  普通成员 `nexus ls` 拿不到，不满足“`ls` 展示同机提示”。

## 边界（未做）

- **观测出口（observed egress）未做**：运行时的 `Transport` 抽象没有暴露 iroh 的 net report / STUN 观测到的公网地址，
  没有现成数据源；按 B3 要求不伪造，`NodeProfile` 不含出口字段，后续需要新的回应变体。
- macOS、Windows（`MachineGuid`）、Android 不读机器标识，标为未知；可以用 `--host-group` 手工设置。
- `capabilities` 是节点的自我声明，不是授权证明：其他设备不能据此授予权限（出口、中继准入仍按名册与授权判定）。
- 本地代理引擎（R142，clash-rs 子进程）的回环随机端口不在 `listeners` 里（它由 CLI 侧托管，不经常驻程序），用 `nexus proxy-engine status` 查看。
- 远端设备的监听端口不经节点间协议暴露。
