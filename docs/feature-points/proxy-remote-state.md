# R273 远程代理引擎状态视图（现场问题 F22③）

## 来源

`docs/field-issues-and-product-directions.md` F22：订阅无 `rules` 时 clash 引擎以 `rule` 模式运行导致全部流量被丢。

- ① 导入时自动回退 `global` 已合入 `main@8da4ee3`（PR #103）。
- ② App 代理页展示模式/规则数由移动端迭代承接。
- ③ 本需求：**引擎运行状态、模式、规则数、选中节点、最近错误进入 `nexus manage state --view proxy`**，管理端可远程诊断，不再需要 `nexus exec` 进沙箱手工 `nc` 控制器。

## 现状与根因

- 代理引擎状态只在目标本机可读：`nexus proxy-engine status`（`crates/nexus-cli/src/proxy_engine.rs` 的 `status(data_dir)`）读取 `<data_dir>/proxy-engine/{config,runtime}.json` 并做 PID 存活校验。
- 远程管理走 `ManagedRequest::GetState` + `StateView`，既有 summary/network/applications/flows/peers/traffic/services/exits/runtime 九个视图，没有代理视图；runtime 不持有 `data_dir`，无法直接读状态文件。
- 策略组当前选中节点只在引擎运行时由本地控制器 `GET /proxies` 的 `now` 字段给出；CLI 不把选择持久化到配置文件，引擎停止后无从读取。

## 改动

### 协议（nexus-wire，19.32，末尾追加）

- `StateView::Proxy`、`ManagedState::Proxy { observed_at, proxy, unavailable }` 追加在两个枚举末尾，旧变体编码不变。
- 新增 `ProxyEngineObservation` 与 `ProxySelection`：
  - `enabled/running/state/mode/has_rules/rule_count/subscription_name`；
  - `selections[]`（`group/node/kind`，最多 32 项）与 `selections_source`（`controller` / `unavailable`）；
  - `restart_count/started_at_ms/updated_at_ms/last_error`。
- 视图权限随 `GetState` 通配规则为 `read-diagnostics`（与 flows/events/hits 同级）。

### 目标侧（nexus-runtime + nexus-cli daemon）

- 沿用 R190 `with_subscription_hits` 的依赖注入模式：`ManagedPlatform::with_proxy_status(provider)` 注入**异步**状态提供者（选中节点需要带超时的本地 HTTP 查询）；未注入（如 Android 应用内运行时）时回应 `unavailable` 说明，而不是让整个状态请求失败。
- `managed_state()` 变为 `async`，`StateView::Proxy` 分支先取出平台句柄再 `await`，不跨 `await` 持有 `RefCell` 借用。
- CLI 新增 `proxy_engine::remote_observation(data_dir)`：
  - 复用 `status()` 的 PID 校验与旧订阅模式回填；
  - 仅在 `running` 时以 2 秒超时调用 `list_groups()`，采集有 `now` 的策略组；超时/停止/控制面错误一律降级为 `selections_source="unavailable"`，不返回错误；
  - `last_error` 经 `redact_remote_error()` 去除 http(s) URL 的 userinfo、query 与 fragment 并按 500 字符截断。

### 管理端（nexus-cli）

- `nexus manage state <node> --view proxy`：文本输出引擎状态、模式与规则数、无 rules 时的风险提示、订阅名、选中节点、重启次数、启动/更新时间与脱敏后的最近错误；`--json` 直接输出线协议结构（自动带 `schema` 字段）。
- 旧版本目标不认识 `proxy` 视图时，沿用既有 `UnsupportedVersion` 通道，提示升级目标设备。

## 验收

- `cargo test -p nexus-wire --lib proxy_state`：权限为 `ReadDiagnostics`，请求/回应（含 `unavailable`）postcard 往返一致。
- `NEXUS_BLESS=1 cargo test -p nexus-wire --test compat` 后普通 `compat` 测试通过：新增 `request.managed_state_proxy`、`response.managed_state_proxy(_unavailable)` 样例与 `tests/fixtures/19.32.txt`，旧 fixtures 字节不变。
- `cargo test -p nexus-cli --lib proxy`：
  - `proxy_view_request_and_text_render_diagnostics`：视图映射、运行/模式/规则数/选中组/重启/错误渲染、rule 无 rules 风险提示、停止态与 unavailable 文案；
  - `redacts_subscription_credentials_in_errors`：userinfo/query/fragment 去除且保留 host/path 与错误上下文；
  - `truncates_long_error_by_chars`：按字符截断；
  - `empty_data_dir_yields_safe_stopped_observation`：空数据目录返回 stopped/unavailable 默认值。
- `cargo check -p nexus-runtime --tests` 通过。
- `python3 tools/check.py --no-license` 与 `--self-test`：需求追溯包含 R273。

实测（基线 `199192a`，独立 boxd Firecracker VM）：`proxy_state` 1 项、compat 2 项、CLI `proxy` 过滤 25 项全部通过；`cargo check -p nexus-runtime --tests`、`tools/check.py --no-license`（218/218）与 `--self-test`（7 类违规拦截）均通过。

## 输出示例

```text
$ nexus manage state boxd-l1 --view proxy
boxd-l1 的代理引擎：运行中（落盘状态 running）
生效模式：global（全部走选中节点）；规则 0 条
订阅：demo-sub
选中节点：
  GLOBAL → hk-01 [Selector]
重启次数：2
本次启动：2026-12-23 01:20:11
最近错误：新订阅应用失败，保留旧配置运行
```

引擎停止或控制面超时时：

```text
选中节点：暂不可读（引擎未运行；来源 unavailable）
```

## 诚实边界

- **选中节点只在引擎运行且本地控制面 2 秒内响应时可得**；mihomo 的选择持久化在自身 cache 中，停止状态不解析该文件，因此停止态不显示历史选中节点。
- 不包含实时流量、延迟探测与规则命中（后者由 `nexus manage hits` / R190 提供）；本视图是配置与进程级诊断快照。
- Android 应用内运行时没有桌面版 `proxy-engine` 数据目录，返回 `unavailable` 与 App 内查看提示；App 代理页的模式/规则数展示属于 F22②，不在本需求内。
- `last_error` 脱敏只处理 http(s) URL 形态的凭据；非 URL 形式的密钥若被引擎自行写入错误文本，需要引擎侧日志脱敏配合（现有 `diagnose_engine_exit` 已对常见 Bearer 串处理）。
- 远程读取需要目标授予 `read-diagnostics`；不新增写操作，不能远程切换节点或模式。
