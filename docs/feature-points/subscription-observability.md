# 订阅命中可观测性（R190）设计

状态：已实现，待真机验收（2026-12-16，用户批准直接实现；UI 设计稿走 Stitch，链接见 PR）。
实现偏差一处：本地接口未新增 daemon ctl 变体——现有 proxy-engine CLI/UI 本就直读 data_dir
（状态/导入/启停读文件，策略组经 runtime.json + 本机 secret 直连控制器），命中读取沿用同一
架构：CLI/UI 直读落盘快照 `hits.json`（同进程时读 supervisor 进程内 store 的最新数据），
清空/记录开关经快照 generation 同步回 daemon。远程仍走 `ManagedRequest::GetSubscriptionHits`
（协议 19.29，ReadDiagnostics）。
背景：内置代理引擎（R142，clash-rs 子进程）订阅规则命中完全黑盒。远程诊断只给
`prerequisite_missing` / `flow_failed`，用户无法回答「这条流量命中了哪条规则、走了哪个节点」。

## 数据来源（关键决策）

决策发生在 clash-rs 内部（Nexus 只把默认公网出站绑到其回环 SOCKS5），因此命中数据
只能从 clash-rs 的 external-controller REST API 取（现有代码已用同一通道查 `/proxies`、
`/rules`，见 `crates/nexus-cli/src/proxy_engine.rs::local_api_request`）：

- `GET /connections`：活动连接快照。每条含 `id`、`metadata.host`（域名/IP）、
  `metadata.destinationPort`、`metadata.network`（tcp/udp）、`chains`（策略组链，
  末端为实际节点）、`rule`（命中规则类型）、`rulePayload`（规则内容）、
  `upload`/`download`、`start`。
- `GET /rules`：全部规则（类型/内容/目标），用于识别从未命中的规则。

采集方式：supervisor 伴随任务每 1s 轮询 `/connections`，按连接 `id` 差分：
新出现的连接记一条决策记录；消失的连接用最后一次快照的流量补全该记录。
短连接（<1s）可能漏采——这是轮询方案的已知边界，文档与 UI 均注明「采样」。
备选方案（Nexus 侧在 SOCKS5 入口记录域名）拿不到规则/节点归因，不采用。

## 数据结构

```rust
pub struct FlowDecision {
    pub at_ms: u64,              // 连接开始时间
    pub host: String,            // 域名或 IP（只记 host，不记 URL/路径/内容）
    pub port: u16,
    pub network: String,         // tcp | udp
    pub rule_type: String,       // DOMAIN-SUFFIX / GEOIP / MATCH / ...
    pub rule_payload: String,    // 规则内容（MATCH 为空）
    pub chain: Vec<String>,      // 策略组链，末端为实际节点；DIRECT/REJECT 为单元素
    pub upload: u64,
    pub download: u64,
    pub closed: bool,
}
```

存储：进程内环形缓冲（默认 2000 条）+ 聚合计数器。聚合与环形缓冲快照落盘
`<data_dir>/proxy-engine/hits.json`（私有权限、原子写，与 config/runtime 同目录同纪律），
daemon 重启后聚合保留、环形缓冲恢复最近记录。落盘节流（≥5s 间隔或清空/停用时）。

聚合（从记录增量维护，不全表扫描）：
- 按规则 `(rule_type, rule_payload)`：命中次数、上下行流量、最近命中时间、最近域名（≤20）
- 按域名：次数、流量（Top N 查询时排序截断）
- 按策略组（chain 首元素）与实际节点（chain 末元素）：次数、流量
- 直连/代理/拒绝占比（chain 末元素为 DIRECT / REJECT 判定）

## 隐私边界

- 只记 host（域名/IP）+ 端口 + 规则归因 + 流量计数；不记 URL、路径、query、内容、
  源地址、应用归属。
- 可关闭记录（`proxy-engine hits-record on|off`，持久化开关，默认开）；
  可一键清空（记录+聚合+落盘文件）。
- 远程拉取走现有 manage 授权：新增 `ManagedRequest::GetSubscriptionHits`
  （additive 变体），要求 `ReadDiagnostics` scope；无授权拒绝。
- controller secret 不出本机（沿用 R142 红线）；hits 数据不含 secret 与订阅 URL。

## 暴露面

1. CLI：`nexus proxy-engine hits [--json] [--limit N]`（最近决策）、
   `nexus proxy-engine stats [--json]`（聚合：规则/域名 Top/策略组/占比/从未命中规则）、
   `nexus proxy-engine test <域名或IP> [--json]`（域名测试，见下）、
   `nexus proxy-engine hits-clear`、`nexus proxy-engine hits-record on|off`。
2. diag：`nexus diag` 摘要增加订阅命中段（引擎状态、记录开关、总决策数、
   Top 规则/域名、直连占比）；引擎未启用时明确标注。
3. manage 远程：`nexus manage hits <device>` 拉取聚合+最近记录（ReadDiagnostics）。
4. 管理页：代理订阅面板新增「命中」区——统计概览、规则列表+命中计数（从未命中标识）、
   点规则看最近命中域名、域名测试输入框。UI 设计稿走 Stitch（见 PR 链接），
   实现沿用管理页现有视觉语言与组件。

本地接口：与现有 proxy-engine 命令一致直读 data_dir 落盘快照（见文首实现偏差说明），
不新增 daemon ctl 变体；UI 经管理白名单请求 `proxy_engine_hits/stats/test/hits_clear/hits_record`
同源转发到同一读取函数。

## 域名测试工具

clash-rs 无 dry-run 匹配 API。实现本地匹配器：解析运行配置（清洗后 YAML）的 `rules`
段，顺序匹配子集：`DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD`、`IP-CIDR`/`IP-CIDR6`
（输入为 IP 时）、`DST-PORT`、`MATCH`；`GEOIP`/`RULE-SET`/`PROCESS-NAME` 等无法本地
判定的规则标注「无法本地判定」并继续向后匹配，最终结果带 `approximate: true` 与
跳过的规则清单。命中后经 `/proxies` 解析策略组当前选中节点（复用 current_route 逻辑）。
结果：命中规则、目标策略组、当前节点、是否近似。纯函数实现，单元测试覆盖。

## 与 Android 路由调查任务的衔接

`fix/android-routing-prereq` 查 prerequisite_missing 与规则未生效根因；本任务只加
可观测性，不改接管/清洗逻辑。接入点在 proxy_engine supervisor 伴随任务与
`local_api_request` 通道，与调查任务的改动面（readiness/flow_failed 诊断）不重叠；
若调查结论要求改清洗保留 rules，本任务的 `/rules` 读取自动受益。

## 验收口径

- 单元测试：差分采集（新连接/关闭补流量/漏采短连接）、环形缓冲上限、聚合正确性、
  从未命中识别、域名匹配器各规则类型与近似标注、落盘恢复、关闭/清空。
- 沙盒 fast：相关 crate check/test + tools/check.py + 管理页 UI 测试。
- box 验证（InstaBox android）：装新版 APK，导入订阅、发流量，确认决策记录、
  聚合、域名测试、diag 输出真实可用；证据写进 PR。box 不可用时如实报告阻塞。
- 真机（k60）验收：用户导入真实订阅后，`manage hits k60` 能看到真实命中归因；
  域名测试结果与实际流量归因一致。状态 NOT_RUN / BLOCKED(real-device)。
