# R264 `policy validate` 与策略 JSON 错误指路（F13①②）

> 关联现场问题 [F13](../../field-issues-and-product-directions.md)①②：`policy` JSON 字段大小写/结构易错、报错不指路；提供 `nexus policy validate`。
> 状态：已实现（纯 CLI；未改 wire/runtime/规则执行；单测 6 项 PASS，cargo check PASS）。
> 编号说明：R263 已由 PR #233（`ssh-config --install`）占用，本需求编号 R264。

## 问题

远程管理策略 JSON 直接按 serde 的外部标签编码：

- 匹配条件要写 PascalCase：`{"Domain":"example.com"}`，写成 `{"domain":…}` 会被拒（serde 只说 `unknown variant`，不告诉你怎么改）；
- 出口写作 `{"Exit":"home"}`，无参数动作要直接写字符串 `"Direct"`/`"Reject"`；
- 应用规则是 `{"selector":{"android_package":"…"},"action":{"route":{"Exit":"home"}}}`（或 `"bypass_capture"`），结构靠翻源码猜；
- 字段名拼错（如 `exit_policies` 里把 `fixed_exit` 写成 `fixed`）会被 serde 默认忽略，`preview/apply` 静默接受但策略没生效。

## 改动

- 新增模块 `crates/nexus-cli/src/policy_validate.rs`
  - `parse_policy`：`policy_config`（`manage preview/apply` 的解析路径）改走这里；解析失败时把结构修正提示拼进错误说明（`；提示：…`）
  - `validate_policy_json` / `run_raw` / `run_file`：`nexus policy validate` 的实现
  - 提示覆盖：
    - `Matcher`：`domain 应为 Domain`、`cidr`/`domain_exact`，以及 `Cidr` 的 `net`/`prefix` 写法
    - `Outbound`：`exit 应为 Exit`、`{"Exit":"home"}` 示例；`Direct`/`Reject` 无参数应直接写字符串
    - `AppSelector`：`AndroidPackage → android_package`
    - `AppAction`：`Route → route`，并给出 `{"route":{"Exit":"home"}}` / `"bypass_capture"` 可用写法
    - `DnsAction`：`Allow`/`BlockNxdomain`/`BlockNodata`/`Override` 大小写
    - 顶层与嵌套未知字段、缺失必填字段与最小结构示例
- 新命令 `nexus policy validate <文件|-> [--json]`
  - 成功（exit 0）：文本摘要，或 `{"schema":3,"valid":true,"summary":{...}}`
  - 失败（exit 107）：文本模式 stderr 输出 `错误：…` + 每行 `提示：…`；`--json` 输出 `{"schema":3,"valid":false,"error":"invalid_input","message":…,"hints":[…]}`（stdout）
  - 比 `preview/apply` 更严格：拒绝无法识别的字段（serde 默认忽略），避免拼错字段名后配置静默失效
- CLI 接线：`Cmd::Policy` / `PolicyCmd::Validate`（`lib.rs`），`main.rs` 本地处理（不连 daemon）
- 文档：`docs/manual.md` 补合法候选示例与 `nexus policy validate` 用法

## 合法示例（枚举大小写敏感）

```json
{
  "routes": [
    {"matcher": {"Domain": "example.com"}, "outbound": {"Exit": "home"}},
    {"matcher": {"DomainExact": "exact.example.com"}, "outbound": "Direct"}
  ],
  "dns_rules": [],
  "exit_policies": {"jp": {"region": "JP", "fixed_exit": null, "require_stable_egress": true}},
  "app_routes": [
    {"selector": {"android_package": "com.android.chrome"}, "action": {"route": {"Exit": "home"}}}
  ],
  "app_domain_routes": [
    {"selector": {"android_package": "com.microsoft.emmx"}, "matcher": {"Domain": "www.example.com"}, "outbound": {"Exit": "home"}}
  ]
}
```

## 用法

```bash
nexus policy validate candidate.json
nexus policy validate candidate.json --json
nexus policy validate - < candidate.json
```

## 诚实边界

- 只做结构/字段/枚举写法校验，不预检目标设备的版本兼容、授权与发布约束（仍由 `nexus manage preview` 负责）。
- `validate` 的未知字段检查比 `preview/apply` 严格（避免拼错字段静默失效）；`preview/apply` 只获得解析错误提示、不改变原有宽容度。
- 未发布独立 JSON Schema 文件（F13③）；本文与 `docs/manual.md` 给出合法示例。
