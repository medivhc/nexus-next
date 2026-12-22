# R269 `--serve-relay` 端口冲突预检/自动换端口（现场问题 F7）

## 来源

`docs/field-issues-and-product-directions.md` F7：同机跑锚点（`--anchor-dev 127.0.0.1:3340`）+ 成员中继时 daemon 起不来（Address in use），且报错后进程退出无提示。

> 编号说明：R263–R268 由 PR #233–#239 占用（均已合并 main），本需求编号 R269。

## 现状与根因

- `daemon.rs` 的 `serve_relay` 分支直接 `MemberRelay::spawn(bind).await?`，端口被同机锚点（默认也用 3340）占用时 `?` 直接传播 `io::Error`，main.rs 打印 `nexus daemon: Address already in use (os error 98)` 后退出，**无下一步提示**。
- 对比同文件的 `transit_udp`：默认端口被占用时换随机端口（`transit_udp_fallback`），成员中继没有对应的韧性。
- `proxy_engine.rs::diagnose_engine_exit` 已有"端口占用→指路"的文案先例。

## 改动（仅 nexus-cli，未改 wire / 协议）

- `daemon.rs` 新增 `DEFAULT_RELAY_BIND`（`0.0.0.0:3340`，与 cli 默认值一致）与两个纯函数：
  - `relay_bind_fallback_allowed(bind)`：仅默认地址允许换端口；显式指定别的地址端口被占用时报错指路，尊重用户意图。
  - `relay_bind_conflict_hint(bind, err)`：错误文案含"被占用"、同机锚点默认 3340 的说明、`--relay-bind <地址:端口>` 示例（3341）。
- `serve_relay` 绑定逻辑：
  - 默认端口占用 → 换 `port 0` 空闲端口重试，打印 `成员中继默认端口 … 被占用，已换到空闲端口` + 实际监听地址；
  - 显式端口占用 → `Err(io::Error)` 带 `relay_bind_conflict_hint` 指路，不再裸退。
- 文档：`FEATURES.md` R269、`docs/manual.md`「多角色同机」示例、`docs/feature-points/relay-bind-conflict.md`。

## 验收

- `cargo test -p nexus-cli --lib relay_bind_tests`：**2 passed / 0 failed**。
- `cargo check --workspace`：PASS。
- `python3 tools/check.py --self-test` / `--no-license`：结构约束、需求追溯（**218/218**）、许可证 PASS。

## 输出示例

默认端口被同机锚点占用：
```text
nexus daemon: 成员中继默认端口 0.0.0.0:3340 被占用，已换到空闲端口
nexus daemon: 成员中继在 http://0.0.0.0:41234（只准入名册成员；用 nexus relay add --served-by 加入候选池）
```

显式端口被占用：
```text
nexus daemon: 成员中继端口 127.0.0.1:3340 被占用（Address already in use (os error 98)）；同机锚点默认也用 3340。用 --relay-bind <地址:端口> 指定空闲端口，例如 --relay-bind 0.0.0.0:3341
```

## 诚实边界

- 换端口后成员中继地址变化，需按打印的实际地址 `relay add --served-by` 加入候选池；自动换端口只针对默认地址，显式指定被占用时尊重用户意图、不自动换。
- 换端口判断发生在绑定失败之后（先试默认端口），不做提前端口探测（避免 TOCTOU 与额外 syscalls）；失败后换 port 0 由 OS 分配空闲端口。
- 锚点自身占用 3340 的逻辑未改（锚点始终用其配置的监听地址）；本改动只影响成员中继的绑定韧性。
