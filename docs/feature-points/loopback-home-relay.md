# R269 loopback 中继不作 home relay（S 级 bugfix）

## 现场证据（2026-12-23）

- `tencent-vps` 常驻程序参数含 `--serve-relay --relay-bind 0.0.0.0:3343 --anchor-dev 127.0.0.1:3340`，公网提供中继 `124.221.50.187:3341` 与 `:3343`。
- 中继候选含 `signal`、`gcp-tw`、`127.0.0.1:3341`（`cli`）与 `localhost:3340`（`--anchor-dev` 自带，`crates/nexus-cli/src/anchor.rs` 生成 `http://localhost:{port}`），优先级全为 0；R191 同档按延迟选 home，回环恒胜，外部设备（手机 home 在 gcp/signal）看到 tencent-vps 长期离线。
- 根因：`crates/nexus-fabric-iroh/src/pool.rs` 的 `preferred_relays` 把 loopback 与普通候选一起放进优先集合：存在非 loopback 候选时 loopback 仍可因延迟低被选为 home。

## 改动

- `crates/nexus-fabric/src/lib.rs`：新增唯一判定 `relay_url_is_loopback(url)`（`localhost`、`127.0.0.0/8`、`::1`；私网 IP 不误判）。选 home、`relay ls`、`doctor` 共用这一处。
- `crates/nexus-fabric-iroh/src/pool.rs`：
  - R269 不改 R191 优先级分档的数值语义，而是把 loopback 从「优先 home 候选」中排除：存在未隔离的非 loopback 候选时，档位只在非 loopback 中取最小，loopback 即使同为 0 档或优先级数值更小也不参与延迟竞争。
  - 只有 loopback 候选，或非 loopback 候选全部被隔离时，loopback 仍按最后手段保留可用（本机开发/测试；外部 peer 本就无法经回环 home 到达本机）。
  - `relay.preferred` 诊断日志的候选增加 `loopback` 布尔、选择理由明示 loopback 状态。
- `crates/nexus-cli/src/connectivity_cli.rs`：`relay ls` 文本末尾追加提示；`--json` 增加 `loopback_home_notice` 字符串（仅异常状态出现）。触发条件：只有 loopback 候选，或 home 实际落在 loopback。
- `crates/nexus-cli/src/doctor.rs`：体检读取本机 `RelayList`，异常时增加 `relay_home` 警告（Warn，不改变退出码），说明外部设备无法经此 home 到达本机。
- `crates/nexus-cli/src/anchor.rs`：抽出 `dev_anchor_url` 并加单测，锁定 `--anchor-dev` 生成 `http://localhost:端口` 并被统一判定为 loopback。
- 未改 vendor、wire/设备间协议、`--serve-relay`/`--anchor-dev` 提供中继功能、LAN 候选语义、R191 分档与故障转移、R268 告警。

## 验收（Given/When/Then）

- Given 本机同时有 `localhost` / `127.0.0.1` 与 `https://signal.example`（优先级同为 0，或 loopback 数值更小），When 计算 home 优先集，Then 优先集只有非 loopback 候选，`nexus_home_allowed` 不允许 loopback 当 home。测试：`pool::preferred_tests::loopback_is_excluded_from_preferred_home_when_a_non_loopback_candidate_exists`。
- Given 只有 loopback 候选，When 计算优先集，Then 仍可选；`relay ls` 文本/JSON 与 `nexus doctor` 输出 `relay_home` 警告并说明原因。测试：`pool::preferred_tests::loopback_only_candidates_remain_usable_and_non_loopback_quarantine_allows_last_resort`、`connectivity_cli::loopback_home_tests::relay_ls_notes_loopback_only_candidates_and_loopback_home`、`doctor::tests::relay_home_warns_when_only_loopback_or_loopback_is_selected`。
- Given `::1`、`127.0.0.2`、`localhost` 与 `10.144.144.100`、`192.168.1.1` 等形态，When 调用 loopback 判定，Then 前三种为真、私网地址等为假。测试：`pool::preferred_tests::loopback_host_detection_matches_localhost_and_loopback_ips_only`。
- Given `--anchor-dev` 生成地址，When 生成 `http://localhost:{port}`，Then 统一判定为 loopback 并进入排除逻辑。测试：`anchor::tests::dev_anchor_url_is_a_loopback_candidate`；选 home 侧用同形地址由上述 pool 用例覆盖。
- Given 非 loopback 候选全部被隔离，When 仍有 loopback 候选，Then loopback 作为最后手段保留可用；展示层在它成为 home 时同样明示。

## 诚实边界

- 复用 R191 的既有语义：优先集合里的中继都还没测到延迟时，vendor 可能暂选其他已测中继；本改动不改 vendor。真机和公网多中继环境 `NOT_RUN`。
- 不改线上/wire 协议；`loopback_home_notice` 只在 CLI JSON 输出层追加字段。
