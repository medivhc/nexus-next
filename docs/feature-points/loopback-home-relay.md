# R269 loopback 中继不作 home relay（S 级 bugfix）

## 现场证据（2026-12-23）

- `tencent-vps` 常驻程序参数含 `--serve-relay --relay-bind 0.0.0.0:3343 --anchor-dev 127.0.0.1:3340`，公网提供中继 `124.221.50.187:3341` 与 `:3343`。
- 中继候选含 `signal`、`gcp-tw`、`127.0.0.1:3341`（`cli`）与 `localhost:3340`（`--anchor-dev` 自带，`crates/nexus-cli/src/anchor.rs` 生成 `http://localhost:{port}`），优先级全为 0；R191 同档按延迟选 home，回环恒胜，外部设备（手机 home 在 gcp/signal）看到 tencent-vps 长期离线。
- 根因：`crates/nexus-fabric-iroh/src/pool.rs` 的 `preferred_relays` 把 loopback 与普通候选一起放进优先集合：存在非 loopback 候选时 loopback 仍可因延迟低被选为 home。

## 改动

- `crates/nexus-fabric/src/lib.rs`：统一判定 `relay_url_is_loopback(url)`（`localhost`、`127.0.0.0/8`、`::1`、IPv4-mapped IPv6 回环；私网 IP 不误判）；按 SUGGESTION-1 将 unspecified 监听地址（`0.0.0.0`、`::`）作为对端同样不可达的 host 与回环同等排除并明示。选 home、`relay ls`、`doctor` 共用这一处。未加方括号的 IPv6 literal 不是合法 URL authority（`RelayUrl` 上游拒绝），测试锁定该事实，不为其增加解析分支。
- `crates/nexus-fabric-iroh/src/pool.rs`：
  - R269 不改 R191 优先级分档的数值语义，而是把 loopback 从「优先 home 候选」中排除：存在未隔离的非 loopback 自有候选时，档位只在非 loopback 中取最小，loopback 即使同为 0 档或优先级数值更小也不参与延迟竞争。
  - 当没有未隔离的非 loopback 自有中继时，仍保留回环自有档（本机开发/测试）；公共后备不抢仅回环自有档。公共后备只在自有候选为空或全部被隔离（优先集为空）时，由既有 R182「优先集合为空回退全集（含公共中继）」语义接管。保留非回环自有中继的 R191 档位策略。
  - 只有 loopback 候选，或非 loopback 候选全部被隔离时，loopback 仍按最后手段保留可用（本机开发/测试；外部 peer 本就无法经回环 home 到达本机）。
  - `relay.preferred` 诊断日志的自有候选增加 `loopback` 布尔，另记录 `fallback_candidates` 与隔离状态（仅诊断，不参与自有候选优先选择）；仅 loopback 自有候选时仍保留回环档位并明示原因。
- `crates/nexus-cli/src/connectivity_cli.rs`：`relay ls` 文本末尾追加提示；`--json` 增加 `loopback_home_notice` 字符串（仅异常状态出现）。触发条件：只有 loopback 候选，或 home 实际落在 loopback。
- `crates/nexus-cli/src/doctor.rs`：体检读取本机 `RelayList`，异常时增加 `relay_home` 警告（Warn，不改变退出码），说明外部设备无法经此 home 到达本机。
- `crates/nexus-cli/src/anchor.rs`：抽出 `dev_anchor_url` 并加单测，锁定 `--anchor-dev` 生成 `http://localhost:端口` 并被统一判定为 loopback。
- `vendor/iroh/src/lib.rs`：`nexus_home_allowed(measured, preferred, url)` 纳入本机不可达判定（`nexus_relay_url_is_local_only`，与 `nexus-fabric` 同语义并由两侧共享测试向量锁定）。非 local-only 地址维持原逻辑；local-only 地址在 `preferred` 显式包含 `url` 时允许（原语义，含仅本机场景 `preferred=[loopback]`）；在 `measured` 非空且全部为 local-only、且 `url ∈ measured` 时也允许——`NEXUS_PREFERRED_RELAYS` 是进程全局（R182），同进程多 endpoint 会互相覆写 preferred，本 endpoint 实测仅 loopback 时必须在自己的 loopback 池内 failover。时序语义：`preferred=[signal]` 但 signal 未测到时，若 `measured` 仅 loopback 会临时允许 loopback；signal 测到后 `measured` 含非本机地址，下一轮 report 立即拒绝 loopback 并切换。`measured` 含非 local-only 且 `url` 不在 `preferred` 时拒绝（tencent 场景 localhost 仍被拒，R269 不回退）；`preferred` 为空时 `measured` 混合拒绝 loopback/unspecified 但允许非本机，`measured` 仅 loopback 允许。vendor 不反向依赖上层 `nexus-fabric`，避免层级倒置。
- 未改 wire/设备间协议、`--serve-relay`/`--anchor-dev` 提供中继功能、LAN 候选语义、R191 分档与故障转移、R268 告警。

## 验收（Given/When/Then）

- Given 本机同时有 `localhost` / `127.0.0.1` 与 `https://signal.example`（优先级同为 0，或 loopback 数值更小），When 计算 home 优先集，Then 优先集只有非 loopback 候选，`nexus_home_allowed` 不允许 loopback 当 home。测试：`pool::preferred_tests::loopback_is_excluded_from_preferred_home_when_a_non_loopback_candidate_exists`。
- Given 只有 loopback 候选，When 计算优先集，Then 仍可选；`relay ls` 文本/JSON 与 `nexus doctor` 输出 `relay_home` 警告并说明原因。测试：`pool::preferred_tests::loopback_only_candidates_remain_usable_and_non_loopback_quarantine_allows_last_resort`、`connectivity_cli::loopback_home_tests::relay_ls_notes_loopback_only_candidates_and_loopback_home`、`doctor::tests::relay_home_warns_when_only_loopback_or_loopback_is_selected`。
- Given `::1`、`127.0.0.2`、`localhost`、`[::ffff:127.0.0.1]`、`0.0.0.0`、`[::]` 与 `10.144.144.100`、`192.168.1.1`、`[::ffff:10.0.0.1]` 等形态，When 调用本机不可达/loopback 判定，Then 前一组为真、私网等为假；未加方括号 IPv6 被 `RelayUrl` 拒绝。测试：`pool::preferred_tests::loopback_host_detection_matches_localhost_and_loopback_ips_only`；vendor 与 fabric 判定由 `pool::preferred_tests::vendor_home_fallback_never_selects_local_only_addresses` 共享向量锁定一致。
- Given `preferred` 为空、`preferred=[loopback]` 或 `preferred=[signal]`，When vendor 计算 home 候选，Then 显式 preferred 含 loopback 时允许；`measured` 仅 loopback 且 preferred 为空或仅含未测到的 signal 时临时允许，signal 测到后下一轮拒绝并切换；`measured` 混合且 `url` 不在 preferred 时拒绝 localhost；空 preferred + 混合 measured 拒绝 loopback/unspecified 但允许公共中继。测试：`pool::preferred_tests::vendor_home_fallback_never_selects_local_only_addresses`、`pool::preferred_tests::vendor_home_allowed_multi_endpoint_loopback_semantics`。
- Given 同进程另一个 endpoint 把全局 `preferred` 覆写成它的 loopback 端口、本 endpoint `measured` 仅自己的两个 loopback，When 调用 vendor 判定，Then 本 endpoint 两个 loopback 都允许（failover 不受全局 preferred 覆写影响）；未实测地址仍不放行。测试：`pool::preferred_tests::vendor_home_allowed_multi_endpoint_loopback_semantics`。
- Given loopback 候选被 quarantine，When 计算优先集，Then 优先集排除它（仅 loopback 时为空，混合时只剩非本机候选）；vendor 侧未实测它且 `measured` 混合时不允许它作 home，但多 endpoint/仅本机实测仅 loopback 时仍按 local-only 实测规则临时允许（优先集本身不含被隔离候选）。测试：`pool::preferred_tests::vendor_home_fallback_never_selects_local_only_addresses`。
- Given `--anchor-dev` 生成地址，When 生成 `http://localhost:{port}`，Then 统一判定为 loopback 并进入排除逻辑。测试：`anchor::tests::dev_anchor_url_is_a_loopback_candidate`；选 home 侧用同形地址由上述 pool 用例覆盖。
- Given 仅剩回环自有中继但还有未隔离的公共后备中继，When 计算 home 优先集，Then 仍保留回环自有档（不切到公共后备），即使回环已测延迟也允许它作 home；自有候选全部隔离（优先集为空）后才由 R182 回退全集让公共后备接管。测试：`pool::preferred_tests::public_fallback_precedes_loopback_only_own_tier`。
- Given 非 loopback 候选全部被隔离，When 仍有 loopback 候选，Then loopback 作为最后手段保留可用；展示层在它成为 home 时同样明示。

## 诚实边界

- 复用 R191 的既有语义：优先集合里的中继都还没测到延迟时，非本机中继仍可能按原逻辑被 vendor 暂选；但 loopback/unspecified 只在被显式放进 preferred、或本 endpoint 实测仅 local-only 且 url 在实测中时才可作 home（后者在测到非本机地址后的下一轮 report 立即失效）。真机和公网多中继环境 `NOT_RUN`。
- 不改线上/wire 协议；`loopback_home_notice` 只在 CLI JSON 输出层追加字段。

