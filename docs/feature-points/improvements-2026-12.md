# 2026-12 改进批次（R198–R208、R262）验收

对应讨论结论（40 轮 / 80 条消息，基线 `2a9c9d8`；编号自 `main@2ef0948` 起顺延为 R198–R208 与 R262）。本页给出每项的可检验判据与实际证据等级；
**未执行的验证原样写 NOT_RUN / 待实现，不补造通过记录**。

## 已实现

### R262 升级校验三态化与推送升级旁车校验
- 判据：改 `SHA256SUMS` 一行 → 拒绝且二进制不动；删 `SHA256SUMS` 的归档默认拒、带 `--allow-unverified` 成功且 `verified=false`；裸二进制出警告；旁车优先于 `SHA256SUMS`；推送升级两端 `verified=true`、途中篡改回滚。
- 证据：`crates/nexus-cli/src/upgrade.rs` 的 `checksum_has_three_states_and_sidecar_wins`、`archive_without_checksum_is_refused_unless_allowed`（`PASS(unit)`）；`nexus upgrade --status --json` 的 `verified` 与 `nexus doctor` 的警告（`PASS(unit)` 由代码路径覆盖）。推送升级的真实多设备端到端与弱网丢包 `NOT_RUN`。

### R198 daemon 启动端口冲突预检与报错指路
- 判据：同机端口被占用时 `invalid_input` 且提示指向 `--relay-bind 0.0.0.0:0`；`:0` 时通过；空闲端口通过；默认行为不变。
- 证据：`crates/nexus-cli/src/daemon.rs` 的 `relay_bind_precheck_points_at_relay_bind_flag`（`PASS(unit)`）。同机锚点 + 默认 serve-relay 的端到端 `NOT_RUN`。

### R199 daemon install 透传关键环境变量（--env）
- 判据：三平台 dry-run 快照含所传 env；无 `--env` 输出逐字节不变；Linux 定义文件 0600；Windows 生成 wrapper 与 icacls 命令、卸载清理；安装记录只存键名；doctor 只显示键名。
- 证据：`crates/nexus-cli/src/autostart.rs` 的 `env_is_written_to_all_three_platforms`、`install_passes_env_and_records_only_keys`（`PASS(unit)`）。Windows 真实 DACL 与另一账号读取失败（需第二账号 runner）、受限沙箱安装后可达 `NOT_RUN`。

### R200 审批规则与限时放行持久化
- 判据：重启后未过期规则存续、过期消失；pending 不残留；`signed` 约束保持；文件权限 0600 且不含 `reason` 全文。
- 证据：`crates/nexus-core-proto/src/approval.rs` 的 `remembered_grants_and_denials_round_trip_and_expire`（`PASS(unit)`）、`crates/nexus-runtime/src/lib.rs` 的 `approval_book_persists_across_restart`（`PASS(unit)`）。真实 SIGKILL 重启与崩溃落盘时序 `NOT_RUN`。

### R203 drive import 支持排除规则与干跑
- 判据：`--exclude` 匹配任意层级同名项、`*` 不跨 `/`、`**` 跨层；`--exclude-from` 显式 opt-in；`--dry-run` 不发写请求；默认行为与输出不变；无规则时对 `.git`/`target`/`node_modules` 只在 stderr 提示一次。
- 证据：`crates/nexus-drive-core/src/exclude.rs` 的 `exclude_matches_globs_and_paths`（`PASS(unit)`）。大型仓库导入的内存与耗时 `NOT_RUN`。

### R204 文档计数一致性自动校验
- 判据：五处计数句与 `FEATURES.md` 一致；任一处改动会被 `tools/check.py` 拦下并报出 `文件:行号 期望 N/M 实际 N/M`。
- 证据：`tools/check.py` 的 `check_doc_counts` 与 `--self-test`（`PASS(unit)`）。

### R205 验收声明索引与交叉核对器
- 判据：索引与重新生成结果逐字节一致；覆盖全部 R；无证据的写 uncovered/pending；不把声明当真机通过。
- 证据：`tools/acceptance_index.py` 与 `tools/check.py`（`PASS(unit)`）。

### R206 exec 超时归因
- 判据：命令超时退出码 124 且文案标明上限来自 `--timeout`；JSON 的 `timeout_stage` 为 `command`；会话建立超时（5 秒）退出码 108、错误对象 `timeout_stage: "session_open"`。
- 证据：`crates/nexus-cli/src/lib.rs` 的 `exec_timeout_stage_is_reported`（`PASS(unit)`）。

## 待实现（不在本次修复范围）

### R201 成员中继拒绝原因可诊断（DiagnosticsV2，协议 19.26）
### R202 远程查看代理引擎状态（ProxyState，协议 19.26）
### R207 Android 访客分享页应用内下载
### R208 访客分享页响应流式化

## 边界

- 不新增 `nexus status --all`（`nexus ls` 已覆盖）；不做 `exec --script`（stdin 已支持）；不改 `--relay-bind` 默认端口；不强制校验裸二进制；网页端 Drive 仍只读。
- 默认证据等级只承诺 `unit`/`sim`/`container`；任何 `real` 记录都需具体设备、系统、网络与运行标识，否则记 `NOT_RUN`。
