# R270 exec 超时区分「连接超时」与「命令未返回」（现场问题 F12②）

## 来源

`docs/field-issues-and-product-directions.md` F12：exec 大命令/复杂引号间歇超时。① `exec --script`（stdin 传脚本）已由 R256 完成；② **超时区分"连接超时"与"命令未返回"** 由本需求补完。

> 编号说明：R263–R269 由 PR #233–#241 占用（均已合并 main），本需求编号 R270。

## 现状与根因

- `open_stream_reply`（`nexus-runtime/src/lib.rs`）建连 / 打开流 / 等回应三段都有 `REQUEST_TIMEOUT = 5s` 超时，统一生成 `OpenError::Io(io::ErrorKind::TimedOut, "超时")`；
- `exec()` 把任何 `OpenError::Io(e)` 都包成 `ErrorCode::Unreachable` + `连不上 {name}：超时`，退出码 108，kind `unreachable`；
- 而命令**启动后**超过 `--timeout` 未返回是 `ExecResult.timed_out = true`，退出码 124，提示「命令在 N 毫秒后因超时被终止」（R262）；
- 两种超时在文案上都带"超时"，用户分不清是"5 秒内根本没连上节点（命令没开始）"还是"连上了但命令跑太久没返回"。

## 改动

- **`nexus-wire`**：`ErrorCode` 新增 `ConnectTimeout`（放在 `ApprovalTimeout` 后、`Unknown` 前；`#[serde(other)] Unknown` 仍居末位）。`CtlResponse::Error` 只在本机 daemon↔CLI 控制通道传输，不跨设备，无设备间兼容风险。
- **`nexus-runtime`**：抽纯函数 `exec_open_error(name, OpenError) -> WireError`：
  - `OpenError::Io(e)` 且 `e.kind() == TimedOut` → `ErrorCode::ConnectTimeout`，文案「连接 {name} 超时（5 秒内未建立执行通道，命令尚未开始执行）；检查网络或中继、稍后重试」；
  - 其他 `OpenError::Io(e)` → 保持 `ErrorCode::Unreachable`；
  - `StaleRoster` / `Remote(e)` 语义不变。
- **`nexus-cli`**：
  - `exit_for(ConnectTimeout) = (EXIT_TIMED_OUT, "connect_timeout")`：`--json` 的 `error: "connect_timeout"`，退出码 124（与命令超时同为超时，但 kind 明确区分）；
  - 命令未返回的文本/JSON 提示明确「命令已启动，但在 N 毫秒后仍未返回，已被终止（与连接超时不同）」，保留 `nexus ssh` / `sandbox_exec_async` 救援引导。
- **`nexus-wire/tests/compat.rs`**：`error_code_samples()` 同步新增 `ConnectTimeout` 样例，并用 `NEXUS_BLESS=1` 生成 `tests/fixtures/19.31.txt` 中 `error.connect_timeout` 编码（`Unknown` 仍居末位，既有错误码编码不变）。
- **`nexus-cli/src/job_cli.rs`**：`ErrorCode` 穷尽匹配补 `ConnectTimeout => "connect_timeout"`。
- 文档：`FEATURES.md` R270、`docs/manual.md`、`docs/feature-points/exec-timeout-distinction.md`。

## 验收

- `cargo test -p nexus-runtime --lib exec_open_error_tests`：1 passed（连接超时→`ConnectTimeout` 且「命令尚未开始执行」；连接拒绝→`Unreachable`；远端错误→原样）
- `cargo test -p nexus-cli --lib exec_timeout_distinction`：1 passed（`exit_for(ConnectTimeout)` 与命令超时提示区分）
- `cargo test -p nexus-wire --test compat`：PASS（含新错误码样例）
- `cargo check --workspace`：PASS
- `python3 tools/check.py --self-test` / `--no-license`：结构约束、需求追溯（**219/219**）、许可证 PASS

## 输出示例

连接超时（命令尚未开始）：
```text
$ nexus exec home -- timeout 3
{"error":"connect_timeout","message":"连接 home 超时（5 秒内未建立执行通道，命令尚未开始执行）；检查网络或中继、稍后重试"}
```
命令已启动但未返回：
```text
$ nexus exec home -- sleep 30
{"error":"timed_out","message":"命令已启动，但在 5000 毫秒后仍未返回，已被终止（与连接超时不同）；可试 nexus ssh <节点> 进入常驻会话排查（长任务建议用 sandbox_exec_async / --script）"}
```

## 诚实边界

- 连接超时覆盖建连 / 打开双向流 / 等首帧回应三段（均为 `REQUEST_TIMEOUT = 5s`）；命令一旦在目标节点启动，其超时由 `--timeout` 判定，仍走 `ExecResult.timed_out`。
- 两类超时退出码同为 124（都属"超时"语义），靠 `--json` 的 `error` 字段（`connect_timeout` vs `timed_out`）与文案区分。
- `ErrorCode::ConnectTimeout` 只在 daemon→CLI 的本机控制通道出现；设备间 `Request`/`Response` 协议未改。
