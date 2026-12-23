# R271 成员中继端口冲突处理（F7）

同机锚点与成员中继默认使用 3340，发生真实 AddrInUse 时，未给 `--relay-bind` 才以同 IP、端口 0 请求 OS 空闲端口。实际地址在成功后输出，按该地址登记；明确传入包括默认地址均不换端口。其他启动错误不重试或误报。iroh 1.4.1 HTTP 监听失败的 `SpawnError::BindTcpListener` 保留原 io::Error 类型；只有启动成功后才设置 serving。未改 wire。

## 验收（boxd VM 内完成，已合并 main）

- `cargo test -p nexus-cli --lib relay_bind_tests`：**2 passed / 0 failed**
  - `occupied_port_only_retries_when_implicit`：真实 OS 分配端口的 TCP listener 被持有时，显式冲突失败并不发布状态，隐式冲突使用另一个实际可连接端口，shutdown 清状态。
  - `cli_distinguishes_implicit_and_explicit_default`：CLI 区分未指定 `--relay-bind` 与显式指定（含默认值）。
- 非 AddrInUse 错误不重试、不误报；`cargo check -p nexus-cli`：PASS；`python3 tools/check.py --no-license`：PASS。
- 诚实边界：GitHub Full CI / 真机未单独复测；本验收基于 boxd VM 内本地单测与门禁。
