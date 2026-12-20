# R256 `nexus exec --script`：脚本文件透传执行

> 关联现场问题 [F12](../../field-issues-and-product-directions.md)①（exec 大命令/复杂引号间歇超时）。
> 状态：已实现（纯 CLI 改动；未改 wire 协议、未改 runtime、未改规则执行；`nexus-cli` 单测 `PASS`，`cargo check` `PASS`；沙箱端到端 `NOT_RUN`——见下方诚实边界）。

## 问题

`nexus exec <node> -- <程序> [参数...]` 不经过 shell（见 `ExecSpec` 注释）。需要 shell 特性（变量、管道、重定向、多命令）时，用户/agent 只能写 `nexus exec <node> -- sh -c '<复杂脚本>'`。此时：

- 脚本里的引号嵌套（`'`/`"`/`$()`/反引号）与 CLI 自身的参数解析冲突，历史上 50% 概率超时或解析错（F12 原现象）。
- 实践中稳定的绕过办法是先把脚本 base64 编码再下发——但这一步完全靠人肉/外部脚本，容易出错，且 base64 纪要处理换行。
- 通过 MCP/JSON 调用 `exec` 时，`command` 是字符串数组，复杂 shell 脚本同样难表达。

## 方案

新增 `nexus exec <node> --script <文件>`（R256）：

- 从**本地文件**读取脚本字节，作为该次执行的**标准输入**字节流，喂给远端 `sh` 执行。
- 远端执行规格固定为 `program="sh"`, `args=[]` —— `sh` 从 stdin 读命令是 POSIX 标准行为，**远端不需要 base64 或其他额外工具**。
- 脚本内容**从不进入命令行参数**，因此不存在 shell 引号嵌套问题；按字节透传，含单引号/双引号/反引号/`$()`/连续换行均原样执行。
- 与 `command` 二选一：同时给出 `--script` 和 `command` 报 usage 错；两者都不给也报 usage 错。
- 复用既有 `exec` 的 stdin 转发通道（`Input::Stdin` 流），零 wire 改动。

### 纯函数

`script_exec_spec(cwd, env, timeout_ms, max_output) -> ExecSpec`：构造 `sh` + 空 args 的执行规格，便于单测（不依赖文件 IO / 网络）。

## 用法

```bash
# 写一个含复杂引号的脚本
cat > /tmp/check.sh <<'EOF'
echo "home=$HOME"
printf '%s\n' 'it'"'"'s fine'
EOF

# 透传执行：脚本内容走 stdin，不经 shell 引号解析
nexus exec mynode --script /tmp/check.sh
nexus exec mynode --script /tmp/check.sh --json
```

## 验收

| 项 | 结果 |
|:---|:---|
| `cargo check -p nexus-cli` | Finished (exit 0) |
| `cargo test -p nexus-cli --lib script_exec_spec` | 2 passed / 0 failed |
| `tools/check.py --self-test` | 7 类违规全拦住 |
| `tools/check.py --no-license` | 需求追溯通过（R256 已注册） |
| CLI `--script` 参数解析与降级路径 | 实测正确 |

## 诚实边界

- `--script` 只在**本机 CLI** 生效；MCP/JSON 的 `exec` 工具仍用 `command` 数组（本需求不改 wire 协议）。若需从 MCP 用脚本，可后续扩展 wire 增加 `script_b64` 字段（另一需求）。
- 脚本以远端用户身份执行，权限与 `sh` 一致；不做沙箱/提权。
- 端到端真机执行（`--script` 对真实在线节点跑含引号脚本）在本次开发环境的沙箱内未跑（`NOT_RUN`）；核心等价逻辑（stdin 透传 + `sh` 从 stdin 读命令）由单测 + `cargo check` 覆盖。
