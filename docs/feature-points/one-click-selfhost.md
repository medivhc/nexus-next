# R276 一键自建部署与端点自检（P0-2 一键自建）

## 来源

方案文档 §3.2 P0-2：已有 `deploy/discovery` Docker Compose、单二进制
`nexus discovery serve --listen ... --mode self-hosted` 与
`nexus discovery migrate --pin-sha256`，缺引导脚本与端点自检。R276 补齐一键自建路径、
`discovery status` 的可达性/TLS/指纹诊断，以及对应文档与验收记录。

编号说明：R270–R274 已被其它分支占用，R275 为官方托管发现默认，R277/R278 为并行任务；
本需求编号 R276，未改号。

## 当前行为合同（安全隔离）

- R276 实验脚本仅接受单独的 `--help` 或 `-h`；启动、停止、修改状态与网络操作全部拒绝，不接管已有服务。
- `nexus discovery status` 只读取配置报告，保持旧文本、JSON 与退出语义，不探测端点；实验自检代码保留供独立测试，不提供 CLI 入口。
- 重新开放：须先实现 Compose 项目隔离与容器服务寻址、可信健康检查、进程身份与原子状态、错误及信号回滚、模板验证、证书验证与出站策略授权，并通过真实 Docker 和负向用例。无生产部署授权。
- 本轮验收：真实/仿真端点停止后配置读取成功，JSON 不新增 `endpoint_check`；Linux 脚本帮助成功，所有启动/停止模式拒绝且不创建状态目录。实际测试结果由新 CI 确认。

## 验收与实测

> 以下是暂停之前的历史实验记录，不代表当前功能可用或通过本轮验收。

> 2026-12-24，基线 `origin/main@677a827`（分支 `feat/r276-oneclick-selfhost-v2`），本机 Linux（2 vCPU / 4 GiB，cargo/rustc 1.100.1，Caddy v2.11.7，OpenSSL 3.x）；未在 boxd VM 内执行。以下命令与结果均真实执行。

- 编译检查：`cargo check -p nexus-cli --all-targets` 通过，0 错误。
- 定向单测：`cargo test -p nexus-cli --lib discovery_check` 11 passed / 0 failed（含证书 DER notAfter 解析、Host authority、5 秒响应体超时）。
- 入网仿真/真实场景：`cargo test -p nexus-cli --test enrollment discovery_status_endpoint_self_check` 2 passed / 0 failed（真实二进制 + 真实 self-hosted 发现服务，覆盖 HTTP 健康探测）。
- 静态检查：`python3 tools/check.py --no-license` 通过（230/230 条需求已实现并有测试）；`python3 tools/check.py --no-license --self-test` 通过。
- 脚本语法：`bash -n deploy/discovery/selfhost.sh` 通过。
- 真实二进制 E2E（单二进制 + 本机 Caddy，域名 `discovery.localhost`，Caddy 内部 CA，自定义端口 38180/38443，后端回环 38182）：
  - `selfhost.sh --mode binary --domain discovery.localhost --caddy-http-port 38180 --caddy-https-port 38443` 启动成功：后端仅监听 `127.0.0.1:38182`，Caddy 监听 38180/38443，HTTPS 健康检查通过，打印的叶证书指纹与 `openssl` 一致，并输出迁移命令。
  - `discovery status --json`：`ok`（TLS pin 匹配、`not_after_ms` 正确、health ok、退出码 0）；`discovery status` 文本输出含耗时/模式/协议版本/指纹/到期时间。
  - 去掉 `SSL_CERT_FILE` 后为 `tls_error`（108）；轮换 Caddy 叶证书后为 `pin_mismatch`（108，给出新指纹与迁移建议）；`discovery migrate --pin-sha256 <新指纹>` 后恢复 `ok`。
  - 后端替换为返回 503 / `{"ok":false}` 的本地服务后分别为 `http_error` / `unhealthy`（均 108）；停掉 Caddy 后为 `unreachable`（108，`reachable=false`）。
  - `--no-tls` 启动、健康检查与 `--stop` 通过；后端健康失败与 HTTPS 未就绪两种失败场景均回滚启动的进程、清理 pidfile 并释放端口（退出码 1）。
- Docker Compose 路径：当前环境没有 docker，**NOT_RUN**（未执行 `docker compose up`）。
- 公网真实域名 ACME 签发、80/443 公网防火墙与证书自动续期：**NOT_RUN**（无公网环境）。

## 诚实边界

- 未在真实公网 VPS 验证 Caddy 公网 CA 签发、80/443 防火墙放行与证书自动续期；
  脚本的 Docker/Caddy 路径未在 Docker 环境实测。
- 私有 CA 已在本机用 Caddy 内部 CA + `SSL_CERT_FILE` 实测（`discovery status` 与迁移均通过）；
  未覆盖离线环境自定义私有 CA 的全链路。
- 指纹提取依赖 `openssl s_client` 能完成握手；握手失败时脚本给出手工复核命令。
- 探测只打 `/v1/health`，不校验入网信令投递、不替代 `enroll` 流程端到端验收。
- 证书到期时间由 CLI 内置最小 DER 解析提取；非标准扩展字段不解析。
- `migrate` 后旧设备不断连/授权不作废沿用既有 R123 语义（名册通知与缓存授权），本分支
  未新增授权迁移路径；复用现有场景测试覆盖。

## 遗留与合并注意

- 与 R275（官方托管发现默认）可能同触 `docs/discovery-self-hosted.md`、`docs/manual.md`
  发现服务章节与 `FEATURES.md`；合入时以各自段落为准，避免覆盖状态文案。
- `crates/nexus-cli/tests/enrollment.rs` 场景头 `covers` 已含 R122/R123，新增场景单独标注
  R276，未改动既有断言。
