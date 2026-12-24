# R276 一键自建部署与端点自检（P0-2 一键自建）

## 来源

方案文档 §3.2 P0-2：已有 `deploy/discovery` Docker Compose、单二进制
`nexus discovery serve --listen ... --mode self-hosted` 与
`nexus discovery migrate --pin-sha256`，缺引导脚本与端点自检。R276 补齐一键自建路径、
`discovery status` 的可达性/TLS/指纹诊断，以及对应文档与验收记录。

编号说明：R270–R274 已被其它分支占用，R275 为官方托管发现默认，R277/R278 为并行任务；
本需求编号 R276，未改号。

## 行为合同

### 一键自建脚本（`deploy/discovery/selfhost.sh` + `Caddyfile.tmpl`）

- 两条路径：
  1. Docker Compose + Caddy：后端容器只发布 `127.0.0.1:<backend-port>`，Caddy 容器对外
     80/443，自动申请并续期 TLS 证书，反代到后端；
  2. 无 Docker：`nexus discovery serve --listen 127.0.0.1:<backend-port> --mode self-hosted`
     + 本机 `caddy` 读取生成的 Caddyfile。
- 脚本流程：参数校验 → 生成 Caddyfile / Compose 覆盖编排 → 启动后端 → 轮询
  `http://127.0.0.1:<port>/v1/health` 就绪 →（TLS 模式）等待
  `https://<domain>/v1/health` → 提取叶证书 SHA-256 指纹 → 打印迁移命令。
- 默认安全：后端只绑回环；不对外暴露无关端口；不内置域名、ACME 邮箱或任何密钥；邮箱仅
  作为可选 `--email` 传入。
- 失败回滚：后端健康检查不过、TLS 端点未就绪时，清理本次启动的后端进程/容器与 Caddy，
  给出明确错误与日志位置；`--stop` 停止记录在 state 目录 pidfile / Compose 中的服务。
- `--no-tls` 仅用于本机/隔离测试（纯回环 HTTP，不起 Caddy），文档明确不可用于生产。

### 端点自检（`nexus discovery status`）

- CLI 本地对报告中的 `discovery_url` 做只读 `GET /v1/health`，不携带 `X-Nexus-Auth`，
  不读写入网信令记录；建连 / TLS / 响应读取各 5 秒超时。请求的 `Host` 使用端点自身的
  authority（域名，非默认端口时带端口），以兼容 Caddy 按域名匹配站点；TLS 信任库包含
  WebPKI 公共根与 `SSL_CERT_FILE` 指定的私有 CA 根。
- 结果分类互斥且不误报：
  | 状态 | 触发条件 |
  | --- | --- |
  | `ok` | TCP 可达、TLS（如适用）通过、HTTP 2xx 且健康体 `ok: true` |
  | `unreachable` | TCP 连接失败/超时（拒绝连接、网络不可达、DNS 失败） |
  | `tls_error` | TLS 握手失败：链不受信任、过期、主机名不匹配等；TCP 层已建立 |
  | `pin_mismatch` | 握手成功，但叶证书指纹与配置 pin 不一致 |
  | `http_error` | HTTP 状态码非 2xx |
  | `unhealthy` | 2xx 但健康体未返回 `ok: true` |
  | `config_error` | 协议/URL 格式无效 |
  | `not_configured` | 未配置端点，跳过探测，保持原有文案 |
- `--json` 的 `endpoint_check` 透出 `status`、`reachable`、`latency_ms`、`http_status`、
  `tls`（叶证书指纹、`not_after_ms`、配置 pin、错误）、`health`（`ok`/`mode`/`version`）、
  `suggestions`。文本模式追加一行摘要 + 指纹/到期时间/可执行建议。
- 退出码：`ok` / `not_configured` 为 0；其余异常为 `108`（EXIT_UNREACHABLE）。
- 不改 wire 协议：探测与合并结果全部在 CLI 本地完成；`DiscoveryConfigReport` 字段与
  本机控制通道序列化不变，未升 `WIRE_MINOR`。

## 改动清单

- `crates/nexus-cli/src/discovery_check.rs`：探测客户端、TLS/指纹/健康分类、JSON 与文本
  渲染、证书有效期最小 DER 解析；含单元测试（`// covers: R276`）。
- `crates/nexus-cli/src/enrollment.rs`：`discovery_status_output()` 在配置报告上叠加自检结果；
  `migrate` 路径保持原行为。
- `crates/nexus-cli/src/lib.rs`：`discovery status` 响应分支调用自检输出。
- `deploy/discovery/selfhost.sh`、`deploy/discovery/Caddyfile.tmpl`：一键自建脚本与模板；
  `http_port`/`https_port` 由脚本按路径写入，非默认端口同时用于健康检查与迁移命令；
  `skip_install_trust` 避免 Caddy 自动改写系统信任库。
- `docs/discovery-self-hosted.md`、`docs/manual.md`：5 分钟自建、端点自检、离线/无域名说明。
- `crates/nexus-cli/tests/enrollment.rs`：`discovery_status_endpoint_self_check` 场景
  （`covers: R276`）。

## 验收与实测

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
