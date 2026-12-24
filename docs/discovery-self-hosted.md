# 自建发现服务部署与 TLS 配置指南（R123）

Nexus Next 的官方兼容托管发现服务与用户自建发现服务共用同一套代码库和 HTTP 协议。
注意：**官方生产托管发现服务尚未部署**，在正式上线并验证前不会作为默认线上能力宣称；当前可通过本指南自建或本地起服务进行完整入网审批。

## 信任边界
- 发现服务只中转入网信令与网络碰头记录，**不承载用户数据面流量**。
- 发现服务属于**不可信中转**：无法签发 `MembershipGrant`、无法修改 `SignedRoster`、无法冒充私有网络。
- 不提供任何网络列表枚举端点（`GET /v1/networks` 固定返回 `404`）。
- 管理员接口要求网络根密钥 PoP 签名（`X-Nexus-Auth`）；申请设备查询裁决要求设备私钥 PoP 签名，防止第三方窥探。
- 同端口继续兼容 `/pkarr/*`（R62 短加入码）。

## 5 分钟一键自建（R276）

`deploy/discovery/selfhost.sh` 提供可复现的一键自建：生成配置、启动后端、等待
`/v1/health` 就绪、打印叶证书指纹与下一步迁移命令；后端失败会回滚本次启动的进程/容器。
脚本不内置域名、邮箱或任何密钥。

### 路径一：Docker Compose + Caddy（推荐，有 Docker 的 VPS）
```bash
cd deploy/discovery
./selfhost.sh --domain discovery.example.com --email admin@example.com
```
- 后端容器只把 `127.0.0.1:8080` 发布到回环；Caddy 作为唯一对外入口，自动申请并续期
  TLS 证书，反代到后端。
- 脚本等待 `https://discovery.example.com/v1/health` 就绪后，输出叶证书 SHA-256 指纹与：
  ```bash
  nexus discovery migrate https://discovery.example.com --pin-sha256 <指纹>
  ```

### 路径二：无 Docker，单二进制 + 本机 Caddy
```bash
./selfhost.sh --mode binary --domain discovery.example.com --binary /usr/local/bin/nexus
```
- `nexus discovery serve` 只绑 `127.0.0.1:8080`；本机 `caddy` 读取脚本生成的 Caddyfile
  反代对外。缺 Docker 或本机缺 caddy 时脚本会明确报错，不静默降级成裸 HTTP。

### 常用选项
| 选项 | 说明 |
| --- | --- |
| `--domain <域名>` | 对外发现服务域名；TLS 模式必填 |
| `--mode docker\|binary` | 部署路径；`auto`（默认）在有 docker 时用 docker，否则用单二进制 |
| `--backend-port <端口>` | 后端回环端口（默认 8080），仅绑 127.0.0.1 |
| `--caddy-http-port <p>` | Caddy HTTP 端口（默认 80；单二进制模式由 Caddy 直接监听，Docker 模式映射到容器 80） |
| `--caddy-https-port <p>` | Caddy HTTPS 端口（默认 443；单二进制模式由 Caddy 直接监听，Docker 模式映射到容器 443） |
| `--email <邮箱>` | 可选 ACME 联系人邮箱；不提供则不写入 Caddy 全局配置 |
| `--no-tls` | 纯回环 HTTP，不起 Caddy；仅限本机/隔离测试，**不可用于生产** |
| `--state-dir <目录>` | 生成的 Caddyfile、pidfile 与覆盖编排文件目录（默认 `./.nexus-selfhost`） |
| `--stop` | 停止本次启动的后端与 Caddy |

### 防火墙与端口
- 公网只需放行 Caddy 的 `80`（HTTP 跳转/证书校验）与 `443`；后端 `8080` 只监听回环，
  **不要**在防火墙或 Compose 里对外暴露。
- 域名必须先解析到本机 IP，Caddy 才能通过 Let's Encrypt / ZeroSSL 完成 HTTP-01 / TLS-ALPN
  签发；证书续期由 Caddy 自动完成，无需手动操作。

### 离线环境 / 无域名
- 没有公网域名或无法外联 CA 时，Caddy 无法自动签发公网证书；脚本提供 `--no-tls` 仅用于
  本机或隔离网络测试。私有 CA 场景：在各端设置 `SSL_CERT_FILE` 指向信任的 PEM 证书包，
  并自行在反代层终止 TLS。`nexus discovery status` 的端点自检同样会加载 `SSL_CERT_FILE`
  中的根证书；Caddy 模板默认 `skip_install_trust`，不会自动改写系统信任库。
- 离线环境不要把回环 HTTP 地址通过端口映射暴露到不可信网络。

## 手动：Docker 容器部署
```bash
cd deploy/discovery
docker compose up -d --build
curl http://127.0.0.1:8080/v1/health
```

## 手动：单二进制直接启动（无需 Docker）
已编译的 `nexus` 可直接作为发现服务运行（官方兼容模拟与自建共用同一子命令）：
```bash
nexus discovery serve --listen 127.0.0.1:8080 --mode self-hosted
# 或官方兼容协议模式（用于兼容测试）：
# nexus discovery serve --listen 127.0.0.1:8080 --mode hosted
```

## TLS 与固定信任配置（Pinned Trust）
生产环境建议在前端使用 Caddy / Nginx 终止 TLS 1.3 并反向代理至 `127.0.0.1:8080`：
```caddyfile
discovery.example.com {
    reverse_proxy 127.0.0.1:8080
}
```
客户端会校验 TLS 证书信任链、有效期和主机名。使用私有 CA 时，在各端常驻程序的环境中设置 `SSL_CERT_FILE` 指向信任的 PEM 证书包。可以在管理员配置发现端点时额外锁定服务端叶证书的 SHA-256 指纹。
```bash
# 由服务端已知的证书文件计算指纹
openssl x509 -in discovery-server.pem -noout -fingerprint -sha256
nexus discovery migrate https://discovery.example.com --pin-sha256 <sha256>
```

固定指纹会随签名邀请传给申请设备。续签或更换叶证书后，请更新管理员配置并重新签发仍需使用的邀请。容器或本机隔离测试可直接使用 HTTP。

## 端点自检：`nexus discovery status`（R276）

`nexus discovery status` 在展示配置报告之外，由 CLI 本地对已配置的发现端点做一次只读
`GET /v1/health` 探测，区分以下情况并在文本/`--json` 输出里给出建议：

| 自检状态 | 含义 | 典型处理 |
| --- | --- | --- |
| `ok` | 可达且健康检查 `ok: true` | 无需处理 |
| `unreachable` | TCP 连接失败/超时（拒绝连接、网络不可达、DNS 失败） | 核对主机/端口与防火墙、安全组；`curl -v <地址>/v1/health` 复核 |
| `tls_error` | TLS 握手失败：证书链不受信任、过期、主机名不匹配等 | 检查 Caddy 签发/续期与证书链；私有 CA 配置 `SSL_CERT_FILE` |
| `pin_mismatch` | 握手成功但叶证书指纹与配置的固定 pin 不一致 | 续签/换证书后用新指纹 `migrate --pin-sha256 <新指纹>` 更新 |
| `http_error` | HTTP 状态码非 2xx | 检查后端 discovery 进程与反代转发 |
| `unhealthy` | 2xx 但健康检查未返回 `ok: true` | 查看服务日志，确认运行的是兼容版本 |
| `config_error` | 地址协议/格式无效 | 检查 `http://`/`https://` 前缀与主机名 |

- `--json` 的 `endpoint_check` 字段透出 `status`、`reachable`、`latency_ms`、`http_status`、
  `tls`（叶证书指纹、到期时间、配置 pin、错误）、`health`（`ok`/`mode`/`version`）与
  `suggestions`。
- 未配置端点时保持原有文案，不做探测。
- 探测不携带 `X-Nexus-Auth`，不读写入网信令记录；建连/TLS/响应读取各 5 秒超时。
- 自检异常（不可达、TLS 错误、指纹不匹配等）退出码为 `108`；未配置或正常为 `0`。

## 发现服务迁移与离线行为
- `nexus discovery migrate <new-url>` 在新端点确认发布签名碰头记录后切换默认地址。发布失败时仍可使用原配置。迁移沿用原网络根、签名名册和设备授权。
- 新邀请使用新端点。旧端点保持上线期间，管理员仍可处理已发邀请产生的申请。迁移命令同时报告现有成员的名册通知情况。
- 申请在有效期内，申请端会重新检查审批状态，管理员端会重投已保存的裁决。发现服务重启时，待审设备会重新提交原签名申请。
- 已获批且授权未过期的设备可继续连接与重连。过期授权或已被撤销设备会被执行点拒绝。

## 验收与参考
- 完整规格与环境验收记录见 [docs/feature-points/device-enrollment-discovery.md](feature-points/device-enrollment-discovery.md)。
- 隔离端到端验证脚本：`tools/enrollment_netns_e2e.py`（Linux `netns`）、`tools/enrollment_docker_e2e.py`（Docker 容器隔离）、`tools/android_enrollment_e2e.py`（Android 14 容器）。
