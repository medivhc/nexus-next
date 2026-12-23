# 自建发现服务部署与 TLS 配置指南（R123）

Nexus Next 的官方兼容托管发现服务与用户自建发现服务共用同一套代码库和 HTTP 协议。
注意：**官方生产托管发现服务尚未部署**，在正式上线并验证前不会作为默认线上能力宣称；当前可通过本指南自建或本地起服务进行完整入网审批。
托管默认开关（R275）：部署方设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（运行时环境变量，或编译期同名环境变量）后，`official_default_deployed` 变为 `true`，未显式给 `--discovery` 且未 `--no-discovery` 的管理设备会默认使用该地址；只接受 HTTPS（回环地址允许 HTTP 供本机测试）。未设置时行为与旧版一致（默认关闭）。首装引导隐私说明、`--no-discovery` 出站零请求验收与诚实边界见 [privacy-discovery.md](privacy-discovery.md)。

## 信任边界
- 发现服务只中转入网信令与网络碰头记录，**不承载用户数据面流量**。
- 发现服务属于**不可信中转**：无法签发 `MembershipGrant`、无法修改 `SignedRoster`、无法冒充私有网络。
- 不提供任何网络列表枚举端点（`GET /v1/networks` 固定返回 `404`）。
- 管理员接口要求网络根密钥 PoP 签名（`X-Nexus-Auth`）；申请设备查询裁决要求设备私钥 PoP 签名，防止第三方窥探。
- 同端口继续兼容 `/pkarr/*`（R62 短加入码）。

## Docker 容器部署
```bash
cd deploy/discovery
docker compose up -d --build
curl http://127.0.0.1:8080/v1/health
```

## 单二进制直接启动（无需 Docker）
已编译的 `nexus` 可直接作为发现服务运行（官方兼容模拟与自建共用同一子命令）：
```bash
nexus discovery serve --listen 0.0.0.0:8080 --mode self-hosted
# 或官方兼容协议模式（用于兼容测试）：
# nexus discovery serve --listen 0.0.0.0:8080 --mode hosted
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

## 发现服务迁移与离线行为
- `nexus discovery migrate <new-url>` 在新端点确认发布签名碰头记录后切换默认地址。发布失败时仍可使用原配置。迁移沿用原网络根、签名名册和设备授权。
- 新邀请使用新端点。旧端点保持上线期间，管理员仍可处理已发邀请产生的申请。迁移命令同时报告现有成员的名册通知情况。
- 申请在有效期内，申请端会重新检查审批状态，管理员端会重投已保存的裁决。发现服务重启时，待审设备会重新提交原签名申请。
- 已获批且授权未过期的设备可继续连接与重连。过期授权或已被撤销设备会被执行点拒绝。

## 验收与参考
- 完整规格与环境验收记录见 [docs/feature-points/device-enrollment-discovery.md](feature-points/device-enrollment-discovery.md)。
- 隔离端到端验证脚本：`tools/enrollment_netns_e2e.py`（Linux `netns`）、`tools/enrollment_docker_e2e.py`（Docker 容器隔离）、`tools/android_enrollment_e2e.py`（Android 14 容器）。
- `--no-discovery` / 托管默认出站零请求验收：`tools/no_discovery_egress_check.py`（R278，回环哨兵计数 + 可选 netns；真实 tcpdump 抓包 NOT_RUN）。
