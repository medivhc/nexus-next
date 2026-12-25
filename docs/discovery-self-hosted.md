# 自建发现服务部署与 TLS 配置指南（R123）

Nexus Next 的官方兼容托管发现服务与用户自建发现服务共用同一套代码库和 HTTP 协议。
注意：**官方生产托管发现服务尚未部署**，在正式上线并验证前不会作为默认线上能力宣称；当前可通过本指南自建或本地起服务进行完整入网审批。

## 信任边界
- 发现服务只中转入网信令与网络碰头记录，**不承载用户数据面流量**。
- 发现服务属于**不可信中转**：无法签发 `MembershipGrant`、无法修改 `SignedRoster`、无法冒充私有网络。
- 不提供任何网络列表枚举端点（`GET /v1/networks` 固定返回 `404`）。
- 管理员接口要求网络根密钥 PoP 签名（`X-Nexus-Auth`）；申请设备查询裁决要求设备私钥 PoP 签名，防止第三方窥探。
- 同端口继续兼容 `/pkarr/*`（R62 短加入码）。

## 一键自建（R276，暂停开放）

实验脚本 `deploy/discovery/selfhost.sh` 暂只支持 `--help` / `-h`；所有启动、停止、
覆盖编排和网络探测操作在任何副作用前明确失败。不会接管或清理已有服务。
待验证容器反代、进程/编排归属、失败回滚及 TLS 信任后再开放。已有手动管理接口保持原样。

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

## 查看发现服务配置：`nexus discovery status`

只读取常驻程序配置报告，保持原有文本及 JSON 结构和退出语义，不因配置的远端离线而
失败，不发起 CLI 端点连接。R276 实验端点自检暂不提供用户入口，待授权、出站策略及
信任验证完成后再开放。

## 发现服务迁移与离线行为
- `nexus discovery migrate <new-url>` 在新端点确认发布签名碰头记录后切换默认地址。发布失败时仍可使用原配置。迁移沿用原网络根、签名名册和设备授权。
- 新邀请使用新端点。旧端点保持上线期间，管理员仍可处理已发邀请产生的申请。迁移命令同时报告现有成员的名册通知情况。
- 申请在有效期内，申请端会重新检查审批状态，管理员端会重投已保存的裁决。发现服务重启时，待审设备会重新提交原签名申请。
- 已获批且授权未过期的设备可继续连接与重连。过期授权或已被撤销设备会被执行点拒绝。

## 验收与参考
- 完整规格与环境验收记录见 [docs/feature-points/device-enrollment-discovery.md](feature-points/device-enrollment-discovery.md)。
- 隔离端到端验证脚本：`tools/enrollment_netns_e2e.py`（Linux `netns`）、`tools/enrollment_docker_e2e.py`（Docker 容器隔离）、`tools/android_enrollment_e2e.py`（Android 14 容器）。
