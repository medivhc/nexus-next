# 自建发现服务部署与 TLS 配置指南（R123）

Nexus Next 的官方兼容托管发现服务与用户自建发现服务共用同一套代码库和 HTTP 协议。
注意：**官方生产托管发现服务尚未部署**，在正式上线并验证前不会作为默认线上能力宣称；当前可通过本指南自建或本地起服务进行完整入网审批。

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
若使用私有 CA 或自签证书，可在管理员执行迁移或配置时记录固定证书 SHA-256 指纹：
```bash
nexus discovery migrate https://discovery.example.com --pin-sha256 <64-hex-sha256>
```

## 发现服务迁移与离线行为
- 执行 `nexus discovery migrate <new-url>` 只更新发现端点并发布新的已签名网络碰头记录，**不会改变 `network_id`（网络根公钥）**，也不会使现有 `MembershipGrant` 或 `SignedRoster` 失效。
- 已有节点在收到新端点前仍可沿缓存授权与直连/中继保持会话；迁移命令会如实报告可达与暂不可达节点，不宣称无信令路径下的零接触迁移。
- 发现服务不可用时，已获批且授权未过期的设备可继续连接与重连；过期授权或已被撤销设备在执行点严格 fail-closed。

## 验收与参考
- 完整规格与环境验收记录见 [docs/feature-points/device-enrollment-discovery.md](feature-points/device-enrollment-discovery.md)。
- 隔离端到端验证脚本：`tools/enrollment_netns_e2e.py`（Linux `netns`）、`tools/enrollment_docker_e2e.py`（Docker 容器隔离）、`tools/android_enrollment_e2e.py`（Android 14 容器）。
