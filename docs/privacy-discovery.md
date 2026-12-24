# 发现服务隐私边界、默认开关与出站验收（R278，P0-4）

## 信任边界

Nexus 的发现服务（无论官方托管还是用户自建）只负责**入网审批信令**与**网络碰头记录**：

- 中转：网络碰头记录（`/v1/networks/<id>/record`）、入网申请（`/v1/networks/<id>/requests`）、裁决投递。
- **不承载、不查看用户数据面流量**：设备间的终端、文件、代理等流量直连或经中继/转接，不经过发现服务。
- 发现服务是**不可信中转**：无法签发 `MembershipGrant`、无法修改签名名册、无法冒充私有网络；不提供网络枚举端点（`GET /v1/networks` 固定 `404`）。
- 管理侧发布记录、申请侧查询裁决均要求网络根/设备私钥 PoP 签名（`X-Nexus-Auth`），第三方无法窥探队列。

## 默认开关与解析顺序

| 配置 | 行为 |
| --- | --- |
| 未设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（默认） | 官方托管默认**未部署**（`official_default_deployed=false`），行为与旧版一致：不联系任何托管端点 |
| 设置了合法 HTTPS 地址（回环 `127.0.0.1`/`localhost`/`[::1]` 允许 HTTP 供本机测试） | 托管默认已部署；未显式配置发现服务时自动使用 |
| `nexus daemon --no-discovery` | 关闭托管默认：即使环境变量已设置，本机也不自动回退到官方托管端点；显式 `--discovery` 与已持久化地址不受影响 |
| `nexus enroll invite/request --discovery <地址>` | 显式地址始终优先于托管默认 |
| `nexus discovery migrate <地址>` | 已持久化/已发布的发现服务地址始终优先于托管默认 |

解析顺序（`enroll invite`）：显式 `--discovery` > 本机已配置/已持久化地址 > 官方托管默认（仅已部署且未 `--no-discovery`）> 不带发现服务地址。

## 首装引导中的隐私说明

- 当本次将默认使用官方托管发现时，`nexus init`、`nexus join`、`nexus enroll request` 的文本输出会打印信任边界说明；`--json` 输出带稳定字段 `official_hosted`（布尔，CLI 输出字段，不进 wire 协议）。
- 未启用官方托管（未部署、显式 `--discovery`、已持久化地址、`--no-discovery`）时：不打印托管说明，`official_hosted=false`；既有输出字段语义不变。
- 文档与文案中的逃生路径：`--no-discovery` 完全关闭托管默认，或 `--discovery <自建地址>` / `nexus discovery migrate <自建地址>` 切换到自建（见 [discovery-self-hosted.md](discovery-self-hosted.md)）。

## 可重复的出站验收

仓库内置脚本：`tools/no_discovery_egress_check.py`（R278）。它在回环起一个记录型哨兵 HTTP 发现服务，用真实 `nexus` 二进制与临时 HOME/data-dir 跑三条路径：

1. **对照**：配置 `NEXUS_OFFICIAL_DISCOVERY_URL=<哨兵>`、不带 `--no-discovery` → `enroll invite` 必须让哨兵收到 ≥1 个请求（证明哨兵有效、默认路径确实联系托管端点），邀请 `discovery_url` 为哨兵地址、`official_hosted=true`。
2. **关闭**：同一哨兵地址、daemon 带 `--no-discovery` → `init` / `enroll invite` 全程哨兵 **0 个请求**，邀请不带发现服务地址、`official_hosted=false`。
3. **未部署**：不设置环境变量 → 同样 0 个请求，行为与旧版一致。
4. **netns 隔离**（需要 root + `unshare`）：在无外网的网络命名空间内启动并尝试联系哨兵，哨兵 0 个请求；非 root 或无 `unshare` 时记为 `NOT_RUN`/`SKIPPED`。R278 实测 VM（root + `unshare`）内该路径 PASS：隔离命名空间内哨兵 0 请求，邀请因端点不可达而失败。

运行：

```bash
python3 tools/no_discovery_egress_check.py --bin ./target/debug/nexus
# 保留临时目录便于排查：加 --keep-tmp；跳过 netns：加 --skip-netns
```

## 诚实边界（未覆盖项）

- **真实网卡抓包 NOT_RUN**：验收环境（boxd VM）没有 `tcpdump`/`strace`，本验收是「回环哨兵请求计数 + 可选 netns 隔离」级别，不是对全部出站流量的包级审计。
- `--no-discovery` 是常驻程序启动参数；CLI 侧通过 `DiscoveryStatus` 推断托管默认是否可用，不读取 daemon 内存中的运行时标志。
- 官方生产托管实例与域名尚未提供：本需求只交付开关、默认解析、首装说明与出站验收工具；生产部署由部署方设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（HTTPS）并完成 TLS 反代。
- 离线/缓存续连行为的回归由 `tools/enrollment_netns_e2e.py`、`tools/enrollment_docker_e2e.py` 与 `nexus-testkit` 仿真覆盖（发现服务宕机期间已获批设备凭本地缓存授权续连，过期/撤销后 fail-closed）。
