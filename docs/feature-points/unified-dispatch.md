# 统一分流试用和验收

关联 R100、R107、R150、R155。此文说明 PR #114 的试用范围，不是已发版功能。

## 选择、启停与回退

准备两个已独立运行且固定出口的本机 SOCKS5 监听。不要让它们共用会临时切换的全局代理组。示例地址与域名是测试值，不代表真实节点已验证：

```json
{
  "rules": [
    "DOMAIN,example.test,JP",
    "DOMAIN-SUFFIX,internal-demo.test,US",
    "MATCH,REJECT"
  ],
  "fixed_socks5": [
    { "group": "JP", "address": "127.0.0.1:18081" },
    { "group": "US", "address": "127.0.0.1:18082" }
  ]
}
```

- `nexus route preview-unified ./routes.json` 只检查和预览，不修改网络行为。
- `nexus route enable-unified ./routes.json` 由本机控制者启用；无效计划全部拒绝，保留旧计划。
- `nexus route unified-status` 显示是否启用，不证明代理监听或节点可达。
- `nexus route explain example.test:443` 显示当前计划选了哪条规则或终止 MATCH；连接诊断只报告交给了哪个上游，无法证明 SOCKS5 下游选了哪个节点。
- `nexus route disable-unified` 恢复原来的公网默认路由；不删除已有普通规则。重启后保留已提交的状态。

本计划只替换既有公网兜底。已有显式规则、硬约束、私有 `.internal` 路由、受管应用规则仍按原来的优先级处理。已知域名的 DNS 拒绝会先拦拨号；只有 IP 的连接没有可靠的域名，不能靠反向 DNS 猜。现阶段不导入 Clash 自定义 DNS、脚本或动态规则，不从完整 Clash 订阅自动启动出口。上游 SOCKS5 不可用或不支持 UDP 时不降级直连。

启停本计划时，已打开的连接若出口选择发生变化，会关闭而不是偷偷换路或继续走旧出口。原本选择未变的连接不因这项更新中断。已缓存的普通 DNS 地址仍受缓存生命周期约束；不能用旧 IP 机械地证明新的域名规则生效。验收请检查真实连接记录，而不只看预览。

## 生成固定出口（试用）

`python3 tools/prepare_unified_outlets.py inventory.json 私有目录` 从可信的静态 JSON 生成独立配置和配套 `routes.json`，不修改运行中的网络。JSON 由 `rules`（上文同格式）和 `outlets` 组成；每个出口填 `group`、`listen_port`、上游字面 IP `host` 与 `port`。这一步仅支持无需认证的静态 SOCKS5 上游，不导入订阅、代理组规则、远端 API 或监听定义。每个 Clash 配置只有一个上游，不另作路由裁决。

先用 Nexus 的 `preview-unified` 验证生成的规则，再分别用每个专属目录启动 Clash 并确认监听，最后显式启用。端口由操作者选定；本工具不会管理进程、迁移旧计划或自动回退。不要覆盖已有运行目录。远端上游的可达性并未由配置生成保证。

Linux 试用也可用 `python3 tools/run_unified_outlets.py --clash-rs /本机/可信二进制 --nexus /本机/Nexus二进制 inventory.json 私有目录` 统一启动这批出口。先由同一份 Nexus 编译器做只读预检，规则不支持或引用未绑定组就不启动；仅当每个独立子进程确实拥有对应的 IPv4 回环监听且 SOCKS5 握手成功时，才输出候选计划；启动失败会清理候选进程，不碰现有计划。随后仍需由用户验证并显式启用。请在停止启动器前先禁用使用它的统一分流计划；若先停止进程，已启用的策略会继续拒绝对应流量，而不是降级直连。握手不证明上游可达，不做系统服务或重启恢复。

管理页可以从只读预检继续到显式启用：必须确认流量路径可能改变，核心会检查原计划内容、策略版本和是否重启。失效预览不能覆盖现有设置。这里仍不探测上游，不会启动 Clash 或替你检查公开网络可达。
