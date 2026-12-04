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

本计划只替换既有公网兜底。已有显式规则、硬约束、私有 `.internal` 路由、受管应用规则仍按原来的优先级处理。已知域名的 DNS 拒绝会先拦拨号；只有 IP 的连接没有可靠的域名，不能靠反向 DNS 猜。现阶段不导入 Clash 自定义 DNS、脚本或动态规则，不自动建 Clash 出口。上游 SOCKS5 不可用或不支持 UDP 时不降级直连。

启停本计划时，已打开的连接若出口选择发生变化，会关闭而不是偷偷换路或继续走旧出口。原本选择未变的连接不因这项更新中断。已缓存的普通 DNS 地址仍受缓存生命周期约束；不能用旧 IP 机械地证明新的域名规则生效。验收请检查真实连接记录，而不只看预览。
