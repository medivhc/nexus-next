# R189 虚拟网卡地址默认不作直连候选 — 验收条件

背景与实测证据见 [FEATURES.md](../../FEATURES.md) R189 与 PR 描述（hermes-wb↔anchor
经 EasyTier 虚拟地址与中继路径一晚切换 428 次）。

## 可检验条件

| # | 条件 | 证据 | 状态 |
| --- | --- | --- | --- |
| 1 | 隧道接口名（tun/tap/wg/utun/zt/tailscale/ppp）判为虚拟，物理接口名（eth/wlan/en/docker/br/bond）保留 | `metered::tests::tunnel_names_are_virtual_and_physical_names_are_not` | PASS |
| 2 | 虚拟网段只来自虚拟接口；同局域网物理地址不算虚拟；通告侧精确匹配本机虚拟地址 | `metered::tests::virtual_nets_cover_only_virtual_interfaces` | PASS |
| 3 | 主机路由隧道（/32）靠点对点对端地址与经虚拟接口的系统路由识别对端 | `metered::tests::host_route_tunnels_and_overbroad_nets` | PASS |
| 4 | 过宽/链路本地网段（/0、169.254/16、fe80::/10）不参与判定，保守保留真直连 | 同上 | PASS |
| 5 | 需求追溯与结构检查 | `python3 tools/check.py`（189/189） | PASS |
| 6 | hermes-wb/anchor 升级后 diag 无 10.144.144.11 的 direct 路径，固定走中继 | 真机 diag | NOT_RUN（合并后实测） |
| 7 | 同局域网两台物理网卡仍可直连 | 真机 `nexus status` | NOT_RUN（合并后实测） |
| 8 | `--allow-virtual-direct` 打开后恢复旧行为，diag `daemon.start` 记录开关 | 真机 diag | NOT_RUN（合并后实测） |

已知限制：入站经隧道连接不拦截；Windows 不判定；Android 无打开开关。见 FEATURES.md R189。
