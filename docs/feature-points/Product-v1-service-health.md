# R119 发布服务健康检查

由需要使用服务的人手动检查一次，再查看这项观测。

```sh
nexus service health home/web --probe
nexus service health home/web --json
```

查询已有观测不访问服务端口。调用通过既有 `svc.connect@home/svc/web` 权限校验，仍可随名册撤销而失效。浏览器可以读取被授权服务在发布节点的观测。设备离线或测不到时界面显示未知。只有连接失败且所有已知候选中继都有失败观测时，结果才标注中继不可用。

HTTP 发布方在本机登记一个专门用于健康检查的 HEAD 路径。没有设置时只检查 TCP 建连。

管理界面和网页节点在 HTTP 服务未登记检查路径时，会在耗时下方直接写明只测了建连、首字节和总耗时因此为“未测”，并给出登记命令；不依赖悬停提示（Android 触屏没有悬停）。

```sh
nexus publish web --port 8080 --proto http
nexus service health-check web --http-path /health
```

HTTP 成功以 2xx 状态为准。检查不会跟随重定向。响应正文、Cookie 和其他响应头不会进入健康结果。没有合适探针的 UDP 服务显示未知。对于可用明确请求验证的 UDP 服务，发布方可以登记少量无敏感信息的请求和精确回应。

```sh
nexus service health-check game --udp-request-hex 70696e67 --udp-response-hex 706f6e67
nexus service health-check game --clear
```

- `connect_ms` 是从发起者视角建立授权服务连接的耗时。发起者等待名册同步或即时审批的时间也会计入。发布方自己的观测只包含本机服务连接。它和 `nexus path` 的节点 RTT 分开。
- HTTP `ttfb_ms` 从发出检查请求到收到首字节事件；`total_ms` 到该次 HEAD 检查完成。对 UDP，只有发出已配置的探针并收到吻合的回应才产生往返时间。
- `source` 是观测节点，`observed_at` 是 Unix 毫秒。成功或失败的观测保留五分钟，过期的测量值为空。配置更新、重新发布和发布节点重启使原有临时观测失效。
- 每个发布节点按两秒单服务间隔、四条并发以及每分钟 24 次限制探测；观测到计费链路时，发起侧和发布侧各按每分钟 6 次限制探测。未启动持续采样。旧版节点会返回版本错误。

自动化入口为 `cargo test --locked -p nexus-cli --test service_health`，HTTP 时序、失效和预算的单元断言位于 `cargo test --locked -p nexus-runtime service_health`。
