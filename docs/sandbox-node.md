# Linux 沙盒节点（实验）
 
本模式适用于不允许 Unix 域套接字、但允许 IPv4 回环 TCP 的 Linux 沙盒。普通 Linux、macOS 和 Windows 默认路径不变。仅对两端都显式设置环境变量的命令生效，使用专用、当前用户拥有的私有数据目录：

    umask 077
    export NEXUS_DATA_DIR="$HOME/.local/share/nexus-sandbox"
    export NEXUS_LOCAL_CONTROL_TCP=1
    nexus daemon --name scout-nexus --relay-only --egress-proxy env

在另一个终端设置同一数据目录和 `NEXUS_LOCAL_CONTROL_TCP=1` 后运行 `nexus join`，由既有管理员批准。不要先执行 `nexus init`，它会新建网络。默认公开入口都不在本变更中新增，仍按现有策略选择中继和碰头服务；自建服务继续使用 `--relay` / `--rendezvous`。不需要 TUN。

- 本机控制入口只绑定 `127.0.0.1` 的临时端口，以私有数据目录中权限为 0600 的端点文件建立双向认证。这个文件的访问权就是本节点的本机管理权限，不能共享数据目录；未认证的连接进不了管理协议。此模式不另外开放 Agent 控制入口。
- 正常退出自动清理端点文件。若发生强制终止，仅在确认旧常驻进程已经停止后清理该目录内的 `ctl.sock.tcp`，再重启。不要与同一目录的普通模式或另一个常驻进程并行运行。
- `--egress-proxy env`（R197）让节点全部出站连接共用已有 HTTP(S) 代理环境变量：iroh 中继、PKARR 碰头与地址发现、发现服务（审批入网申请提交/轮询）、推送与中继健康检查都经同一 HTTP CONNECT 代理，仍不关闭 TLS 校验。也可以直接给地址 `--egress-proxy http://user:pass@host:port`，或 `--egress-proxy off` 显式直连。旧开关 `NEXUS_RELAY_PROXY_FROM_ENV=1` 兼容保留，等价于 `env`。给了代理就必须经代理：代理变量缺失、代理不可达或 CONNECT 被拒都会明确报错，不会静默回退直连。若使用专用 CA 文件，沿用现有 `SSL_CERT_FILE`。必须实测该代理允许中继协议、短码服务与发现服务；本机管理口通过不等于入网通过。
- 本模式不隔离运行在同一 OS 用户身份下的终端。授予宿主机的相同用户权限仍会把该用户能读写的管理凭据一并交给对方。
