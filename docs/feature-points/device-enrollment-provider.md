# R123 自建入网发现服务

同一份 `nexus-discovery` 服务实现可以用于自建和兼容托管部署。产品的官方生产地址仍待部署和确认。现有短码使用的 pkarr 与本服务分别配置。

## 运行

在仓库根目录构建，默认监听回环地址。

```sh
cargo build --locked --release -p nexus-fabric-iroh --bin nexus-discovery
target/release/nexus-discovery --listen 127.0.0.1:8080
curl -fsS http://127.0.0.1:8080/healthz
```

容器运行示例。

```sh
docker build -f deploy/enrollment.Dockerfile -t nexus-discovery:local .
docker run --rm --name nexus-discovery -p 127.0.0.1:8080:8080 nexus-discovery:local
```

## HTTPS

把公网域名指向 TLS 反向代理，后端端口保持在回环。Caddy 将为配置的域名取得证书。

```caddyfile
discovery.example.net {
    @enrollment path /v1/enrollment /healthz
    handle @enrollment {
        reverse_proxy 127.0.0.1:8080
    }
    handle {
        respond 404
    }
}
```

设备使用 `https://discovery.example.net` 作为发现服务基址。原生客户端校验证书和域名，拒绝跳转。明文 HTTP 仅允许字面的回环 IP。自签机构部署时，可以在设备环境中设置 `NEXUS_ENROLLMENT_CA_FILE` 指向愿意信任的 PEM CA 文件。此设置替换发现服务使用的根证书集，并保留域名校验。配置更新后重启客户端。邀请内容没有权限更改设备的 TLS 信任配置。

## 保留、限额和故障

- 服务用随机邮箱标识寻址。管理员、申请提交方和结果查询方各自使用不同的 256 位能力。入网申请和裁决内容是客户端加密后的不透明字符串，服务端只做暂存和转发。
- 接口为 `POST /v1/enrollment`。传输的 JSON 格式由 `nexus-fabric::enrollment` 定义，请求与结果均采用具名类型。重发同一请求 ID、截止时间、能力和内容是幂等的。试图替换同一 ID 的内容会收到冲突。
- 邮箱最长 24 小时，申请最长 10 分钟，允许最多 60 秒发起方时钟偏差。申请不能晚于邮箱到期。每个邮箱最多八个待处理申请和 64 个累计请求 ID。重复 ID 的摘要会保留至邀请到期，过期内容由服务每 30 秒清理一次。
- 默认最多 128 个邮箱和 32 MiB 不透明内容，单个内容最多 512 KiB。每个核心实例最多 12 个活跃连接，同一对端 IP 每分钟至多 240 个请求。反向代理部署中后端按实际 TCP 对端计数，代理内的用户会共享预算。服务器不信任客户端提供的转发 IP。
- 存储在进程内存中。重启需要发起新邀请和申请。已有 Nexus 名册及已加入的设备按原有签名授权继续工作。迁移用新服务发邀请，已有设备的身份保持不变。
- HTTP 请求体及完整令牌不会进入服务端日志。反向代理也应关闭请求正文的采集。TLS 终端可以看到服务相关的路由元数据。网络成员审批仍由 Nexus 管理设备签名，发现服务不参与授权。

自动化契约测试入口为 `cargo test --locked -p nexus-fabric enrollment` 和 `cargo test --locked -p nexus-fabric-iroh enrollment`。前者使用确定性的本地状态机，后者通过真实回环 HTTP 客户端和独立的服务器实现验证同一契约。
