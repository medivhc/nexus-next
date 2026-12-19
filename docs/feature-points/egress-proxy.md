# R197 出站代理参数：全部出站连接共用一个代理配置

## 背景

沙箱节点出网必须走代理。旧形态只有环境开关 `NEXUS_RELAY_PROXY_FROM_ENV=1`，
且只覆盖 iroh 中继与 PKARR 碰头；发现服务客户端（`discovery.rs`）裸
`TcpStream::connect` 直连，沙箱节点 `enroll request` 提交到发现服务时被出站墙挡，
管理设备 `enroll approve` 回 `not_found`（2026-12-16 实测）。

## 行为

- 新参数：`nexus daemon --egress-proxy <env|off|http://[user:pass@]host:port>`。
  - `env`：读 `HTTP_PROXY` → `http_proxy` → `HTTPS_PROXY` → `https_proxy`
    （顺序与 iroh `proxy_from_env` 一致）；
  - `off`：显式直连，兼容开关也不生效；
  - URL：显式 HTTP CONNECT 代理（支持 Basic 认证，口令 percent 解码）；
  - 不给：直连；旧开关 `NEXUS_RELAY_PROXY_FROM_ENV=1` 兼容保留，等价于 `env`。
- 一个配置收拢全部节点出站 HTTP(S) 消费方，解析/认证/CONNECT/超时预算只实现一份
  （`crates/nexus-fabric-iroh/src/egress_proxy.rs`）：
  - iroh 中继与 PKARR 碰头/地址发现（endpoint `proxy_url`）；
  - 发现服务客户端全部入口（publish/resolve/submit/poll/deliver/poll decision）；
  - UnifiedPush 推送、中继健康检查（`/ping`）、中继探测（tcp 步 + 临时端点）、
    隔离中继恢复探测。
- http 与 https 目标都经 CONNECT；https 隧道内仍做 TLS 与证书指纹校验，不关校验。
- 给了代理就必须经代理：参数写错启动即报错；`env` 但无代理变量、代理不可达、
  CONNECT 被拒都明确报错（带脱敏代理地址），绝不静默回退直连。
- 经代理的超时预算：出站请求至少 20 秒；中继健康检查/恢复探测/中继探测每步 15 秒（与 vendor iroh net_report 的
  proxied probes 对齐；沙箱 CONNECT+TLS 实测可达 6.41 秒，旧 1.5 秒/800ms
  会误判活中继为死，8 秒余量也不足）。
- 启动参数摘要（R154）记 `egress_proxy` 脱敏形态，口令不进摘要。

## 不接入的出站（逐项）

- 用户流量代理引擎数据面与 management SOCKS5 探测：按规则转发/探测用户流量，
  有自己的上游节点选择；但订阅拉取（`fetch_url`）是节点自身出站，已接入同一配置。
- ACME 证书申请（锚点 `--anchor` 自动签发）：`tokio-rustls-acme` 无代理支持，
  锚点本就是公网服务器，直连 Let's Encrypt；沙箱节点不要开锚点 ACME。
- 锚点前端到本机中继的转发（`anchor.rs`）：本机回环上游。
- 本机控制口/桌面/会话持有进程（ctl、desktop、holder）：本机回环。
- 升级：包经网络内传输投递（`nexus upgrade --file`），无公网下载出站。
- 网页节点（wasm）：浏览器自身网络栈，无 TCP 直连能力，不编译此模块。

## 已知限制

- 代理本身只支持 `http://` CONNECT（不支持 https/socks5 代理、裸 `host:port` 形态）；
  旧环境里是这类代理时现在会在启动时明确报错，不再静默直连。`env` 形态下第一个
  存在的变量无效即报错，不跳过看后面的变量。
- `NO_PROXY`/`ALL_PROXY` 不读：给了代理全部出站都经代理，包括回环/LAN 上的自建
  发现服务（可能 hairpin 失败），这类部署用 `off` 或直连。
- 显式 URL 带口令会进进程列表与 autostart 安装记录；带凭据时推荐 `--egress-proxy env`
  让口令留在环境变量里。日志/摘要/错误信息只记脱敏形态。
- DNS TXT 地址发现与 UDP 直连/STUN 不经代理（非 HTTP）；`--relay-only` 下无 UDP 直连。

## 验收

- `egress_proxy` 单测：CONNECT 请求行与 Basic 认证、代理拒绝明确报错不回退、
  三种参数形态解析与不支持形态拒绝。
- `discovery` 回归：真隧道假代理记录 CONNECT 目标，`submit_request` 经代理到达
  发现服务；代理不可达明确报错（直连本可通，报错证明未回退）。旧代码下该测试
  必失败（代理收不到 CONNECT）。
- rendezvous 路径：PKARR 客户端经 endpoint 代理配置出站（与中继同一 `proxy_url`），
  由传输层集成测试覆盖假代理 CONNECT。
- 真机沙箱 enroll 全流程（`--egress-proxy env` 提交 → 管理设备 approve）：`NOT_RUN`，
  合并部署后在本沙箱验收。
