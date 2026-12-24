# 官方托管发现默认可配置（R275，P0-1 / P0-4 代码侧）

## 背景

设备审批入网（R122/R123）的发现服务地址此前只能靠 `--discovery` 显式给或 `discovery migrate` 配置；官方生产托管发现服务未部署，`nexus-runtime` 的 `discovery_report()` 把 `official_default_deployed` 硬编码为 `false`。P0「零配置开箱」要求把它变成可配置开关，并让客户端在未显式配置且未 `--no-discovery` 时默认使用托管发现，同时给出隐私说明。

## 行为合同

1. **启用开关**：设置环境变量 `NEXUS_OFFICIAL_DISCOVERY_URL`（可取运行时环境变量；亦可用同名环境变量在编译期通过 `option_env!` 注入内置地址）。
   - 只接受 HTTPS；回环地址（`127.0.0.1`、`localhost`、`[::1]`）允许 HTTP，用于本机预发与测试。
   - 未设置、空、非法或明文公网地址 → 视为未部署，`official_default_deployed=false`（与旧行为一致）。
2. **状态透出**：`nexus discovery status --json` 的 `official_default_deployed` 在启用时为 `true`；文本模式显示「已部署（未显式配置发现服务时默认使用）」并给出隐私说明。未启用时文案与旧版完全一致（仍显示「尚未部署（需使用自建或托管兼容地址）」）。
3. **默认解析顺序（`enroll invite`）**：显式 `--discovery` > 本机已配置/已发布的发现服务 > 官方托管默认（仅在启用且未 `--no-discovery` 时）。
   - 落到官方托管默认时，发布网络碰头记录到该地址，并随邀请下发；后续审批裁决继续经该地址投递（与原显式地址行为一致）。
   - 官方托管默认不可达时返回可执行错误：消息点明「无法访问官方托管发现服务」并提示 `--discovery <地址>` 与 `docs/discovery-self-hosted.md`。
4. **申请端回退（`enroll request`）**：邀请未带发现服务地址时，若本机启用官方托管默认则用它提交申请；否则报错并提示 `--discovery` 或自建文档。
5. **隐私开关**：`nexus daemon --no-discovery` 关闭托管默认（不自动回退）；已显式 `--discovery` 或已持久化的发现服务地址不受影响。
6. **隐私说明**：使用官方托管发现时，`enroll invite` 文本输出追加说明：只中转入网信令与碰头记录，不承载、不查看数据流量，可用 `--discovery` 改为自建；`enroll invite --json` 增加 `official_hosted` 布尔字段（CLI 输出字段，不改 wire）。`official_hosted` 仅在本次邀请确实回退到官方托管默认（未显式给地址、未持久化地址、且邀请实际带上了官方地址）时为 `true`；`--no-discovery` 下邀请不带发现服务地址，`official_hosted=false`。
7. **不改 wire**：复用现有 `DiscoveryConfigReport.official_default_deployed` 与 `EnrollmentInviteReport.discovery_url`；不新增 `CtlRequest` 变体，不升 `WIRE_MINOR`。

## 验证

- `nexus-core-proto` 单测：`official_discovery_url_requires_https_or_loopback`（空/非法/明文公网拒绝；HTTPS 规范化；回环 HTTP 接受）。
- `nexus-testkit` 仿真：`sim_official_hosted_discovery_default_opt_out_and_explicit_override`
  - 配置官方地址 → `official_default_deployed=true`，未给 `--discovery` 的邀请带上官方地址；
  - 显式 `--discovery` 优先于官方默认与已发布地址；
  - 官方默认 + `--no-discovery`（`set_discovery_disabled(true)`）→ 邀请不带发现服务；申请端未启用托管时得到 `InvalidInput` 与 `--discovery` 提示；申请端启用托管时可凭该邀请提交申请（`provider_url` 为官方地址）；
  - 官方默认不可达 → `Unreachable`，消息含「无法访问官方托管发现服务」与 `--discovery`。
- `nexus-cli` 集成单测：`official_hosted_invite_and_discovery_status_notice`（文本/JSON 的托管隐私说明与未启用时的旧文案）。
- 真实二进制 E2E（沙箱 Linux，本机 `discovery serve --listen 127.0.0.1:18080 --mode hosted`，临时 `HOME`/data-dir，`--relay disabled --rendezvous disabled`）：
  - 配置 `NEXUS_OFFICIAL_DISCOVERY_URL` 的管理节点：`discovery status` 文本/JSON 透出已部署与隐私说明；首次 `enroll invite`（文本与 JSON）带官方地址且含托管说明 / `official_hosted=true`；再次邀请因地址已持久化按已配置地址处理（`official_hosted=false`）；
  - 未配置环境变量的新节点凭该邀请提交申请，管理节点 `enroll list`→`enroll approve`，申请节点 `enroll status --wait` 返回 `joined=true`；
  - `--no-discovery` 的管理节点：邀请 `discovery_url=null`、`official_hosted=false`，申请节点报「本机未启用官方托管发现服务」并提示 `--discovery`，显式 `--discovery` 仍可覆盖；
  - 官方地址不可达（`127.0.0.1:18089`）：邀请失败并返回「无法访问官方托管发现服务」+ `--discovery` 提示。

## 诚实边界

- **官方生产托管实例与域名尚未提供**：本需求只交付开关与默认解析；staging/生产部署时由部署方设置 `NEXUS_OFFICIAL_DISCOVERY_URL`（或编译期注入）才会 `official_default_deployed=true`。
- 未覆盖 P0 的其余子项：一键自建脚本（P0-2）、`nexus doctor` 入网分阶段诊断（P0-3）、管理界面/Android 专属引导文案与 `--no-discovery` 抓包级验证（P0-4 剩余验收）。
- `--no-discovery` 下 `discovery status` 仍如实显示「已部署」（描述部署事实），只是本机不会自动使用；文档已写明。