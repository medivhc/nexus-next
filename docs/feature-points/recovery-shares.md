# 管理身份高可用：恢复码门限分片（R162）

来源：[实测需求](../requirements-from-field-testing.md) A3.2（管理身份高可用）。A3.1、A3.3 已由 R144–R145 实现（[恢复就绪](recovery-readiness.md)），
本需求在其上增加“恢复码不在任何一处完整存在”的第二条恢复路径。实现基线：`be65a26`（第三批集成提交，含 R157–R161）。

## 背景

管理设备持有网络根密钥（恢复码就是它的十六进制）。管理设备失联时管理平面冻结：已有成员照常互访，但没有设备能批准/移除设备、签发凭据或改 Vault 授权。
现有出路只有 R64 `nexus recover <恢复码>`，前提是有人手里有离线副本。把完整恢复码放进 Vault 或任何一台成员设备，会让“单台设备失陷”升级为“全网失陷”（R145 已拒绝）。

## 设计取舍

### 推荐：恢复码门限分片（本需求实现）

管理设备把恢复秘密（根密钥种子，32 字节）做 k-of-n Shamir 分片（默认 2-of-3），分给 n 台指定的成员设备：

- 每片只对接收设备加密（用接收设备的设备密钥做 X25519 协商，再做认证加密；标签绑定分片集合与编号），只有那台设备能解开；
  单独一片在信息论意义上不泄露根密钥的任何一位。
- 管理设备失联时，在网络里任何一台还在的设备上 `nexus recover --from-shares`：向名册里的设备请求放片；
  **每台持片设备的主人要在本机确认**（`nexus recovery shares release <请求>`），持片设备把分片重新加密给请求设备，并记审计。
- 请求设备收齐 ≥k 片后在内存里还原，校验还原出的根公钥等于当前网络根，然后走 R64 的接管流程，**并在同一步里立即走 R75 轮换根**：
  旧根种子只在这一步的内存里出现，接管后马上作废，所有已放出和未放出的旧分片随之失效，不留“接管了但旧分片仍有效”的窗口。新恢复码按 R144 做抄写校验。

满足硬约束的理由：

| 约束 | 怎么满足 |
| --- | --- |
| 任何单台设备失陷不能独自重建管理身份 | k ≥ 2 且管理设备不能给自己发片；持片设备只有一片；请求设备即使自己持片，也还要 k−1 台**其他**设备的主人在各自设备上确认 |
| 分片不进 Vault | 分片单独存在持片设备的数据目录（`recovery-share-v1`），不经 Vault 同步；Vault 写入照常拒绝恢复码（R145） |
| agent 凭据不能读取或放出分片 | 本机控制通道上所有分片相关请求对 agent 凭据一律拒绝（105）；设备之间的分片请求只接受设备身份，agent/网页登录主体被拒并记审计 |
| 网页登录不能放片 | 浏览器网页节点的登录主体发来的分片请求被拒（设备之间只接受设备身份）。R165 起本机管理界面（只连本人控制入口，等同本机命令行）可查看状态、确认后分发、由持片设备主人确认放片/拒绝，但没有收集接管的操作，见 [R165](recovery-shares-ui.md) |
| 轮换根后旧分片失效 | 分片清单由根签名、写明对应的根公钥；根变了持片设备回答“已失效”，请求设备也拒绝与当前根不符的清单；还原结果必须等于当前根 |

### 备选：备用管理员

在名册里登记第二台持有独立管理密钥的设备，主设备失联时由它接管。比较：

| | 门限分片（推荐） | 备用管理员 |
| --- | --- | --- |
| 单台设备失陷 | 不能重建管理身份 | 备用管理员失陷即全网失陷（攻击面翻倍） |
| 信任模型变化 | 不变：仍是单一网络根；分片只是根的另一种备份形态 | 名册要支持多个管理密钥及其撤销/仲裁，签名格式要升级，所有设备都要理解（R65 兼容代价大） |
| 失联时可用性 | 需要 k 台持片设备在线且主人确认 | 备用设备在线即可，无人工确认 |
| 运维 | 轮换根后要重新分发 | 双管理员同时在线时有冲突与脑裂风险 |

备用管理员的可用性更好，但直接违背“任何单台设备失陷不得独自重建管理身份”，并要升名册签名格式；故不采用。
将来若要做，应当做成“备用管理员 + 门限确认”（例如备用设备发起、仍需 k−1 台确认），本质上就是本方案。

### Shamir 实现

使用 crates.io 上的 [`blahaj`](https://crates.io/crates/blahaj) 0.7（MIT，GF(256) 逐字节 Shamir，由安全公司 Distrust 维护的 `sharks` 分支），不手写有限域算术。
选它而不选原版 `sharks` 0.5：`sharks` 的随机系数取 1..=255（排除 0），多项式分布有偏，会泄露少量关于秘密的信息；`blahaj` 0.6 起修正为 0..=255 均匀取值。
`vsss-rs` 面向椭圆曲线标量、依赖面大得多，对“分 32 字节种子”这一用途没有必要。
随机数由常驻程序的系统随机源（仿真里是确定性随机源）播种 `rand::rngs::StdRng`，再交给 `blahaj::Sharks::dealer_rng`。

## 模型

- **分片清单**（根签名，用途 `nexus/v1/recovery-share-manifest`）：`{ set_id, root, threshold, holders[], created_at }`，`holders` 的顺序就是分片编号（1..=n）。
- **持片记录**（持片设备，键 `recovery-share-v1`）：已签名的清单、本机编号、加密给本机的分片（临时公钥 + 密文）、收到时间。每台设备最多持有一份（新的集合覆盖旧的）。
- **分发记录**（管理设备，键 `recovery-shares-dist-v1`）：清单与每台持片设备是否已确认放置。不含分片本身。
- **放片请求**（持片设备内存）：请求设备、请求编号、时间、状态（待确认 / 已放片 / 已拒绝），1 小时后过期；常驻程序重启后清空（请求设备会重发）。
- **收集会话**（请求设备内存）：请求编号与已收到的分片；常驻程序重启后重新开始。

## 协议（19.19）

`Request`/`Response` 末尾追加（都 `#[cfg(not(target_arch = "wasm32"))]`，网页节点不参与）：

- `RecoveryShareStore(Box<RecoveryShareParcel>)`：管理设备把一片交给持片设备。只接受名册里的**管理设备**以设备身份发来、且清单由当前根签名、本机在清单里、分片能用本机设备密钥解开；回应 `Ok`（即“已确认放置”）。
- `RecoveryShareDrop { set_id }`：管理设备重新分发时请不再持片的设备删除旧分片（尽力而为）。
- `RecoveryShareRequest { request_id }`：请求设备向持片设备要片；只接受名册里的设备身份（agent、网页登录主体拒绝并记审计）。回应 `RecoveryShare(RecoveryShareReply)`：
  `None`（没有分片）、`Stale`（分片对应的根已经轮换）、`Pending { manifest }`、`Denied { manifest }`、`Released { manifest, index, share }`（分片重新加密给请求设备）。

旧设备回应 `UnsupportedVersion`：分发时报告“版本较旧，请升级”，不计为已放置；收集时当作没有分片。

本机控制通道末尾追加 `CtlRequest::RecoverySharesCreate`、`RecoverySharesStatus`、`RecoverySharesRequests`、`RecoverySharesDecide`、`RecoverFromShares`
与对应的 `CtlResponse`；全部列入 agent 禁用清单。

## 行为

1. **分发** `nexus recovery shares create [--threshold 2] --to a,b,c`（管理设备）：
   2 ≤ k ≤ n ≤ 16；持片设备必须是名册里的其他设备、不能重复、不能是管理设备自己；本机不是管理设备时 106。
逐台发送，输出已确认放置的设备、离线/拒收的设备；已确认放置数小于阈值时给出警告。
   新集合替换旧集合：旧集合里不再持片的设备尽力删除旧分片（删不到的列出来；彻底作废请 `rotate-root`）。
2. **就位状态** `nexus status`（`--json` 的 `recovery_shares`）：
   - 管理设备：`threshold`、`total`、`placed`（已确认放置片数）、每台持片设备是否已放置、`created_at_ms`、`stale`（根已轮换，旧分片失效）、`next_step`。
     文字输出一行“恢复分片：已确认放置 p/n 片（还原需要 k 片）”；`placed < threshold` 或 `stale` 时给出下一步命令。没有分发过时显示“未分发”并给出命令。
   - 持片设备：`recovery_share`：本机编号、阈值、总片数、是否已失效、待确认的放片请求数；有待确认请求时文字输出提示 `nexus recovery shares requests`。
   - `nexus doctor` 在管理设备上增加 `recovery_shares` 检查：已放置数 ≥ 阈值且未失效为 ok，不够或已失效为 warn（不改变退出码）；未分发为 info（分片是可选的第二条恢复路径，不影响总体结论）。
3. **放片确认**（持片设备主人）：`nexus recovery shares requests` 列出请求（请求编号、请求设备、时间、状态）；
   `nexus recovery shares release <请求>` 放片、`nexus recovery shares deny <请求>` 拒绝。请求到达、放片、拒绝都写本机审计（`recovery.share.release@<本机>/recovery-share`，结局分别为 ask / allow / deny）。
4. **收集与接管** `nexus recover --from-shares [--wait <秒>]`（任一非管理设备）：
   向名册里所有设备（除自己）发请求；本机持片时直接计入自己的一片（运行这条命令即本机主人的确认）。
   - 收齐 ≥k 片：还原、校验等于当前根，R64 接管，随即 R75 轮换根（接管成功而轮换失败时报错并明确要求立即 `nexus rotate-root`）；输出新恢复码（交互式走 R144 抄写校验；非交互必须带 `--skip-recovery-check`，否则在发任何请求之前以 102 拒绝）。
     输出里给出重新分发的命令（沿用旧清单的阈值与持片设备，除去本机）。
   - 还没收齐：退出码 124、错误 `recovery_shares_pending`，列出已收到片数/阈值、等待确认的设备、拒绝的设备、离线的设备；再运行一次（或 `--wait`）继续收集。
   - 已不可能收齐（拒绝 + 失效 + 没有分片使得剩余可能 < k）：有设备拒绝时 105（`recovery_shares_denied`），分片都已失效时 107（`recovery_shares_stale`），找不到分片时 109。本机状态不变。
   - 本机已经是管理设备、或不在任何网络里：106。

## 验收（Given / When / Then）

- **FP-R162-01 分发与就位**：Given laptop（管理）与 home、office、nas；When `recovery shares create --to home,office,nas`；
  Then 输出 placed 3、threshold 2；laptop `status --json` 的 `recovery_shares` 为 `placed 3 / total 3 / threshold 2 / stale false`；
  home 的 `recovery_share` 有编号与阈值；文字输出含“已确认放置 3/3”。参数非法（阈值 1、阈值大于设备数、包含自己、重复、不认识的设备、成员上运行）全部失败且不改记录。
  nas 离线时分发：placed 2，nas 显示未放置。
- **FP-R162-02 2-of-3 收集接管**：Given 分发后 laptop 离线；When office 运行 `recover --from-shares --skip-recovery-check`；
  Then 第一次 124（等待 home、nas 确认）；home 上 `recovery shares requests` 看到 office 的请求，`release` 后再运行，office 成为管理设备、输出新恢复码与重新分发命令；
  office 能批准设备；home 审计里有 ask 与 allow 两条；旧恢复码被拒（107）。
- **FP-R162-03 只有 1 片失败**：Given 分发后 laptop 离线；When home 放片、office 与 nas 都拒绝（请求设备不持片）；Then 105 `recovery_shares_denied`，本机仍是成员，名册版本不变。
  只有 1 片且其余离线时：124，接管不会发生。
- **FP-R162-04 持片设备主人拒绝放片**：deny 后请求设备看到该设备在“拒绝”列表里；审计记 deny。
- **FP-R162-05 agent 被拒**：持有全部授权的 agent 凭据运行 `recovery shares create/requests/release/deny`、`recover --from-shares`、`status` 中的分片查询都被拒（105）或不显示，分片不出现在任何输出里。
- **FP-R162-06 rotate-root 后旧分片被拒**：Given 分发后管理设备 `rotate-root`；Then 管理设备 `status` 的 `recovery_shares.stale` 为 true 并给出重新分发命令，rotate-root 输出也提示；
  持片设备显示失效；laptop 离线后 `recover --from-shares` 以 107 `recovery_shares_stale` 失败。
- **FP-R162-07 不落盘明文**：真实后端分发后，扫描持片设备的数据目录，找不到恢复码十六进制文本或 32 字节根种子。

## 测试方式

- `crates/nexus-cli/tests/recovery_shares.rs`：`scenario!`，`covers: "R162"`，sim 与 real 双跑上面的场景。
- `crates/nexus-core-proto` 单元测试：分片加密只对目标设备可解、篡改/换标签失败、清单签名用途隔离。
- `crates/nexus-runtime` 单元测试：2-of-3 任意两片还原、1 片不足、换成别的集合的片不能混用；坏片时按组合尝试。
- `crates/nexus-wire/tests/compat.rs`：19.19 新变体的 fixtures。

## 界面

本期只做命令行与 `nexus status` / `nexus doctor`。管理界面「安全与凭据 → 恢复分片」页由 [R165](recovery-shares-ui.md) 实现（Stitch D7 `b6053c996bde41168186441312a2f135`）。

## 边界

- 恢复需要 k 台持片设备在线且主人在场确认；这是有意的（人工门限），不提供自动放片。
- 请求设备本身失陷时，攻击者仍需骗过 k−1 位持片设备主人；放片确认会显示请求设备的名字和时间，主人应当带外核实（打电话、当面）再放片。
- 管理设备仍在线时成员也能发起收集；凑齐 k 片后接管照样成功并轮换根，原管理设备变为成员（与 R64 用恢复码接管相同）。
  所以持片设备主人应当只在确认管理设备确实失联时放片。
- 旧版本设备不能持片（分发时报告需要升级）。
- 分片恢复不恢复原管理设备上的 agent 列表与 Vault 条目的完整视图，与 R64 相同。

## 执行记录

2026-12-07，基线 `be65a26`（第三批集成提交，含 R157–R161），协议 19.19：

| 验收 | 命令 | 结果 |
| --- | --- | --- |
| FP-R162-01…07 | `cargo test -p nexus-cli --test recovery_shares` | 7 个场景 `PASS(sim)`、`PASS(real)`；交互式接管（伪终端回填新恢复码）`PASS(sim)` |
| 产品路径 | `tools/recovery_shares_pty_check.py target/debug/nexus` | 四台 `--local-only` 真实节点：分发 3/3 → 管理设备停掉 → 124 → 持片主人 `requests`/`release` → 伪终端里收齐接管并回填新恢复码 → 旧分片失效、旧恢复码 107、审计 ask/allow → 重新分发 2/2 → `rotate-root` 提示失效，`PASS(real)` |
| 单元 | `cargo test -p nexus-core-proto`、`-p nexus-runtime --lib`、`-p nexus-cli --lib`（doctor） | 通过 |
| 协议兼容 | `cargo test -p nexus-wire`（含 `tests/compat.rs` 与 `fixtures/19.19.txt`） | 通过 |
| 回归 | `--test recover`、`--test root_rotate`、`--test recovery_readiness`、`--test doctor`、`--test agent`、`--test scenarios`（含 `init_creates_a_network`） | 通过 |
| 网页节点 | `cargo check --profile wasm --target wasm32-unknown-unknown -p nexus-web` | 通过（新变体在网页节点上 cfg 掉） |

产品路径验收与自审中发现并修复：

- `nexus doctor` 在没有分发过分片时原本记为警告，使“健康网络”的总体结论变成 warn（`tests/doctor.rs` 回归失败）。分片是可选的第二条恢复路径，改为 info；不够或已失效仍是警告。
- 请求设备多次运行（或 `--wait` 轮询）时，本机持有的一片每轮都写一条放片审计；改为同一次收集只记一次。
- 接管成功而随后的根轮换失败时，原本只回传轮换的错误；改为明确说明“已接管、旧分片仍有效，请立即 `nexus rotate-root`”。
- 本机控制通道新回应在通用输出分支里漏列，编译失败；补齐。

未验证：跨公网/经中继的放片（只验了本机 `--local-only` 与仿真）、Windows/macOS、管理界面（本期不做）。
