# Nexus 用户手册

Nexus 把你的所有设备组成一个整体。每台设备上运行一个常驻程序，设备之间按名字互相访问；
你和你的 agent 用同一套身份使用任何一台设备上的终端、服务、网络和文件。不需要配地址、端口或 SSH 密钥。

本手册覆盖当前已合入 `main` 的全部功能（共 210 条需求，包含阶段 0–9、M10–M13.1、N1–N6、Product V1（R119–R121）、设备审批入网与发现服务（R122–R123）、跨平台节点管理（R124–R125）、连通性韧性（R126–R135）以及本地代理引擎与 Android 后台保活（R142–R143），见 `FEATURES.md` 和 `docs/roadmap.md`）。第一次用，先读第 2 节（怎么工作）和第 3 节（从零开始），
之后的章节是按功能的参考。每条命令都有 `--help`，加 `--json` 得到结构化输出。

> 手册里写成 ` ```sh laptop ` 这类带设备名的代码块，CI 每次都会在本机起几台设备、照着从上到下执行一遍
> （`tools/manual_check.py`），所以它们和当前的程序一致。没有设备名的代码块要 root、要域名或一直在前台运行，没有自动执行。

目录

1. [概念](#1-概念)
2. [怎么工作](#2-怎么工作)
3. [从零开始：三台设备](#3-从零开始三台设备)
4. [安装、运行与维护](#4-安装运行与维护)
5. [组网](#5-组网)
6. [终端与执行](#6-终端与执行)
7. [agent](#7-agent)
8. [发布和使用服务](#8-发布和使用服务)
9. [统一入口、路由与出口](#9-统一入口路由与出口)
10. [完整节点（虚拟网卡）](#10-完整节点虚拟网卡)
11. [锚点与网页节点](#11-锚点与网页节点)
12. [文件（Drive）](#12-文件drive)
13. [临时分享](#13-临时分享)
14. [Vault（秘密）](#14-vault秘密)
15. [多条网络](#15-多条网络)
16. [Android](#16-android)
17. [排查问题](#17-排查问题)
18. [退出码](#18-退出码)
19. [已知限制](#19-已知限制)

---

## 1. 概念

| 概念 | 含义 |
| --- | --- |
| 网络 | 你的所有设备。第一台执行 `nexus init` 的设备建立它 |
| 管理设备 | 有网络根密钥的那台：执行过 `nexus init` 的，或者用恢复码 `nexus recover` 过的。只有它能批准和移除设备、签发 agent 凭据、登记网页通行密钥、设置锚点、签发入网邀请与迁移发现服务 |
| 名册 | 网络里有哪些设备、哪些 agent 被撤销、哪些通行密钥、锚点在哪。由管理设备签名，推送到每台设备 |
| 常驻程序 | `nexus daemon`。每台设备一个；`nexus` 的其他命令与本机管理界面（`apps/nexus-management`）都通过本机控制端点让它去做 |
| 锚点 | 一台常开、有公网地址和域名的设备（通常是 VPS）：提供中继、托管网页节点的页面 |
| 发现服务 | 可选的自建或官方兼容信令服务（`nexus discovery serve`），仅中转私有网络碰头记录与审批入网信令，不可签发成员授权也不承载用户数据面流量；同端口兼容 `/pkarr/*` 短加入码。**官方生产托管实例尚未部署** |
| 存储设备 | 执行过 `nexus drive serve on` 的设备，保存工作区的完整副本。锚点通常兼做存储设备 |
| agent | 由管理设备签发的身份，有范围和期限，只能做凭据里授权的事 |
| 网页节点 | 浏览器用通行密钥登录后成为的临时节点 |
| 临时分享 | 一条限时、限次、只读的链接，不在网络里的人用它在浏览器里看一个文件或目录、一个网页服务或一个终端会话 |
| Vault | 你自己的秘密（密码、令牌），加密后只放在你指定的设备上，按条目授权给 agent |

授权写作 `能力@资源`，例如 `term.exec@home`、`svc.connect@home/svc/web`。名册里你自己的设备之间默认互相可用；
agent 和网页登录只能用授权里写明的。经过一台设备的每次访问（包括被拒绝的）都记在那台设备的审计记录里。

## 2. 怎么工作

### 身份和名册

每台设备第一次启动时生成自己的密钥，设备的身份就是它的公钥（`nexus ls` 里那串 8 位的就是它的开头）。
`nexus init` 在管理设备上另外生成一把**网络根密钥**，用它签名名册。设备之间连上时互相出示身份，
只接受名册里有的设备，所以**不需要 SSH 密钥或密码**：在名册里就认识，被移出名册就连不上。

名册每次变化（批准、移除、撤销 agent、登记通行密钥、设置锚点），管理设备都把新版本推给在线的设备；
不在线的设备下次和任何一台设备通信时拿到新版本（每个请求都带着名册版本，旧的一方会收到新名册）。名册有版本号，旧版本不会覆盖新版本。

### 设备之间怎么连上

连接用 QUIC，端到端加密，按设备的公钥寻址，不按 IP 地址：

1. **直连**：两台设备在同一个局域网，或至少一边有公网地址，直接连上。
2. **打洞**：两边都在 NAT 后面时，先经中继连上，同时交换各自看到的外部地址，尝试打通一条直连路径；
   打通了流量就换到直连上，中继只在一开始用到。
3. **中继**：打洞失败（例如两边都是对称 NAT、或者公司网络只放行 443 端口）时一直经中继。

中继默认是 iroh 的公共中继；设了锚点（第 11 节）之后，锚点也是中继。设备的地址变化（换网络、休眠后醒来）时
通过中继和地址发现服务重新找到对方，连接自动恢复，终端会话不受影响。

`nexus ls` 和 `nexus status <设备>` 显示每台设备现在是直连还是经中继，`nexus path <设备>` 显示每条路径的细节。

### 加入码

`nexus join` 生成一个一次性的随机数，和新设备的身份、地址一起组成**长加入码**。谁拿着它，谁就能让这台设备
接受自己的名册（加入自己的网络），所以加入码要在 10 分钟内交给管理设备，不要贴到公开的地方。

**短加入码**是 10 个字符（50 位随机）。新设备从短码派生两把密钥：一把决定碰头服务上的位置并签名，一把加密。
它把加密后的长加入码放在那个位置上；管理设备输入短码，派生出同样的密钥，取回、解密，之后和长码完全一样。
碰头服务和任何看得到它的人都只看到密文；派生故意做得慢（Argon2id），从公开的数据反推短码要上百万年的计算。

### 中继和锚点能看到什么

中继只转发加密后的数据包，看不到内容，也不能冒充任何一台设备。锚点同时是名册里的一台普通设备：
它只能做你授权给它的事，和其他设备一样；网页节点的页面从锚点下载，页面里的程序在浏览器里和设备直接建立加密连接，
锚点也只是转发。

### 数据存在哪里

每台设备的状态在它的数据目录里（默认 `~/.local/share/nexus`）：

| 文件 | 内容 |
| --- | --- |
| `device_key.bin` | 这台设备的私钥 |
| `root_key.bin` | 网络根密钥，**只在管理设备上有** |
| `roster.bin`、`root_pub.bin` | 名册和根公钥 |
| `agents.bin` | 管理设备签发过的 agent |
| `shares-v1.bin` | 这台设备创建的临时分享（到期时间、次数、是否撤销） |
| `vault-v1.bin` | 这台设备被授权的 Vault 条目（只有密文）；管理设备上还有每条给过哪些设备 |
| `drive-v2.bin`、`cas/` | 工作区的提交、目录和本机有的文件内容 |
| `ctl.sock` | 命令行和常驻程序之间的控制套接字 |
| `upgrade.json` | 最近一次升级的状态（`nexus upgrade --status`） |
| `sessions/` | 每个终端会话的持有进程的套接字、pid 和日志 |

每个终端会话由一个独立的**持有进程**管理（同一个 `nexus` 二进制，`ps` 里显示为 `nexus ... session-hold`）：
常驻程序重启（升级、崩溃、被结束）时，会话和里面的程序照常运行，常驻程序回来后自动接管，连着的客户端几秒内接回，
屏幕和之前一样。设备本身重启时会话结束。

### 管理设备和恢复码

管理设备是整个网络唯一能改名册的地方。`nexus init` 输出的**恢复码就是网络根密钥本身**（十六进制），只显示这一次。

恢复码要离线保存（打印出来或记在离线的密码管理器里），**不要存进 Vault**：`nexus vault put` 认出内容是本网络的恢复码时会拒绝（R145），
否则任何一台被授权设备失陷都等于整个网络失陷。

在终端里运行 `nexus init`（或 `nexus rotate-root`）时，显示恢复码后会请你抄好、按回车（屏幕清除），再照着抄写的副本输入一遍确认；
不一致可以重试；怀疑副本抄错时在提示处输入 `show` 重新显示恢复码订正副本（仍要回填正确才算确认）。
放弃也不影响建网：之后手里有副本就用 `nexus recovery confirm`（从标准输入读）补做确认，没有可靠副本就立即 `nexus rotate-root` 换一个新的恢复码（R144）。
在脚本里或带 `--json` 运行时不会提示输入，必须显式加 `--skip-recovery-check` 并自己保存输出里的 `recovery_code`，否则拒绝运行、什么都不改。
管理设备上的 `nexus status` 显示恢复码是否已确认抄写和最近一次生成时间，没有确认时给出下一步命令；`nexus doctor` 也把它列为一项检查（未确认为警告）。

> **升级注意**：从这个版本起，脚本、CI、容器入口里没有终端（或带 `--json`）运行的 `nexus init` / `nexus rotate-root`
> 必须加 `--skip-recovery-check`，否则以退出码 102 拒绝、什么都不改；错误信息里直接给出可复制的修复命令。
> 旧版本不认识这个参数：要同时兼容新旧版本，可以先看 `nexus init --help` 里有没有它。

```sh
nexus init --skip-recovery-check --json    # 自动化：显式跳过抄写校验
nexus recovery confirm < 抄写.txt           # 事后确认；成功后 nexus status 显示“已确认抄写”
```

管理设备丢失或数据目录损坏时，现有的设备照常互相访问
（它们有名册），只是没有设备能改名册了。这时在**网络里任何一台还在的设备**上：

```sh
nexus recover <恢复码>                   # 空格和 - 忽略，不区分大小写，抄写时可以分组
nexus device revoke laptop               # 再把丢了的那台移出名册
```

这台设备成为管理设备：名册里它显示为管理设备、原来的显示为成员，新名册推送到各设备。之后它能做管理设备的所有事。

- 原来签发过的 agent 的列表只在原来的管理设备上：`nexus agent ls` 看不到它们，它们的凭据照常有效到期限为止。
  要撤销其中一个，在用过它的设备上 `nexus audit --json` 找到它的 `agent_id`，再 `nexus agent revoke <agent_id>`。
- 恢复码不属于这个网络、格式不对、本机已经是管理设备、或本机还不属于任何网络时，什么都不改并说明原因。
- **网络里一台设备都不剩时，恢复码没有用处**：重新 `nexus init` 建一个网络。
- 恢复码（或者原来的管理设备）落到别人手里，等于网络被接管：在管理设备上 `nexus rotate-root` 轮换根密钥（R75），旧恢复码立即失效。

#### 恢复码门限分片（R162）

不想让恢复码在任何一处完整存在时，可以在管理设备上把它分成 k 片（默认 2-of-3）交给几台**不同故障域**的成员设备，
每片只有接收它的那台设备能解开；任何单独一片都还原不出恢复码，分片也不进 Vault。

```sh
nexus recovery shares create --to home,office,nas        # 管理设备上：2-of-3 分发（--threshold 改阈值，至少 2）
nexus status                                             # 管理设备：恢复分片：已确认放置 3/3 片（还原需要 2 片）
```

管理设备失联时，在**任一还在的成员设备**上收集分片：

```sh
nexus recover --from-shares                  # 本机持片时自动计入；第一次通常退出码 124，列出在等谁确认
nexus recovery shares requests               # 在每台持片设备上：看谁在要片
nexus recovery shares release <请求编号>     # 带外核实（电话、当面）后放片；拒绝用 deny
nexus recover --from-shares                  # 再运行一次（或加 --wait 120）：收齐后接管
```

- 管理界面（桌面、`nexus ui`、Android 内嵌页）「安全与凭据 → 恢复分片」页（R165）做同样的事：管理设备上看已确认放置 p/n 片与各持片设备是否在线，确认后分发或重新分发；
  持片设备上看放片请求，核对请求设备、输入请求编号后放片，或拒绝。用分片接管只在命令行做（要抄写校验新恢复码），页面上只有说明。
- 每片都要持片设备**主人在那台设备上**确认（请求、放片、拒绝都记进那台设备的 `nexus audit`）；agent 凭据与网页登录不能分发、查看、放出或收集分片（105）。
- 收齐后本机成为管理设备，并在同一步自动轮换根密钥：旧恢复码和所有旧分片立即作废。终端里会显示新恢复码并要求回填确认（同 `rotate-root`）；
  脚本里必须加 `--skip-recovery-check`。输出里给出重新分发的命令。
- 凑不齐时什么都不改：还在等确认 124、有人拒绝以致不可能凑齐 105、分片都已因根轮换失效 107、网络里没人持片 109。
- 管理设备 `rotate-root` 之后旧分片全部失效：`nexus status` 和 `rotate-root` 的输出会提示重新分发；`nexus doctor` 在分片不够或失效时给出警告。
- 持片设备的主人只应在确认管理设备确实失联后放片：管理设备还在线时凑齐分片同样会接管（与用恢复码 `nexus recover` 相同）。

## 3. 从零开始：三台设备

例子：

- **laptop**：笔记本，在家里或公司的 NAT 后面，当管理设备；
- **home**：家里的台式机，也在 NAT 后面；
- **vps**：一台云服务器，有公网地址。

先在每台设备上装好 `nexus`（第 4 节：下载预编译版本或从源码构建），然后：

### 第一步：建立网络

在 laptop 上启动常驻程序，建立网络。laptop 成为管理设备：

```sh laptop
nexus daemon --name laptop &
nexus init
```

`init` 会输出恢复码，并请你抄好后回填一遍确认；离线保存好（第 2 节）。

### 第二步：加入 home 和 vps

在 home 上启动常驻程序，让它输出加入码：

```sh home
nexus daemon --name home &
nexus join
```

输出的第一个是**短加入码**，例如 `7KQ4M-9XZ21`，10 分钟内有效。把它告诉 laptop（念出来、手敲都行，
不区分大小写，分隔符可有可无），在 laptop 上批准：

```sh laptop
nexus device approve <加入码> --name home
```

短码经碰头服务换成 home 的身份和地址（第 2 节「加入码」），然后 **laptop 主动去连 home**：
先经 home 连着的中继，所以两边都在 NAT 后面也能加入。
连上之后 laptop 把签好的名册交给 home，home 从此认识网络里的所有设备。vps 同样：

```sh vps
nexus daemon --name vps &
nexus join
```

```sh laptop
nexus device approve <加入码> --name vps
nexus ls
nexus status home
```

`nexus ls` 列出所有设备：在线与否、直连还是经中继、往返时间。home 和 laptop 都在 NAT 后面时，
一开始是「经中继」，打洞成功后几秒内变成「直连」。离线的设备还会标出它上次和本机
成功通信的时间（「离线，最后在线 3 天前」），从没联系上过的只写「离线」；
`nexus status <设备>` 同样会标，`--json` 里是 `last_seen_ms`。
这是本机视角的记录，不在设备之间共享。

### 第三步：用另一台设备的终端

```sh laptop
nexus exec home -- uname -a
```

进入 home 上的常驻终端会话（交互式，不在 CI 里执行）：

```sh
nexus ssh home          # Ctrl-] 断开，会话继续在 home 上运行；再次 nexus ssh home 回到原来的屏幕
```

让系统自带的 ssh、scp、git 也能用（`~/.ssh/config` 里加一段，之后用 `<设备>.nexus`）：

```sh laptop
mkdir -p ~/.ssh && nexus ssh-config >> ~/.ssh/config
```

### 第四步：发布一个服务

home 上有一个只监听本机的网页服务（这里用 Python 自带的，在 8000 端口），把它发布给网络：

```sh home
python3 -m http.server 8000 --bind 127.0.0.1 >/dev/null 2>&1 &
sleep 1
nexus publish files --port 8000 --proto http
```

在 laptop 上使用。服务不用对外开端口，也不用密码：home 按 laptop 的身份判定能不能用：

```sh laptop
nexus ls home
nexus run --use home/files -- sh -c 'curl -s http://$NEXUS_SVC_HOME_FILES/ | head -3'
```

`nexus run` 在本机开好一个端口转发到服务，把地址放在 `NEXUS_SVC_HOME_FILES` 里，再运行你的程序；
程序退出端口就关了。要一个一直开着的端口用 `nexus connect home/files --listen 127.0.0.1:9000`（前台运行，Ctrl-C 结束）。

### 第五步：在设备之间同步文件

vps 一直开着，让它当存储设备，保存工作区的完整副本：

```sh vps
nexus drive serve on
```

在 laptop 上建一个工作区，写一个文件，提交。提交后自动推到 vps：

```sh laptop
nexus drive create notes
echo "买牛奶" | nexus drive put notes:/todo.txt
nexus drive commit notes -m "第一条"
nexus drive where notes:/todo.txt
```

home 取回，读到同一个文件。这时 laptop 可以关机：内容在 vps 上：

```sh home
nexus drive sync notes
nexus drive cat notes:/todo.txt
```

在 Linux 上可以把工作区挂成一个目录，编辑器和编译器直接用（第 12 节）。

### 第六步：给 agent 一个受限的身份

让一个自动化程序只能在 home 上执行命令，1 小时后失效：

```sh laptop
nexus agent issue --label ci --grant term.exec@home --ttl 1h --out ci.cred
NEXUS_AGENT=ci.cred nexus exec home -- echo 来自 agent
NEXUS_AGENT=ci.cred nexus exec vps -- true || echo "退出码 $?"
```

第二条命令失败：凭据里没有 vps，对这个 agent 来说 vps 不存在（退出码 103）。
home 的审计记录里能看到 agent 做过什么：

```sh home
nexus audit
```

### 第七步（可选）：锚点和浏览器

vps 有域名（例如 `bewith.link`）时，把它设为锚点：它在 443 端口上同时提供中继和网页节点的页面，
之后所有设备优先用它做中继，任何浏览器都能用通行密钥登录进入任一台设备的终端。步骤见第 11 节。

### 之后

- 每台设备的常驻程序要一直开着：配成开机自启（第 4 节）。
- 新设备重复第二步。设备丢了：在 laptop 上 `nexus device revoke <设备>`。
- 网络有两个出口（例如有线和 5G）时什么都不用配，见第 15 节。

## 4. 安装、运行与维护

### 下载预编译版本

当前支持 Linux、Windows 和 Android，官方包见 Releases。macOS 暂不受支持：不构建、测试或发布新的 macOS 版本，已有发布不变。下文提到的 macOS 本机操作仅适用于历史版本，不代表当前支持。桌面压缩包里有 `nexus`、本手册和许可证：

- Linux：`linux-x86_64` 和 `linux-aarch64`（ARM 服务器、树莓派），静态二进制，不依赖系统库，任何发行版都能用；
- Windows：`windows-x86_64.zip`，解开后 `nexus.exe` 和 `wintun.dll`（虚拟网卡用）放在同一个目录，把这个目录加到 PATH。
  数据目录默认在 `%LOCALAPPDATA%\nexus`（其他系统是 `~/.local/share/nexus`）。

```sh
tar xzf nexus-0.1.0-linux-x86_64.tar.gz
sudo install nexus-0.1.0-linux-x86_64/nexus /usr/local/bin/
sha256sum -c SHA256SUMS --ignore-missing      # 和 Releases 页面上的 SHA256SUMS 一起下载时校验
nexus --version
```

所有设备要用同一个版本（第 4 节「升级」）。

### 从源码构建

其他系统，或者要改代码时（需要 Rust 工具链）：

```sh
cargo build --release -p nexus-cli      # 二进制在 target/release/nexus
sudo install target/release/nexus /usr/local/bin/
```

挂载和多路径只在 Linux 上可用。Windows 的完整节点、会话保持和升级由 GitHub Windows runner 自动检查（`tools/platform_check.py`），不等于用户设备验收。

### 运行常驻程序

```sh
nexus daemon                            # 名字默认取主机名
nexus daemon --name home
```

| 选项 | 作用 |
| --- | --- |
| `--name <名字>` | 设备名（字母、数字、`-`、`_`），默认取主机名 |
| `--data-dir <目录>` | 数据目录，默认 `$NEXUS_DATA_DIR` 或 `~/.local/share/nexus`。命令行要用同一个（同样的选项或环境变量） |
| `--relay default\|disabled\|<地址>` | 中继：iroh 的公共中继（默认）、不用，或自建的中继。可重复组候选池；`default` 可与自建地址混写，公共中继只作后备、自建优先；`disabled` 只能单独用，混写报错 |
| `--no-discovery` | 不用公共地址发现服务（也就默认不用公共的碰头服务） |
| `--relay-only` | 只经中继通信，不开 UDP 直连（禁用 UDP 的沙箱、受限网络） |
| `--allow-virtual-direct` | 允许虚拟网卡（TUN/TAP、WireGuard 等，如 EasyTier/Tailscale）上的地址作直连候选。默认排除：隧道地址经转发到达、与中继同级，还会和中继路径反复切换；物理网卡上的局域网地址不受影响（R189） |
| `--rendezvous default\|disabled\|<地址>` | 短加入码用的碰头服务：公共的（用了地址发现时的默认）、不用，或自建的（锚点的 `https://<锚点>/pkarr`）。可重复，`default` 可与自建混写；`disabled` 只能单独用，混写报错 |
| `--proxy 127.0.0.1:1080` | 开本机统一入口（第 9 节） |
| `--tun nexus0` | 成为完整节点（第 10 节，需要 root） |
| `--anchor <域名>` | 作为锚点运行（第 11 节） |
| `--agent-socket <路径>` | 给其他系统账号下的 agent 用的入口（第 7 节） |

`nexus status` 查看本机状态；`nexus status <设备>` 查看另一台设备（在线与否、走直连还是中继、往返时间）。
排查问题时设 `NEXUS_LOG=info` 再启动，日志写到标准错误。
连中继和地址发现服务时，除了内置的根证书，还信任 `$SSL_CERT_FILE` 指的证书包（没设就用系统的，如 `/etc/ssl/certs/ca-certificates.crt`）：
企业代理或沙箱的出站代理换了证书时也连得上。

### 开机自启与异常重启（`nexus daemon install`）

把常驻程序交给系统的服务管理器（R146）：开机或登录时启动，崩溃、被 `kill` 结束后自动拉起。
`install` 后面的参数就是常驻程序的启动参数，和直接运行 `nexus daemon` 时一样：

```sh
nexus daemon install --name home --relay-only      # 当前账号下（默认，等同 --user）
sudo nexus --data-dir /var/lib/nexus daemon install --system --name vps --anchor bewith.link   # 系统级（锚点、完整节点）
nexus daemon status                                # 守护方式、定义文件、运行状态与记录的启动命令
nexus daemon uninstall                             # 停止并移除（装了两种时加 --user 或 --system）
```

三个命令都支持 `--json`。安装时记录当前 `nexus` 可执行文件的绝对路径和数据目录（`--data-dir <绝对路径>`），
所以先把 `nexus` 放到固定位置（例如 `/usr/local/bin`）再安装；`nexus upgrade` 原地换二进制，路径不变，不用重装。
参数会先按 `nexus daemon` 的语法检查，不对就不安装。重复安装是安全的：参数没变时不重启正在运行的常驻程序，
参数变了就更新定义并重启。

已经有一个前台运行的 `nexus daemon` 时（最常见：先手动跑起来试用，再决定装成服务），`install` 会拒绝并说明
（退出码 106）：先在它的终端按 Ctrl+C 结束它，或者加 `--replace`，由 `install` 请它退出后交给服务
（`nexus daemon install --replace --name home`；Windows 上要先手动结束）。服务管理器的命令失败时，
`install` 把服务定义和安装记录恢复成安装前的样子，并在错误信息里写明“已回滚”。

| 系统 | 守护方式 | 定义文件 | 重启策略 |
| --- | --- | --- | --- |
| Linux（默认） | `systemd-user` | `~/.config/systemd/user/nexus.service` | `Restart=always`，5 秒后重启 |
| Linux `--system`（要 root） | `systemd-system` | `/etc/systemd/system/nexus.service` | 同上，开机启动 |
| macOS | `launchd` | `~/Library/LaunchAgents/link.bewith.nexus.plist`（`--system`：`/Library/LaunchDaemons/`） | `KeepAlive`，日志写到数据目录的 `daemon.log` |
| Windows | `schtasks` | 计划任务 `Nexus`（XML 在 `%APPDATA%\nexus\autostart\`） | 登录时启动（`--system`：开机、以 SYSTEM 运行，要管理员）；每 5 分钟检查一次，常驻程序没在运行就重新启动 |

systemd 单元保留 `KillMode=process`：只结束常驻程序本身，终端会话的持有进程在重启服务时留下来。
用户级 systemd 服务只在你登录期间运行。无头服务器上没有登录会话，`install`、`nexus daemon status`、`nexus status`
和 `nexus doctor` 会给出可以直接复制的下一步 `loginctl enable-linger <你的账号>`（不会自动执行）。
用 `systemctl --user stop nexus` 这类服务管理器的命令主动停下的不会被拉起。

`nexus status` 里的「守护方式」一行（JSON 的 `supervisor`）显示本机装的是哪一种：`systemd-user`、`systemd-system`、
`launchd`、`schtasks`，或者没有。`nexus doctor` 里也有一项 `supervisor`：没有守护或没开 linger 时是提示（INFO），不影响结论。

只想看会生成什么、不想动系统时：`NEXUS_SERVICE_MANAGER_DRY_RUN=1 nexus daemon install --name home` 照常写定义文件，
但不调用 `systemctl`/`launchctl`/`schtasks`，只列出会执行的命令；再加 `NEXUS_AUTOSTART_DIR=<目录>` 把定义文件写到别处。

### 上次是怎么结束的（R250）

```
nexus last-exit            # 上次结束的原因、时间、运行了多久，以及重启后恢复了什么
nexus last-exit --all      # 最近 20 次
nexus last-exit --json     # 给脚本和 agent：reason / hint 是固定英文
nexus doctor --bundle exits.json   # 证据包：历次结论 + 每次结束前后的诊断日志，报告问题时附上
```

常驻程序被 `kill -9`、内存不足、断电或手机后台清理结束时来不及留下任何话，所以它在启动时写 `run.json`、每 30 秒刷新
最后存活时间，下次启动时对账：有记下的原因就照实报告；没有时，诊断日志里有崩溃记录就是崩溃，开机号变了是断电/强制关机，
开机号没变是被直接结束（这时时间是最后存活时间，实际在之后 30 秒内）。Android 上用系统的进程退出记录给出低内存、厂商清理、
强行停止等原因。10 分钟内异常结束 3 次时 `nexus doctor` 判失败，桌面常驻程序先等 30 秒再启动。

`nexus last-exit` 直接读数据目录，常驻程序没起来时也能用；与常驻程序同一账号的 agent 也读得到（MCP 工具 `nexus_last_exit`），
别的账号的 agent 读不到。

### 升级

下载新版本的压缩包（和 `SHA256SUMS` 放在一起），在要升级的设备上：

```sh
nexus upgrade --file nexus-0.2.0-linux-x86_64.tar.gz   # 也可以直接给 nexus 二进制
nexus upgrade --status                                  # 最近一次升级：pending、confirmed 或 rolled_back
nexus upgrade --rollback                                # 换回上一个版本
```

常驻程序先检查新版本（能运行、协议主版本相同、能读数据目录；有 `SHA256SUMS` 时校验），不合格就不换并说明原因（107）。
合格的话把自己的二进制换掉（原来的留作 `<二进制>.prev`），用同样的参数重新启动；终端会话不断。
新版本要在 60 秒内（`--confirm-within`）连上升级前在线的设备中的一台，连不上就自动换回原来的版本再启动，
`nexus upgrade --status` 里写着原因。新版本启动就崩溃时，要有 systemd 这样的管理程序把它重新拉起来：拉起 3 次还没确认就换回。

常驻程序要能写它的二进制所在的目录（装在 `/usr/local/bin` 时常驻程序要以 root 运行，或者把 nexus 装在自己的目录里）。
Windows 上也可以：原来的留作 `nexus.prev.exe`，重新启动后常驻程序的进程号会变（Windows 不能原地换进程），
`--file` 给 `.zip` 发布包或 `nexus.exe` 都行。数据目录里的密钥、名册和工作区都保留。不用 `nexus upgrade` 也可以：停掉常驻程序，换二进制，再启动。

**从一台设备升级其他设备**：新版本只要下载到一台设备上，经 Nexus 送到其他设备：

```sh
nexus upgrade --file nexus-0.2.0-linux-x86_64.tar.gz --to home,work   # 指定的设备
nexus upgrade --file nexus-0.2.0-linux-x86_64.tar.gz --all            # 其他所有在线的设备（按名字）
nexus upgrade --file nexus-0.2.0-linux-x86_64.tar.gz                  # 最后升级本机
```

`--to` 和 `--all` 不升级本机。一台一台地升级：每台按上面的方式检查、换上、确认，命令等到它确认或换回再升级下一台；
一台换回了就不再继续，后面的设备标为没有升级。每台设备一行结果（`--json` 时是 `devices` 数组，
`state` 是 `confirmed`、`rolled_back`、`failed`、`timed_out` 或 `skipped`）。全部确认时退出码 0，
否则是第一台没确认的设备的原因：检查不过 107、换回了 106、设备不存在 103、等不到结果 124、那台设备的版本较旧还不支持这样升级 110
（先在它上面手动升级一次）。目标设备要和新版本是同一种系统和架构（不是的话检查时就不过）；
调用者要能在那台设备上执行命令（`nexus exec`）。

常驻程序执行的命令都带着两个环境变量：`NEXUS_EXE`（常驻程序自己的二进制）和 `NEXUS_DATA_DIR`（它的数据目录），
所以 `nexus exec home -- sh -c '"$NEXUS_EXE" upgrade --status'` 这样的命令问的是 home 上的常驻程序。

**设备可以一台一台升级**：协议主版本相同的新旧版本互相连得上，日常操作（列出设备、终端、执行、服务、工作区同步）照常。
只在新版本才有的功能用到旧版本的设备上时，命令以退出码 110 结束，说明哪台设备版本较旧、要升级。
`nexus ls` 里版本和本机不同的设备会标出它的版本。

协议主版本变了的发布（发布说明里会写明）是例外：新旧设备互相连不上，要一起升级。0.1.0 之前的开发版本和 0.1.0 不兼容。
网页节点的页面由锚点提供，和锚点同一个版本；浏览器在升级后要重新登录。

### 备份

- 管理设备：离线保存恢复码就够了（第 2 节）；要保留签发过的 agent 列表和 Vault 条目，再备份数据目录里的 `agents.bin` 和 `vault-v1.bin`。
- 其他设备不需要备份身份：丢了就 `nexus device revoke` 再重新加入。工作区里的内容只要提交过并且有存储设备，就在存储设备上。

### 移除一台设备

在管理设备上 `nexus device revoke <设备>`：名册推到各设备后，其他设备不再接受它的连接和请求。
它自己的数据目录不会被远程清除；要彻底清掉，在那台设备上停掉常驻程序并删除数据目录。

## 5. 组网

```sh
nexus init --name laptop                 # 第一台设备，成为管理设备（--name 可省略，用常驻程序的名字）
nexus join                               # 新设备：输出短加入码和长加入码（10 分钟内有效）
nexus device approve 7KQ4M-9XZ21 --name home   # 管理设备上：用短码或长码批准
nexus ls                                 # 所有设备及其状态
nexus device revoke home                 # 把一台设备移出名册
```

批准时由**管理设备主动连新设备**，所以管理设备在 NAT 后面不影响加入（第 2 节）。

**短加入码和长加入码**：短码（`XXXXX-XXXXX`）要经碰头服务，默认用 iroh 公共的地址发现服务；长码（`nxj2-` 开头）
自己带着新设备的身份和地址，不需要任何外部服务。两种用哪个都行：

- 新设备关了地址发现（`--no-discovery`）又没指定碰头服务时，`join` 只给出长码，并说明原因。
- 管理设备连不上碰头服务时（例如它所在的网络挡了外网），用长码。
- 自建网络（不用公共服务）时，所有设备用 `--rendezvous https://<锚点>/pkarr` 启动，短码经锚点交换（第 11 节）。

一台设备同时只有一个有效的加入码：再执行一次 `join`，之前的短码和长码都作废；用过的短码也立即作废。

前提是**两边都能连上同一个中继**。默认的公共中继在有些网络里连不上，表现为批准时报「连不上这台设备」或超时。
这时设一个锚点（第 11 节）当中继，或者所有设备都用 `--relay <自建中继地址>` 启动。

批准失败时 `nexus device approve` 会按阶段归因并给出下一步提示：加入码格式不对或过期/无效（`code_format` / `code_expired`）、碰头服务不可用或不可达（`rendezvous_unavailable` / `rendezvous_unreachable`）、加入设备不在线或连不上（`device_offline`）等；加 `--json` 时错误对象带 `stage` 与 `hint` 字段。短码过期或碰头服务不可达时，让对方重新 `nexus join` 或直接改用长加入码。

### 审批入网与发现服务（R122、R123）

除了上述短/长加入码，也可以由管理设备签发私有网络邀请（`nxi1-...`），新设备提交带私钥持有证明（PoP）与 8 位 SAS 校验串的入网申请，管理员在 CLI 或跨平台本机管理界面（`apps/nexus-management` 的「入网审批」页）核对后批准，新设备自动校验设备绑定授权（`MembershipGrant`）并入网。

> **注意**：官方生产托管发现服务**尚未部署**（`nexus discovery status` 中 `official_default_deployed` 为 `false`）。当前使用自建或托管兼容发现服务，部署与 TLS 反代见 `docs/discovery-self-hosted.md`。

```sh
# 1. 一键自建（R276）：Docker Compose + Caddy 自动 TLS，或 --mode binary 单二进制 + Caddy；
#    脚本等待 /v1/health 就绪后打印叶证书指纹与迁移命令（详见 docs/discovery-self-hosted.md）
deploy/discovery/selfhost.sh --domain discovery.example.com --email admin@example.com
# 也可以手动启动后端（单二进制；同端口兼容 /pkarr/*）：
nexus discovery serve --listen 127.0.0.1:8080 --mode self-hosted

# 2. 管理设备生成私有网络邀请
nexus enroll invite --discovery https://discovery.example.com --ttl 86400

# 3. 新设备提交 PoP 入网申请并等待审批（核对输出的 8 位 SAS 与公钥指纹）
nexus enroll request <邀请码> --name home --platform linux
nexus enroll status --wait --timeout 60  # 可选，查看自动入网进度

# 4. 管理设备拉取待审批队列、核对 SAS/指纹后批准、拒绝或撤销
nexus enroll list
nexus enroll approve <request_id>
nexus enroll reject <request_id> --reason "未核对指纹"
nexus enroll revoke home --reason "设备已停用"

# 5. 查看发现服务配置与端点自检（可达性/TLS/指纹/耗时/健康），或迁移到新的发现地址
#    （不改变 network_id，不作废现有授权）
nexus discovery status
nexus discovery migrate https://discovery-new.example.com --pin-sha256 <64位十六进制指纹>
```

- `nexus discovery status` 会本地探测已配置端点：区分不可达、TLS 证书错误、指纹不匹配、
  HTTP 错误与健康检查异常；`--json` 的 `endpoint_check` 透出结构化诊断与建议，异常退出码
  `108`。未配置端点时保持原文案。
- 一键自建默认后端只绑回环、由 Caddy 对外；公网只放行 80/443。无域名/离线环境无法自动
  签发公网证书，`--no-tls` 仅限本机隔离测试；私有 CA 需在各端配置 `SSL_CERT_FILE`。
- 发现服务只中转信令，不能签发成员授权、不能修改名册，也不提供公开网络列表（防枚举）。
- 入网卡在哪一步可用 `nexus doctor` 的 `enrollment` 诊断定位（发现/TLS/邀请码/审批/拒绝/名册/中继分阶段归因，见第 17 节「入网链路分阶段诊断」）。
- 发现服务宕机期间，已获批且授权未过期的设备仍可凭本地缓存授权继续连接与重连；缓存授权过期或设备被撤销后严格 fail-closed（退出码 `105`）。
- 上述全部 9 项入网与发现管理操作均禁止 agent 凭据调用。

## 6. 终端与执行

### 常驻终端会话

```sh
nexus ssh home                           # 进入 home 上的会话 main（不存在就创建）
nexus ssh home --session build           # 另一个会话
```

- 按 **Ctrl-]** 断开：会话继续在 home 上运行，下次连上看到的屏幕和断开时一样。
- 网络中断时自动重连；同一个会话可以被多个客户端同时连着，终端尺寸跟着最近一次输入的客户端。
- 会话里的 shell 退出时，`nexus ssh` 以它的退出码退出。
- 设备重启后，常驻程序再启动时会话以同样的名字回来：屏幕上是重启前的内容，shell 在原来的工作目录里重新启动，
  里面原来运行的程序不保留。`nexus ssh` 自动接回。
- 远端的常驻程序重启时会话不受影响，`nexus ssh` 自动接回。断开期间会话里的 shell 退出了的，重连时提示会话已经结束（退出码 109），
  不会悄悄换成一个新的会话。

```sh
nexus session ls home                    # 列出 home 上的会话
nexus session kill home build            # 结束一个会话，连着的客户端随之退出
```

### 结构化执行

```sh laptop
nexus exec home -- uname -a
nexus exec home --json -- echo hi        # 结束后输出完整的输出、退出码、是否超时、是否截断
nexus exec home --timeout 60 --cwd /tmp --env RUST_LOG=info -- sh -c 'pwd; echo $RUST_LOG'
```

命令不经过 shell（要 shell 就像上面一样写 `sh -c`）；本机的标准输入转发给远端命令；退出码就是远端命令的退出码。
超时退出码 124，输出超过 `--max-output`（默认 64 MB）为 125，无法启动为 127。

超时有两种，退出码都是 124，但 `--json` 的 `error` 字段不同：5 秒内连不上目标节点（执行通道还没建立、命令尚未开始）为 `connect_timeout`，提示检查网络或中继；连上了但命令在 `--timeout` 内没返回为 `timed_out`，提示用 `nexus ssh` 或长任务改 `sandbox_exec_async` / `exec --script`（R270）。

### 系统自带的 ssh、scp、git

```sh
nexus ssh-config >> ~/.ssh/config
ssh home.nexus
scp file home.nexus:/tmp/
git clone home.nexus:/path/repo
```

认证由 Nexus 的身份完成，不需要任何 SSH 密钥。交互式登录进入常驻会话 main。

## 7. agent

在管理设备上签发凭据：

```sh laptop
nexus agent issue --label builder --grant term.exec@home --grant 'term.session.*@home/session/build' --ttl 4h --out builder.cred
nexus agent ls
nexus agent revoke builder               # 标签，或者 agent 的完整标识（nexus audit --json 里的 agent_id）
```

不加 `--out` 时凭据直接打印出来。凭据含 agent 的私钥，像密码一样保管；`--out` 写的文件权限是 600。

| 能力 | 资源 | 允许 |
| --- | --- | --- |
| `node.info` | `设备` | 查看状态 |
| `term.exec` | `设备` | `nexus exec` |
| `term.session.attach` / `.list` / `.kill` | `设备/session/会话名` | 进入、列出、结束终端会话 |
| `svc.connect` | `设备/svc/服务名` | 连接发布的服务 |
| `net.exit` | `设备/exit` | 经这台设备的出口出去 |
| `drive.read` / `drive.write` | `设备/drive/工作区` | 读、写工作区 |
| `vault.read` | `设备/vault/条目` | 在那台设备上 `nexus vault get` / `ls` 这个条目（第 14 节） |

能力末尾的星号匹配一组（`term.session.*`）；资源的一段写成星号匹配任意一段（`drive.read@*/drive/work`），
末尾的两个星号匹配其下的一切（`node.info@**`）。

agent 使用凭据（凭据文本或凭据文件的路径都可以）：

```sh
NEXUS_AGENT=<凭据或凭据文件> nexus exec home -- make
nexus --agent builder.cred ls
nexus mcp                                # MCP 服务器（标准输入输出）：nexus_ls、nexus_status、nexus_exec、nexus_session_ls
```

- agent 只能看到和做凭据里授权的事：没有授权的设备对它来说不存在（103），授权了设备但没有这项能力是 105。
- agent 不能做任何管理操作；撤销后名册推送到各设备，它的请求一律被拒绝；过了期限自动失效。

**以独立系统账号运行的 agent**：常驻程序加 `--agent-socket <那个账号能进入的目录>/agent.sock`，
agent 一侧设置同样的 `NEXUS_AGENT_SOCKET` 和 `NEXUS_AGENT`。这个入口只接受 agent 凭据，agent 用不了你本人的控制入口。

**审计**：`nexus audit` 列出经过本机的每次访问：时间、主体（设备、agent 或通行密钥的名字）、能力、资源和结果。

### 随需审批（M12.1）

把高危能力签成 `--ask`（需本人即时批准），agent 平时没有常驻权限，用到时由你当场放行：

```sh
nexus agent issue --label claude-code --grant 'drive.read@home/drive/work' --ask term.exec@home --ttl 4h
```

agent 的请求命中 `--ask` 时，目标设备（这里是 `home`）生成一张审批单并挂起这次请求。审批单上有 agent、经由的设备、
能力、具体操作（例如完整的命令行）和 agent 给的理由，最长 256 字符。理由用全局参数 `--reason "…"`（或环境变量 `NEXUS_REASON`）给出，
对执行、终端会话、服务、工作区和 Vault 读取都有效，例如 `nexus --reason "清理卡住的构建" session kill home build`；
`nexus mcp` 里可能触发审批的工具（`nexus_exec`、`nexus_session_*`、`nexus_services`、`nexus_status` 和全部 `nexus_drive_*`）都接受 `reason` 参数（M12.4）。

```sh
nexus approval ls                         # 问遍在线设备；--node home 只问一台
nexus approval approve <编号>             # 只放行这一次
nexus approval approve <编号> --ttl 15m   # 放行，并在 15 分钟内对同一 agent、同一能力和资源直接放行
nexus approval deny <编号> --note "先跑单测"
nexus approval deny <编号> --note "今天别动 home" --remember 1h   # 拒绝，并在 1 小时内对同一 agent、同一能力和资源直接拒绝
nexus approval rules --node home          # 列出 home 上记住的裁决（限时放行和记住的拒绝）
nexus approval revoke-grant [agent] --node home   # 清除 home 内存里记住的裁决
nexus approval timeout 30s                # 在目标设备上设置审批超时（默认 45s，1s 到 10m）
nexus device set-approver phone on        # 在目标设备上让 phone 也能裁决它的审批单
```

- 谁能裁决：目标设备本机、管理设备，以及在目标设备上用 `set-approver` 打开的设备。agent 凭据无论有什么授权都不能使用审批接口（105，记入审计）。
- 在网页上审批（M12.2）：登记通行密钥时加审批授权，例如 `nexus web enroll --label phone --grant 'approval.*@**' --grant 'term.session.*@**' --grant 'node.info@**'`
  （只给某台设备就写 `approval.*@home/**`）。登录后页面顶部出现“待你审批”卡片，显示 agent、设备、操作摘要、理由和倒计时，
  可以“放行一次”“放行 10 分钟”或“拒绝”（可写说明）。页面每 3 秒刷新一次，关掉页面就不再提醒。
- 在 Android 上审批（M12.3）：手机是管理设备，或在目标设备上 `nexus device set-approver <手机> on` 之后，VPN 运行时每张单子都会发一条“待审批”通知，
  按钮同上；拒绝时可以直接在通知里写说明。Android 13 起第一次启动 VPN 会请求通知权限，拒绝就收不到审批通知。
- 第一个有效裁决生效，之后对同一张单子的裁决是状态冲突（106）。
- 超时没人裁决按拒绝处理：agent 得到 105 和 `approval_timeout`；被拒绝是 105 和 `denied_by_user`（带 `note`）；没有授权仍是 `denied`。
  `nexus mcp` 的结构化结果里同样有 `code` 区分这三种。
- 审批单的生成（`ask`）、放行（`approved`）、拒绝和超时都记入目标设备的 `nexus audit`。
- 记住的拒绝（M12.4）期内不再弹审批单，agent 直接得到 105、`denied_by_user` 和当时写的说明，审计照常记录。`approve --remember` 等同 `--ttl`。
  网页和 Android 的卡片上没有“记住拒绝”，要用命令行。
- 审批单和记住的裁决只在目标设备的内存里，重启即失效；撤销 agent 后立即失效。
- 等待审批的入口：节点间的请求（`exec`、终端会话、服务、出口、工作区同步等），以及 agent 在目标设备本机上的 `exec`、终端会话、服务、
  工作区读写和 Vault 读取（后两项 M12.4 起）。

### agent 向本人提问（R139）

给 agent 询问授权后，它可以向你提一个结构化问题：确认（是/否）、单选、多选或短文本。问题挂在 agent 所在的设备上，
出现在那台设备的审批设备上（和审批单同一批设备：管理设备、`set-approver` 打开的设备、有 `approval.*` 授权的网页登录）。

```sh
nexus agent issue --label claude-code --grant 'human.ask@home' --grant 'term.exec@home' --ttl 4h
# agent 一侧（在 home 上，带 --agent 或 NEXUS_AGENT），一直等到有结局：
nexus ask-human "部署到哪里？" --type single --option staging --option prod --timeout 5m --json
nexus ask-human "提交说明写什么？" --type text --to phone     # 只让审批设备 phone 看到
# 你这一侧：
nexus questions ls                              # 问遍在线设备
nexus questions answer <编号> --choose prod     # 单选/多选写选项文字或从 1 开始的序号，多选可写多次
nexus questions answer <编号> --yes             # 确认题；短文本题用 --text "…"
nexus questions decline <编号> --note "等我开完会"
```

- 退出码：0 已回答（回答原样写到标准输出，`--json` 时在 `answer` 里），111 拒答（带说明），124 超时（不当成任何选项），
  105 没有询问授权、询问授权写成了 `--ask`，或等待期间 agent 被撤销。
- `nexus mcp` 的 `ask_human` 工具参数是 `prompt`、`type`、`options`、`timeout_s`、`to`、`reason`；结果的 `status` 是
  `answered`、`declined`、`timeout` 或 `cancelled`，只有 `answered` 时 `isError` 为假；没有授权时 `code` 为 `denied`。
- 题目最长 500 字符，选项 2 到 10 个、每个 64 字符，短文本回答最长 500 字符，等待 1 秒到 10 分钟（默认 2 分钟）；每个 agent 最多同时挂 4 个问题。
- 在管理页（桌面、`nexus ui`、Android 内嵌页）的「安全与凭据 → agent 提问」和网页节点“agent 的提问”卡片里也能回答。
  Android 上问题和审批单走同一个通知通道：通知只提示“有问题要问你”，点开进管理页回答。
- agent 只能提问：它看不到问题列表，也不能代本人回答（即使持有 `*@**`，105 并记审计）。回答只是数据，不构成任何授权，不能代替审批。
- 提问的设备的 `nexus audit` 记录询问授权的判定、问题生成（`ask`）、结局（`answered`、`denied_by_user`、`approval_timeout`、`agent_revoked`）和谁回答的（`approval.answer`），不记录题目和回答的内容。
- 问题只在内存里，重启即清空。

### agent 收件箱（R140）

一处看 agent 的待办：各设备上等你裁决的审批单、等你回答的问题、agent 正在运行的终端会话和最近的结局（结局与时间）。

```sh
nexus inbox            # 文字；--json 给脚本
```

- 管理页（桌面、`nexus ui`）在「安全与凭据 → 收件箱」；Android 在「安全」标签的「收件箱」，审批单和问题的通知点开也到这里。
  在收件箱里可以放行一次、放行 10 分钟或拒绝（写说明），回答问题；对 agent 的会话可以“只读查看”（不发送按键、不改变尺寸）、
  “进入终端”（同终端页，受终端权限约束）或“结束会话”（二次确认，记入那台设备的审计）。
- 只显示本机有权看到的：本机不是某台设备的审批设备时，看不到它的审批单、问题和结局，收件箱会列出是哪几台；在那台设备上
  `nexus device set-approver <本机> on` 后才能看到。agent 的会话对网络里的设备都可见。agent 凭据不能读收件箱（105，记审计）。
- 只有 agent 建立的会话算“agent 的会话”；你自己开的、或常驻程序重启后接管的不算。最近的结局只在各设备内存里，重启清空，
  不含回答内容和拒绝说明。较旧版本的设备只显示审批单与问题。
### 手机传感器：agent 按次借用拍照、短录音、单次定位（R141）

手机可以逐项把拍照、短录音（最长 30 秒）和单次定位借给指定的 agent，**默认全部关闭**。每次调用都在手机上生成一张审批单，
只能在这台手机上**单次放行**或拒绝（没有“放行 10 分钟”，也不能记住）；放行后 App 打开采集页完成这一次采集，期间状态栏有前台通知，
结果只交给发起的 agent 一次，手机不留副本。没开放、agent 没有授权或已撤销、App 不在可采集状态、或手机正在处理另一次调用时，
调用**立即失败并说明原因，不排队**。不提供视频流、后台持续定位、读短信/通讯录/通话记录或代操作其他 App。

```sh
# 管理设备：签发 agent 时给它 sensor 授权（让它能请求；真正放不放由手机决定）
nexus agent issue --label cam --grant 'sensor.*@phone' --ttl 4h
# 手机上：Nexus →「安全」→「手机传感器（agent 按次借用）」逐项打开、添加 agent 名；或在手机的命令行里
nexus sensor set location on --allow cam
nexus sensor status
# agent：每次调用都要本人在手机上放行（通知上“放行一次并采集”，或收件箱里“放行一次”）
nexus --agent "$NEXUS_AGENT" sensor capture phone location --json
nexus --agent "$NEXUS_AGENT" sensor capture phone audio --seconds 10 --out clip.m4a
```

- MCP 工具：`phone_capture_photo`（照片作为 image 内容交回）、`phone_record_audio`（`seconds` 1–30，作为 audio 内容）、
  `phone_get_location`；都接受 `reason`，写在手机的审批单上。
- 退出码：0 成功；105 没开放、没授权、被拒绝或审批超时；106 手机现在不能采集或正忙；107 参数不合法（例如录音超过 30 秒）。
- 管理设备和别的审批设备看不到、也裁决不了手机传感器的审批单；手机审计记下每次的判定与结局（`sensor.camera/microphone/location`）。
- Android 采集用 Camera2 单拍、MediaRecorder 短录音、LocationManager 单次定位（没有打包 Google Play 服务，不用 FusedLocation）；
  相机、麦克风、定位权限在第一次采集时按需申请。放行时 App 要能打开采集页：从通知按钮放行或在 App 内的收件箱放行；
  App 在后台、只从别的设备的命令行放行时，系统可能不允许打开采集页，这次调用超时失败。
- 测试与开发里可以用 `nexus sensor host poll/fulfil` 扮演采集方（假传感器）。

### 审批与询问的推送唤醒（R136，UnifiedPush）

手机是某台设备的审批设备时，可以打开**推送唤醒**：Nexus App 不在运行时，那台设备上命中 `ask` 的审批单和 agent 的提问（R139）
会经推送唤醒手机，手机再经 Nexus 端到端通道取回内容、显示审批通知（可直接放行或拒绝）。推送通道用 **UnifiedPush**（开放标准，
不依赖 Google Play 服务）：手机上要装一个 UnifiedPush 分发器（例如 ntfy App），并在分发器里选一个 UnifiedPush 服务器。
**官方推送中继未部署，线上默认不可用**；请用自建的服务器（例如自建 ntfy，地址必须是 https）。

```sh
# Android：Nexus →「安全」→「推送唤醒」→ 选分发器 →「打开推送唤醒」；关闭也在这里（关闭后旧句柄全部失效）
# 目标设备上：先让手机成为审批设备，再看推送状态
nexus device set-approver phone on
nexus push status          # 哪些审批设备登记了推送、最近一次推送成功与否；哪些审批设备没登记
nexus doctor               # 推送失败时说明“推送不可用”；审批照常进行，没人裁决仍按超时拒绝
# 桌面审批设备与测试：nexus push enable <UnifiedPush 推送地址> / nexus push disable / nexus push wake <收到的内容>
```

- 推送里只有一个随机的唤醒句柄（每台设备一个），**不含** agent、命令、资源、理由、网络 ID 或设备名；推送中继只看到“这个推送地址收到了一段随机内容”。
- 推送丢失、推送中继不可用时，授权结果与没有推送时完全一样：App 运行时照常收到，没人裁决按超时拒绝（退出码 105）。
- 在目标设备上 `nexus device set-approver phone off`、或在手机上关闭推送后，目标设备删除登记、不再发推送，手机也不再认旧句柄；
  推送中继回应推送地址已失效（404/410）时同样删除登记。
- App 被系统回收后收到推送：用户上次开着 VPN 时 App 尝试在后台拉起 VPN 核心取回待办；系统不允许后台拉起时只显示一条
  **不含内容**的提醒“有待处理的审批或问题”，点开 Nexus 连接后在收件箱处理。
- 推送通道是可替换的一层，以后可接 FCM；本期只有 UnifiedPush，iOS 不在范围内。

### 本人签名确认与 Vault 签名释放（R137、R138）

高风险操作可以要求“本人签名确认”：这类审批单只接受登记为**签名审批设备**的手机的裁决，放行（或拒绝）都要在手机上通过
强生物识别（指纹或面容），由手机 Android Keystore 里不可导出的硬件密钥签名，目标设备验签通过才生效。

```sh
# 1. 手机先是目标设备的审批设备，再在手机上登记：Nexus →「安全」→「Agent 审批与 Vault」→「签名审批（本人签名确认）」→ 登记
nexus device set-approver phone on
nexus approval signer ls                          # 在目标设备上查看登记的签名审批设备（StrongBox / TEE）
nexus approval signer rm phone                    # 目标设备主人移除一台
# 2. 授权写成 --sign：每次都要本人签名确认（比 --grant、--ask 都严格）
nexus agent issue --label deploy --sign 'term.exec@prod' --ttl 4h
# 3. Vault 条目标为需本人签名释放（管理设备）：agent 每次 vault get / run --secret 都要签名放行
nexus vault put openai --value sk-… --device home --signed --max-ttl 10m   # 不给 --max-ttl 为只能单次放行
nexus vault policy openai --signed off                                       # 关闭（会重新推送，版本 +1）
```

- 手机上的通知写着“需本人签名”，按钮是“本人确认放行 / 本人确认拒绝”（条目允许时还有“放行 10 分钟”），点开后弹出系统生物识别；
  签名覆盖审批单、agent、能力、资源、结局、有效期和时间，签名 5 分钟内有效。
- 命令行 `approval approve/deny`、网页登录、管理页和旧版本客户端的裁决一律不被接受（105，`signature_required`），单子继续等，超时按拒绝；
  没登记的设备（`signer_not_enrolled`）、签名不符或过期（`bad_approval_signature`）同样拒绝并记审计。
- 限时放行不超过条目设定的上限（Vault 条目最长 24 小时；`sign` 授权最长 24 小时）；普通 `ask` 的限时放行不能代替签名放行。
- 拒绝、超时或验签失败时 `nexus vault get` 不输出任何秘密内容，`nexus run --secret` 不启动程序，返回结构化错误（退出码 105）。
- 不支持强生物识别（没有 Class 3 指纹/面容硬件、没有录入、Android 11 以下）的手机不能登记，页面说明原因；手机上新增或删除指纹/面容后
  审批密钥失效，下次签名时自动取消登记，要重新登记。
- 不认识签名要求的旧版本设备：`sign` 授权按不匹配拒绝；标了签名释放的 Vault 条目不会推给它，它手里的旧副本被擦除。
- 管理页「安全与凭据 → 签名审批」显示本机登记的签名审批设备（可移除，要输入设备名确认）和各设备上需本人签名的待审批单（只读）；
  「Vault」页的条目表有“需本人签名释放”开关（管理设备，要输入条目名确认）。页面不能登记密钥，也不能提交签名。
- 测试与开发：`nexus approval signer allow-software on` 后可以用软件密钥扮演手机（`signer enroll --soft-key 文件`、`approve --sign-key 文件`）；
  默认关闭，关闭时已登记的软件密钥一并移除。

## 8. 发布和使用服务

在服务所在的设备上发布（服务可以只监听本机）：

```sh home
nexus publish web --port 8080 --proto http
nexus publish llm --port 8000 --proto http --env OPENAI_BASE_URL=http://{addr}/v1
nexus unpublish web
nexus ls home                            # home 上你能用的服务，以及它们的用法
```

`--env` 声明使用方需要的环境变量，`{addr}` 换成使用方访问服务的地址。

UDP 服务（例如游戏服务器、DNS、WireGuard）用 `--proto udp` 发布：`nexus publish game --port 27015 --proto udp`。
它们经完整节点或 Android 按名字访问（`game.home.internal`，第 10 节）；`nexus connect`、`nexus open` 和统一入口只转发 TCP。

在任何设备上使用：

```sh
nexus open home/web                              # 在本机浏览器里打开网页服务（前台运行，Ctrl-C 停止）
nexus open home/web/admin?tab=2                  # 打开服务上的某个页面
nexus connect home/web --listen 127.0.0.1:8080   # 本机开一个端口转发过去（前台运行）
nexus connect home/db                            # 标准输入输出直接接到服务上
```

`nexus open` 只用于 `--proto http` 发布的服务：在 `127.0.0.1` 上开一个端口（`--port` 指定，默认挑空闲的），
用 `$BROWSER`（没有时用系统默认的浏览器）打开网址，并把网址显示出来。没给路径时，服务的说明里有
`http://{addr}...` 形式的环境变量就打开那个网址（例如上面的 llm 打开 `/v1`），否则打开根路径。
在服务器上用 `--no-browser` 只显示网址；浏览器打不开时也照样服务。浏览器发的 `Host` 是 `127.0.0.1:<端口>`，
只认自己域名的服务可能拒绝，这时用统一入口（`web.home.internal`，第 9 节）。

```sh laptop
nexus run --use home/llm -- sh -c 'echo $OPENAI_BASE_URL'   # 开好端口、按服务的说明设好环境变量，再运行程序
```

使用方不需要任何密钥：服务所在的设备按使用方的身份判定，密钥留在那台设备上。
`nexus run` 还会设置 `NEXUS_SVC_<设备>_<服务>=127.0.0.1:<端口>`（名字转成大写，其他字符换成 `_`）；
可以给多个 `--use`；程序退出后端口关闭，退出码就是程序的退出码。

`--secret 变量名=vault:条目` 把本机 Vault 里的秘密（第 14 节）只放进这个程序的环境变量，可以写多次，也可以和 `--use` 一起用（M12.4）：

```sh
nexus run --secret OPENAI_API_KEY=vault:openai -- python app.py   # 在 home 上，条目要先授权给 home（第 14 节）
```

`nexus` 自己不在任何输出里打印秘密；条目不存在、没有授权或被拒绝时程序不启动。以 agent 身份运行时和 `nexus vault get` 一样
按 `vault.read` 判定、可以即时审批（带上 `--reason`），每次取用都记入审计。程序自己把秘密打印出来不归 `nexus` 管。

### 一台主机多端口的应用：端口组（R159）

Sunshine/Moonlight 这类应用在一台主机上同时用多个 TCP 与 UDP 端口，客户端只填一个主机名。在这台主机上把它要用的端口发布成一个**端口组**：

```sh
nexus publish moonlight --ports 47984/tcp,47989/tcp,48010/tcp,47998-48000/udp   # 在 win-host 上
```

别的设备经完整节点（第 10 节）或 Android VPN 在应用里填 `win-host.internal`（两段式，设备地址）即可：发往它的 TCP 连接与 UDP 数据报按目标端口落到组里，
到 win-host 上同一端口的程序；**不在组里的端口一律拒绝**，不会放行这台设备的其他端口。每条连接按组授权（`svc.connect@win-host/svc/moonlight`，
你自己的设备默认允许，agent 与网页登录需显式授权）并记入 win-host 的审计。

- 端口写成 `<端口>/tcp`、`<端口>/udp` 或 `<起>-<止>/udp`，逗号分隔或多次 `--ports`；每组最多 128 个端口；同一台设备上同协议的端口不能属于两个组；组名不能与服务重名。`--host` 指定本机地址（默认 `127.0.0.1`）。
- `nexus ls win-host` 列出对你开放的组和端口；`nexus unpublish moonlight` 撤销。
- 某个端口连不上时：`nexus route explain win-host.internal:47989` 说明这个端口的 TCP/UDP 属于哪个组，或为什么被拒绝（并列出开放的组）；`nexus flow decisions` 里被拒的连接原因是 `device_port_not_published`。
- 不经虚拟网卡访问组里的一个 TCP 端口：`nexus connect win-host/moonlight --port 47989 [--listen 127.0.0.1:47989]`。
- `<服务>.<设备>.internal` 照旧（一个服务、任何端口）；把组名写成三段式（`moonlight.win-host.internal`）不会按端口转发。
- 设备地址只有 IPv4（AAAA 为空，客户端会用 A 记录）；同一个名字在常驻程序运行期间是同一个地址，重启后可能变化，客户端按名字重新解析即可。对方 Nexus 版本较旧时会提示升级对方。

### 远程桌面

Nexus 不自己传画面，而是让现成的远程桌面（VNC 或 RDP）经 Nexus 的网络连起来：被看的设备上打开系统自带的
屏幕共享或装一个 VNC 服务端，Nexus 把它发布成服务；看的设备上 Nexus 开一个本机端口，启动现成的查看器。
连接经过 Nexus（加密、按身份判定、有审计），远程桌面服务端不需要对外开端口。

先在被看的设备上打开远程桌面服务端：

- macOS：系统设置 → 通用 → 共享 → 打开「屏幕共享」（VNC，端口 5900；登录用这台 Mac 的账户）。
- Windows（专业版）：设置 → 系统 → 远程桌面（RDP，端口 3389）。家庭版没有，可以装一个 VNC 服务端。
- Linux：`wayvnc 127.0.0.1`（Wayland）、`x11vnc -localhost -usepw`（X11），或者 GNOME 设置里的远程桌面（RDP）。

能只监听本机（127.0.0.1）的就只监听本机：经 Nexus 的连接都从本机进来。
下面两段分别在被看的设备（home）和看的设备（laptop）上运行。

```sh
nexus desktop share                        # 依次试本机的 5900、5901、3389，认出 VNC 或 RDP，发布成 home/desktop
nexus desktop share --port 5902 --proto vnc --name screen2   # 别的端口；给了 --proto 就不识别
```

```sh
nexus desktop ls                           # 在线设备上能用的远程桌面
nexus desktop open home                    # 开本机端口、启动查看器（前台运行，Ctrl-C 停止）
nexus desktop open home/screen2 --no-viewer --port 5999   # 只开端口，自己用查看器连 127.0.0.1:5999
```

`nexus desktop open` 显示的地址是 `vnc://127.0.0.1:<端口>` 或 `rdp://127.0.0.1:<端口>`。查看器：设置了
`NEXUS_DESKTOP_VIEWER` 就执行它（地址作为最后一个参数）；否则 macOS 用系统的「屏幕共享」或 Windows App，
Windows 用 `mstsc`（RDP）或 `vncviewer`（VNC），Linux 依次试 `vncviewer`、`remmina`、`xdg-open`（VNC）或
`xfreerdp3`、`xfreerdp`、`remmina`（RDP）。找不到查看器时照样服务，并说明手动连哪个地址。
`nexus open home/desktop` 遇到远程桌面也是一样。也可以不用 `nexus desktop share`，直接
`nexus publish desktop --port 5900 --proto vnc`。

远程桌面服务端自己的登录（VNC 密码、系统账户）照常要输；Nexus 只负责连通。

在网页里看（M11.6，只支持 VNC）：登录网页节点后，设备列表里协议是 `vnc` 的服务后面有「远程桌面」按钮，
点开就在页面里显示画面，键盘鼠标直接送过去；要密码时页面上会问（只在内存里，不保存）。通行密钥要有
`svc.connect` 的授权，例如登记时加 `--grant 'svc.connect@home/desktop'`。断网后自动重连；通行密钥被撤销后重连会被拒绝。
网页里只支持 Raw 和 CopyRect 编码，弱网下比本机查看器费流量；macOS 屏幕共享要在共享设置里打开
「VNC 查看器可以使用密码控制屏幕」。

### 手机上打开网页服务：映射到本机端口（R209）

浏览器只把 `https://` 与 `localhost` / `127.0.0.1` / `::1` 当作安全上下文（Service Worker、PWA 安装、`crypto.subtle`、
摄像头、剪贴板等需要它），`http://web.home.internal` 不算。Android 应用里对 `--proto http` 的服务点 **「打开服务」** 时，
Nexus 在手机本机 `127.0.0.1` 上开一个端口，把 `http://127.0.0.1:<端口>` 交给浏览器：

- 每个连接仍由常驻程序按 `svc.connect@<设备>/svc/<服务>` 判定并审计（主体是本机身份），不改线上协议；
- 点开前先预检（服务存在、有授权、发布方在线），失败立即报错且不开端口；**复用已开着的端口时也一样预检**——服务被取消发布
  或授权被撤销后再点一次会立即报错，不会拿到一个刷新的 30 分钟；
- 同一台设备的同一个服务再点一次复用同一个端口，并从当前时刻重新算 30 分钟；最多同时 4 个，每个到期、停止 VPN、
  切换网络或点管理页里的 **「停止本机转发」** 后端口立即关闭；
- 管理页「设备与服务 → 打开服务」下面显示本机端口、剩余时间与停止按钮；被拒绝的连接会在那里显示最近一次的原因；
- 安全边界：回环端口不按调用方鉴权，手机上的其他应用也能连它（远端授权仍是本机身份，不会越权到别的设备）；
- 浏览器地址栏是 `127.0.0.1:<端口>`，`Host` 头不改写：只认自己域名的服务可能拒绝，绝对地址重定向到 `*.internal`
  时会离开安全上下文。这类服务仍可用 `web.home.internal`（第 10 节）或网页节点（第 11 节）；
- `tcp` / `vnc` / `rdp` / `ssh` / `udp` 仍返回原来的 `.internal` 地址；网页节点、临时分享、`nexus open`、`nexus connect` 不变。

## 9. 统一入口、路由与出口

### 本机统一入口

```sh
nexus daemon --proxy 127.0.0.1:1080      # SOCKS5 和 HTTP 代理同一个端口，只能监听本机地址
curl -x socks5h://127.0.0.1:1080 http://web.home.internal/
curl -x http://127.0.0.1:1080 http://web.home.internal/
```

`<服务>.<设备>.internal` 是网络里发布的服务。其余连接按路由规则走。

### 路由规则

```sh laptop
nexus route add --domain example.com --reject          # 这个域名和它的子域名
nexus route add --cidr 10.0.0.0/8 --direct
nexus route add --domain example.org --via vps         # 经网络里的设备 vps 出去
nexus route add --cidr 172.16.0.0/12 --socks5 127.0.0.1:7890   # 交给本机已有的代理工具
nexus route ls
nexus route explain www.example.com:443                # 这个目标会走哪里
nexus route rm 1
```

按编号从小到大，第一条匹配的规则生效，都不匹配时直连。被拒绝时 SOCKS5 回应「规则不允许」，HTTP 代理回应 403。
规则对本机的统一入口和完整节点生效。

### 应用内按域名分流（R150、R151）

只让某个应用访问某些域名/地址段时走指定出口，这个应用的其他流量和其他应用都不受影响：

```sh
nexus route app add browser.service --domain example.com --via home   # Linux 受管服务 browser.service
nexus route app ls                                                    # captured=false 表示本机此刻没有接管它，暂不生效
nexus route explain www.example.com:443 --app browser.service         # 命中哪条、第几层
nexus route audit                                                     # 也检查被全局拒绝/出口策略挡住的应用规则
nexus route app rm 1
```

优先级从高到低共四层：① `.internal` 服务与全局的拒绝/出口策略（R107）规则——应用规则绕不过；② 应用内规则（第一条匹配的生效）；
③ 应用的整体出口（远程策略的 `app_routes`，Android 上还有应用里设的按应用出口）；④ 其余全局规则与默认出站。

- 应用要能被认出来：Linux 上是用 `nexus daemon --managed-service browser.service=/run/netns/browser` 放进独占网络命名空间的受管服务；
  Android 上（10 及以上）由管理设备远程下发策略里的 `app_domain_routes`（`nexus manage policy preview/apply`，或管理界面“联网策略”里
  选应用后填“只对这些目标”），该应用会被按应用接管，首次需要在手机上确认重建 VPN。被接管却认不出归属的连接一律拒绝。
- **域名规则依赖系统 DNS**：应用必须用 Nexus 的名字服务（`198.18.0.2`）解析才能按域名命中。浏览器打开了内置的“安全 DNS / DoH”时，
  Nexus 只看得到目标 IP，域名规则命不中——请在浏览器里关闭安全 DNS，或改用 `--cidr` 地址段规则。
- 目标设备版本较旧（协议 19.12 及以前）时，预检会说明要升级哪台设备，不会悄悄丢掉这些规则。
- 改坏了用 `nexus route rollback`：每次 `route app add/rm`（以及 `route import`）之前都会自动保存全局规则和应用规则的上一版快照，
  回滚两者一起恢复。远程下发的策略用 `nexus manage policy <设备> --previous` 取上一版重新发布（R125）。
- `nexus route app` 出错时（没有 `--json`）标准错误上是一行“错误：说明”；加 `--json` 仍是下面的结构化 JSON。

### 查看实际连接（R120）

运行 `nexus flow decisions` 查看本次常驻程序记录的最近连接，运行 `nexus flow show <流编号>` 查看单条详情。两条命令均支持 `--json`。
`nexus route explain <主机:端口>` 则按现行规则预测目标的路由。JSON 的 `source` 分别为 `observed` 和 `prediction`。

记录包含决定路由时的规则编号、匹配类型和策略版本。规则修改后，旧记录的编号仍对应旧版本。实际路径和出口设备分别显示。
路径属于建立连接时的观测。经 Nexus 出口时，路径描述本机到出口的 Overlay 一段。经上游 SOCKS5 时，下游路径为未知。
UDP 通道打开后，只有收到目标回包才会显示「已观察到 UDP 回包」。

记录只对本机控制者开放，常驻程序在内存中保存最近 256 条。目标主机名和 IP 用本次运行内的代号归类，端口保留。
Android 只在唯一归属明确时显示包名。记录中没有请求正文、Cookie 或凭据。

### 出口

```sh vps
nexus exit on                            # 开放出口
nexus exit status
nexus exit off
```

开放后名册里你自己的设备默认可用；agent 和网页登录要有 `net.exit@vps/exit`。
出口不替别人连出口设备自己的本机地址（要给别人用的本机程序应当发布成服务），出口设备所在局域网的地址可以连。

### 出口策略：只走某个地域或固定的出口（R107）

```sh
nexus exit tag jp-vps --region JP --stable   # 记下出口的地域、是否有稳定公网身份（本机记录，手工声明）
nexus exit tag us-vps --region US
nexus exit tags
nexus exit policy set claude --fixed jp-vps --stable   # 或 --region JP
nexus route add --domain claude.ai --policy claude
nexus exit policy explain claude                       # 现在会选哪台，其他为什么不用
```

- 命中 `--policy` 的连接（统一入口、完整节点的 TCP 和 UDP）只经满足全部约束的出口出去；连某台失败后 30 秒内视为不健康，
  在仍满足约束的出口里重选。一台都没有时**阻断**并说明原因（SOCKS5 回应主机不可达，HTTP 代理 502），绝不换到别的地域、
  不满足约束的出口或直连。
- 地域和稳定性是你声明的（`exit tags` 里来源写 `manual`），Nexus 没有实测出口的公网地址和地域。
- 还有规则在用的策略不能删；规则引用的策略必须已经存在。已经建立的连接不迁移。

### 按实测自适应选路（R108）

```sh
nexus route add --domain game.example --adaptive --via vps   # 候选：直连，和经 vps 出去（--via 可写多个）
nexus route paths                                            # 每个目标的当前路径、驻留时间、原因和各候选的样本
```

- 按“目标 × 候选路径”记录最近建立连接的耗时和失败（只看 60 秒内的样本）；没被选中的候选样本旧于 5 秒时，
  随新连接顺带探测一次（最多多等 1 秒，探测会出现在出口设备的审计里）。
- 只有明显更好（至少改善 15%）、当前路径驻留满 30 秒、样本足够时才切换；样本不够时先直连。当前路径连不上时，
  本次连接立刻改用其他候选里最好的一条。
- 只测建立连接的耗时，不测吞吐；UDP 不参与比较，走该目标当前选中的路径。出口策略（`--policy`）的流量不参与自适应。

## 10. 完整节点（虚拟网卡）

```sh
sudo nexus daemon --tun nexus0           # 网段默认 198.18.0.0/16（--tun-net 改），名字服务在 198.18.0.2
curl http://web.home.internal/           # 不设代理，任何程序都能用
```

- `<服务>.<设备>.internal` 解析成本机临时地址，连这个地址的任何端口都到那个服务；授权和审计同 `nexus connect`。
- `<设备>.internal` 解析成这台设备的临时地址，只放行它发布的端口组里的端口（TCP 与 UDP，目标端口原样保留，见第 8 节“端口组”）；不在名册里的设备回 NXDOMAIN。
- 路由规则里不直连的域名也解析成本机临时地址，连接按规则走；其余名字照常解析。
- 有 systemd-resolved 时自动把 `.internal` 交给名字服务；否则按日志里的说明配置（例如 dnsmasq 的
  `server=/internal/198.18.0.2`）。
- 发给 `--proto udp` 服务的临时地址（任何端口）的 UDP 数据报转发到那个服务，回应原路送回；每个程序（源端口）
  各自一路，60 秒没有数据报就结束（M11.5）。数据报不超过一个包（约 1400 字节以内最稳）。
- 规则把域名分到出口设备时，发给它的 UDP 经那台设备转发到公网（R102）；分到上游 SOCKS5 时经代理的 `UDP ASSOCIATE` 转发（R111），
  代理不支持 UDP 时丢弃并记录原因，不改成直连。不接管默认路由。
- macOS：`sudo nexus daemon --tun nexus0`。网卡由系统分配成 `utunN`（`nexus status` 里看实际的名字）；
  `.internal` 的名字经 `/etc/resolver/internal` 交给名字服务，常驻程序正常退出时删掉。
- Windows：以管理员身份运行 `nexus daemon --tun nexus0`，`wintun.dll` 要和 `nexus.exe` 在同一目录。
  `.internal` 的名字经名称解析策略表（NRPT）里一条注释为 `nexus` 的规则交给名字服务：启动时加（顺带删掉上次留下的），
  正常退出时删。手动删：`Get-DnsClientNrptRule | Where-Object Comment -eq nexus | Remove-DnsClientNrptRule -Force`。
- `nexus status` 显示虚拟网卡、网段和名字服务的地址。`--cidr` 规则只在统一入口生效。

## 11. 锚点与网页节点

### 锚点

锚点 = 一台常开、有公网地址和域名的设备，在 443 端口上同时提供中继和网页节点的页面，证书向 Let's Encrypt 自动申请。
完整的部署步骤见 `docs/anchor.md`，要点：

```sh
# VPS 上（域名的 A/AAAA 记录指向它，开放 80 和 443）
tools/build-web.sh                       # 生成页面文件 web/dist，复制到 VPS 上，例如 /srv/nexus/web
sudo nexus --data-dir /var/lib/nexus daemon --name vps --anchor bewith.link --page-dir /srv/nexus/web
sudo nexus --data-dir /var/lib/nexus join     # 再在管理设备上批准

# 管理设备上
nexus anchor set https://bewith.link     # 各设备把它加为中继；网页登记链接默认指向它上面的页面
nexus anchor show
```

已有证书时用 `--tls-cert`、`--tls-key`，不自动申请；先试一遍流程可以加 `--acme-staging`。

锚点还在 `https://<锚点域名>/pkarr` 提供**碰头服务**（短加入码用）：不想依赖公共服务时，所有设备用
`--rendezvous https://<锚点域名>/pkarr --no-discovery` 启动。记录只保存 15 分钟。

### 网页节点

浏览器不用装任何东西，用通行密钥登录后成为一个临时节点，可以看到被授权的设备、进入它们的终端会话
（行为和 `nexus ssh` 一样）、打开被授权的网页服务、浏览被授权的工作区，还可以在你逐项同意后把浏览器所在设备的摄像头、麦克风、位置开放给自己的设备。浏览器的所有流量都经锚点的中继。

```sh laptop
nexus web enroll --label phone --page http://localhost:8080   # 管理设备上：输出登记链接（默认 10 分钟内有效）
nexus web ls
```

在要用的浏览器里打开登记链接，创建通行密钥，登记就完成了（之后才出现在 `nexus web ls` 里）；
之后在任何浏览器打开 `https://<锚点域名>/` 用它登录。设了锚点时不用 `--page`。`nexus web revoke phone` 撤销。

| | |
| --- | --- |
| 默认权限 | 所有设备的终端会话和状态查看（`term.session.*@**`、`node.info@**`）；用 `--grant` 改 |
| 期限 | 一次登录最长 12 小时 |
| 撤销 | 撤销后不能再登录，已有的网页连接立即断开 |
| 痕迹 | 页面不用任何浏览器存储；关掉页面，临时身份和凭证就没了 |
| 断网 | 自动重连会话 |
| 网页服务 | 设备后面列出它的网页服务，点开在新标签页打开 |
| 工作区 | 能读的工作区列在设备下面：逐级浏览目录，文本和图片直接预览（只取开头 1 MiB），任何文件都能下载；只读 |
| 硬件 | 摄像头、麦克风、位置默认都关着，逐项开启；页面显示哪台设备在用 |

**网页服务**：设备后面列出它上面用 `--proto http` 发布的服务，点开在新标签页里打开（地址是 `/svc/<随机令牌>/`），
页面里的请求都经 Nexus 到那个服务；登录的页面要一直开着。服务设置的 cookie 只记在登录页面的内存里，
服务的页面在浏览器里存的东西在登录页面关闭时清掉。服务的页面可以用 WebSocket 连回服务自己（Jupyter 的内核、
Home Assistant、Grafana 的实时刷新这类），回应边收边显示（事件流、长轮询、大文件下载都可以，没有大小上限）；
页面关掉时这些连接也关掉。页面里写死 `http://localhost:<端口>/…` 的普通链接到不了服务（WebSocket 和跳转除外）；
服务页面里的 Worker 发起的 WebSocket 不经过 Nexus；临时分享打开的服务不支持 WebSocket，回应读完才显示。需要授权 `svc.connect`（例如 `--grant 'svc.connect@home/svc/web'`）。

页面里看到的工作区是存储设备（`nexus drive serve on`，第 12 节）上最近同步的提交，还没提交或同步的改动看不到。
默认权限不含读工作区，登记时要明确给出，例如：

```sh
nexus web enroll --label phone --grant 'term.session.*@**' --grant 'node.info@**' --grant 'drive.read@**' --grant 'svc.connect@**'
nexus web enroll --label kiosk --grant 'node.info@**' --grant 'drive.read@anchor/drive/docs'   # 只能看 anchor 上的 docs
```

### 硬件能力（摄像头、麦克风、位置）

登录后的页面有「本机硬件」一栏。摄像头、麦克风、位置三项**默认都关着**，每项要单独点「开启」，再在浏览器的权限弹窗里同意。
开了的那一项，名册里的设备可以取用：摄像头拍一张、麦克风录一小段、位置报一次坐标。

- 页面上实时显示哪台设备正在用、最近谁用过。
- 点「关闭」或者关掉、离开页面，立即停止采集，之后的请求一律拒绝。
- 不在名册里的节点什么都拿不到；没开的那项也拿不到（105）。

设备上用 `nexus hw` 取用。参数是网页节点这次登录的临时标识和地址提示，**页面上「本机硬件」下面直接给出了这两条命令**，
复制到任何一台设备上执行就行：

```sh
nexus hw ls <网页节点标识> --hint <地址提示>                  # 开了哪几项
nexus hw capture <网页节点标识> location --hint <地址提示>    # 换成 camera、microphone 也行；--json 里带原始数据（base64）
```

摄像头拍一张 JPEG，麦克风录 3 秒，位置给经纬度和精度。标识每次登录都不一样，重新登录后要用页面上新的命令。
agent 不能用 `nexus hw`。

### 页面放在哪

| 方式 | 适合 |
| --- | --- |
| 锚点（`--anchor <域名> --page-dir`） | 正式使用：https、任何地方的浏览器都能打开 |
| 本机试用（`--anchor-dev 127.0.0.1:3340 --page-dir web/dist`，再 `nexus anchor set http://localhost:3340`） | 没有域名时在这台机器的浏览器里试：页面和中继都在本机 |
| `nexus web serve --dir web/dist`（默认 127.0.0.1:8080，按 Ctrl-C 停止） | 只托管页面，中继用名册里的锚点或公共中继；登记时加 `--page http://localhost:8080` |

通行密钥要求页面是 https，只有 localhost 例外，所以后两种只能在这台机器上的浏览器里用。

## 12. 文件（Drive）

工作区是版本化的内容树：有名字，不属于某台设备；路径写作 `<工作区>:/<路径>`，例如 `work:/src/main.rs`。
写入只落本机，提交后才同步；存储设备保存完整副本，其他设备只取用到的内容。

### 本机

```sh laptop
nexus drive create work
echo hi | nexus drive put work:/notes/hi.txt
nexus drive ls work:/
nexus drive status work                          # 还没提交的改动
nexus drive commit work -m "整理目录"
nexus drive cat work:/notes/hi.txt
nexus drive log work                        # 所有可达提交（合并双方）；容量超限明确失败
```

```sh
nexus drive import ~/src/project work:/          # 导入本地目录（保留可执行位和符号链接）
nexus drive import ./photo.bin work:/photo.bin   # 新文件：二进制直接导入，不经过 shell 管道；预检目标不存在，要求独占工作树
nexus drive cat work:/big.bin --offset 1048576 --length 4096   # 只读一段
nexus drive cat work:/notes/hi.txt --at 56f005ed # 读旧版本：提交号（nexus drive log 里的）开头几位
nexus drive rm -r work:/tmp
```

### 跨设备

```sh
nexus drive serve on                     # 在存储设备（例如 vps）上：保存工作区的完整副本
nexus drive create work                  # 之后创建的工作区自动以开了 serve 的设备为副本（或 --replica <设备>）
nexus drive commit work -m "..."         # 提交后自动推到存储设备
nexus drive sync work                    # 别的设备：取回历史和目录结构（内容用到时再取），或推送本机的提交
nexus drive where work:/data             # 副本在哪、是否已同步、本机有多少内容；只在本机时明确写出来
```

刚入网时不知道工作区名，可以使用 `nexus drive discover --json`，逐台列出其他已知设备的存储服务状态、工作区名和提交号。只查询，不会创建本机工作区或同步内容；发现后仍需显式 `nexus drive sync <名字>`。本机工作区仍用 `nexus drive ls`。未能联系或查询失败表示结果未知，不等于没有工作区。该命令只供本机所有者使用，不接受 agent 凭据。

没有存储设备时提交只在本机，`commit` 和 `where` 会写明「只在本机」。

两台设备各自提交了对方没有的修改时，`sync` 报告**分叉**，不覆盖任何一边。合并：

```sh home
echo "home 改的" | nexus drive put notes:/todo.txt
nexus drive commit notes -m "home 的修改"
```

```sh laptop
echo "laptop 改的" | nexus drive put notes:/todo.txt
nexus drive commit notes -m "laptop 的修改"
nexus drive sync notes || echo "分叉，退出码 $?"
nexus drive merge notes
nexus drive ls notes:/
```

按文件三方合并：只有一边改的文件取改过的；两边都改了的文件保留本机版本，对方的另存为 `<文件>.conflict-<设备>`。
合并后提交并推送，别的设备 `sync` 就拿到合并结果。

### 挂载（Linux）

```sh
nexus drive mount work:/ ~/work          # 前台运行；fusermount -u ~/work 或 Ctrl-C 卸载
```

编辑器、编译器直接用这个目录。挂载里的新建、修改、删除、改名、`chmod +x` 都成为本机的未提交改动，
`nexus drive commit` 之后才复制到别的设备。`drive sync` 进来的修改约 1.5 秒内在挂载里可见。
修改时间不保存在工作区里：挂载开始时是挂载的时间，内容变了才变（`make`、`cargo` 能看出改动）。

### 预读

新设备上第一次用一个大工作区时，边用边取要一次次去存储设备取。可以先记下一次任务读了哪些文件，以后提前取好：

```sh laptop
nexus drive record work --name build     # 开始记录本机读了哪些文件
nexus drive cat work:/notes/hi.txt       # 做一次任务（通常是在挂载里构建）
nexus drive record work --stop           # 保存成清单 build，并交给存储设备
nexus drive prefetch work --profile build   # 别的设备上：按清单提前取好内容
nexus drive prefetch work --all             # 取整个工作区（之后可以离线用）
```

也可以挂载期间记录，卸载时保存：`nexus drive mount work:/ ~/work --record build`。
预读适合提前做（例如同步之后在后台）；在慢网络上，临用前才预读并不比边用边取快。

agent 读写工作区要有 `drive.read` / `drive.write`，`drive ls` 只列出它能读的工作区。

## 13. 临时分享

把一个文件或目录、一个用 `--proto http` 发布的网页服务、或一个正在运行的终端会话，用一条链接临时给不在网络里的人看。
访客不需要通行密钥，在浏览器里打开链接就能用；这些都是**只读**的。远程桌面、SSH 等 TCP 服务也能分享，见本节后面。分享只能分享**本机**上的东西。

```sh laptop
nexus share create --drive work:/notes --ttl 30m --max-uses 3     # 工作区里的文件或目录
nexus share ls                                                    # 编号、类型、用了几次、状态（有效/已过期/已用尽/已撤销）
```

```sh
nexus share create --service web --ttl 2h                         # 本机发布的网页服务
nexus share create --terminal main --ttl 1h                       # 本机的终端会话：访客只能看，按键被忽略
nexus share revoke <编号>                                         # 立即失效，访客已经打开的页面断开
```

`create` 输出编号和链接（`https://<页面>/#share=…`）：页面默认是锚点（`nexus anchor set`），没有锚点时是 `https://bewith.link`，
用 `--page` 改。链接里带着随机令牌，拿到链接的人就能用，按密码一样对待。

| | |
| --- | --- |
| 期限 | `--ttl`，默认 1 小时；过期后打开显示已失效 |
| 次数 | `--max-uses <N>`：每打开一次链接算一次，用完即失效；不设则不限 |
| 文件或目录 | 只能看分享的那个路径之内：分享单个文件时看不到别的文件，分享目录时出不去；文本和图片预览，可以下载 |
| 网页服务 | 页面里直接打开，和网页节点打开服务的限制一样（第 11 节） |
| 终端 | 实时看到屏幕和输出；访客的按键和窗口大小都不送到会话里，会话本身不受影响 |
| 记录 | 每次打开和访问（包括过期、次数用完、已撤销、越界被拒的）都记在本机的 `nexus audit` 里，主体写作 `share:<编号>` |

### 分享远程桌面、SSH 等 TCP 服务（R160、R161、R164）

`--service` 也可以是用 `vnc`、`rdp`、`ssh`、`tcp` 发布的服务（UDP 服务暂不能分享）。分享链接只授权到这一个服务，期限、次数、撤销同上。

```sh
nexus share create --service desktop --ttl 1h                    # VNC：访客在浏览器里直接看，默认只读观看（键盘鼠标被本机拦下）
nexus share create --service desktop --allow-input --ttl 30m     # 允许访客操作 VNC
nexus publish ssh --port 22 --proto ssh                          # 先把本机的 SSH 服务发布成 ssh 协议
nexus share create --service ssh --ttl 2h --max-uses 1           # SSH：访客在浏览器里开终端，或在电脑上用命令行连接
```

SSH 服务的分享（R164）创建时，本机先读一次 SSH 服务的主机密钥，输出 `SSH 主机密钥指纹：SHA256:…`（`--json` 里是
`host_key_fingerprint`），并把它写进链接（`&hk=…`）。访客浏览器里的 SSH 客户端连接前显示服务端亮出的指纹：与链接里的一致就标明
“与分享者看到的一致”；链接里没有（创建时 SSH 服务没在运行）就提示先向你核对；不一致则拒绝连接。SSH 是交互式终端，没有只读模式
（`--allow-input` 只用于 VNC）：访客能做的就是你给的那个 SSH 账户能做的，用户名和密码/私钥由你另外告诉对方，Nexus 不经手。

访客打开链接看到三种方式：

| 方式 | 说明 |
| --- | --- |
| 浏览器直接打开 | 用于 VNC 和 `ssh` 协议的服务。页面经端到端加密连接直接到这台设备，锚点只做中继，不做明文转发。SSH 客户端在访客浏览器里运行（第一次点开时才下载），密码和私钥只在那个页面的内存里，不上传、不保存；撤销或过期时正在进行的终端被断开，页面显示“分享已失效或过期”。发布成 `tcp` 的 SSH 服务只能用桌面命令行 |
| 桌面命令行 | 装了 Nexus 的电脑上运行 `nexus connect --share '<分享链接>' --listen 127.0.0.1:2222`，再 `ssh -p 2222 用户@127.0.0.1`；不需要加入网络，也不需要常驻程序。`--listen` 只能是本机地址（127.0.0.1 或 ::1）。不给 `--listen` 时接标准输入输出，可以写成 `ssh -o ProxyCommand="nexus connect --share '<分享链接>'" 用户@任意名`。分享被撤销或过期后连接断开，命令以退出码 105 结束 |
| 手机 Nexus App | Android 上点「用 Nexus App 打开」，或长按链接 → 分享 → Nexus，或在 App「安全设置 → 打开分享链接」里粘贴（R166）。确认后在 App 里以访客身份打开同一个页面，见下文 |

本机管理界面的“本机临时分享”也能新建服务分享：选服务、有效期、次数，VNC 可勾选“允许访客操作”，SSH 服务给出交互终端的说明；点“创建分享”后先弹出确认，
列出分享的服务与范围、只读还是允许操作、有效期、次数上限，并提醒“链接即凭据”，点“确认创建”才真正创建（取消则什么都不发）；链接（SSH 还有主机密钥指纹）只在创建后显示一次。

### 在 Android 上用 Nexus App 打开分享链接（R166）

收到分享链接（任何分享：文件、网页服务、终端、远程桌面、SSH）时，可以用 Nexus App 以访客身份打开，不需要加入网络：

- 分享页上点「用 Nexus App 打开」（会跳到 `nexus://share?page=…#share=…`）；
- 在浏览器或聊天里长按链接 → 分享 → Nexus；
- 或打开 App 的「安全设置」标签 →「打开分享链接」，粘贴链接（也可「从剪贴板粘贴」）。

App 先显示来源站点和“链接即凭据”提醒（打开会用掉一次次数），点「以访客身份打开」后在 App 里显示访客页；顶部横幅可「在浏览器打开」或「关闭」。
访客页在单独的进程里运行，不用这台手机的 Nexus 身份，关闭后不留访客数据。分享被撤销、过期或次数用尽时页面显示“分享已失效或过期”和原因；站点连不上时显示“打不开分享页面”。
App 里暂不支持下载文件（请点「在浏览器打开」，会再用掉一次次数）。默认站点 `https://bewith.link` 的链接可以在系统「应用信息 → 默认打开」里设为用 Nexus 打开；自建锚点的链接用上面三种方式。

- 访客的流量和网页节点一样经锚点的中继到这台设备，所以这台设备要开着。
- 分享的是这台设备上工作区的**当前内容**（包括还没提交的改动），不是存储设备上的版本；
  这台设备上还没取到的内容，先 `nexus drive prefetch`（第 12 节）。
- 只有创建分享的设备能列出和撤销它；agent 不能创建分享。

## 14. Vault（秘密）

Vault 保存你自己的秘密（API 令牌、密码），只放在你指定的设备上，网络上和磁盘上都只有密文；agent 要按条目授权才能读，
每次取用都有记录。写入、修改和删除只能在管理设备上做。

```sh laptop
echo -n 'sk-old' | nexus vault put openai-key --device home --device vps   # 管理设备上：写入，给 home 和 vps（管理设备自己总在内）
nexus vault put openai-key --value 'sk-new' --device home                  # 同名再写一次就是轮换：版本 +1，vps 上的副本被擦掉
nexus vault ls                                                             # 本机能看到的条目、版本、给了哪些设备
```

```sh home
nexus vault get openai-key               # 被授权的设备上：解密输出（每次都记进 nexus audit）
nexus vault sync                         # 写入时不在线的设备：从管理设备取回自己被授权的条目
```

```sh
nexus vault rm openai-key                # 管理设备上：删除，并通知各设备擦掉
```

本机管理界面（桌面窗口、Android 管理页或下面的 `nexus ui`）的「安全与凭据 → Vault」页列出条目名、版本、更新时间、
授权矩阵（含 agent 的 `vault.read` 授权）、需轮换清单与最近的取用记录和授权变更，**永远不显示秘密的值**。管理设备上可以在矩阵里
给已有条目**新增授权设备**（确认框列出将获得访问权的设备；管理设备在本机解开当前版本，按新的授权设备重新加密推送，不用重新输入秘密，
对方随后就能 `nexus vault get`），也可以撤销某台设备的授权（它会擦掉本地密文；它见过当前版本，之后吊销它时这个条目照样列入需轮换），
还可以删除条目；这三种操作都要再输入一遍条目名确认，新增与撤销都记进审计。条目在别处被改过（版本变了）时操作被拒绝，刷新后重做。
成员设备上这一页只读；agent 凭据不能改授权。新建条目或换新秘密仍用 `nexus vault put`。

## 本机网页管理界面（nexus ui）

没有桌面的主机（服务器、NAS）用 `nexus ui` 打开和桌面版相同的管理界面。发布包（Linux 的 `.tar.gz`，Windows 的 `.zip`）
里 `nexus` 旁边带着页面目录 `management`：在解开的目录里直接 `./nexus ui` 就能用；按发布说明安装时把它一起装到
`<前缀>/share/nexus/management`（`nexus` 在 `/usr/local/bin` 时就是 `/usr/local/share/nexus/management`）：

```sh
sudo install nexus-<版本>-<系统>-<架构>/nexus /usr/local/bin/
sudo mkdir -p /usr/local/share/nexus && sudo cp -R nexus-<版本>-<系统>-<架构>/management /usr/local/share/nexus/
nexus ui
```

`nexus ui` 依次找：`--dir <目录>`（给了就只用它）、环境变量 `NEXUS_UI_DIR`、`nexus` 所在目录的 `../share/nexus/management`、
`nexus` 旁边的 `management`。从源码运行时先在 `apps/nexus-management` 里 `npm ci && npm run build`，再 `nexus ui --dir apps/nexus-management/dist`。

它只监听 `127.0.0.1`，在终端打印一次登录链接（`http://127.0.0.1:<端口>/login?token=…`），链接用一次就失效；按 Ctrl-C 结束后页面立即失效，
再用要重新运行。远程主机在你的电脑上用两端端口相同的转发再打开链接：`ssh -L <端口>:127.0.0.1:<端口> <主机>`（端口不同会被 Host 校验拒绝）。
不能以 agent 身份运行（`--agent` 或 `NEXUS_AGENT` 时拒绝启动）。页面里「打开服务」请改用 `nexus open`。

管理界面的「路由与分流 → 规则诊断」可以编辑已有规则：先预览修改前后与冲突，确认后替换，替换前保存上一版，可「恢复上一版」。
「网络设置 → 网络参数」显示中继与碰头服务、锚点、本机出口（这三项即时生效），以及常驻程序的启动参数——这些标着「需重启生效」，
要改就带新参数重新 `nexus daemon install …` 或重新运行 `nexus daemon`。

- 条目名只能用字母、数字、`-` 和 `_`。不给 `--value` 时从标准输入读，避免秘密留在 shell 历史里。
- 写入时管理设备把条目分别加密推给每台被授权的设备；没被授权的设备磁盘上不会有它，`vault sync` 也取不到。
- agent 要有 `vault.read@<设备>/vault/<条目>` 才能在那台设备上读（例如 `--grant 'vault.read@home/vault/openai-key'`），
  `vault ls` 只列出它被授权的条目；agent 不能写入或删除。读取被拒绝的尝试也记入审计。

**吊销设备后要轮换哪些秘密**：管理设备记着每个条目给过哪些设备。`nexus device revoke <设备>` 的输出里列出那台设备接触过的条目，
之后随时可以再查：

```sh laptop
nexus vault rotate-needed                # 所有已吊销设备接触过、还没轮换的条目
nexus vault rotate-needed --device old-laptop
```

去对应的服务里换掉那个秘密，再 `nexus vault put` 写入新值，它就从清单里消失。

**换了管理设备之后**（用恢复码，第 2 节）：条目原来只在原来的管理设备和被授权的设备上。`nexus recover` 时新的管理设备
从在线的设备收回它们持有的条目（它有根密钥，解得开）；当时不在线的设备，等它上线后在新管理设备上 `nexus vault sync` 再收。
在这之前，其他设备上的 `nexus vault sync` 只更新、不删除本机的条目，不会因为新管理设备的清单短而丢掉秘密。

## 15. 多条网络

设备有多个网络接口（例如有线和 5G）时，到另一台设备的连接同时经过每个接口：

- **断一条不断会话**：一条路径不通（接口还在但没信号）时，数据在几十毫秒内换到别的路径上，会话不断；
  恢复后重新用上。接口出现或消失后 5 秒内跟上。
- **交互冗余**：终端会话、按键、查询这类交互流量在每条可用路径上都发，取先到的。
- **批量分摊**：大传输按各路径的容量分摊，两条一样的链路时接近两倍（包括刚连上后的第一次传输）。
- **计费网络**：蜂窝网络和手机热点（`wwan`、`rmnet`、`ccmni`、`usb`、`rndis` 等接口，或系统标明的蜂窝设备）
  自动识别为计费，只承担交互流量和故障接管，不承担批量传输。Android 上按系统的判断（第 14 节）。
- **经中继**：设置了中继时，连接里一直备着一条经中继的路径。直连都不通时（例如所在网络挡住了 UDP），
  会话在几秒内（通常不到一秒）转到中继上继续；直连恢复后 5 秒内回到直连。`nexus path` 里标为「中继」。

```sh laptop
nexus path                               # 到每台设备的每条路径：本机地址、对方地址、直连或中继、往返时间、字节数
nexus path home --json
nexus iface                              # 本机的网络接口，以及是否计费（自动识别还是手动设置）
```

```sh
nexus iface wlan0 --metered on           # 手动设置：on、off，或 auto 回到自动识别
```

什么都不用配。在 Linux 和 Android 上可用；两边都要是这个版本。

**测速**（R196）：`nexus speedtest [设备] [--seconds N] [--json]` 经 Nexus 通道向那台设备传真实数据，先测下载、再测上传，
每个方向默认 4 秒（`--seconds` 只接受 1–10）。省略设备时选在线、往返最小的那台。输出如
`到 laptop（直连，往返 38 ms）：下载 42.1 Mbit/s，上传 18.3 Mbit/s`；`--json` 给出字节数、毫秒数和 Mbit/s。
每个方向都由接收方从第一帧到最后一帧计时。会真实消耗流量；一台设备同时只接受一次测速，第二个会被拒绝
（「正在进行另一次测速」）；对方版本太旧时说明「对方版本太旧，不支持测速」。Android 首页「当前网络」的「测速」按钮做的是同一件事。

## 16. Android

Android 上是一个应用（`link.bewith.nexus`）：系统的 VPN 是入口，手机上的任何应用都能按名字访问服务
（`http://web.home.internal/`），规则里送去出口的域名经出口设备出去，其余流量照常走手机自己的网络。

构建和安装见 `docs/android.md`。**发布签名与升级**：0.6.12 及之前是临时 debug 签名；安装第一个固定 release 签名版本前必须先卸载旧版，会清空设备身份、名册、连接设置与代理配置，且 0.6.12 没有备份功能、无法先导出。首个固定签名版必须先递增 `Cargo.toml` 版本号（例如 0.6.13），不得重发 `v0.6.12`；面向用户的说明使用 [升级公告模板](android-upgrade-announcement.md)。之后同一发布密钥签名的版本才支持覆盖升级。发布密钥的生成、离线备份、GitHub secrets/变量、指纹验证和丢失/泄露处置见 `docs/android-release-signing.md`；本地调试包输出 `target/android/nexus-debug.apk`，发布包输出 `target/android/nexus-release.apk`，调试包不得用于覆盖发布版。

**身份与配置备份（R299，从包含该功能的版本起）**：Android 应用「安全设置」里有「身份与配置备份」入口，用口令把当前选中网络 profile 的 `device_key.bin`、名册/根材料、成员授权、连接配置（含中继/碰头候选）和代理订阅配置导出为**单个加密文件**（`.nxbak`）；导入时未入网目标确认一次、已入网目标显示覆盖警告并确认两次。备份文件可恢复设备身份与网络根材料，**等同于身份私钥**，只应保存在可信离线位置，不要发给不可信的人；口令丢失无法恢复。导出/导入前必须先停止 VPN：页面顶部显示 VPN 状态与「导出/导入前需先停止 VPN」提示，并提供一键停止 VPN；前置检查在打开文件选择器之前完成，任何导出失败路径会清理已创建的目标文件，不留下 0 字节 `.nxbak`。导出成功会提醒口令丢失无法恢复、离线保存并建议实际导入验证一次恢复；导入成功后请核对旧手机已停用或清除数据，避免两台设备共用同一身份。不包含 Vault/工作区/诊断日志/Android Keystore 签名审批私钥/推送登记，不自动启动 VPN，其他已保存网络 profile 不受影响。导出和导入都不写明文临时文件。

**连接设置**：Android 首页「中继与碰头」入口打开设置页，可编辑中继与碰头候选（新装默认中继 `https://signal.bewith.link`，碰头 `https://signal.bewith.link/pkarr` 与 `http://124.221.50.187:3341/pkarr`；中继公共后备默认开启、碰头公共后备默认关闭，可分别关闭且已保存的显式关闭不会被覆盖），也可清空全部候选并保存为 `disabled`；升级旧版不覆盖既有配置。「恢复预置候选」只把默认候选填入表单，不自动保存，点击「保存并应用」后才生效。

**本机服务发布与无线调试 ADB（R300）**：设备页「发布本机服务」可填写「目标主机」（默认 `127.0.0.1`，也可填本机可达的局域网私有 IPv4，如 `192.168.1.23`）；只接受回环（`127.0.0.0/8`、`::1`）或 RFC1918 私有 IPv4，拒绝公网、云元数据、链路本地、未指定、广播/组播与主机名；非回环目标确认区会显示实际 `host:port` 与局域网风险，已登记列表和取消确认也显示实际地址。无线调试按表单字段分两步：配对时服务名填 `adb-pair`，目标主机填手机「使用配对码配对设备」对话框显示的局域网 IP（只填 IP，不带 `:端口`），本机端口填对话框里的配对端口，协议从默认 HTTP 改为 **TCP**；连接时服务名填 `adb`，目标主机保持 `127.0.0.1`（连接端口在手机回环可达），本机端口填「无线调试」主页面显示的端口，协议同样选 **TCP**。配对/调试完成后请在「已登记的本机服务」取消发布 `adb-pair` 与 `adb`，避免端口长期暴露。

打开应用、同意 VPN 授权后，可通过两种方式加入网络：
- 首页直接显示的短加入码与二维码（在管理设备上 `nexus device approve <短码>` 或扫二维码）；
- 点右上角 **「设备与服务」** 打开跨平台管理界面（`apps/nexus-management`），进入 **「入网审批」** 页提交邀请申请、核对 SAS 并一键完成自动入网（同页也支持查看设备链路、服务健康检查、实际连接与规则诊断）。

**多条网络**（第 15 节）：系统在连着 Wi-Fi 时通常会关掉移动数据，应用会请求蜂窝网络一直在线，
这样到别的设备的连接同时经过 Wi-Fi 和 5G。蜂窝网络按系统的判断计费（不限量的套餐不算），计费的 Wi-Fi 热点也计费；
它们只承担交互流量和故障接管。不想让蜂窝网络一直在线时，启动时加 `--ez multipath false`（或在首页切换电源模式）。

## 跨节点管理

两台设备入网后，在目标设备上为管理设备授予所需权限。以下示例中 `phone` 是目标，`admin` 是管理设备。Linux 目标的用法相同。

```bash
# 在目标设备 phone 上授予权限
nexus manage grant admin --scope read-state --scope read-diagnostics \
  --scope read-policy --scope write-policy --scope probe

# 在管理设备 admin 上查看目标
nexus manage capabilities phone
nexus manage state phone --view network
nexus manage state phone --view applications
nexus manage state phone --view flows
nexus manage state phone --view proxy   # 代理引擎运行状态/模式/规则数/选中节点/最近错误（R273，需 read-diagnostics）
nexus manage events phone
nexus manage probe phone published-web
nexus manage hits phone          # 订阅规则命中聚合与最近决策（R190，需 read-diagnostics）
```

`--view proxy` 读取目标本机代理引擎的落盘状态：运行/停止、生效模式（`rule`/`global`/`direct`）、规则条数、订阅名、策略组当前选中节点、重启次数与最近错误；订阅 URL、控制器密钥等不带出目标，最近错误只返回固定提示，原始详情留在目标本机。引擎未运行或本地控制面超时时选中节点显示为暂不可读，不影响其余字段；`--json` 返回结构化结果。旧版本目标不认识该视图，会回应版本较旧并提示升级目标。

管理页的「跨节点管理」支持同一流程。节点往返、路径 RTT、服务建连和 HTTP 首字节时间分别显示。主动探测使用目标已经发布并配置检查的服务。日志可以按级别、模块、时间过滤并跟随后续记录。CLI 可用采样结果的 `next_cursor` 继续读取日志或新连接。

从目标配置开始编辑，保留本次无需修改的字段。应用规则中的 `selector` 可写成 `{"android_package":"com.example.work"}` 或 `{"linux_service":"work.service"}`。对应的 `action` 例如 `{"route":{"Policy":"jp-vps"}}`，其中 `jp-vps` 来自同一份配置的出口策略。Linux 目标的 daemon 可通过 `--managed-service work.service=/run/netns/work` 绑定服务专用的网络命名空间。daemon 需要创建 TUN 的权限，接管前命名空间仅含回环接口。应用观察页可核对可用标识和实际连接。

候选策略的字段名与枚举变体区分大小写：路由写作 `{"matcher":{"Domain":"example.com"},"outbound":{"Exit":"home"}}`（无参数动作直接写字符串 `"Direct"`/`"Reject"`）；应用规则写作 `{"selector":{"android_package":"com.android.chrome"},"action":{"route":{"Exit":"home"}}}` 或 `"bypass_capture"`。改完先在本地校验（不连节点，出错会给修正建议）：

```bash
nexus policy validate candidate.json
nexus policy validate candidate.json --json
```

```bash
nexus manage policy phone --json > current.json
# 复制 current.json 的 policy.config 至 candidate.json 并编辑
nexus manage preview phone candidate.json --expected-revision 3 --json > preview.json
nexus manage apply phone candidate.json --preview preview.json --queue --json
nexus manage operation phone <返回的操作标识>
```

示例中的 `3` 应替换为目标当前生效版本。已预检的发布可用 `--queue` 保存在管理设备上，目标重连后会按授权和版本处理。变更失败后可读取失败原因和目标仍在使用的版本。回滚时执行 `nexus manage policy phone --previous --json`，对其中的配置使用当前版本重新预检和发布。

Android 在已接管应用内可热换出口。扩大接管范围时，先在 Android 系统设置为 Nexus 开启「始终开启 VPN」和「阻止未使用 VPN 的连接」。在目标设备的「本机 VPN 确认」核对候选配置并批准。CLI 本机确认使用 `nexus manage pending` 读取候选，再执行 `nexus manage confirm <发布节点ID> <操作标识> approve` 或 `reject`。Android 的绕过名单由本机维护。

用目标本机的 `nexus manage grants` 核对授权，用 `nexus manage revoke admin` 撤回权限。 [跨平台节点管理需求](feature-points/remote-node-management.md)

## 17. 排查问题

先运行一键体检，汇总本机常驻程序、各设备在线状态、连接路径、版本兼容性和 `.internal` 名字解析，并直接给出下一步建议：

```sh laptop
nexus doctor
nexus doctor --json
```

每项检查显示 `ok`、`warn` 或 `fail`；没有 `fail` 时退出码为 `0`（只有 `warn` 仍为 `0`），存在 `fail` 时退出码为 `1`。其中 `subscription_hits` 一项汇总本地代理引擎的订阅命中（引擎状态、记录开关、总决策、Top 规则/域名、直连占比；引擎未启用时明确标注）。

### 入网链路分阶段诊断（R277）

`nexus doctor` 额外给出一条有记录依据的 `enrollment` 诊断：过期、等待审批、被拒绝、授权撤销、名册未同步、未在流程中、状态未知或已确认入网，并给出下一步。`--json` 顶层 `enrollment` 透出同一结构（`stage / status / label / detail / suggestion / reason`）；`fail` 影响退出码，`info`/`warn` 不影响。旧 daemon、权限或状态查询失败统一标记 `unavailable`，不误报网络失败。发现不可达/TLS、短码、中继不可达阶段标识仅预留，当前不从配置查询错误、错误文案或中继候选推断这些结论；它们需要特定端点、实际请求和结构化错误的直接证据。管理端申请区只展示相同记录级诊断。

### 订阅命中：流量命中了哪条规则、走了哪个节点（R190）

启用本地代理引擎（机场订阅）后，daemon 每秒采样引擎连接，记录每条流量的命中规则、策略组链与实际节点（采样采集，短连接可能漏采；只记域名/IP 与规则归因，不记 URL 与内容）。管理页「代理订阅 → 订阅命中」有同样的统计、规则列表（从未命中的规则会标出）、域名测试与记录开关。

```sh
nexus proxy-engine hits                 # 最近决策（--limit N、--json）
nexus proxy-engine stats                # 聚合：规则/域名/策略组/节点、直连占比、从未命中的规则
nexus proxy-engine test www.example.com # 这个域名会命中哪条规则、走哪个节点（可带 :端口）
nexus proxy-engine hits-record off      # 关闭记录（on 重新开启，默认开）
nexus proxy-engine hits-clear           # 清空全部命中记录与聚合
nexus manage hits phone                 # 远程看另一台设备的命中（需 read-diagnostics 授权）
```

域名测试在本地按运行配置的规则顺序匹配；`GEOIP`、`RULE-SET`、`PROCESS-NAME` 等无法本地判定的规则会被跳过并列出，结果标注为近似，实际可能先命中它们。

| 现象 | 看什么、怎么办 |
| --- | --- |
| 命令报退出码 101 | 本机的常驻程序没在运行，或 `--data-dir` / `NEXUS_DATA_DIR` 和常驻程序不一致 |
| 批准时连不上、超时 | 两边连不上同一个中继：设锚点或用 `--relay <自建中继>`，必要时加 `--no-discovery` |
| 短加入码报「找不到」（109） | 输错了、过了 10 分钟、已经用过，或新设备又执行了一次 `join`（只有最新的有效）；也可能两边用的不是同一个碰头服务 |
| `join` 只给出长码 | 新设备没有碰头服务（`--no-discovery` 又没有 `--rendezvous`），或连不上它：原因在输出里；用长码 |
| 管理设备报「连不上碰头服务」（108） | 用长码，或者让两边都用锚点的碰头服务 |
| `enroll request` 提示未配置发现服务或连接失败 | 官方生产托管发现服务尚未部署：按 `docs/discovery-self-hosted.md` 启动自建服务，并在邀请或申请时用 `--discovery <地址>` 指定 |
| `enroll request` 或 `enroll approve` 报 106 | 邀请/申请已过期、重复审批已被防重放拦截，或本机已加入网络；重新签发邀请或检查 `nexus enroll list` |
| 入网卡在哪一步、该找谁处理 | 跑 `nexus doctor` 看 `enrollment` 诊断阶段：`pending_approval` 等管理员批准，`rejected` 看拒绝原因，`roster_not_synced` 重启 daemon 复查，`discovery_unreachable`/`tls_invalid` 先核对发现服务地址与证书指纹，`relay_unreachable` 检查中继/碰头配置 |
| 设备被 `enroll revoke` 后报 105 | 设备已从名册移除或缓存 `MembershipGrant` 已过期（fail-closed）；需管理员重新批准入网 |
| 一直走中继、延迟高 | `nexus status <设备>` 看路径；两边都是对称 NAT 时打洞会失败，把中继（锚点）放在离两边近的地方 |
| 想知道连接走了哪条路 | `nexus path <设备>` |
| 想知道到某台设备实际能跑多快 | `nexus speedtest <设备>`（会消耗流量） |
| agent 报「不认识节点」（103） | 凭据里没有这台设备的任何授权 |
| 访问被拒绝（105） | 看目标设备上的 `nexus audit`：记着主体、能力和资源；给 agent 或通行密钥补授权 |
| 连服务报 108「本机程序没有在运行」 | 服务所在设备上，发布的端口没有程序在监听 |
| 某个域名走错了路 | `nexus route explain <主机:端口>` |
| 数据在哪、是否只有一份 | `nexus drive where <路径>` |
| 访客说分享链接打不开、已失效 | 在创建它的设备上 `nexus share ls`：撤销了、次数用完或过了 `--ttl`；那台设备要开着 |
| `vault get` 报不存在（109） | 本机没被授权这个条目，或写入时本机不在线：`nexus vault sync` |
| 管理设备丢了 | 在任何一台还在的设备上 `nexus recover <恢复码>`，或分发过分片时 `nexus recover --from-shares`（第 2 节） |
| 退出码 110「版本较旧」 | 说明里那台设备不认识这项新功能：升级它（`nexus ls` 能看到每台设备的版本） |
| 连不上、报协议版本不兼容 | 两台设备的协议主版本不同：一起升级到同一个发布 |
| 需要更多日志 | 启动常驻程序时设 `NEXUS_LOG`，例如 `NEXUS_LOG=info` 或 `NEXUS_LOG=iroh=debug`，日志写到标准错误 |

跨网络的实际表现（直连还是中继、上手要多久）可以按 `docs/real-network-check.md` 的清单测一遍。

### 连通性：中继池、转接、网关（R126–R135）

查看本机的连通性诊断、最近的连通性事件、中继候选和转接状态：

```sh laptop
nexus doctor --node laptop
nexus doctor --events 20
nexus status --all --revisions     # 连接配置 revision 到位表，滞后设备标 ⚠ revision
nexus relay ls
nexus rendezvous ls
nexus transit status
nexus gateway
```

`doctor --node <设备>` 也可以读别的设备（需要管理设备或管理诊断权限）：中继候选分已配置、可拨号、当前活跃和最近失败，到每台设备的路径都给出归因和证据，证据不足时说「证据不足」。

`nexus status --all --revisions` 以本机当前 revision 为基准聚合各设备已应用的连接配置 revision：一致的到位，落后的标 `⚠ revision`（`--json` 里是 `baseline_revision` 与每行的 `revision`）；离线或读不到诊断的设备显示 `-`，不算滞后。不加 `--revisions` 时 `status --all` 不会额外请求远程诊断。

管理设备维护网络的中继和碰头服务候选，修改后由根密钥签名下发给所有设备；`add` 先探测，探测失败的不入池：

```sh
nexus relay add https://relay-a.example.com --region sh
nexus relay add https://relay-b.example.com --priority 50
nexus relay probe relay-a.example.com     # TCP、中继握手、真实转发，逐步报告
nexus relay add http://192.168.1.2:3340 --lan 192.168.1.0/24 --insecure   # 只在这个网段内使用
nexus rendezvous add https://pkarr.example.com
nexus daemon --relay https://relay-a.example.com --relay https://relay-b.example.com   # 启动参数里的中继池
nexus daemon --relay default --relay https://relay-a.example.com   # 公共中继作后备、自建优先，两者混用
nexus daemon --serve-relay --relay-bind 0.0.0.0:3340   # 本机提供只准入名册成员的中继
```

home relay 故障（退出或不通）时设备在 10 秒内换到下一个候选，故障的中继在后台退避探测，恢复后放回。

提供成员中继（`--serve-relay`）的设备运行 `nexus relay ls` 时，末尾（`--json` 的 `member_relay`）会显示本机成员中继的准入统计：已拒绝次数与最近一次拒绝的端点/原因（名册外设备或超过每台设备连接上限）；新增拒绝同时记入连通性事件 `relay.admission.denied`（`nexus doctor --events` 与管理端 events 可见）。

未指定 `--relay-bind` 时，成员中继默认 `0.0.0.0:3340` 若被同机锚点占用，将换到空闲端口（按打印地址 `relay add --served-by` 加入候选池）。显式指定任意地址（包括默认地址）时，端口占用只报错指路，非占用错误原样报告。

设备若配置了下发的自有中继、却改用公共后备中继（例如 win 用上 iroh 官方 EU 中继），会记连通性事件 `relay.unexpected`（Warning）并在切回自有中继时记 `relay.unexpected.recovered`（Info）；`nexus doctor --events` 与管理端 events 可见。纯公共模式（没有自有中继候选）不告警，避免误报。

中继候选里的本机回环地址（`localhost`、`127.0.0.0/8`、`::1`，包括 `--anchor-dev` 自带地址与 `--relay` 回环地址）不会在存在非回环候选时被选为 home relay（R269）；只有回环候选或非回环候选全部被隔离时才保留作最后手段，此时 `nexus relay ls`（`--json` 的 `loopback_home_notice`）与 `nexus doctor`（`relay_home`）会提示外部设备无法经此 home 到达本机，仅本机开发/测试可用。

**转接（Peer Transit）**：当前路径（中继或直连）持续偏慢、且经一台共同在线的设备转接预测明显更快时，常驻程序会自动转接，数据面按实测延迟（带惩罚项、滞回与驻留防抖）在直连/转接之间选更低的，中继明显更快时回退中继（R252；旧路径保留为后备，转接节点掉线立即回退、不断联；手动 `transit connect` 的路由不会被自动回收，`NEXUS_TRANSIT_AUTO=0` 时自动评估与续期都停、已有路由靠授权到期），端到端加密不变，中间的设备只转发密文。默认就开着（R188）：电脑和服务器上的常驻程序都可以承担转接，并在 UDP 34342 开转接数据面（没有 TCP 队头阻塞；公网服务器要在防火墙/安全组放行这个 UDP 端口，`nexus daemon --transit-udp off` 关闭）；手机和网页默认不承担。需要限制或关掉时：

```sh
nexus transit enable --max-connections 4 --max-bandwidth 10MB/s   # 在 home 上：设上限
nexus transit disable                      # 这台设备不承担转接
nexus transit policy --servers home        # 在管理设备上：只让 home 承担；any 任何成员（默认），disabled 关闭
nexus transit policy --deny home           # 撤销 home 的转接服务权限
nexus transit connect nas --via home       # 在 laptop 上；省略 --via 时按可达性通告自动选
nexus transit reachability                 # 管理设备看全网可达性矩阵
```

**LAN Gateway**：新设备所在的局域网连不上管理设备时，让局域网里一台已入网的设备当网关：

```sh
nexus daemon --gateway          # 或在运行中的设备上 nexus gateway on
nexus join --via lan            # 在新设备上：收听局域网里的网关广播；也可以给出 nexus gateway 输出的票据
nexus device approve <加入码>   # 在管理设备上照常批准，邀请经网关转交
```

经网关入网仍然要管理设备批准；新设备只接受包含这个网关的名册。在不可信的局域网里请用票据明确指定网关。

## 18. 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 成功（`nexus doctor` 无失败项，含仅有警告时也为 0） |
| 1 | `nexus doctor` 发现至少一项检查失败 |
| 101 | 连不上本机的常驻程序 |
| 102 | 用法错误 |
| 103 | 不认识这台设备 |
| 104 | 内部错误 |
| 105 | 没有授权；需本人批准时被拒绝（`denied_by_user`）或审批超时（`approval_timeout`） |
| 106 | 当前状态不允许（例如没有分叉时 merge、同步时分叉、审批单/入网申请已过期或已有结局） |
| 107 | 输入不合法 |
| 108 | 连不上目标设备或服务 |
| 109 | 不存在（工作区、文件、服务、预读清单、接口、短加入码、分享、Vault 条目） |
| 110 | 版本不够新：对方（或本机）不认识这个请求，说明里写着哪台设备要升级 |
| 124 / 125 / 127 | `exec`：超时 / 输出超限 / 无法启动 |

出错时，标准错误上是一行 JSON：`{"error": <类别>, "message": <说明>}`。`nexus route app` 在没有 `--json` 时改为一行“错误：说明”，退出码不变。

## 19. 已知限制

- **官方生产托管发现服务尚未部署**（`discovery_status.official_default_deployed` 固定为 `false`）：审批入网（R122/R123）目前需配合用户自建或托管兼容发现服务使用（见 `docs/discovery-self-hosted.md`），尚未提供线上默认托管端点。
- **跨网络只在 GitHub 的两个 runner 之间测过**（经公共中继，见 `docs/real-network-check.md`）：没有在家庭网络、蜂窝网络和真实设备上验证过，直连打洞也还没在真实网络上测到。
- 恢复后看不到原来签发的 agent 列表（第 2 节）。
- 设备重启后终端会话会恢复，但里面原来运行的程序不保留（shell 重新启动，见第 6 节；只有 Linux 上会回到原来的工作目录）；在 Android 上，常驻程序重启时会话会结束。
- 完整节点只接管 `.internal` 和规则里不直连的域名，不接管默认路由；Android 按应用全量接管时 IPv6（AAAA）、DNS 的 TCP 回退和加密 DNS 上游还没有做。
- 自适应选路（R108）只比较建立连接的耗时，不测丢包、抖动和吞吐。
- 挂载只支持 Linux；没有硬链接、扩展属性、文件锁。
- 多路径和计费网络识别支持 Linux 和 Android；Android 上的多路径、本机管理界面与审批入网均只在 redroid / AOSP 模拟器中验证过，还没有在真实 Android 手机的 Wi-Fi/5G 与 Doze/OEM 后台下实测。
- 网页节点打开的网页服务里，Worker 发起的 WebSocket 不经过 Nexus，WebSocket 不压缩；页面里写死 `localhost:<端口>` 的普通链接到不了服务；临时分享打开的服务不支持 WebSocket 和流式回应（第 11 节）。
- 网页节点的硬件能力：开了的那一项名册里的任何设备都能取用，没有再按设备细分；只能拍照、录一小段、取一次位置，没有连续的视频或音频流。
- 临时分享只读，只能分享本机上的东西。
- Vault 只能在管理设备上写入，写入时不在线的设备要等管理设备在线时 `nexus vault sync`。
  用恢复码换了管理设备后，「吊销后要轮换哪些条目」的记录留在原来的管理设备上，新的管理设备从收回的条目重新开始记。
- Linux 和 Windows 提供预编译压缩包，Android 提供 APK；macOS 暂不受支持。
  `nexus upgrade` 不会自己下载新版本（先下载到一台设备上，再用 `--to`/`--all` 送到其他设备），送的包要和那台设备的系统相同。
- 远程桌面让现成的 VNC / RDP 经 Nexus 连通；网页里只能看 VNC（x11vnc、TigerVNC 实测过），没有在真实的 macOS 屏幕共享、
  Windows 远程桌面和 wayvnc 上验证过。
