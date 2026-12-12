# 给 Agent 的安装手册：在一台机器上装好 Nexus 并接入网络

本文写给**代替用户操作机器的 AI agent**（Claude Code、Codex 等）。按顺序执行，每一步都有确切命令、成功判据和失败分支；
需要人来做的步骤单独标为 **【需要本人】**，遇到时停下，把要人做的事原样告诉用户，等结果再继续。
给人看的完整说明在 [用户手册](manual.md) 第 3、4、5、16、17 节；本文与之冲突时以程序的 `--help` 和手册为准，并修正本文。

> 验证记录：2026-12-09 在 Linux x86_64 容器里用发布版 `v0.6.5` 原样执行了第 2–6 步的代码块：root 账号（`/usr/local`）建网、
> 普通账号（`~/.local`）`join` 后由管理设备用短码批准（长码另测通过），`doctor` 为 `ok`、`exec` 互通，结果 `PASS(container)`；
> 容器里没有 systemd，所以「交给服务管理器」只验证了失败回滚和后备分支，以及 `NEXUS_SERVICE_MANAGER_DRY_RUN=1` 下生成的 systemd 命令。
> macOS、Windows、Android 的命令按发布包内容与源码核对，没有在真机上执行（`NOT_RUN`）。

## 0. 规则（先读）

1. **只从官方 Releases 下载**：`https://github.com/medivhc/nexus-next/releases`。下载后**必须**用同一发布里的 `SHA256SUMS` 校验，不一致就停止并报告，不要重试别的来源。
2. **恢复码是整个网络的根密钥**。`nexus init` 输出的 `recovery_code` 只交给用户本人：不要写进文件、日志、提交、记忆、Vault 或发给任何外部服务；转告后从你的上下文里不再引用它。
3. **批准入网（`nexus device approve`）等于把一台设备放进用户的网络**。只有用户明确说「批准」或亲自执行时才做，即使你在管理设备上也有 shell。
4. 所有 `nexus` 命令加 `--json` 时输出一行 JSON；出错时标准错误是一行 `{"error": <类别>, "message": <说明>}`。按**退出码**判断结果（见第 8 节），不要按中文文案匹配。
5. 不要改用户的 shell 配置文件、防火墙或系统 DNS，除非用户要求。需要 root 的步骤（系统级服务、`loginctl enable-linger`、完整节点 `--tun`）先问。
6. 每台设备的数据目录默认是 `~/.local/share/nexus`（Windows：`%LOCALAPPDATA%\nexus`）。本文都用默认值；如果用了 `--data-dir` 或 `NEXUS_DATA_DIR`，之后**每条**命令都要用同一个。

## 1. 先问清两件事（缺一不可）

开始前向用户确认，用户没说就问：

| 问题 | 取值 | 用途 |
| --- | --- | --- |
| 这台机器是**第一台设备**（新建网络），还是**加入已有网络**？ | `init` / `join` | 决定第 5 步走哪条分支 |
| 这台设备叫什么？ | 字母、数字、`-`、`_` | `--name`；用户没意见时用主机名（第 4 步的默认算法） |

加入已有网络时，还要知道**用户能在哪台管理设备上执行 `nexus device approve`**（或用 Android 应用里的管理界面）。

## 2. 探测现状（幂等：已装好的部分跳过）

Linux / macOS：

```sh
uname -s; uname -m
command -v nexus && nexus --version          # 已安装时输出：nexus <版本>
nexus status --json; echo "exit=$?"          # 常驻程序的状态
```

| 观察 | 含义 | 下一步 |
| --- | --- | --- |
| `command -v nexus` 无输出 | 没装 | 第 3 步 |
| 版本低于要装的版本 | 旧版本 | 第 3 步下载后用 `nexus upgrade --file <压缩包>` 原地升级（保留密钥和名册），然后跳到第 6 步 |
| `nexus status` 退出码 `101` | 常驻程序没在运行 | 第 4 步 |
| JSON 里 `"role": null` | 常驻程序在运行，还没加入网络 | 第 5 步 |
| JSON 里 `"role": "admin"` 或 `"member"` | 已经在网络里 | 只做第 6 步验证，**不要**再 `init` 或 `join` |
| JSON 里 `"supervisor": "none"` | 没交给服务管理器 | 第 4 步的服务安装部分 |

## 3. 下载、校验、安装

### Linux / macOS

整段在 `sh`（或 bash/zsh）里执行。默认装最新发布；要固定版本时先 `export NEXUS_TAG=v0.6.5`。
root 装到 `/usr/local`，普通用户装到 `~/.local`（不需要 sudo，而且常驻程序能写这个目录，`nexus upgrade` 才能原地换二进制）。

```sh
set -eu
REPO=medivhc/nexus-next
TAG="${NEXUS_TAG:-$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's#.*/tag/##')}"
case "$TAG" in v[0-9]*) ;; *) echo "无法确定版本：$TAG" >&2; exit 1 ;; esac
VER="${TAG#v}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64|Linux-amd64)  PLAT=linux-x86_64 ;;
  Linux-aarch64|Linux-arm64) PLAT=linux-aarch64 ;;
  Darwin-arm64)              PLAT=macos-aarch64 ;;
  Darwin-x86_64)             PLAT=macos-x86_64 ;;
  *) echo "没有这个平台的预编译包：$(uname -s)-$(uname -m)" >&2; exit 2 ;;
esac
PKG="nexus-$VER-$PLAT"
WORK="$(mktemp -d)"
curl -fsSL -o "$WORK/$PKG.tar.gz" "https://github.com/$REPO/releases/download/$TAG/$PKG.tar.gz"
curl -fsSL -o "$WORK/SHA256SUMS" "https://github.com/$REPO/releases/download/$TAG/SHA256SUMS"
grep "  $PKG.tar.gz\$" "$WORK/SHA256SUMS" > "$WORK/SUM"
if command -v sha256sum >/dev/null 2>&1; then (cd "$WORK" && sha256sum -c SUM); else (cd "$WORK" && shasum -a 256 -c SUM); fi
tar -C "$WORK" -xzf "$WORK/$PKG.tar.gz"
if [ "$(id -u)" = 0 ]; then PREFIX=/usr/local; else PREFIX="$HOME/.local"; fi
mkdir -p "$PREFIX/bin"
install -m 0755 "$WORK/$PKG/nexus" "$PREFIX/bin/nexus"
if [ -d "$WORK/$PKG/management" ]; then
  mkdir -p "$PREFIX/share/nexus" && rm -rf "$PREFIX/share/nexus/management" && cp -R "$WORK/$PKG/management" "$PREFIX/share/nexus/"
fi
if [ "$(uname -s)" = Darwin ]; then xattr -d com.apple.quarantine "$PREFIX/bin/nexus" 2>/dev/null || true; fi
export PATH="$PREFIX/bin:$PATH"
nexus --version
```

**成功判据**：最后一行是 `nexus <VER>`，校验那行是 `nexus-<VER>-<PLAT>.tar.gz: OK`。

| 失败 | 处理 |
| --- | --- |
| `curl` 404 | 版本号或平台名不对：看 Releases 页面上实际的文件名；`NEXUS_TAG` 要带 `v` |
| `curl` 连不上 / TLS 错误 | 机器在代理后：让用户提供代理（`HTTPS_PROXY`），不要关掉证书校验 |
| `grep` 无输出、脚本退出 | `SHA256SUMS` 里没有这个包：同上，核对文件名 |
| `FAILED` / `checksum did NOT match` | **停止**，报告用户；删掉 `$WORK` 重新下载一次，仍不一致就不要安装 |
| 平台不支持（退出码 2） | 只能从源码构建：`cargo build --release -p nexus-cli`（需要 Rust 1.85+），二进制在 `target/release/nexus` |
| macOS 运行被系统拦截（「无法验证开发者」） | **【需要本人】** 在「系统设置 → 隐私与安全性」里点「仍要打开」；或由用户同意后执行上面的 `xattr` 命令 |

`$PREFIX/bin` 不在 `PATH` 里时，后续命令写全路径（`$PREFIX/bin/nexus`），或请用户自己把它加进 shell 配置。服务定义里记录的是绝对路径，不受 `PATH` 影响。

### Windows（PowerShell）

只有 `windows-x86_64`。`nexus.exe` 和 `wintun.dll` 必须在同一个目录。

```powershell
$ErrorActionPreference = 'Stop'
$Repo = 'medivhc/nexus-next'
$Tag  = if ($env:NEXUS_TAG) { $env:NEXUS_TAG } else { (Invoke-RestMethod "https://api.github.com/repos/$Repo/releases/latest").tag_name }
$Ver  = $Tag.TrimStart('v'); $Pkg = "nexus-$Ver-windows-x86_64"
$Work = Join-Path $env:TEMP "nexus-install-$([guid]::NewGuid())"; New-Item -ItemType Directory $Work | Out-Null
Invoke-WebRequest "https://github.com/$Repo/releases/download/$Tag/$Pkg.zip" -OutFile "$Work\$Pkg.zip"
Invoke-WebRequest "https://github.com/$Repo/releases/download/$Tag/SHA256SUMS" -OutFile "$Work\SHA256SUMS"
$Expected = ((Get-Content "$Work\SHA256SUMS") | Where-Object { $_ -match "  $([regex]::Escape("$Pkg.zip"))$" }).Split(' ')[0]
$Actual   = (Get-FileHash "$Work\$Pkg.zip" -Algorithm SHA256).Hash.ToLower()
if (-not $Expected -or $Expected -ne $Actual) { throw "SHA256 不一致：期望 $Expected，实际 $Actual" }
Expand-Archive "$Work\$Pkg.zip" -DestinationPath $Work -Force
$Dest = Join-Path $env:LOCALAPPDATA 'Programs\nexus'
New-Item -ItemType Directory $Dest -Force | Out-Null
Copy-Item "$Work\$Pkg\*" $Dest -Recurse -Force
$UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if (($UserPath -split ';') -notcontains $Dest) { [Environment]::SetEnvironmentVariable('Path', "$UserPath;$Dest", 'User') }
$env:Path = "$env:Path;$Dest"
nexus --version
```

压缩包里是 `nexus-<VER>-windows-x86_64\` 目录，含 `nexus.exe`、`wintun.dll`、`wintun-LICENSE.txt`、`LICENSE`、`README.md`、`manual.md` 和管理页面目录 `management\`（`nexus ui` 用，要和 `nexus.exe` 留在同一目录；上面的 `Copy-Item … -Recurse` 已一起复制）。
上面会把安装目录加进**当前用户**的 PATH（这是安装的一部分；用户不同意就跳过那两行，之后写全路径）。

### Android

发布里有 `nexus-<VER>-android.apk`（arm64-v8a 与 x86_64 通用）。按第 3 步同样的方法下载并用 `SHA256SUMS` 校验，然后按第 7 节安装。

## 4. 启动常驻程序并交给服务管理器

设备名（用户没指定时）：

```sh
NAME="${NEXUS_NAME:-$(hostname -s | tr 'A-Z' 'a-z' | tr -c 'a-z0-9\n_-' '-')}"
echo "$NAME"
```

### Linux / macOS

优先交给系统服务管理器（开机/登录自启、崩溃自动拉起）；`install` 会立即启动常驻程序。
root 用 `--system`，普通用户用 `--user`。`--replace` 让已经在前台跑着的 `nexus daemon` 退出后由服务接管（没有时无影响）。

```sh
if [ "$(id -u)" = 0 ]; then SCOPE=--system; else SCOPE=--user; fi
if nexus daemon install $SCOPE --replace --name "$NAME" --json; then
  echo "supervised"
else
  # 没有可用的服务管理器（容器、没有 systemd 用户总线、macOS 没有图形登录会话等）：install 已自动回滚，改为后台运行
  LOG="${NEXUS_DATA_DIR:-$HOME/.local/share/nexus}"; mkdir -p "$LOG"
  nohup nexus daemon --name "$NAME" >> "$LOG/daemon.log" 2>&1 &
  echo "unsupervised"
fi
i=0; until nexus status --json >/dev/null 2>&1; do i=$((i+1)); [ "$i" -ge 60 ] && break; sleep 1; done
nexus status --json
```

**成功判据**：`nexus status --json` 退出码 `0`，JSON 里 `"online": true`、`"name"` 是设备名；
走服务时 `"supervisor"` 是 `systemd-user` / `systemd-system` / `launchd`。

| 失败 / 提示 | 处理 |
| --- | --- |
| `install` 退出码 `104`，信息里有「已回滚」 | 服务管理器不可用，脚本已转后台运行；在最终报告里写明「未托管：重启后不会自动运行」 |
| `install` 退出码 `106`（`daemon_running`） | 有一个前台常驻程序没能被替换：结束它（`kill <进程号>`，进程号在信息里）后重跑 |
| `install` 的 JSON 里 `next_steps` 有 `loginctl enable-linger <账号>` | 用户级服务只在登录期间运行。无头服务器要常驻：**【需要本人】** 同意后执行（通常要 sudo） |
| 60 秒后 `nexus status` 仍是 `101` | 看日志：服务时 `journalctl --user -u nexus -n 50`（`--system` 时去掉 `--user`），macOS 看数据目录下 `daemon.log`，后备分支看 `$LOG/daemon.log` |
| 网络禁用 UDP（沙箱、部分公司网络） | 加 `--relay-only` 重新 `nexus daemon install $SCOPE --name "$NAME" --relay-only`（参数变化时会更新并重启） |

`nexus daemon status --json` 显示托管方式、定义文件和记录的启动命令；只想看会生成什么时：
`NEXUS_SERVICE_MANAGER_DRY_RUN=1 nexus daemon install --name "$NAME" --json`（不调用 systemctl/launchctl/schtasks）。

### Windows（PowerShell）

`install` 创建计划任务 `Nexus` 并立即运行；`--system`（开机、以 SYSTEM 运行）要管理员。Windows 上 `--replace` 不可用：已有前台 `nexus daemon` 时先结束它。

```powershell
$Name = if ($env:NEXUS_NAME) { $env:NEXUS_NAME } else { $env:COMPUTERNAME.ToLower() -replace '[^a-z0-9_-]', '-' }
nexus daemon install --user --name $Name --json
for ($i = 0; $i -lt 60; $i++) { nexus status --json *> $null; if ($LASTEXITCODE -eq 0) { break }; Start-Sleep 1 }
nexus status --json
```

计划任务不可用时的后备：`Start-Process nexus -ArgumentList 'daemon','--name',$Name -WindowStyle Hidden`。

## 5. 建网或加入

### 5A. 第一台设备：`init`（成为管理设备）

**首选**：**【需要本人】** 请用户在这台机器的**真实终端**里亲自运行 `nexus init`。它会显示恢复码、请用户抄写后回填确认，恢复码不经过你。
用户完成后执行 `nexus status --json`，看到 `"role": "admin"` 即成功。

**只有用户明确要求你代为执行时**：

```sh
nexus init --skip-recovery-check --json
```

输出示例（一行）：`{"name":"laptop","node_id":"…","recovery_check":"skipped","recovery_code":"<64 位十六进制>","root":"…","schema":2}`。

1. 把 `recovery_code` **原样、只一次**交给用户，说明：这是网络的根密钥，离线保存（打印或离线密码管理器），不要存进 Vault，丢了且管理设备也丢了就无法再管理网络。
2. **【需要本人】** 用户保存后在这台机器上运行 `nexus recovery confirm`，输入恢复码后按 Ctrl-D（或 `nexus recovery confirm < 副本文件`）。成功时输出「恢复码：已确认抄写」。
3. 不确认的话 `nexus doctor` 会一直报 `recovery` 警告；用户说没保存好时运行 `nexus rotate-root` 生成新的恢复码（旧的立即失效）。

| 失败 | 处理 |
| --- | --- |
| 退出码 `102`，`recovery_check_required` | 没有终端或带了 `--json` 却没加 `--skip-recovery-check`：按上面二选一 |
| 退出码 `106` | 本机已经在一个网络里：不要重复建网，直接第 6 步 |

### 5B. 加入已有网络：`join` → 本人批准

在**新设备**上：

```sh
nexus join --json
```

输出示例：`{"code":"nxj2-…","expires_at_ms":…,"schema":2,"short_code":"78TMQ-ZW2ET","short_code_error":null}`。

1. **【需要本人】** 把 `short_code` 交给用户，请用户在**管理设备**上运行：
   `nexus device approve <short_code> --name <设备名>`
   （或在管理界面「设备」里输入短码批准）。加入码 **10 分钟内有效**，用过即失效。
2. `short_code` 是 `null`（`short_code_error` 写着原因，通常是碰头服务连不上），或者用户批准时报退出码 `108`「连不上碰头服务」：
   改为交出长码 `code`（`nxj2-` 开头），批准命令相同：`nexus device approve <nxj2-…> --name <设备名>`。长码不经过任何外部服务。
3. 等待加入完成（最多 10 分钟）：

```sh
i=0; until [ "$(nexus status --json | sed -n 's/.*"role":"\([a-z]*\)".*/\1/p')" = member ]; do i=$((i+1)); [ "$i" -ge 120 ] && break; sleep 5; done
nexus status --json
```

**成功判据**：`"role":"member"`，`"roster_version"` 是数字。

| 失败 | 处理 |
| --- | --- |
| 用户批准时退出码 `109`（找不到短加入码） | 过期、用过、输错，或新设备又运行过一次 `join`（只有最新的有效）：在新设备上重新 `nexus join --json`，交出新码 |
| 批准时超时 / 「连不上这台设备」（`108`） | 两边连不上同一个中继：先用长码；仍不行请用户在管理设备上设锚点，或两边都用 `--relay <自建中继>` 重装服务（手册第 5、11 节） |
| 10 分钟到了仍不是 `member` | 加入码已过期：回到第 1 步重新 `join` |

> 审批入网（`nexus enroll …`，R122）是另一条入网方式，需要自建发现服务（官方托管服务**尚未部署**）。
> 用户没提到「邀请码 `nxi1-`」或「发现服务」时不要用它；用到时按手册第 5 节「审批入网与发现服务」。

## 6. 验证

```sh
nexus doctor --json; echo "exit=$?"
nexus ls --json
```

`doctor` 的 JSON：`{"checks":[{"name":…,"status":"ok|warn|fail|info","detail":…,"suggestion":…}],"overall":"ok|warn|fail","schema":2}`。

**成功判据**：退出码 `0`（`overall` 不是 `fail`），`daemon` 项 `ok`，`nexus ls --json` 的 `devices` 里有本机（`"self":true`）。
网络里有其他设备时，对其中一台在线设备再验证一次端到端：`nexus exec <另一台> -- echo ok` 输出 `ok`。

常见的 `warn` / `info`（不算失败，但要在报告里转告用户）：

| 检查项 | 意思 | 下一步（交给用户决定） |
| --- | --- | --- |
| `devices`（warn） | 名册里只有本机（刚建网） | 正常；之后在其他设备上走第 5B 步 |
| `supervisor`（info） | 没有托管，重启后不运行 | 第 4 步的服务安装；或 `loginctl enable-linger <账号>` |
| `recovery`（warn） | 恢复码没确认抄写 | `nexus recovery confirm` 或 `nexus rotate-root` |
| `recovery_shares`（info） | 没分发恢复分片 | 可选，`nexus recovery shares create …`（手册第 2 节） |
| `device:<名>` / `path:<名>`（warn/fail） | 某台设备不在线或只能走中继 | 看 `suggestion`；手册第 17 节 |

### 最终报告（交给用户的内容）

用一张表报告：版本（`nexus --version`）、平台、二进制路径、数据目录、设备名、角色（`admin`/`member`）、
托管方式（`supervisor`）、`doctor` 结论与所有 `warn`/`info` 的建议，以及哪些步骤是用户本人完成的。**不要在报告里重复恢复码。**

## 7. Android

需要一台通过 `adb` 连接的手机/模拟器，或者由用户手动安装。

**用 adb（推荐）**：

```sh
adb install -r nexus-<VER>-android.apk
adb shell pm grant link.bewith.nexus android.permission.POST_NOTIFICATIONS   # Android 13+，审批通知用；失败可忽略
adb shell am start -n link.bewith.nexus/.Automation --es name phone
```

1. **【需要本人】** 第一次启动会弹出系统的 VPN 授权对话框，请用户在手机上点「确定」。
2. 首页显示短加入码和二维码。读取方式：请用户念给你；或
   `adb shell uiautomator dump /sdcard/nexus-ui.xml && adb shell cat /sdcard/nexus-ui.xml`，找 `content-desc="short_code"` 的节点的 `text`。
3. **【需要本人】** 在管理设备上 `nexus device approve <短码> --name phone`（同第 5B 步）。
4. 验证：在管理设备上 `nexus ls --json` 里 `phone` 的 `"online": true`；手机首页变成「已加入网络」。

`.Automation` 的其他参数：`--es relay default|disabled|<地址>`、`--ez discovery true|false`、
`--es power_mode realtime|balanced|powersave`（默认沿用上次保存的模式，从没设过是 `balanced`，不让蜂窝网络常在线；`realtime` 才请求蜂窝常在线）、
`--ez multipath true|false`（旧写法，`true`=`realtime`、`false`=`balanced`，与 `power_mode` 同时给时以 `power_mode` 为准）、
`--es rendezvous default|disabled|<地址>`；停止：`--es action stop`（见 [android.md](android.md)）。

| 失败 | 处理 |
| --- | --- |
| `INSTALL_FAILED_UPDATE_INCOMPATIBLE` | 手机上的 Nexus 用了别的签名。卸载（`adb uninstall link.bewith.nexus`）会删除它的身份：**【需要本人】** 同意后卸载，之后要在管理设备上 `nexus device revoke <旧名>` 并重新加入 |
| 首页没有短码，只有二维码 | 手机连不上碰头服务：请用户在管理设备上扫码，或把二维码下方的长码文字交给 `nexus device approve` |

**没有 adb**：**【需要本人】** 请用户在手机浏览器里打开 Releases 页面下载 `nexus-<VER>-android.apk` 并安装（允许「安装未知应用」），
打开应用、同意 VPN 授权，把首页的短加入码告诉你，然后按第 3、4 步。

## 8. 退出码速查

| 码 | 含义 | 本文中的典型处理 |
| --- | --- | --- |
| 0 | 成功（`doctor`：无失败项） | 继续 |
| 1 | `doctor` 至少一项 `fail` | 按该项 `suggestion` 处理 |
| 101 | 连不上本机常驻程序（`doctor` 例外：这时返回 1，`daemon` 项为 `fail`） | 第 4 步；或数据目录不一致 |
| 102 | 用法错误（含 `recovery_check_required`） | 修正参数 |
| 104 | 内部错误（含服务管理器命令失败并已回滚） | 第 4 步后备分支 |
| 105 | 没有授权 | 不是管理设备上执行管理命令等 |
| 106 | 当前状态不允许（已在网络里、已有前台常驻程序等） | 见对应步骤 |
| 107 | 输入不合法（如升级包检查不过） | 核对文件 |
| 108 | 连不上目标设备或服务（含碰头服务） | 用长码；中继/锚点 |
| 109 | 不存在（短加入码过期/用过） | 重新 `join` |
| 110 | 对方版本较旧 | 先升级那台设备 |

完整列表见手册第 18 节。

## 9. 升级与卸载

- **升级**：按第 3 步下载新版本压缩包并校验后，`nexus upgrade --file <压缩包>`；`nexus upgrade --status` 看到 `confirmed` 即成功，
  失败会自动换回（`rolled_back`）。所有设备应升级到同一版本（手册第 4 节「升级」）。
- **卸载**：`nexus daemon uninstall`（停止并移除服务）→ 删除二进制（`$PREFIX/bin/nexus`，Windows 删 `%LOCALAPPDATA%\Programs\nexus`）。
  数据目录里有这台设备的私钥：**【需要本人】** 确认后才删除；设备要从网络里移除，请用户在管理设备上 `nexus device revoke <设备名>`。
