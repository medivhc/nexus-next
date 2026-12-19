# nexus drive 实测问题清单

- 版本：2026-12-20 · 基于 nexus-next `main@8bd2d81`（0.6.11 二进制 `30dd09f2…4bdc0`）
- 状态：实测记录（所有结论附命令与返回值；推断项单独标注）
- 环境：8 节点私有网络（anchor 为管理端 + 存储设备 + 出口；laptop 为一次性沙箱节点 `nuomi-01`）
- 目的：把「用 nexus 管工作区」时真正卡住的地方写下来，作为本轮改进（R255）的输入

---

## 一句话结论

drive 的**读**路径（ls / cat / sync / prefetch / mount）已经能用；卡住的全在**生命周期**上：工作区能建、能用、能同步，**不能删**，而且删掉之后对象存储不回收、别的设备还会把「没有了」误报成「连不上」。

---

## 问题清单

| # | 问题 | 级别 | 现象 |
| :-- | :--- | :--- | :--- |
| D1 | 工作区无法删除 | **P1** | `nexus drive rm -r bench:/` → `{"error":"invalid_input","message":"不能删除工作区的根"}`；CLI 无任何删除子命令，管理界面也没有 |
| D2 | 删不掉只能手改二进制注册表 | **P1** | 唯一可行路径是直接改存储设备上的 `drive-v2.bin` 并重启常驻程序（见下） |
| D3 | 对象存储不回收 | P2 | 7 个工作区删到 3 个，`cas` 仍然 87M，被删工作区的内容块全留在盘上；无 `gc` 类命令 |
| D4 | 存储设备上没有这个工作区时误报「连不上」 | **P1** | 在存储设备上删掉后，别的设备 `drive sync` 返回 `state=offline`、「存储设备都连不上」，而存储设备其实在线 |
| D5 | `sync` 后 `where` 显示 0%，容易误判为同步失败 | P2 | `drive sync` 只取提交与目录结构；`where` 显示「内容 86019 字节，本机有 0 字节（0%）」，要 `prefetch --all` 才 100% |
| D6 | `drive mount` 在沙箱类环境里「挂了但看不见」 | P2 | 命令打印「已把 … 挂到 …」，进程存活，但调用结束就 `mount` 表无条目、目录 0 个文件（每次命令执行是独立 mount namespace） |
| D7 | 发布说明与实际不符 | P2 | 0.6.11 包 README 写「需要 glibc 2.39」，实测 Debian 12 / glibc 2.36 直接可跑 |

---

## D1 / D2：工作区删不掉，只能手改二进制

**做了什么**：清掉几个测试残留的工作区（`bench`、`bench2`、`bench3`、`m33test`）。

**CLI 的回应**：

```
$ nexus drive rm -r "bench:/"
{"error":"invalid_input","message":"不能删除工作区的根"}
```

`nexus drive --help` 里只有 create / serve / sync / merge / where / ls / cat / put / rm / mkdir / rename / chmod / status / commit / log / record / prefetch / import / mount，**没有任何作用于「工作区」本身的删除命令**：`rm` 是路径级的，删到根一律拒绝（这条拒绝本身是对的，问题是没有替代品）。

**实际做法**（不建议普通人做，但要记录真实解法和它的风险）：直接改存储设备的 `/var/lib/nexus-anchor5/drive-v2.bin`。解码出来的格式是：

```
u8  条目数
每一条：
  u8  名字长度
  ..  名字（UTF-8）
  u8  有提交标志（1 = 有提交）
     标志 = 1：32 字节提交号 + 32 字节树号 + u16 0
     标志 = 0：32 字节树号 + u16 0
末尾 1 字节 0x01
```

7 条 = 506 字节，删掉 2 条得 390 字节，再删 2 条得 242 字节；条数必须与文件头一致，尾部那个 `0x01` 必须保留。改完**必须重启** `nexus.service` 才会重新加载，重启期间 relay / exit / storage 全部中断约 10 秒。

**为什么这是 P1**：工作区是 nexus 里「放东西」的地方，测试工作区、过期项目、临时验证都会自然堆积；没有删除入口，用户最后只能像上面这样去动二进制文件——这是产品缺陷，不是使用姿势问题。

**风险实测**：先在 `/tmp` 的完整副本上用 `--local-only` 临时常驻程序验证新注册表能解析，再覆盖真身，并保留 `drive-v2.bin.bak-*` 备份。

---

## D3：删了注册表，内容块还在

```
$ du -sh /var/lib/nexus-anchor5/cas
87M    /var/lib/nexus-anchor5/cas
```

删工作区前后都是 87M。`bench` 那几次 5MB / 50MB 的上传块、`m33test` 的空树对象全在里面。0.6.11 没有 `gc` / `prune` 命令，也没有「这个对象被谁引用」的查询入口，所以**删工作区只解决「看着乱」，不解决「占空间」**。

**建议**：把工作区删除和对象回收分成两步——删除只登记（快、不可怕），回收单独一个 `drive gc`（可 dry-run、可报告「能回收多少」）。不要在一次删除里隐式跑全盘扫描。

---

## D4：把「对方没有」说成「对方不在」

**复现**：工作区 `shared` 在 laptop 创建、提交并推到 anchor（存储设备）。在 anchor 上把 `shared` 删掉之后，回到 laptop：

```
$ nexus drive sync shared
{"state":"offline","message":"存储设备都连不上", ...}
```

anchor 明明在线（同一时刻 `nexus ls` 显示直连 170ms）。根因是 `remote_head` 把「设备可达但名册里没有这个工作区」和「一台都连不上」压成了同一个 `None`，调用方只能猜，猜成离线。

**危害**：用户会去查网络、查中继，而真正该做的是「本机副本要不要一起删掉」。诊断信息的错误方向比没有信息更贵。

**这条本轮已修**（见 R255 的 PR）：`remote_head` 区分 `Unreachable` / `Missing` / `Head`，同步报 `state=missing`，消息写「存储设备上已经没有工作区 X：本机的副本还在，可以 nexus drive delete X 删掉本机登记」，同时把本机记的 `remote` 清空，避免 `where` 继续显示「已同步」。

---

## D5：`sync` 不等于 `有内容`

```
$ nexus drive sync boxd-r254-notes     # 已取回存储设备上的提交
$ nexus drive where boxd-r254-notes:/
  已同步到 anchor
  内容 86019 字节，本机有 0 字节（0%）

$ nexus drive prefetch boxd-r254-notes --all
  13 个文件，86019 字节；这次取到 83913 字节，现在都在本机
$ nexus drive where boxd-r254-notes:/  # 100%
```

设计上这是对的（按需取内容，不复制整棵树），但「已同步」和「0%」并排出现，第一眼像同步失败。建议 `where` 的措辞按语义拆开：`结构已同步 / 内容按需`，或在 0% 时补一句「要全部取到本机用 nexus drive prefetch --all」。

---

## D6：`mount` 在沙箱里挂上了却看不见

```
$ nexus drive mount boxd-r254-notes:/ boxd-ws
已把 boxd-r254-notes:/ 挂到 boxd-ws；写入只落本机（nexus drive commit 提交），fusermount -u boxd-ws 卸载
$ ls boxd-ws            # 空
$ mount | grep boxd-ws  # 无
```

命令自己的说法是「挂好了」，进程也还在，但挂载点在下一次 shell 里就不可见——每次命令执行是独立的 mount namespace，FUSE 挂载跟着前一个 namespace 一起消失。同一进程内「挂载 → 复制 → 卸载」是好的，跨调用就不行。

**建议**（文档级，不必改代码）：`mount` 的说明里点明「挂载点属于当前 mount namespace，常在容器/一次性沙箱里失效；这类环境用 `sync` + `prefetch --all`」。另外可以在 `mount` 成功后回读一次根目录，为空时给一行提示。

---

## D7：发布说明写着要 glibc 2.39

0.6.11 的 Linux x86_64 包 README 写「需要 glibc 2.39」，实测 Debian 12（glibc 2.36）直接跑通：入网、`caps`、`drive`、`mount` 全部正常。这会让人在选机器时做多余的限制（比如为了一个二进制去装更新的发行版）。

---

## 本轮改进（对应 PR）

| 问题 | 本轮动作 |
| :--- | :--- |
| D1 / D2 | 新增 `nexus drive delete <工作区> [--force]`：删本机登记，有未提交改动默认拒绝；在存储设备上执行即从网络名册消失 |
| D4 | `remote_head` 区分「连不上」与「没有这个工作区」，`drive sync` 新增 `missing` 状态与可执行的下一步提示 |
| D3 | 不做隐式回收；删除后明确告知「内容对象还在对象存储里，暂不回收」，回收留给独立的 gc（本轮不做） |
| D5 / D6 / D7 | 文档改进，进 `docs/feature-points/drive-delete.md` 的「已知限制」与本节 |

---

## 证据索引

| 证据 | 位置 |
| :--- | :--- |
| 删除请求被拒的原始返回 | 本轮会话 2026-12-20 01:4x，`nexus drive rm -r "m33test:/"` |
| 注册表字节数与条目 | 506 B / 7 条 → 390 B / 5 条 → 242 B / 3 条（`drive-v2.bin.bak-20261220`、`.bak-2-20261220`） |
| cas 占用 | `du -sh /var/lib/nexus-anchor5/cas` = 87M（删前删后一致） |
| 误报离线 | `nexus drive sync shared` → `state=offline`，同一时刻 `nexus ls` 显示 anchor 直连在线 |
| 同步与取内容 | `drive sync` → `where` 0% → `prefetch --all` → 100% |
| mount 失效 | 挂载打印成功后 `ls` 空、`mount` 表无条目 |
