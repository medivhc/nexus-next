# Linux 工作区目录交付

先用常规 Drive 命令创建或同步工作区，让本机常驻程序能看到要交付的提交。交付不自动提交、合并或同步，不从未提交的工作树读文件。

```sh
nexus drive log work --json
nexus drive deliver work:/src ./out --at <完整提交号> --json
nexus drive deliver work:/src ./out --at <下一个完整提交号> --from <上次完整提交号> --json
```

首次目标可以不存在，或者是一个空目录；目标父目录必须已经存在。增量交付需要明确给出原交付版本，当前目录必须仍与原快照相符。实际文件内容会重新校验；未变化的文件使用本地数据；已验证的旧快照文件即使在新快照里改名、移动或复制，也按同一内容标识和长度复用，应用新快照的可执行位。只向来源请求本地旧快照没有的内容。报告中的 reused 是目标快照路径，不是旧路径；不会复用未经验证的目录或硬链接。新目录完整建好后再原子替换，快照删除的文件也不会留在新目录。本地改动、额外条目、目标符号链接或目标内的挂载点都会使交付拒绝执行。覆盖已有目录需要内核支持读取挂载 ID（Linux 5.8 或更新），交付后的根目录权限为 0700。请使用专用目录并避免交付期间有其他进程修改目标或其上级路径。

可用 `--sources sources.json` 给个别文件填写多个可替换来源，默认按顺序尝试，最后尝试目标工作区本身。内容标识是 `nexus drive ls work:/src --at <提交号> --json` 输出中的文件 `content` 值（Drive 文件清单的 BLAKE3 哈希），不是单独计算的文件字节哈希。

```json
{
  "nested/file.bin": [
    {"kind": "http", "locator": "https://example.com/artifacts/file.bin", "content": "<完整文件内容标识>"},
    {"kind": "workspace", "locator": "mirror:/file.bin@<完整提交号>", "content": "<相同文件内容标识>"}
  ]
}
```

每个候选都必须与目标快照内容标识一致；返回的数据也会重新验长和校验。如果 HTTP 返回错误、超时、重定向或错误内容，会继续下一候选。 每个来源的时间预算为 30 秒准备时间加上按 64 KiB/s 计算的文件大小预算（128 MiB 时上限 2078 秒），超出则回退。如果所有来源都失败，错误按来源序号和类型给出 `timeout`、`transport` 或 `integrity`，不包含来源 URL 或底层错误内容。这个预算不是带宽保证，也不是流式进度。仅支持全文件交付，不支持断点续传；单个文件上限 128 MiB。保留空目录和文件的可执行位，不交付符号链接或特殊文件。JSON 报告中的 `transferred_bytes` 是成功交付的远端文件逻辑字节数，不统计失败候选的额外流量。

### 显式 Nexus HTTP 来源（仅 Linux 目录交付）

在有权限访问的已发布 HTTP 服务上，可以将来源 locator 写成 `nexus-http://节点/服务/文件路径?查询参数`，使用原有的 `kind: "http"` 和同一目标文件内容标识。例如：

```json
{"kind":"http","locator":"nexus-http://home/files/artifacts/file.bin","content":"<完整文件内容标识>"}
```

仅接入已发布为 HTTP 的单个 Nexus 服务，远端每次连接时检查服务协议。此明确来源不把任意 `http://`、`https://` 或 localhost 链接改成 Nexus 路由，也不支持任意代理、HTTPS 降级或 URL 内凭据。HTTP Host 为 `服务.节点.internal`，请求路径及查询参数来自 locator。旧端不支持该来源时不会自动以普通 TCP 重试；可继续独立列出的后续候选或原 Workspace 来源。在默认串行交付、仅一个来源或超过竞速大小限制时使用正常半关闭语义；仅符合 `--race` 双 HTTP 候选条件的显式 Nexus 来源使用可取消流。仍以完整内容校验与原子目录发布为准，不保证物理链路节省或更快。

### Independent Linux hosts (2026-12-22)

The delivery implementation at `fa69f10` passed a synthetic transfer from
InstaBox to Simular Box using two separately placed Linux hosts. The default
transport attempt failed at approval (CLI exit 108). In the successful run both
nodes used the same explicit relay in relay-only mode, with the receiver using
its existing outbound proxy. No production node or public fixture port was used.

To replay the topology, run `tools/drive_delivery_two_nodes.py` in `produce`
and `receive` modes with `--network default --relay-only <same-relay-URL>`,
using `--proxy-from-env` only where a proxy is configured. Use a fresh
`--plan-file` and `--join-file` on each side: copy the plan JSON from producer
to receiver and copy the temporary join code back over an authorized control
channel. No file contents are in the plan. Remove the handoff files when done.

The HTTP fixture was receiver-local, while Workspace bytes came over the
cross-host Nexus link. First delivery produced two files (1,212,416 logical
bytes). The second reused the unchanged file, rejected the corrupt HTTP
response, and received only the changed file through Workspace (688,128
logical bytes, also observed as new receiver-local Workspace bytes).
The attempted replacement of a locally edited tree was rejected. These are
correctness checks, not direct-path or throughput results.

### 可选 HTTP 来源竞速

`nexus drive deliver work:/src ./out --at <提交号> --sources sources.json --race --json`：指定 `--race` 时，对不超过 16 MiB 的同一快照文件，先尝试第一个 HTTP 候选。连续 3 秒没有收到非空响应体数据（包含连接、等待首字节或中途停滞）才启动相邻的第二个 HTTP 候选；首路已失败则立即回退。完整验证成功的第一个结果胜出并取消另一条 HTTP 连接；都失败才处理后续候选。启用竞速时，精确重复的来源类型与 locator 只尝试一次。大文件、单来源以及 Workspace 来源仍按顺序尝试，默认不加参数时也保持顺序。

持续收到数据时不因带宽偏慢而启动重复下载；独立快路可能因此失去抢先机会，这不是最短完成时间保证。竞速最多两份请求的完整响应体并行，16 MiB 限制并非整个进程内存的硬上限，可能产生额外流量。暂不竞速 Workspace 与 HTTP（常驻程序可能在返回 Cat 回应之前预取远程 CAS，客户端尚不能可靠取消该预取），不等于多网卡聚合或分块并行；交付报告中的字节数仍为已交付逻辑内容，未包含失败或取消来源的网络流量。

### 自适应竞速实测（2026-12-24）

候选 `90ee5cb420868f13275c4944553cb12a49cdeac5` 在独立 Simular Linux 主机编译，使用现有 InstaBox Linux 作为来源（v0.6.12），经过共享中继，256 KiB 内容，全部 13 次交付校验通过。首来源人为延迟首个非空 DATA 10 秒，串行/自适应各 3 次，耗时中位数 15.756s / 8.770s（减少 44.34%）；备用来源在 3.002–3.004s 启动。源端 socket 提交字节数约为两倍，不是物理链路流量。健康首来源两种方式均只有一次请求（未触发备用）；中位耗时 5.794s / 10.701s，本次未证明健康路径提速。损坏首来源成功回退，11.597s、两次请求。此为受控首包延迟及完整性证据，不代表一般提速、多网卡或实际手机吞吐。测试环境清理完成，未发布候选版本。

### 跨路径复用候选验收（2026-12-27）

此前增量规划按路径查找，移动文件仍会请求来源。新增的跨节点用例在三个独立逻辑节点（生产者、存储节点、接收者）上，先用 HTTP 交付 256 KiB 可执行文件，再将同一内容移动并复制到两个目标路径（复制件不可执行），另加 3 B 文件。要求本轮只交付 3 B，两个目标路径复用、HTTP 无额外请求、接收端 CAS 只增加 3 B、树与权限一致、拒绝覆盖本地改动。测试仍需要真实运行；不宣称实际跨物理主机、多网卡或吞吐结果。
