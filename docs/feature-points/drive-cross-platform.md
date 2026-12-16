# 跨平台体验：CLI 文件操作、网页分段预览与上传（R240–R242）

来源：Nexus Drive 问题清单核实（2026-12-16）第 6 条「跨平台体验不完整」：FUSE 挂载只在 Linux；Windows、macOS
只能走 CLI，而 CLI 缺 `mv`、`mkdir`、`chmod`、`ln`，也没有把文件导出到本地的命令；网页预览只取开头 1 MiB，
网页上传单个文件上限 100 MB。

本组不改线上协议：CLI 用已有的 `DriveRequest`（`Cat`、`Put`、`Ls`、`Mkdir`、`Chmod`、`Symlink`），网页用已有的
`DriveGet`、`DriveHave`、`DrivePush`。`mkdir`、`mv` 由 R198（PR #198）补到 CLI，这里不重复；MCP 工具也留给 R198。

## R240 CLI 文件操作补齐

不挂载也能整理工作区里的文件，Windows、macOS 上同样可用。都只改本机工作树，之后照常 `nexus drive commit`。

| 命令 | 做什么 |
| --- | --- |
| `nexus drive chmod +x\|-x <路径>` | 设或清文件的可执行位；目录、链接没有可执行位 |
| `nexus drive ln <目标> <路径> [--force]` | 建符号链接，顺序同 `ln -s`；已存在时要 `--force`，目录不能被替换 |
| `nexus drive cp [-r] <源> <目标> [--at <提交>] [--force]` | 复制文件、链接、目录（目录要 `-r`），可跨工作区；`--at` 从旧版本复制；目标已存在要 `--force` 且种类相同；不能复制到自己里面 |
| `nexus drive export <路径> <本地路径> [--at <提交>] [--force]` | 导出到本地：文件给目录时放进去、名字不变；目录导出到空目录或新目录，不空要 `--force`；保留可执行位和链接（Windows 上跳过链接并列出） |
| `nexus drive import <本地文件> <路径>` | 原来只收目录，现在也收单个文件：放进已有目录（名字不变）或写成给定的新路径 |

- `cp` 的内容经 `Cat` 读出、`Put` 写入，按内容寻址，相同的块不重复存。读失败时取消写入，不留半个文件。
- `export` 先写到旁边的临时文件、`fsync` 后改名：中途失败不留半个文件，也不弄坏原有文件。直接写本地文件，不经过
  shell 重定向（Windows PowerShell 的 `>` 会改动二进制内容）。
- 非 Linux 上 `nexus drive mount` 说明挂载只在 Linux 可用，并指向这些命令和网页门户。

### 验收

- F240-1 Given 工作区里有文件 When `chmod +x` / `-x` Then `ls` 显示可执行位变化、出现在 `status` 里；目录报 107，不存在报 109，`755` 这类写法被参数检查拒绝。
- F240-2 Given 工作区 When `ln ../src/lib/a.txt work:/docs/a-link` Then `ls` 显示链接和目标；已存在报 106，`--force` 后替换；目录不能被替换；根上不能建链接。
- F240-3 Given 已提交的工作区 When `cp` 文件、`cp -r` 目录、`cp` 链接、`cp --at` 旧版本、跨工作区 `cp` Then 内容、可执行位、链接目标都一致；目标已存在报 106，`--force` 覆盖，种类不同报 106，复制到自己里面报 107，源不存在报 109。
- F240-4 Given 工作区 When `export work:/ <本地目录>` Then 内容、可执行位、链接都在本地；再导出到不空的目录报 106，`--force` 覆盖且不留临时文件。
- F240-5 Given 工作区 When `export` 单个文件到目录或新文件名、`--at` 旧版本、1 MiB 二进制 Then 内容原样；已存在报 106，不存在报 109。
- F240-6 Given 本地文件 When `import <文件> work:/src`、`work:/bin/t.sh`、`work:/` Then 文件放进目录或写成新路径，可执行位跟着走。

测试：`crates/nexus-cli/tests/drive_files.rs`（`covers: R240`，仿真和真实进程各一遍）。

## R241 网页分段预览与分段下载

- 网页节点核心新增 `WebNode::drive_read_range(工作区, 路径, 起点, 最多字节)`，`drive_read` 改为它的起点 0 的特例。
  按文件清单只取覆盖这段的块（每批 256 个，经已有 `DriveGet`），返回总长度和是否还没读完。
- 预览：先取开头 1 MiB；文本没读完时显示「已显示 X，共 Y；可以继续显示，或下载完整的文件。」和「显示更多」，
  每次接着取 1 MiB 追加（UTF-8 按流解码，不会在多字节字符中间断出乱码）。图片仍只预览开头 1 MiB 能显示的部分。
- 下载：每次取 8 MiB，状态里显示「下载中 x%」，拼成完整文件后保存，不再只下载开头。整份文件在浏览器内存里拼，
  极大的文件受浏览器内存限制（见下面「待决定」）。

### 验收

- F241-1 Given 3 MiB 多的文件 When 读 `[0, 1 MiB)` Then 得到开头 1 MiB、总长度、`truncated = true`。
- F241-2 When 从 1 MiB 接着读，或从任意位置读一小段 Then 内容和原文件对应位置一致（块边界不影响）。
- F241-3 When 按 1,000,000 字节一段读到 `truncated = false` Then 拼起来就是原文件；越过末尾读到空内容且 `truncated = false`；目录报 InvalidInput。只读授权也能读。

测试：`crates/nexus-cli/tests/web_drive_stream.rs` 的 `web_reads_a_file_in_segments`（`covers: R241`）。

## R242 网页大文件分段上传（单个文件最大 1 GB）

- 网页节点核心新增 `WebNode::drive_upload_from(目标, 内容来源, 读进度, 上传进度)`；内容来源是 `UploadSource`
  （页面里是 `File.slice()`，测试里是内存或按位置生成的内容）。原来的 `drive_upload`（整份内容在内存里）保留，上限仍是 100 MB。
- 读两遍，每次最多读一个 4 MiB 的窗口，整份文件不进内存：
  1. 第一遍：按窗口读完整个文件，流式切块（FastCDC）、算哈希，只留块的位置和哈希，生成文件清单。
  2. 用已有的 `DriveHave` 问存储设备缺哪些块，第二遍只读缺的块，按文件顺序经 `DrivePush` 推送。每块读出后重新算哈希，
     和第一遍对不上（两遍之间文件被改了）时这次上传失败（InvalidState「……在上传过程中被改动了……」），推送被丢弃，
     存储设备的头不动，不会提交拼凑出来的内容。
- 单个文件上限 1 GB，在本地检查，不读文件、不联系存储设备。文件清单要放进一帧（`MAX_FRAME` = 1 MiB），切出的块太多时
  报错说明；按平均 64 KiB 一块，约 1.9 GB 以内都放得下，1 GB 上限留了余量。
- 页面：一行进度先显示「读取文件 x%」，再显示上传进度；其余（同名先问、别处刚提交时重试一次、审计）同 R178。

### 验收

- F242-1 Given 有写授权的通行密钥 When 上传 110 MB 的文件（超过原来的 100 MB） Then 提交成功；读进度走到 100%；
  一共读的字节在一遍到两遍之间；另一台设备 `sync` 后长度一致，几处抽样内容一致；历史里是「网页上传：big.bin」。
- F242-2 When 上传 1 GB + 1 字节的文件 Then 本地拒绝（InvalidInput，提到 1 GB），一字节都没读，存储设备的头不变。
- F242-3 When 第一遍读完后文件内容变了 Then InvalidState，提到「被改动」，存储设备的头不变。
- F242-4 When 同名不覆盖 Then 返回 Exists；覆盖后新内容生效。内存接口超过 100 MB 仍被拒。
- 页面单测 `web/upload.test.mjs`（`covers: R242`）：按段读、阶段从「读取」到「上传」、读失败的提示。

测试：`crates/nexus-cli/tests/web_drive_stream.rs` 的 `web_uploads_a_large_file_in_segments`（`covers: R242`）。

## 界面

预览的「显示更多」按钮、下载进度、上传的「读取文件」阶段沿用现有样式，没有走 Stitch 设计流程：**设计待更新**。

## macOS 与 Windows 原生挂载评估

结论：本组不实现原生挂载，先用 R240 的命令和网页门户补齐；推荐的下一步是**本机 WebDAV**，需要 Xiang 决定。

| 方案 | 怎么做 | 好处 | 问题 |
| --- | --- | --- | --- |
| macOS：macFUSE + `fuser` | 现有 Linux 挂载代码（`fuser` 0.15）在 macOS 上基本能编译 | 代码复用最多 | macFUSE 是内核扩展：Apple Silicon 上要进恢复模式降低安全级别、手动允许；新版 macOS 越来越难装；闭源许可 |
| macOS：FUSE-T | 用户态，经本机 NFS 实现 FUSE 接口 | 不要内核扩展 | 和 `fuser` 的兼容要另做验证；性能和文件锁语义与 Linux 不同；许可需要核对 |
| macOS：File Provider 扩展 | Apple 官方的云盘接口（iCloud、Dropbox 用的） | 系统原生、按需下载 | 要 Swift 写的 App 扩展、签名和公证；只适合“同步文件夹”，不适合编译器直接读写的工作目录 |
| Windows：WinFsp（或 Dokany） | 用户态文件系统驱动，Rust 有绑定 | 语义接近 FUSE | 用户要单独装驱动（要管理员）；另写一套适配层，不能复用 `fuser` 代码 |
| Windows：Cloud Files API（ProjFS 类） | OneDrive 用的占位文件 | 系统原生 | 只适合同步文件夹，接口复杂 |
| 两边通用：本机 WebDAV | 常驻程序在 `127.0.0.1` 上开一个 WebDAV 服务，映射同一套 `DriveRequest` | 不装驱动、不要管理员；Finder「连接服务器」、Windows 资源管理器「映射网络驱动器」都原生支持；一份代码覆盖两边 | Windows 写入要支持 `LOCK`/`UNLOCK`；Windows 默认单个文件 50 MB 上限（注册表可改）；性能比 FUSE 差，不适合大型编译；macOS Finder 会写 `._*` 文件要过滤 |

建议：

1. 先做本机 WebDAV（新的需求编号，另开 PR）：复用常驻程序已有的工作树读写，只监听本机，沿用本机控制通道的权限；
   目标是“在 Finder / 资源管理器里浏览、拖拽、用普通程序打开和保存”，大型编译仍建议用 Linux 挂载或 WSL。
2. 有需要再加 macOS 的 FUSE-T 适配（复用 `fuser` 代码），Windows 的 WinFsp 放最后。

需要 Xiang 决定：要不要做本机 WebDAV；它的覆盖目标（浏览和编辑文档，还是要撑得住编译）。

## 已知限制和待决定

- 文件清单要放进一帧（1 MiB）：约 3 万个块，平均约 1.9 GB。网页上传的 1 GB 上限在这之内；但 CLI 的 `put`、`import`
  和挂载写更大的文件时同样会超出，这是协议层面的老问题，本组只在网页上传里提前给出说明，没有改协议。
  解决办法（分层清单或分帧传清单）要改协议版本，建议单独处理。
- 网页下载把整个文件拼在浏览器内存里；更大的文件要用流式保存（Service Worker 或 File System Access API），
  浏览器支持不一，没有做。
- 网页上传上限定为 1 GB，可以调整（受上一条的清单大小约束）。
