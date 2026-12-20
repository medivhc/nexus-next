# 改名、复制、建目录与可执行位（R258）

## 背景

`nexus drive` 有 17 个子命令，路径级的改动只有 `put` / `rm` / `import`：文件
改名要「读出来再写回去」，中间还得经一次 stdin；目录改名只能逐文件重来，目录
复制整棵子树也没有入口。运行时的 `Rename` / `Mkdir` / `Chmod` 三个请求其实早就
有（挂载在用），命令行一直没接出来——这是纯缺口，不是设计取舍。

回收（`cas` 里的内容对象）是另一件事，R255 的边界里已经写明要独立的 `drive gc`，
由 PR #206（R231）实现，本需求不做，免得同一件事两套实现。

## 行为

- `nexus drive mv <工作区>:/<源> <工作区>:/<目标>`：改名或移动，只能在同一个
  工作区里。目标是已存在的非空目录时拒绝（107），移到自己的子路径时拒绝，源不
  存在按「找不到」报（109）。等价于 `nexus drive rename`，两种写法都留。
- `nexus drive cp <工作区>:/<源> <工作区>:/<目标>`：复制文件或整棵树。内容是
  按对象寻址的，复制目录只写一份新的目录对象，不搬字节；目标是已存在的文件时被
  替换，已存在的非空目录同理拒绝，复制到自己里面拒绝，跨工作区拒绝。
- `nexus drive mkdir <工作区>:/<路径>`：新建空目录，中间层自动建立。
- `nexus drive chmod <工作区>:/<路径> --exec|--off`：设或清可执行位。两个开关
  是同一个请求的两种写法，同时给出时以 `--off` 为准。
- 四个命令都支持 `--json`，成功时给出 `{"path": …}`，与其它子命令一致。

## 实现要点

- `nexus-wire`：`DriveRequest` 末尾追加 `Copy { from, to }`。`Rename` /
  `Mkdir` / `Chmod` 早就在枚举里，没有改动。控制通道是 postcard 顺序编码，
  末尾追加只要求命令行与常驻程序同版本；节点间协议与 `WIRE_VERSION` 不变。
- `nexus-runtime/src/drive.rs`：新增 `drive_copy`，校验与 `drive_rename` 同一
  套（同工作区、非根、不含自己）；读源条目后走 `tree::set` 写目标、`cas.finish`
  落盘，再 `update_ws` 更新未提交工作树，源不变。`drive_allowed`：`Copy` 与
  `Rename` 一样按读写两侧分别鉴权（源要读权限、目标要写权限）。
- `nexus-cli/src/drive.rs`：新增 `Mv`、`Cp`、`Mkdir`、`Chmod` 四个子命令，
  `Mv` 复用 `Rename` 请求；`render` 用已有的 `Done { path }` 分支，不新增回应
  类型。

## 验收

`crates/nexus-cli/tests/drive_file_ops.rs` 两个场景，仿真与真实后端各跑一遍
（2026-12-20，boxd 预热机 4/4）：

- Given 一个工作区里有文件与子目录，When `mv` 文件、`mv` 目录、`cp` 文件、
  `cp` 目录，Then 内容与子文件都跟着走，改副本不影响原件；目标是已存在的非空
  目录、复制到自己里面、跨工作区、源不存在，分别按 107/107/107/109 拒绝；
  `mkdir` 建出多层目录，`chmod --exec` 后 `ls` 显示可执行、`--off` 收回
  （`moving_and_copying_stays_inside_one_workspace`）。
- Given 一台存储设备与另一台客户端，When 在副本上 `mkdir`、`cp` 出 `v2/`、
  改副本里的一份文件、`commit`，Then 存储设备与另一台设备 `sync` 后都读得到
  副本与原件、两份内容互不牵连；提交之后再做 `mv` 仍可改名并提交
  （`a_copy_commits_and_reaches_the_other_device`）。

## 遗留

- 网页管理界面与 MCP 没有 `mv` / `cp` / `mkdir` / `chmod` 入口；接工作区浏览
  时一起补（`#198` 那一批已经补了 MCP 的建目录与移动）。
- 复制不保留跨工作区的引用：跨工作区要 `cp` 只能先 `put` 出来再 `import`。
