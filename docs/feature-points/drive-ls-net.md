# 全网工作区发现（R414）

## 背景

`nexus drive ls` 一直要求先给出工作区名字才能列内容——刚加入网络的设备上，
用户面对的是一个「必须先知道答案才能提问」的断点：工作区叫什么、放在哪台
设备上、有没有本地副本，全都没有入口可查。设备列表（`nexus devices`）只管
设备，不管工作区。

## 行为

- `nexus drive ls` 不带路径参数时，列出网络里所有 drive 工作区，每个工作区
  一行：名字、最新提交哈希前 12 位（没有任何提交时显示「（没有提交）」）、
  副本位置。副本位置把本机排在最前（本机有副本显示「本机」，本机同时是存储
  设备时加「（存储）」），其余按设备名排序、顿号连接；存储设备在线才列出。
- 本机条目排最前，其余工作区按名字排序；空网络显示「网络里还没有工作区」
  的提示而不是空屏。
- `nexus drive ls <工作区>:/<路径>` 行为完全不变；`--json` 对无参数形式输出
  `[{name, holders: [{device, local, serving, head}]}]`，`serving` 表示该设备
  当前是工作区的存储设备。

## 实现要点

- `nexus-wire`：`DriveRequest` 末尾追加 `ListNet`，`DriveResponse` 末尾追加
  `NetWorkspaces(Vec<NetWorkspaceInfo>)`，`NetWorkspaceInfo { name, holders }`、
  `NetWorkspaceHolder { device, local, serving, head }`。控制通道是 postcard
  顺序编码，末尾追加只要求命令行与常驻程序同版本；节点间协议与
  `WIRE_VERSION` 不变。
- `nexus-runtime/src/drive.rs`：新增 `drive_list_net`——本机部分按
  `authorize_local` 过滤（没有本机权限的工作区不显示），远端部分对名册里
  其他设备并发发既有的 `Request::DriveInfo`（超时预算内等待，离线设备跳过，
  不阻塞整体返回），聚合交给纯函数 `merge_net_workspaces`：按名字聚合副本、
  排序规则如上。名册以本机最新签收的版本为准（RosterSync 保证），全程只读，
  不改任何远端状态。
- `nexus-cli/src/drive.rs`：`Ls { path: None }` 改发 `ListNet`；渲染纯函数
  `render_net_workspaces` 与 `--json` 分支。

## 验收

- 单元测试 6 个 `covers: R414`（2026-12-20，boxd 预热机）：
  - `merge_net_workspaces`：多设备聚合排序（本机最前、工作区按名排序、副本
    按设备名排序）、仅本机、空列表
    （`crates/nexus-runtime/src/drive.rs` `r414_tests`）。
  - 渲染：多副本行格式与「（存储）」标注、无提交占位、空列表提示
    （`crates/nexus-cli/src/drive.rs` `r414_tests`）。
- 端到端（2026-12-20，boxd 沙箱真实网络）：在没有任何本地工作区的设备上
  `nexus drive ls`，列出远端设备上的工作区、最新提交哈希与副本位置，与
  各设备实际状态一致；见 PR 描述。

## 遗留

- 网页管理界面与 MCP 还没有这个视图；离线设备上的副本不显示（存储设备
  在线才列出），探测超时内的设备响应慢时会等到预算用尽。
- 只发现 drive 工作区；其他命名空间（如有）不在本需求范围。
