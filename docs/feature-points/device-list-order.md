# 设备列表排序：本机第一、在线其次、离线最后（R190）

来源：用户 2026-12-16 要求。基线 `main@7cd47bf`，分支 `feat/ls-device-order`。未改线上协议。

## 现状（基线）

- `nexus ls` 与管理页设备列表都来自常驻程序 `CtlRequest::List`（runtime `list()`），按名册序返回；本机可能排在中间，离线设备与在线设备混排。
- 管理页（web/app.js）不做排序，按服务端返回顺序渲染。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 排序逻辑放哪 | `nexus-wire::sort_list_entries` 一处实现 | 纯函数可单测；常驻程序源头排一次，`ls` 与管理页同时生效 |
| CLI 是否再排 | `list_text`/`list_json` 渲染前用同一函数再排 | 旧版常驻程序返回名册序时，`ls` 仍有序；逻辑不复制 |
| 组内次序 | 保持输入稳定序（名册序），`sort_by_key` 稳定排序 | 在线状态变化只跨组移动，组内不引入抖动 |
| 本机离线 | 本机仍第一 | 本机是参照点，未入网/离线报告时也应置顶 |
| 编号 | R190 | 并行 PR #183/#184 已占用 R189，避免撞号；合并时由主线统一调整 |

## 功能点

### R190 设备列表排序

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R190-01 | 名册序为离线、在线、本机、离线、在线 | `nexus ls` / 管理页设备列表 | 本机第一、在线组、离线组，组内保持名册序 | `nexus-wire` 单测 `list_entries_sort_self_then_online_then_offline_stably`；CLI 单测 `list_orders_self_online_offline`（文本与 JSON） |
| FP-R190-02 | 本机报告离线 | 排序 | 本机仍第一 | 同上单测 |
| FP-R190-03 | 已有序 / 空列表 | 排序 | 顺序不变、不 panic | 同上单测 |

其他 `CtlRequest::List` 消费者（doctor、desktop ls、Android 状态、管理页）均按名字/状态查找或展示，不依赖名册下标，源头排序对其无语义影响（已排查）。

真机验收 `NOT_RUN`：升级后 `nexus ls` 与管理页确认顺序。
