# R263 `ssh-config --install`：一键写入 ~/.ssh/config（F11②）

> 关联现场问题 [F11](../../field-issues-and-product-directions.md)②：`nexus ssh-config --install` 一键写入 ~/.ssh/config。
> 状态：已实现（纯 CLI；未改 wire/runtime/规则执行；单测 4 项 PASS，cargo check PASS）。

## 问题

`nexus ssh-config` 只把配置块打印到 stdout，用户要自己 `>> ~/.ssh/config`。F11 指出这条"ssh 隧道救援通道"发现性差——多数人不知道有它、也不愿手工改 ssh 配置。

## 改动

- `nexus ssh-config --install`：
  - 定位 `~/.ssh/config`（HOME；Windows 用 USERPROFILE）
  - **幂等**：已有 `Host *.nexus` + `ssh-proxy` → 提示"已包含 Nexus 配置，未改动"并退出 0
  - **备份**：原文件非空时先写 `<配置>.nexus-bak`
  - 创建 `~/.ssh`（Unix 0700），写临时文件再 rename（Unix 0600）
  - 输出写入路径与备份路径
- 不加 `--install`：行为不变（打印配置块到 stdout，供手工追加）
- 抽出纯函数 `ssh_config_block` / `ssh_config_installed` / `merge_ssh_config` / `ssh_config_path` / `install_ssh_config_at`；4 项单测 `covers: R263`
- FEATURES.md R263

## 用法

```bash
nexus ssh-config --install   # 一键写入 ~/.ssh/config
ssh home.nexus               # 之后即可直接 ssh/scp/git
```

## 诚实边界

- 只处理 `~/.ssh/config`（按用户 HOME）；不改系统级 `/etc/ssh/ssh_config`，不修改 `Include` 结构。
- 若用户曾在别处手写过不同的 `Host *.nexus` 段（非 `ssh-proxy`），幂等判定按 `Host *.nexus`+`ssh-proxy` 匹配，可能重复追加——文档说明可手工清理。
- 不处理权限修复（如果 `~/.ssh/config` 权限本来就异常，不主动改）。
