---
name: Agent 任务卡
about: 给 nexus-next 提一个可执行、可机器验收的开发任务
title: ''
labels: ''
assignees: ''
---

## 目标
你要达成什么（一句话，不写实现步骤）。

## 可判定完成条件
能判过或不过的条件，例如：新增 R 的 F 点全部有 covers 测试；`python3 tools/check.py`、`--self-test` 通过；WASM gzip 不超过预算。

## 想看的证据
希望 Agent 在 PR 里贴出的命令与证据，例如：`tools/verify_changed.py --run` 生成的 JSON、目标环境结果 `PASS(sim)/NOT_RUN`。

## 已知线索
手头已经确认的事实、复现步骤、日志/提交 SHA；不要写你猜的根因。

## 真实限制
不能改的协议/安全红线、需要保留的行为、允许的验证环境（sim/real/真机）。

> 不要在这里教 Agent 具体怎么改，也不要写猜测的原因；让 Agent 自己查根因并给出证据。
