#!/usr/bin/env python3
"""验收声明索引（R175）。

把 FEATURES.md 里每条需求的标题、状态声明（逐字摘录，不改写）与 `covers` 标注的测试文件列成
一份索引 `docs/acceptance-index.md`，供人工核对“声明了什么、由哪些测试标注覆盖”。

它只是声明索引与交叉核对器：
- 不把状态行里的 `PASS(real)` 等声明当成已执行的证据，也不升级证据等级；
- 核对结论只有三种：covered（已实现且有 covers）、uncovered（已实现但没有任何 covers）、pending（待实现）。

`tools/check.py` 断言提交的索引与重新生成的结果逐字节一致。
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from check import collect_covers  # noqa: E402

OUT = pathlib.Path("docs/acceptance-index.md")
PASS_RE = re.compile(r"PASS\(([^)]+)\)")


def parse_entries(root):
    """解析 FEATURES.md：每条需求的编号、标题、状态与状态行括号里的声明原文。"""
    entries = []
    cur = None
    for lineno, line in enumerate((root / "FEATURES.md").read_text(encoding="utf-8").splitlines(), 1):
        m = re.match(r"###\s+(R\d{2,3})\s+(.*)", line)
        if m:
            cur = {"id": m.group(1), "title": m.group(2).strip(), "status": None, "claim": "", "line": lineno}
            entries.append(cur)
            continue
        if cur is not None and cur["status"] is None:
            m = re.match(r"-\s*状态：(已实现|待实现)\s*(.*)", line)
            if m:
                cur["status"] = m.group(1)
                rest = m.group(2).strip()
                if rest.startswith("（") and rest.endswith("）"):
                    rest = rest[1:-1]
                elif rest.startswith("(") and rest.endswith(")"):
                    rest = rest[1:-1]
                cur["claim"] = rest
    return entries


def cell(text):
    return text.replace("|", "\\|").replace("\n", " ").strip()


def render(root=ROOT):
    entries = parse_entries(root)
    covers = collect_covers(root)
    total = len(entries)
    done = sum(1 for e in entries if e["status"] == "已实现")
    rows = []
    covered = uncovered = pending = 0
    for e in entries:
        files = sorted(set(covers.get(e["id"], [])))
        if e["status"] != "已实现":
            verdict = "pending"
            pending += 1
        elif files:
            verdict = "covered"
            covered += 1
        else:
            verdict = "uncovered"
            uncovered += 1
        shown = ", ".join(f"`{f}`" for f in files[:3])
        if len(files) > 3:
            shown += f" 等 {len(files)} 个"
        labels = ", ".join(f"PASS({x})" for x in sorted(set(PASS_RE.findall(e["claim"]))))
        rows.append(
            f"| {e['id']} | {cell(e['title'])} | {e['status'] or '?'} | {cell(e['claim'])} | "
            f"{cell(labels)} | {cell(shown)} | {verdict} |"
        )
    head = [
        "# 验收声明索引（自动生成）",
        "",
        "> 由 `python3 tools/acceptance_index.py` 生成，不要手改；`tools/check.py` 检查本文件与重新生成的结果一致。",
        "> 本索引只逐字摘录 `FEATURES.md` 状态行里的声明并列出 `covers` 标注的测试文件，**不把声明当成证据**，",
        "> 也不把 `PASS(sim)` 升级为真机通过；证据等级以 `docs/feature-points/` 的验收记录为准。",
        "",
        f"- 已登记需求：{total}（已实现 {done}，待实现 {total - done}）",
        f"- covered（已实现且有 covers）：{covered}；uncovered：{uncovered}；pending：{pending}",
        "",
        "| 需求 | 标题 | 状态 | 声明原文（摘录） | 通过标签（声明） | covers 测试 | verdict |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    return "\n".join(head + rows) + "\n"


def main():
    out = ROOT / OUT
    text = render(ROOT)
    if "--check" in sys.argv:
        if not out.exists() or out.read_text(encoding="utf-8") != text:
            print(f"{OUT} 与重新生成的结果不一致：运行 python3 tools/acceptance_index.py 更新")
            return 1
        print(f"{OUT} 与重新生成的结果一致")
        return 0
    out.write_text(text, encoding="utf-8")
    print(f"已生成 {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
