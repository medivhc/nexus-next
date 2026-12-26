#!/usr/bin/env python3
"""Fail-closed GitHub Actions test selection for nexus-next."""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
from dataclasses import asdict

# 路径分类与风险通道抽到 tools/change_plan.py，与本地 tools/verify_changed.py 共用。
# 这里保留原有导入名（Plan、classify、changed_files），调用方与测试无需改动。
from change_plan import (  # noqa: F401
    DOC_DIRS,
    DOC_SUFFIXES,
    EXECUTED_DOCS,
    FULL_ONLY_CRATES,
    NATIVE_CRATES,
    WIRE_CRATES,
    WEB_DIRS,
    Plan,
    changed_files,
    classify,
    is_document,
)
from ci_impact import groups_for_paths, TEST_SHARDS
from verify_changed import classify_with_dependencies



def select_plan(event: str, *, base: str = "", head: str = "", before: str = "",
                after: str = "", forced: bool = False, enabled: bool = False,
                paths_override=None):
    """Event-aware selection; no selective push unless independently opted in."""
    if event == "pull_request":
        paths = paths_override if paths_override is not None else changed_files(base, head)
        return "pr_impact", "pr_merge_base_diff", paths, classify_with_dependencies(paths, event), list(groups_for_paths(paths, event))
    def full(reason):
        return "full_backstop", reason, [], Plan(True, True, True, True, True), list(TEST_SHARDS)
    if event != "push":
        return full("non_push_backstop")
    if not enabled:
        return full("main_impact_disabled")
    if forced:
        return full("force_push")
    if not all(re.fullmatch(r"[0-9a-fA-F]{40}", v) and int(v, 16) != 0 for v in (before, after)):
        return full("missing_or_zero_push_sha")
    before, after = before.lower(), after.lower()
    # Testing a different checkout is not a valid full-backstop fallback.
    checked = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if checked != after:
        raise ValueError("push checkout does not match event after SHA")
    for sha in (before, after):
        if subprocess.run(["git", "cat-file", "-e", sha + "^{commit}"], capture_output=True).returncode:
            return full("missing_push_commit")
    if subprocess.run(["git", "merge-base", "--is-ancestor", before, after], capture_output=True).returncode:
        return full("nonancestor_or_unavailable_push_base")
    diff = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", before, after, "--"],
                          capture_output=True)
    if diff.returncode != 0:
        return full("push_diff_failed")
    paths = [os.fsdecode(path) for path in diff.stdout.split(b"\0") if path]
    selected = classify_with_dependencies(paths, "pull_request")
    # Main always gets actual smoke even for doc-only pushes.
    selected = Plan(True, selected.full, selected.compat, selected.web, selected.platforms)
    groups = list(groups_for_paths(paths, "pull_request"))
    if selected == Plan(True, True, True, True, True) and set(groups) == set(TEST_SHARDS):
        return "full_backstop", "push_full_impact", paths, selected, groups
    return "push_impact", "push_endpoint_diff", paths, selected, groups


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--event", required=True)
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="")
    ap.add_argument("--before", default="")
    ap.add_argument("--after", default="")
    ap.add_argument("--forced", choices=("true", "false"), default="false")
    ap.add_argument("--main-impact-enabled", choices=("true", "false"), default="false")
    ap.add_argument("--paths-json", help="local deterministic test mode, without git")
    args = ap.parse_args()
    mode, reason, paths, plan, groups = select_plan(args.event, base=args.base, head=args.head,
        before=args.before, after=args.after, forced=args.forced == "true", enabled=args.main_impact_enabled == "true",
        paths_override=json.loads(args.paths_json) if args.paths_json is not None else None)
    # ``groups`` is the real selection for gates/tests; ``matrix_groups`` keeps
    # GitHub's dynamic matrix non-empty when no Full-CI shard is selected.
    matrix_groups = groups or ["__none__"]
    print(json.dumps({
        "event": args.event,
        "selection_mode": mode,
        "selection_reason": reason,
        "before": args.before,
        "after": args.after,
        "paths": paths,
        "plan": asdict(plan),
        "groups": groups,
    }, ensure_ascii=False))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            for name, enabled in asdict(plan).items():
                f.write(f"{name}={str(enabled).lower()}\n")
            f.write(f"selection_mode={mode}\nselection_reason={reason}\n")
            f.write("groups=" + json.dumps(groups, separators=(",", ":")) + "\n")
            f.write("matrix_groups=" + json.dumps(matrix_groups, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()