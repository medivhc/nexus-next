#!/usr/bin/env python3
"""Fail-closed GitHub Actions test selection for nexus-next."""
from __future__ import annotations

import argparse
import json
import os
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
from ci_impact import groups_for_paths
from verify_changed import classify_with_dependencies


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--event", required=True)
    ap.add_argument("--base", default="")
    ap.add_argument("--head", default="")
    ap.add_argument("--paths-json", help="local deterministic test mode, without git")
    args = ap.parse_args()
    paths = (
        json.loads(args.paths_json)
        if args.paths_json is not None
        else changed_files(args.base, args.head) if args.event == "pull_request" else []
    )
    plan = classify_with_dependencies(paths, args.event)
    groups = list(groups_for_paths(paths, args.event))
    # ``groups`` is the real selection for gates/tests; ``matrix_groups`` keeps
    # GitHub's dynamic matrix non-empty when no Full-CI shard is selected.
    matrix_groups = groups or ["__none__"]
    print(json.dumps({
        "event": args.event,
        "paths": paths,
        "plan": asdict(plan),
        "groups": groups,
    }, ensure_ascii=False))
    if os.environ.get("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as f:
            for name, enabled in asdict(plan).items():
                f.write(f"{name}={str(enabled).lower()}\n")
            f.write("groups=" + json.dumps(groups, separators=(",", ":")) + "\n")
            f.write("matrix_groups=" + json.dumps(matrix_groups, separators=(",", ":")) + "\n")


if __name__ == "__main__":
    main()