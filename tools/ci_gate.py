#!/usr/bin/env python3
"""Mandatory all-lane gate; skipped jobs pass only when explicitly planned off."""
from __future__ import annotations

import json
import os
import sys

from ci_shards import SHARD_NAMES

TEST_SHARDS = tuple(name for name in SHARD_NAMES if name not in ("build", "l0"))

# The exact set of jobs the gate job declares in needs:. Anything else means
# the workflow changed without updating this gate, which must fail closed.
EXPECTED_JOBS = {
    "plan", "sanity", "smoke", "ci-lint", "ci-build", "ci-test", "compat", "web", "platforms"
}


def check(needs: dict, event_name: str = "") -> list[str]:
    errors: list[str] = []
    if set(needs.keys()) != EXPECTED_JOBS:
        errors.append(
            f"unexpected needs keys: {sorted(needs.keys())!r}, "
            f"expected {sorted(EXPECTED_JOBS)!r}"
        )
    if needs.get("plan", {}).get("result") != "success":
        return errors + ["CI plan failed; cannot trust selective skips"]
    plan_outputs = needs["plan"].get("outputs", {})
    full_backstop = bool(event_name) and event_name != "pull_request"
    if full_backstop:
        for key in ("smoke", "full", "compat", "web", "platforms"):
            if plan_outputs.get(key) != "true":
                errors.append(f"{event_name}: required full-backstop output {key}=true")
    for job, key in (
        ("sanity", None), ("smoke", "smoke"),
        ("ci-lint", "full"), ("ci-build", "full"),
        ("compat", "compat"), ("web", "web"), ("platforms", "platforms"),
    ):
        actual = needs.get(job, {}).get("result")
        value = needs["plan"].get("outputs", {}).get(key) if key else "true"
        if value not in ("true", "false"):
            errors.append(f"{job}: invalid plan output {key}={value!r}")
            continue
        if job == "ci-build" and event_name == "pull_request":
            # PR full CI intentionally skips compile-only coverage; the shards
            # compile and execute the targets they own.
            expected = "skipped"
        else:
            expected = "success" if value == "true" else "skipped"
        if actual != expected:
            errors.append(f"{job}: expected {expected}, got {actual}")

    groups_raw = plan_outputs.get("groups")
    try:
        groups = json.loads(groups_raw) if isinstance(groups_raw, str) else None
    except (TypeError, ValueError):
        groups = None
    matrix_raw = plan_outputs.get("matrix_groups")
    try:
        matrix_groups = json.loads(matrix_raw) if isinstance(matrix_raw, str) else None
    except (TypeError, ValueError):
        matrix_groups = None
    if (
        not isinstance(groups, list)
        or any(not isinstance(group, str) or group not in TEST_SHARDS for group in groups)
        or len(set(groups)) != len(groups)
    ):
        errors.append(f"ci-test: invalid plan output groups={groups_raw!r}")
    else:
        if not isinstance(matrix_groups, list) or matrix_groups != (groups or ["__none__"]):
            errors.append(
                f"ci-test: matrix_groups={matrix_raw!r} must equal groups when non-empty "
                f"or ['__none__'] when empty"
            )
        if full_backstop and set(groups) != set(TEST_SHARDS):
            errors.append(f"{event_name}: all test shards required for full backstop")
        full_value = plan_outputs.get("full")
        if full_value == "false" and groups:
            errors.append(f"ci-test: groups={groups!r} selected while full=false")
        expected = "success" if groups else "skipped"
        actual = needs.get("ci-test", {}).get("result")
        if actual != expected:
            errors.append(f"ci-test: expected {expected} for groups={groups!r}, got {actual}")
    return errors


def main() -> None:
    needs = json.loads(os.environ["CI_NEEDS_JSON"])
    event = os.environ.get("CI_EVENT_NAME", "")
    errors = check(needs, event) if event else ["missing CI_EVENT_NAME; cannot verify backstop"]
    if errors:
        print("CI gate FAILED: " + "; ".join(errors), file=sys.stderr)
        sys.exit(1)
    print("CI gate passed: all planned jobs succeeded; only intentionally excluded jobs were skipped")


if __name__ == "__main__":
    main()
