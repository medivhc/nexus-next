#!/usr/bin/env python3
"""Mandatory all-lane gate; skipped jobs pass only when explicitly planned off."""
from __future__ import annotations

import json
import os
import sys
import re
import subprocess

from ci_plan import select_plan

from ci_shards import SHARD_NAMES

TEST_SHARDS = tuple(name for name in SHARD_NAMES if name not in ("build", "l0"))

# The exact set of jobs the gate job declares in needs:. Anything else means
# the workflow changed without updating this gate, which must fail closed.
EXPECTED_JOBS = {
    "plan", "sanity", "smoke", "ci-lint", "ci-build", "ci-test", "compat", "web", "platforms"
}


def check(needs: dict, event_name: str = "", main_impact_enabled: bool = False, push_forced: bool = False) -> list[str]:
    errors: list[str] = []
    if set(needs.keys()) != EXPECTED_JOBS:
        errors.append(
            f"unexpected needs keys: {sorted(needs.keys())!r}, "
            f"expected {sorted(EXPECTED_JOBS)!r}"
        )
    if needs.get("plan", {}).get("result") != "success":
        return errors + ["CI plan failed; cannot trust selective skips"]
    plan_outputs = needs["plan"].get("outputs", {})
    mode = plan_outputs.get("selection_mode")
    reason = plan_outputs.get("selection_reason")
    if event_name:
        if event_name == "pull_request":
            if mode != "pr_impact" or reason != "pr_merge_base_diff":
                errors.append("PR must use pr_impact with merge-base diff")
        elif mode == "push_impact":
            if event_name != "push" or not main_impact_enabled or push_forced or reason != "push_endpoint_diff":
                errors.append("push impact not authorized by event/opt-in")
            if plan_outputs.get("smoke") != "true":
                errors.append("selective main push must run smoke")
        elif mode != "full_backstop":
            errors.append("non-PR event requires full_backstop unless explicitly selective push")
    full_backstop = bool(event_name) and event_name != "pull_request" and mode != "push_impact"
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
        if job == "ci-build" and (event_name == "pull_request" or mode == "push_impact"):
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


def verify_semantic_plan(needs: dict, event: str, expected_checkout: str, *, base="", head="",
                         before="", after="", enabled=False, forced=False) -> list[str]:
    """Recompute selection on its own checked-out event revision.

    This detects inconsistent PR-controlled planning, not malicious changes to
    both planner and verifier. Branch protection/review remains required.
    """
    if not re.fullmatch(r"[0-9a-fA-F]{40}", expected_checkout):
        return ["missing/invalid expected event checkout SHA"]
    try:
        checked = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                                 check=True).stdout.strip()
        if checked != expected_checkout.lower():
            return ["gate checkout does not match triggering event SHA"]
        if event == "push" and re.fullmatch(r"[0-9a-fA-F]{40}", after) and int(after, 16) != 0 and checked != after.lower():
            return ["gate checkout does not match push after SHA"]
        mode, reason, _paths, plan, groups = select_plan(
            event, base=base, head=head, before=before, after=after, enabled=enabled, forced=forced)
        out = needs.get("plan", {}).get("outputs", {})
        expected = {"selection_mode": mode, "selection_reason": reason,
                    **{key: str(getattr(plan, key)).lower() for key in ("smoke", "full", "compat", "web", "platforms")}}
        errors = [f"semantic plan mismatch: {key}" for key, value in expected.items() if out.get(key) != value]
        if json.loads(out.get("groups", "")) != groups:
            errors.append("semantic plan mismatch: groups")
        return errors
    except (OSError, ValueError, TypeError, subprocess.SubprocessError) as exc:
        return [f"semantic plan could not be recomputed: {type(exc).__name__}"]


def main() -> None:
    needs = json.loads(os.environ["CI_NEEDS_JSON"])
    event = os.environ.get("CI_EVENT_NAME", "")
    enabled = os.environ.get("CI_MAIN_IMPACT_ENABLED", "false") == "true"
    forced = os.environ.get("CI_PUSH_FORCED", "false") == "true"
    errors = check(needs, event, enabled, forced) if event else ["missing CI_EVENT_NAME; cannot verify backstop"]
    if not errors:
        errors.extend(verify_semantic_plan(needs, event, os.environ.get("CI_EXPECTED_SHA", ""),
            base=os.environ.get("CI_BASE_SHA", ""), head=os.environ.get("CI_HEAD_SHA", ""),
            before=os.environ.get("CI_PUSH_BEFORE", ""), after=os.environ.get("CI_PUSH_AFTER", ""),
            enabled=enabled, forced=forced))
    if errors:
        print("CI gate FAILED: " + "; ".join(errors), file=sys.stderr)
        sys.exit(1)
    print("CI gate passed: all planned jobs succeeded; only intentionally excluded jobs were skipped")


if __name__ == "__main__":
    main()
