#!/usr/bin/env python3
"""Check declared Required-CI integration-target coverage, without compiling.

This is a declaration/inventory check, not evidence that a test ran. It consumes
actual Cargo metadata and the same literal cargo test commands / target arrays
used by ci.sh. It intentionally rejects unsupported selection syntax instead of
pretending a dynamic shell command covers a target.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import shlex
import subprocess
import sys

from ci_shards import STEP_TO_SHARD, coverage_errors

ROOT = Path(__file__).resolve().parent.parent
TARGET_ARRAYS = {"L2_SIM_A", "L2_SIM_B", "L3_REAL_A", "L3_REAL_B"}
# Separate from required execution, not a pass. This one upstream service test
# explicitly requires public network and is #[ignore]; pin the audited source.
IGNORED = {("nexus-fabric-iroh", "public_rendezvous"): (
    "crates/nexus-fabric-iroh/tests/public_rendezvous.rs",
    "c83019a705f56276c36260f44f0a03581dc8dda1f74aa23fb2827ee49183f44b",
    "external service; only #[ignore] test, informational CI step")}
# The existing opt-in L2 grouping shadow is not a default test target. Its
# exact feature/path are explicit; promotion must remove this classification.
OPT_IN = {
    ("nexus-cli", "ci_l2_sim"): ("crates/nexus-cli/ci/l2_sim.rs", ["ci-l2-bundle"]),
    ("nexus-cli", "ci_grouped_l2_a"): ("crates/nexus-cli/ci/grouped_l2_a.rs", ["ci-l2-a-formal"]),
}
WORKFLOW_JOBS = ("smoke", "platforms")
# The formal L2-A experiment is default-off; its own exact-source/receipt gate
# verifies the alternate execution. Inventory the unchanged default commands,
# never infer formal pilot execution from these declarations.
PILOT_BLOCK = "L2_SIM_A_COMMAND=(cargo test --quiet \"${L2_SIM_A[@]}\" -- sim)\nL2_A_RESIDUAL_COMMAND=(cargo test --quiet -p nexus-testkit --test network_runtime --test n3_dns_runtime)\nL2_A_FORMAL=0\nif [ \"${NEXUS_CI_L2_A_GROUPED:-0}\" = 1 ] && [ \"$CI_GROUP\" = l2-sim-a ]; then\n  L2_A_FORMAL=1\n  L2_SIM_A_COMMAND=(python3 -B tools/ci_l2_a_grouped_gate.py run target/ci/l2-a-grouped-receipt.json)\n  # Exact original residual selection; only verbosity changes to record names.\n  L2_A_RESIDUAL_COMMAND=(cargo test -p nexus-testkit --test network_runtime --test n3_dns_runtime -- --format pretty)\nfi\n"
PILOT_WORKFLOW_GUARD = "      NEXUS_CI_L2_A_GROUPED: ${{ github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.event.pull_request.head.ref == 'test/ci-l2-a-formal-optin' && matrix.group == 'l2-sim-a' && '1' || '0' }}"
PILOT_DEFAULT_COMMANDS = {
    "L2_SIM_A_COMMAND": ["cargo", "test", "--quiet", "${L2_SIM_A[@]}", "--", "sim"],
    "L2_A_RESIDUAL_COMMAND": ["cargo", "test", "--quiet", "-p", "nexus-testkit", "--test", "network_runtime", "--test", "n3_dns_runtime"],
}



def commands(script: str, workflow: str):
    """Yield (lane, argv) for declared required workspace integration commands."""
    arrays = {}
    # Alias commands have one audited default and one opt-in override. Reject
    # unreviewed conditional or repeated declaration instead of pretending
    # dynamic shell execution proves coverage.
    uses_pilot = any(name in script for name in PILOT_DEFAULT_COMMANDS)
    if uses_pilot:
        if workflow.count(PILOT_WORKFLOW_GUARD) != 1:
            raise ValueError("formal L2-A workflow opt-in guard changed")
        if script.count(PILOT_BLOCK) != 1:
            raise ValueError("formal L2-A default/override block changed")
        for name in PILOT_DEFAULT_COMMANDS:
            if len(re.findall(r"(?m)^\s*" + name + r"[+]?=", script)) != 2:
                raise ValueError("formal L2-A command declaration changed: " + name)
    lines = script.splitlines()
    for pos, raw in enumerate(lines):
        line = raw.strip()
        m = re.fullmatch(r"(\w+)(\+?=)\((.*)\)", line)
        if not m or m[1] not in TARGET_ARRAYS:
            continue
        name, op, body = m.groups()
        tokens = shlex.split(body)
        if not tokens or len(tokens) % 2 or any(tokens[i] != "--test" for i in range(0, len(tokens), 2)):
            raise ValueError(f"unsupported target array: {line}")
        if raw != raw.lstrip():
            # The only existing conditional target append is fullnode. Real
            # CI shards fail when Linux/sudo prerequisites are absent.
            if (name != "L3_REAL_B" or op != "+=" or tokens != ["--test", "fullnode"]
                    or pos == 0 or pos+1 >= len(lines)
                    or lines[pos-1].strip() != 'if [ -n "$FULLNODE" ]; then'
                    or lines[pos+1].strip() != "fi"):
                raise ValueError(f"unsupported conditional target array: {line}")
        if op == "=":
            if name in arrays:
                raise ValueError(f"duplicate target array: {name}")
            arrays[name] = tokens
        else:
            if name not in arrays:
                raise ValueError(f"append before target array declaration: {name}")
            arrays[name].extend(tokens)
    for line in script.splitlines():
        line = line.strip()
        if not line.startswith("step "):
            continue
        tokens = shlex.split(line)
        if len(tokens) == 3:
            alias = re.fullmatch(r"\$\{(\w+)\[@\]\}", tokens[2])
            if alias:
                if not uses_pilot or alias[1] not in PILOT_DEFAULT_COMMANDS:
                    raise ValueError("unsupported dynamic step command: " + tokens[2])
                expected_step = {"L2_SIM_A_COMMAND": "L2 仿真场景 A",
                                 "L2_A_RESIDUAL_COMMAND": "L2 运行时网络（出口 UDP、DNS）"}[alias[1]]
                if tokens[1] != expected_step:
                    raise ValueError("formal L2-A alias attached to wrong step")
                tokens = tokens[:2] + PILOT_DEFAULT_COMMANDS[alias[1]]
        if len(tokens) < 4 or tokens[2:4] != ["cargo", "test"]:
            continue  # non-workspace commands, including explicit vendor manifest
        lane = STEP_TO_SHARD.get(tokens[1])
        if not lane:
            raise ValueError(f"unmapped cargo test step {tokens[1]}")
        argv = []
        for token in tokens[4:]:
            m = re.fullmatch(r"\$\{(\w+)\[@\]\}", token)
            if m:
                if m[1] not in arrays:
                    raise ValueError(f"unknown target array {token}")
                argv.extend(arrays[m[1]])
            else:
                argv.append(token)
        yield lane, argv
    # Existing Required CI also has two explicit workspace cargo test jobs.
    # Deliberately inspect only these declared required jobs, not informational
    # steps in the test matrix or optional workflows.
    job = None
    for line in workflow.splitlines():
        m = re.fullmatch(r"  ([a-z][a-z0-9-]*):\s*", line)
        if m:
            job = m[1]
        if job not in WORKFLOW_JOBS:
            continue
        s = line.strip()
        if s.startswith("continue-on-error:") and s != "continue-on-error: false":
            raise ValueError(f"required workflow job {job} has continue-on-error")
        if s.startswith("- run: "):
            s = s.removeprefix("- run: ")
        elif s.startswith("run: "):
            s = s.removeprefix("run: ")
        if s.startswith("cargo test "):
            yield job, shlex.split(s)[2:]


def inventory(meta: dict):
    if type(meta) is not dict or meta.get("version") != 1:
        raise ValueError("expected Cargo metadata format version 1")
    members = meta["workspace_members"]
    default = meta["workspace_default_members"]
    packages = meta["packages"]
    if (type(members) is not list or not members or len(set(members)) != len(members)
            or type(default) is not list or not set(default) <= set(members) or not default
            or type(packages) is not list):
        raise ValueError("invalid workspace metadata membership")
    by_id = {p["id"]: p for p in packages}
    if len(by_id) != len(packages) or not set(members) <= set(by_id):
        raise ValueError("Cargo metadata missing or duplicate package")
    by_name = {by_id[p]["name"]: by_id[p] for p in members}
    if len(by_name) != len(members):
        raise ValueError("ambiguous workspace package name")
    tests = {}
    for name, pkg in by_name.items():
        for target in pkg["targets"]:
            kinds = target["kind"]
            if type(kinds) is not list or any(type(x) is not str for x in kinds):
                raise ValueError("malformed cargo target kind")
            if "test" not in kinds:
                continue
            key = name, target["name"]
            features = target.get("required-features", [])
            if (key in tests or type(key[1]) is not str or not key[1]
                    or type(target["test"]) is not bool
                    or type(target["src_path"]) is not str or not target["src_path"]
                    or type(features) is not list or any(type(f) is not str for f in features)):
                raise ValueError(f"invalid or duplicate test target {key!r}")
            tests[key] = target
    return by_name, {by_id[p]["name"] for p in default}, tests


def selected_targets(argv, packages, default, tests):
    packages_selected = set()
    names = set()
    features = set()
    compile_only = no_tests = all_tests = all_features = no_default = workspace = False
    i = 0
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg == "--":
            break  # libtest filters are deliberately not coverage of every test case.
        if arg in ("-p", "--package", "--test", "--features", "-F", "--message-format", "--bin", "--example"):
            if i == len(argv):
                raise ValueError(f"missing cargo selection value: {arg}")
            value = argv[i]
            i += 1
            if arg in ("-p", "--package"):
                packages_selected.add(value)
            elif arg == "--test":
                names.add(value)
            elif arg in ("--features", "-F"):
                features.update(re.split(r"[, ]+", value))
            elif arg in ("--bin", "--example"):
                no_tests = True
        elif arg in ("--locked", "--quiet", "-q", "--release", "--message-format=json"):
            pass
        elif arg == "--no-run":
            compile_only = True
        elif arg in ("--lib", "--bins", "--doc", "--examples", "--benches"):
            no_tests = True
        elif arg in ("--tests", "--all-targets"):
            all_tests = True
        elif arg in ("--workspace", "--all"):
            workspace = True
        elif arg == "--all-features":
            all_features = True
        elif arg == "--no-default-features":
            no_default = True
        else:
            raise ValueError(f"unsupported cargo test selection argument: {arg!r}")
    if workspace and packages_selected:
        raise ValueError("ambiguous workspace and package selector")
    chosen = set(packages) if workspace else packages_selected or default
    if not chosen <= set(packages):
        raise ValueError(f"unknown workspace package selector: {sorted(chosen-set(packages))}")
    if names and any(not any(p in chosen and n == name for p,n in tests) for name in names):
        raise ValueError(f"cargo test names include an undiscovered target: {sorted(names)}")

    result = set()
    for key, target in tests.items():
        pkg, name = key
        if pkg not in chosen:
            continue
        if names:
            if name not in names:
                continue
        elif no_tests and not all_tests:
            continue
        elif not target["test"]:
            continue
        enabled = {"default"} if not no_default and "default" in packages[pkg].get("features", {}) else set()
        declared = packages[pkg].get("features", {})
        if all_features:
            enabled.update(declared)
        for feature in features:
            if "/" in feature:
                owner, val = feature.split("/", 1)
                if owner == pkg:
                    enabled.add(val)
            elif feature in declared:
                enabled.add(feature)
        # Expand local feature aliases (dependency/feature and dep: entries
        # are not local feature names).
        todo = list(enabled)
        while todo:
            feature = todo.pop()
            for child in declared.get(feature, []):
                if child in declared and child not in enabled:
                    enabled.add(child)
                    todo.append(child)
        if set(target.get("required-features", [])) <= enabled:
            result.add(key)
    return result, compile_only


def evaluate(meta, script, workflow, root: Path):
    packages, default, tests = inventory(meta)
    execution = defaultdict(set)
    compile_only = defaultdict(set)
    for lane, argv in commands(script, workflow):
        targets, compile = selected_targets(argv, packages, default, tests)
        dest = compile_only if compile else execution
        for target in targets:
            dest[target].add(lane)
    ignored = {}
    opt_in = {}
    for key, (path, sha, reason) in IGNORED.items():
        if key not in tests:
            continue
        if Path(tests[key]["src_path"]).resolve() != (root/path).resolve():
            raise ValueError(f"audited ignore path changed: {key!r}")
        if hashlib.sha256((root/path).read_bytes()).hexdigest() != sha:
            raise ValueError(f"audited ignore content changed: {key!r}")
        if key in execution:
            raise ValueError(f"audited ignored target promoted to declared execution: {key!r}")
        ignored[key] = reason
    for key, (path, required) in OPT_IN.items():
        if key not in tests:
            continue
        target = tests[key]
        if (Path(target["src_path"]).resolve() != (root/path).resolve()
                or target.get("required-features", []) != required):
            raise ValueError(f"opt-in target identity changed: {key!r}")
        if key in execution:
            raise ValueError(f"opt-in target promoted to default declared execution: {key!r}")
        opt_in[key] = required
    unassigned = sorted(set(tests) - set(execution) - set(ignored) - set(opt_in))
    return {
        "declared_integration_targets": len(tests),
        "assigned": [{"package": p, "target": n, "lanes": sorted(execution[p,n])}
                     for p,n in sorted(execution)],
        "compile_only": [{"package": p, "target": n, "lanes": sorted(compile_only[p,n])}
                         for p,n in sorted(set(compile_only)-set(execution))],
        "audited_ignored": [{"package": p,"target": n,"reason": why} for (p,n),why in sorted(ignored.items())],
        "separate_opt_in": [{"package": p,"target": n,"required_features": f} for (p,n),f in sorted(opt_in.items())],
        "unassigned": [{"package":p,"target":n} for p,n in unassigned],
    }


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--metadata-json", type=Path, help="existing Cargo metadata format-version 1 (no builds)")
    args = parser.parse_args(argv)
    try:
        errors = coverage_errors(ROOT/"tools/ci.sh")
        if errors:
            raise ValueError("; ".join(errors))
        metadata = json.loads(args.metadata_json.read_text(encoding="utf-8")) if args.metadata_json else json.loads(
            subprocess.run(["cargo","metadata","--locked","--no-deps","--format-version","1"],
                           cwd=ROOT, check=True, capture_output=True, text=True).stdout)
        report = evaluate(metadata, (ROOT/"tools/ci.sh").read_text(encoding="utf-8"),
                          (ROOT/".github/workflows/ci.yml").read_text(encoding="utf-8"), ROOT)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 1 if report["unassigned"] else 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"integration inventory could not be verified: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
