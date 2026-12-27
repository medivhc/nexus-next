#!/usr/bin/env python3
"""Optional offline metadata correlation; not a dependency/read-closure proof."""
from __future__ import annotations
import json
from pathlib import Path
import subprocess
import sys
import os
from ci_cargo_evidence import (
    digest, package_identity, token, tokens, feature, enum_token,
    TARGET_KINDS, CRATE_TYPES, unique_json_object, source_state, identity, MAX_ROWS,
)

MAX_BYTES = 32 * 1024 * 1024
FIELDS = ("checkout", "tree", "lock_sha256", "compiler_environment_sha256",
          "cargo_version_sha256", "rustc_version_sha256", "command_sha256")
COMMANDS = {"helper": ["cargo", "build", "--quiet", "-p", "nexus-cli", "--bin", "nexus"],
            "tests": ["cargo", "test", "--no-run", "--quiet"]}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def target_key(target, observed=False):
    return (
        token(target["name"]),
        tuple(tokens(target["kind"], lambda v: enum_token(v, TARGET_KINDS))),
        tuple(tokens(target["crate_types"], lambda v: enum_token(v, CRATE_TYPES))),
        tuple(tokens(target.get("required_features" if observed else "required-features", []), feature)),
    )


def graph(metadata, root):
    if type(metadata) is not dict or metadata["version"] != 1:
        raise ValueError("unknown metadata version")
    packages = {}
    for package in metadata["packages"]:
        key = package_identity(package["id"], root)
        if key in packages or len(packages) >= MAX_ROWS:
            raise ValueError("ambiguous or excessive package inventory")
        targets = [target_key(t) for t in package["targets"]]
        if len(targets) != len(set(targets)):
            raise ValueError("ambiguous target")
        packages[key] = sorted(targets)
    nodes = {}
    for node in metadata["resolve"]["nodes"]:
        key = package_identity(node["id"], root)
        if key not in packages or key in nodes:
            raise ValueError("ambiguous resolve node")
        deps = sorted(set(package_identity(x, root) for x in node["dependencies"]))
        if any(d not in packages for d in deps):
            raise ValueError("unknown dependency")
        nodes[key] = (tokens(node["features"], feature), deps)
    if packages.keys() != nodes.keys():
        raise ValueError("incomplete resolve inventory")
    return packages, nodes


def correlate(metadata, reports, root):
    packages, nodes = graph(metadata, root)
    counts = {}
    for name in ("helper", "tests"):
        rows = reports[name]["artifacts"]
        if not isinstance(rows, list) or len(rows) > MAX_ROWS or len(rows) != reports[name]["artifact_count"]:
            raise ValueError("invalid compile inventory")
        summary = dict(rows=len(rows), package_missing=0, target_missing=0,
                       feature_exact=0, feature_subset=0, feature_not_covered=0)
        for row in rows:
            key = row["package_key"]
            if key not in packages:
                summary["package_missing"] += 1
                continue
            if target_key(row["target"], observed=True) not in packages[key]:
                summary["target_missing"] += 1
                continue
            observed = set(tokens(row["features"], feature))
            resolved = set(nodes[key][0])
            if observed == resolved:
                summary["feature_exact"] += 1
            elif observed < resolved:
                summary["feature_subset"] += 1
            else:
                summary["feature_not_covered"] += 1
        counts[name] = summary
    return {"package_count": len(packages), "edge_count": sum(len(v[1]) for v in nodes.values()),
            "normalized_projection_sha256": digest(canonical({"packages":packages,"nodes":nodes})),
            "observed": counts}


def read_report(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("report unavailable")
    report = json.loads(path.read_bytes(), object_pairs_hook=unique_json_object)
    if (type(report["schema"]) is not int or report["schema"] != 1 or report["diagnostic_only"] is not True
            or report["reuse_authorized"] is not False or type(report["command_exit"]) is not int
            or report["command_exit"] != 0 or report["build_finished"] is not True
            or report["hosted_safe_output"] is not True
            or report["complete_observation"] is not True or report["source_identity_unchanged"] is not True
            or report["source_clean_after"] is not True or report["identity"]["source_clean"] is not True):
        raise ValueError("incomplete compile report")
    return report


def collect(directory, root):
    reports = {name: read_report(directory / (name + ".json")) for name in ("helper","tests")}
    before = source_state(root)
    # Verify each receipt is tied to its original exact command and current toolchain/environment.
    # A copied/swapped receipt or matching source from another compiler is not comparable.
    current = {name: identity(root, argv) for name, argv in COMMANDS.items()}
    if before["source_clean"] is not True or any(
        current[name]["source_clean"] is not True
        or any(current[name][k] != before[k] for k in before)
        or any(r["identity"][k] != current[name][k] for k in FIELDS)
        for name, r in reports.items()
    ):
        raise ValueError("source or compile command identity changed")
    # No forwarding raw metadata or Cargo errors. --offline is explicit and
    # CARGO_NET_OFFLINE guards Cargo's own network access; no build command.
    env = dict(os.environ, CARGO_NET_OFFLINE="true")
    result = subprocess.run(["cargo","metadata","--format-version","1","--locked","--offline"],
                            cwd=root, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=60, check=True)
    if len(result.stdout) > MAX_BYTES:
        raise ValueError("metadata too large")
    after = source_state(root)
    if before != after:
        raise ValueError("source changed during metadata")
    data = json.loads(result.stdout, object_pairs_hook=unique_json_object)
    return correlate(data, reports, root)


def main():
    # Workflow gives one freshly created runner-temp directory; diagnostic
    # remains independent of the earlier compile step and its exit status.
    try:
        directory = Path(sys.argv[1])
        runner = Path(os.environ["RUNNER_TEMP"]).resolve()
        if (not directory.is_absolute() or directory.resolve() != directory or directory.parent != runner
                or not directory.name.startswith("nexus-ci-compile-evidence.") or not directory.is_dir()):
            raise ValueError("invalid diagnostic directory")
        result = {"schema":1, "diagnostic_only":True, "reuse_authorized":False,
                  "dependency_closure_proven":False, "status":"unavailable"}
        try:
            result.update(collect(directory, Path.cwd().resolve()), status="observed")
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError, RecursionError):
            pass
        with (directory / "metadata-correlation.json").open("x", encoding="utf8") as output:
            json.dump(result, output, sort_keys=True)
            output.write("\n")
        print("Cargo metadata correlation " + result["status"] + "; no reuse")
    except (ValueError, KeyError, IndexError, OSError):
        print("Cargo metadata correlation unavailable; no reuse")


if __name__ == "__main__":
    main()
