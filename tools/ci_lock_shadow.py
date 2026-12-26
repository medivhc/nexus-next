#!/usr/bin/env python3
"""Shadow-only conservative lockfile dependency reachability, NOT runtime input proof.

Cargo.lock is an overapproximated package graph across features and targets. It
does not establish actual compiler input closure: build scripts, proc macros,
include paths, native tools, env, or network can read other inputs. This report
never authorizes skipping tests, reuse, or production selection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tomllib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def lock_graph(lock_text, packages):
    lock = tomllib.loads(lock_text)
    require(lock.get("version") in (3, 4), "unsupported lock version")
    nodes = {}
    by_name = {}
    for p in lock.get("package", []):
        name, ver, source = p["name"], p["version"], p.get("source", "")
        require(all(isinstance(s, str) for s in (name, ver, source)), "invalid package id")
        key = (name, ver, source)
        require(key not in nodes, "duplicate package id")
        nodes[key] = p.get("dependencies", [])
        by_name.setdefault(name, []).append(key)
    local = {}
    for key in nodes:
        if not key[2]:
            require(key[0] not in local, "ambiguous local package")
            local[key[0]] = key
    require(set(packages) <= set(local), "workspace package missing from lockfile")
    edges = {}
    for key, deps in nodes.items():
        require(isinstance(deps, list), "invalid dependency list")
        resolved = set()
        for dep in deps:
            require(isinstance(dep, str), "invalid dependency")
            m = re.fullmatch(r"([^ ]+)(?: ([^ ]+)(?: \(([^()]+)\))?)?", dep)
            require(m is not None, "unsupported dependency reference")
            name, version, source = m.groups()
            match = [x for x in by_name.get(name, [])
                     if (version is None or x[1] == version)
                     and (source is None or x[2] == source)]
            require(len(match) == 1, "absent or ambiguous dependency reference")
            resolved.add(match[0])
        edges[key] = resolved
    return local, edges


def closure(roots, edges):
    seen = set()
    todo = list(roots)
    while todo:
        k = todo.pop()
        if k not in seen:
            seen.add(k)
            todo.extend(edges[k] - seen)
    return seen


def git_bytes(repo, *args):
    # Exact object reads only; no checkout, fetch, or network operation.
    try:
        return subprocess.check_output(
            ["git", "-c", "protocol.allow=never", "-C", str(repo), *args], stderr=subprocess.DEVNULL,
            timeout=15, env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1",
                             "GIT_NO_LAZY_FETCH": "1"})
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("catalog source unavailable") from exc


def verify_source(catalog, lock_bytes, repo):
    """Bind supplied lock to catalog's claimed local Git source, or reject.

    A matching source does not certify the catalog's derivation or any input
    closure. The result remains shadow-only regardless of this validation.
    """
    source = catalog.get("source")
    require(type(source) is dict, "catalog source missing")
    commit, tree = source.get("commit"), source.get("tree")
    require(all(type(s) is str and re.fullmatch(r"[0-9a-f]{40}", s)
                for s in (commit, tree)), "catalog source identity invalid")
    require(git_bytes(repo, "rev-parse", commit + "^{commit}").strip() == commit.encode(),
            "catalog commit identity mismatch")
    require(git_bytes(repo, "rev-parse", commit + "^{tree}").strip() == tree.encode(),
            "catalog tree identity mismatch")
    require(git_bytes(repo, "show", commit + ":Cargo.lock") == lock_bytes,
            "catalog lock source mismatch")
    for field, path in (("ci_sha256", "tools/ci.sh"),
                        ("shards_sha256", "tools/ci_shards.py"),
                        ("workspace_manifest_sha256", "Cargo.toml")):
        expected = source.get(field)
        require(type(expected) is str and re.fullmatch(r"[0-9a-f]{64}", expected)
                is not None, "catalog source digest missing")
        require(hashlib.sha256(git_bytes(repo, "show", commit + ":" + path)).hexdigest()
                == expected, "catalog source digest mismatch")


def shadow_report(catalog, lock_bytes, changed, repo=Path(".")):
    """Compare changed paths against candidate package roots, never skip."""
    verify_source(catalog, lock_bytes, repo)
    lock_text = lock_bytes.decode("utf8")
    require(catalog["optimization_enabled"] is False
            and catalog["all_execution_requires_fresh"] is True,
            "expected offline non-authorizing catalog")
    packages = catalog["packages"]
    local, edges = lock_graph(lock_text, packages)
    owners = {}
    for name, package in packages.items():
        path = PurePosixPath(package["manifest"])
        require(len(path.parts) == 3 and path.parts[0] == "crates" and path.name == "Cargo.toml", "unsupported workspace path")
        require(path.parent not in owners, "duplicate package directory")
        owners[path.parent] = name
    changed_packages, global_paths = set(), []
    for raw in sorted(set(changed)):
        path = PurePosixPath(raw)
        # Unknown paths, manifests, build scripts and all non-Rust inputs are
        # global. Ordinary .rs paths outside crates are likewise global.
        owner = [name for base, name in owners.items() if base in path.parents]
        if (len(owner) != 1 or path.is_absolute() or ".." in path.parts
                or path.suffix != ".rs" or path.name == "build.rs"
                or str(path) != raw):
            global_paths.append(raw)
        else:
            changed_packages.add(owner[0])
    rows = []
    for task in catalog["tasks"]:
        cargo = task["cargo"]
        roots = set()
        if cargo and cargo.get("external_manifest") is False and cargo.get("dynamic_tokens") == [] and cargo["targets"]:
            roots = {catalog["test_targets"][t]["package"] for t in cargo["targets"]}
        elif cargo and cargo.get("external_manifest") is False and cargo.get("dynamic_tokens") == []:
            roots = set(cargo["package_scope"])
        scope = closure([local[p] for p in roots], edges)
        affected = sorted(changed_packages & {x[0] for x in scope if not x[2]})
        candidate = "SHADOW_UNKNOWN" if global_paths or not roots else (
            "SHADOW_AFFECTED" if affected else "SHADOW_NO_PACKAGE_PATH")
        rows.append({"task_id": task["id"], "name": task["name"],
                     "roots": sorted(roots), "local_closure": sorted(x[0] for x in scope if not x[2]),
                     "matched_changed_packages": affected, "classification": candidate,
                     "required_execution": "FRESH"})
    return {"schema": 1, "kind": "lockfile-reachability-shadow",
            "source": catalog["source"], "lock_sha256": hashlib.sha256(lock_bytes).hexdigest(), "catalog_source_matches_local_git": True, "workspace_packages": len(packages), "source_less_packages": len(local), "unmapped_local_packages": sorted(set(local) - set(packages)), "all_lock_packages": len(edges),
            "changed_packages": sorted(changed_packages), "global_unknown_paths": global_paths,
            "tasks": rows, "optimization_enabled": False, "reuse_authorized": False,
            "runtime_input_proof": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--catalog", type=Path, required=True)
    p.add_argument("--lockfile", type=Path, required=True)
    p.add_argument("--changed", action="append", default=[])
    p.add_argument("--repo", type=Path, default=Path("."))
    a = p.parse_args()
    print(json.dumps(shadow_report(json.loads(a.catalog.read_text()), a.lockfile.read_bytes(),
                                   a.changed, a.repo), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
