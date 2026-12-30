#!/usr/bin/env python3
"""Map changed Rust crates to the Full-CI test shards that actually exercise them.

This is intentionally conservative: a crate or path that is not listed here
falls back to every test shard. `tests` in tools/test_ci_impact.py keep the
table in lockstep with the workspace and the shard list.
"""
from __future__ import annotations

from pathlib import PurePosixPath
from typing import Iterable

from ci_shards import SHARD_NAMES
from verify_changed import ROOT as DEFAULT_ROOT, affected_crates, workspace_crates


def test_shards() -> tuple[str, ...]:
    return tuple(name for name in SHARD_NAMES if name not in ("build", "l0"))


TEST_SHARDS: tuple[str, ...] = test_shards()

# Crates on the real nexus binary / simulator test surface: a change here can
# affect many scenarios, so keep the full shard matrix as a safety net.
FULL_IMPACT_CRATES: frozenset[str] = frozenset({
    "nexus-cli",
    "nexus-core-proto",
    "nexus-wire",
    "nexus-term-proto",
    "nexus-net-core",
    "nexus-runtime",
    "nexus-fabric",
    "nexus-fabric-iroh",
    "nexus-fabric-sim",
    "nexus-sys",
    "nexus-sys-real",
    "nexus-sys-sim",
    "nexus-testkit",
    # R413: nexus-cli now links these four crates behind opt-in --transport-backend mesh-v2.
    "nexus-mesh-core",
    "nexus-mesh",
    "nexus-proxy-core",
    "nexus-proxy",
})

# Explicit, auditable shard coverage for the remaining workspace crates.
# Empty tuple means the crate has no shard in the current Full-CI matrix
# (for example the browser-only crate is covered by the separate web job).
TARGETED_CRATES: dict[str, tuple[str, ...]] = {
    # Standalone library crates: their own package tests live in l1-core and
    # they are not linked into nexus-cli.
    "nexus-dataplane": ("l1-core",),
    "nexus-mobile-core": ("l1-core",),
    # Drive tests are spread across the simulation and real-drive shards.
    "nexus-drive-core": (
        "l1-core",
        "l2-sim-a",
        "l2-sim-b",
        "l3-real-a",
        "l3-real-b",
        "l3-infra",
    ),
    # Browser-node core is exercised by CLI web scenarios and the web job.
    "nexus-web-core": (
        "l1-core",
        "l2-sim-a",
        "l2-sim-b",
        "l3-core-a",
        "l3-core-b",
        "l3-core-c",
        "l3-real-a",
        "l3-real-b",
    ),
    # Browser SSH module is exercised by the share_ssh scenario in l3-core-c.
    "nexus-web-ssh": ("l3-core-c",),
    # Browser-only crate has its own web job; no native test shard.
    "nexus-web": (),
    # Android crate is not part of the native L1-L3 shards.
    "nexus-android": (),
}


def _validate_shard_names() -> None:
    for crate, groups in TARGETED_CRATES.items():
        bad = [group for group in groups if group not in TEST_SHARDS]
        if bad:
            raise ValueError(f"ci impact map for {crate} references unknown shards: {bad}")


def _validate_mapping(workspace: set[str]) -> None:
    """Test helper: current workspace crates must all have an explicit map."""
    _validate_shard_names()
    known = set(FULL_IMPACT_CRATES) | set(TARGETED_CRATES)
    missing = sorted(workspace - known)
    unknown = sorted(known - workspace)
    if missing or unknown:
        raise ValueError(f"ci impact crate map drift: missing={missing}, unknown={unknown}")


def groups_for_paths(paths: Iterable[str], event: str, root=None) -> tuple[str, ...]:
    """Return selected Full-CI test shards (ordered by SHARD_NAMES)."""
    path_list = list(paths)
    if event != "pull_request":
        return TEST_SHARDS
    if any(not path or path.startswith("/") or ".." in PurePosixPath(path).parts for path in path_list):
        raise ValueError(f"invalid changed path in {path_list!r}")
    if not path_list:
        return ()
    # Resolve root via verify_changed's module default when not supplied.
    root_path = root if root is not None else DEFAULT_ROOT
    _validate_shard_names()
    workspace = workspace_crates(root_path)
    direct, affected = affected_crates(path_list, root_path)
    manual_doc = "docs/manual.md" in path_list
    if not direct:
        return ("l3-infra",) if manual_doc else ()
    # Global/unknown changes make affected_crates return every workspace
    # crate; keep the full matrix for them.
    if direct == workspace:
        return TEST_SHARDS
    selected: set[str] = {"l3-infra"} if manual_doc else set()
    # Include transitive reverse dependencies (including dev/build edges).
    # A targeted crate reaching a core consumer must not bypass that consumer’s shards.
    for crate in affected:
        if crate in FULL_IMPACT_CRATES:
            return TEST_SHARDS
        if crate not in TARGETED_CRATES:
            return TEST_SHARDS
        selected.update(TARGETED_CRATES[crate])
    return tuple(group for group in TEST_SHARDS if group in selected)