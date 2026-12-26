# Offline CI Evidence DAG catalog and v1 evidence contracts

Status: independent offline component; no formal workflow uses it. No optimization or cached PASS is enabled. The first hosted artifact pilot is separate; this catalog does not depend on its success.

## Actual source snapshot and validation

Generated [machine-readable catalog](../measurements/ci-evidence-catalog.json) from exact main `2690d368f83e648a0ab8fc4b377b561829523dec`, Git tree `e71a1750ac303c392f7a3420e20eeed4d0a309c0`, actual `tools/ci.sh`, `tools/ci_shards.py`, root Cargo.toml, 24 workspace Cargo.toml texts and tracked target paths. Local offline validation (in-memory exact source/manifests from repository, no mutable checkout) passed seven regression tests. No Cargo metadata or actual Cargo execution was available to this offline tool; effective compiler target/feature identity must be proven by actual Cargo metadata/JSON manifests before any optimization.

Findings:
- 45 existing reference steps, 11 shard names, 34 within-shard reference-order edges. Every source step is owned exactly once by the shard map; unsupported new source declarations, missing or duplicate selectors, unknown explicit targets and changed fullnode guard deny rather than omit.
- 24 workspace packages, 125 package-qualified test targets (static Cargo manifest + tracked auto/explicit tests). The four original L2/L3 arrays have 17, 17, 18 and 17 names; `fullnode` in L3_REAL_B is conditional on the existing FULLNODE guard.
- 34 overlapping selector names expand to 39 package-qualified overlap candidates. Four bare names refer to multiple packages: anchor (2), proxy (2), n6_http_rewrite (2), network_runtime (3). No -p means workspace scope; the catalog keeps all matching package targets, not one arbitrarily chosen. Static inference is not Cargo's actual resolved execution inventory.
- 32 lexical build shapes; only `cargo build --locked --quiet -p nexus-cli --bin nexus` repeats three times exactly. Shapes and 39 overlap candidates are UNPROVEN. The L2/L3 original invocation arrays differ, and target list/package selection can affect feature unification. Name overlap is not artifact equivalence.
- Shell commands without explicit targets, dynamic variables, vendor manifest and general `--lib`/`--bins` commands remain represented but opaque; every execution is fresh, and the within-shard DAG is a catalog of reference order, not an executable scheduler or cross-shard dependency proof. Actual shell conditions outside the explicit fullnode guard remain authoritative in the existing script.

## Action and execution identity

`build_action_key(action)` validates v1 exact fields, then SHA-256 over domain-separated canonical JSON. It requires source commit and full Git tree, Cargo.lock digest, entire build argv (including feature/package/target selection), target ABI, toolchain digest, profile, explicit relevant build environment values (use an explicit unset sentinel), and a versioned dependency proof. Full tree is required even if a dependency proof claims completeness in v1; no unverified cross-commit reuse. No values containing credentials should be put in identity metadata.

`execution_key(action)` binds build key, executable/helper hashes, nonempty exact case inventory, runtime identity, fixture digest, risk and dependency proof. Network/performance/device/simulation/opaque are always fresh; changing fixture, features, environment or tree changes identity.

`validate_receipt(build, action, receipt)` rejects schema drift, wrong build/execution keys/artifact hashes, wrong producer commit/manifest/runner provenance, missing/duplicate/extra case, skipped/failed/nonzero result, non-integer exit status, invalid wall time. Provenance fields are references, not trusted signatures. `reuse_eligible` is intentionally offline-only and false by default; even pure deterministic reuse requires both complete dependency proofs plus externally verified hosted producer provenance. That external verifier is not implemented here and is not replaceable by a receipt boolean. This is not a malicious producer isolation boundary. Formal CI has no callers and never caches PASS.

## Reproduction and next work

On the exact clean source checkout, inspect catalog via `python3 tools/ci_evidence_catalog.py --root .`, run `python3 tools/test_ci_evidence_catalog.py` after including this tool. The checked-in catalog is an immutable source snapshot, not automatically regenerated on branch changes. The CLI checks tracked cleanliness; ignored/untracked build inputs still require a clean isolated environment and proven input closure before reuse.

Next: ingest actual Cargo metadata plus compiler-artifact JSON from completed producer, prove feature/profile/ABI and required helper parity for a small compatible target group, then create execution nodes from actual test lists, verify outcome against original reference lane and measure job time/transfer overhead. Keep the existing tools/ci.sh full reference and fail closed until proof demonstrates equivalence. Living improvement log owner will append this measured catalog result separately; no competing change to that file or experimental workflow.
