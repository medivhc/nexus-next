# CI evidence DAG: content-addressed builds and executed acceptance

Status: staged implementation, first pilot on the real drive_sync integration target.
Owner-approved goal (2026-12-26): build once per compatible inputs, execute every required test with fresh evidence, and improve elapsed and runner time without hiding regressions.

## Current problem and evidence

See [improvement log](../ci-improvement-log.md) for raw workflow/job links and measured aggregate times. L2 simulation and L3 real run the same Rust test binaries with different libtest filters. All 34 sim target names overlap real targets. Full CI builds with dev opt1/deps opt2/debug0; fast ci-l2-bundle has different targets/features/opt0/debug1 and is not compatible. The compile-only producer and test shards are concurrent and historical target-cache restore missed even while the same key was later saved. Compiler object cache hits do not remove linker work. Do not serialize every test behind an all-target build (~45 minutes historical compile-only run).

## End-state DAG

1. Freeze source: triggering revision, tree/lockfile and trusted workflow policy revision; diff drives impact closure, unknown -> full.
2. Derive **build identity**: source/tree/lock digest, package+target, features/profile/target ABI, toolchain/version, compile environment, required helper binaries and platform image. Content equivalence must be demonstrated before cross-commit reuse; initial pilot requires exact revision and absolute checkout.
3. Plan compatible **small build groups** in parallel (not a global barrier). One producer per exact identity compiles targets, emits Cargo JSON executable manifest and content hashes, packages only required executables/runtime dependencies; producer receipt proves compilation only.
4. Fresh executors fetch exact same-run artifact, verify producer bundle digest, executable/helper hashes, input identity, runtime library hashes and test inventory, then run exact selected filters. Real jobs apply required local capabilities after restore. Never cache a test PASS: every selected case executes, including on an artifact hit. Reject missing/extra/failed inventory; no silent fallback to weaker checks.
5. Aggregate evidence: required policy/job set, exact execution receipts, outcome, build and execute wall times, actual runner durations/cost, cache freshness/hits, artifact transfer+hash+pack overhead and critical path. Missing or failed evidence fails closed. Release and scheduled full acceptance remain independent gates.
6. Later optimize semantic source-equivalent reuse across commits via reviewed input graph, content-addressed immutable manifest, provenance/signature, trusted producer segregation, and invalidation on any unknown dependency. No untrusted PR artifact reuse until a separate trust/provenance design is implemented.

## First controlled pilot: drive_sync

Original tools/ci.sh L2_SIM_A and L3_REAL_B both select `--test drive_sync`; macro emits six sim and six real tests. Full profile environment replicated, same target and filter names; use locked Cargo (same lockfile) and verbose pretty libtest output only to record names/status. Baseline traditional sim Cargo build+run, traditional real prebuild + cap_net_admin on nexus + Cargo run, both fresh hosted workers. Shared producer `cargo test --locked --test drive_sync --message-format=json --no-run`; cargo artifact JSON identifies exact binary and helper. Two fresh consumers restore only those files and run `sim` or `real` directly from crates/nexus-cli cwd; inventory and individual PASS required. Compile-time CARGO_BIN_EXE_nexus is absolute: same root path mandatory, no path rewrite. System library hashes must match and all runtime libs resolve. Real helper gets local setcap and its bytes remain verified. No network download source or secrets.

Workflow is one-off same-repository branch-only push, GitHub-hosted Ubuntu, contents:read, no persisted credentials, no PR artifact trust. Compare worker lanes in parallel; producer/consumer dependency only for pilot target. Registry restore-only shared key; compiler object cache deliberately disabled in all pilot builds to control experimental condition, not comparable to historical standard sccache timings. Cargo `fresh` and nonfresh artifact counts are observed; registry cache hit recorded, not guessed. Exact runner image identity checked. Bundle SHA passed through producer job output and independently matched before extraction; archive accepts only manifest plus exact two regular files, sizes/hash checked, no symlinks, no overwrite. Final compare requires all five execution receipts and individual selected cases; producer only compile receipt, never a test result.

## Success criteria and rollout

- Exact baseline and consumer six sim + six real names/status match, no ignored or skipped tests, no consumer Cargo invocation, no fallback on identity mismatch.
- Both original and shared comparisons pass on fresh hosts. Report actual traditional build invocations, shared build invocations, wall/critical path, summed measured worker time, actual GitHub job runner minutes, registry restore and Cargo freshness, artifact sizes/transfer overhead and failures. Script durations exclude runner startup/cache/action overhead; use job timings for actual runner minutes. Do not promise speedup before measurement.
- Only after green exact pilot and independent review: extend small compatible groups, dependency-aware grouping, real helper inventories, cache provenance, integrate opt-in with existing CI gate; then monitor nightlies. Keep default full tools/ci.sh unchanged throughout.
- Separate follow-up: retain per-step named receipts, compare main lineage and content equivalence, accelerate compatible build outputs rather than cached PASS, define safe cross-commit and release trust. Stop/repair if runner identity differs or test names/failures differ.
