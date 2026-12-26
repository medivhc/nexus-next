# CI improvement log

User-directed ongoing work; append measured results, exact refs, failures, decisions and next steps. This log separates actual evidence from hypotheses and pilot targets.

## 2026-12-26 — build reuse baseline and first pilot

Source baseline at main `e291774ce67af13641359ec473f4f1570ed2dc49`: [tools/ci.sh](https://github.com/medivhc/nexus-next/blob/e291774ce67af13641359ec473f4f1570ed2dc49/tools/ci.sh), [drive_sync](https://github.com/medivhc/nexus-next/blob/e291774ce67af13641359ec473f4f1570ed2dc49/crates/nexus-cli/tests/drive_sync.rs). All 34 sim target names overlap L3 real; exact compatible full profile only, not fast bundle. Selected drive_sync (six simulations and six real tests, no ignored cases), with built nexus helper and absolute embedded path.

Historical aggregate measurements from actual main `cfb6e163d52b96b171f7c47f444c9edf4edb6a75`, [Full CI 51930419139](https://github.com/medivhc/nexus-next/actions/runs/51930419139):

| Actual historical job | Observed wall time |
|---|---|
| [real-a 160566169772](https://github.com/medivhc/nexus-next/actions/runs/51930419139/job/160566169772) | precompile 743.8s; real execution 121.6s; compiler cache hit 97.56% |
| [real-b 160566169784](https://github.com/medivhc/nexus-next/actions/runs/51930419139/job/160566169784) | precompile 632.5s; real execution 224.9s; compiler cache hit 98.21%; drive delivery 88.6s; worker helper 73.4s |
| [compile-only 160566169525](https://github.com/medivhc/nexus-next/actions/runs/51930419139/job/160566169525) | helper build 202.6s + all tests compile 2518.6s |
| sim-a / sim-b | combined Cargo build+run 904.7s / 763.3s (not isolated compile time) |

Same exact target-cache key: compile-only restore miss 10:16:07Z, saved 11:01:55Z; real-a miss 10:35:14Z, real-b miss 10:35:54Z, despite registry hits. Object cache hits high but ~57/61 binary requests uncacheable. This supports small compatible linked-artifact producers, not a global producer barrier. These are aggregate historical measurements, NOT drive_sync pilot timing.

Pilot: new files only on isolated branch from exact main above. Build inputs exact checkout/tree/lock, default full profile with no features override, stable toolchain host/image, environment, Cargo executable JSON, required helper+runtime library SHA. Baseline and shared builds use identical registry restore-only and no sccache, so compare them to each other, not historical hit rates. Exact case inventory: commits_are_replicated_to_the_storage_device; other_devices_read_on_demand; diverged_heads_are_reported_and_merged; agents_need_grants_for_workspaces; merging_diverged_heads_keeps_empty_directories; workspace_discovery_is_read_only_and_distinguishes_unknown. Each case runs sim and real separately.

Current status: implementation prepared; actual isolated run pending. No speed/runner-minute claim yet. Next record exact workflow SHA/run/job links, each build/run/pack/unpack wall, actual job start/end/runner minutes, cache freshness/hit, execution inventory/status, artifact hashes and comparisons. If failure, preserve evidence and fix narrow issue without reducing acceptance. Do not merge experimental workflow; keep existing tools/ci.sh default and no release/deploy.

Phased backlog: (1) controlled single target proof, (2) small compatible build groups with exact helper inventory, (3) independent evidence gate integration and opt-in rollout, (4) safe source-equivalent cross-commit keys/provenance, (5) full regression/impact coverage and ongoing performance monitoring.

### Experiment submitted

Exact test commit `3388a5b572cca051efd55f0f50a357f818adce3e`, [isolated hosted run 51955245171](https://github.com/medivhc/nexus-next/actions/runs/51955245171) queued (2026-12-26). Two local in-memory contract tests passed, workflow YAML and shell syntax passed. Archive tempfile regression is in hosted producer; actual native compile/execution and worker timings not yet available. Branch-only trigger limits this experiment and excludes docs-only evidence updates; no broader CI started. Existing CI untouched.

### Independent review hold

The initial run 51955245171 was still queued when review identified a shell pipeline issue: without explicit pipefail, a failed comparison piped to tee might return green. This old result must not be accepted as an overall PASS. The correction explicitly requires pipefail and a comparison artifact on success, compares traditional runtime library digests with producer, records registry hit differences and derives post-run job/transfer durations from actual GitHub job timestamps. No duplicate corrected run started while obsolete run remains queued. Connector has no cancel-workflow capability; preserve any executed evidence and run corrected exact when available. No performance claims yet.

Obsolete run 51955245171 was cancelled via the authorized GitHub UI before execution; final GitHub API status completed/cancelled, all acceptance results NOT_RUN. Corrected run may now be submitted without overlapping the obsolete attempt. Three in-memory tests passed (inventory/comparison/timing), actual bash pipeline failure returned nonzero and YAML/shell syntax checks passed; file-backed archive/workflow tests remain for hosted producer. Runtime library equality and registry restore differences included in comparison; actual job/transfer times will be fetched after completion.

Corrected exact experiment `e40bc5cc723b60069a19b9b2051c64737ac150f1`: [run 51955631338](https://github.com/medivhc/nexus-next/actions/runs/51955631338) queued. Previous cancelled experiment contributes no PASS or performance sample. Current actual timing/acceptance still pending.

### Actual first corrected experiment failure (2026-12-26 UTC)

[Run 51955631338](https://github.com/medivhc/nexus-next/actions/runs/51955631338) completed **FAIL**, exact commit `e40bc5cc723b60069a19b9b2051c64737ac150f1`. All three Cargo invocations returned 0 and emitted 543 nonfresh compiler artifacts; the over-specific pilot verifier rejected the actual Cargo 1.101.0 executable path `target/debug/build/nexus-cli/0737843caaf007dc/out/drive_sync-0737843caaf007dc` (helper remained `target/debug/nexus`). [Real prebuild job 160637208000](https://github.com/medivhc/nexus-next/actions/runs/51955631338/job/160637208000) 362.878s, [producer job 160637208269](https://github.com/medivhc/nexus-next/actions/runs/51955631338/job/160637208269) 488.719s, [traditional simulation job 160637208314](https://github.com/medivhc/nexus-next/actions/runs/51955631338/job/160637208314) 504.037s build+run. The sim harness actually ran its six expected tests (6 passed, 0 failed/ignored, 8.26s); the enclosing evidence job failed afterwards. Real execution, shared consumer executions and comparison proof remain NOT_RUN; the aggregate compare job failed as required. These incomplete timings are diagnostic only, not a speedup sample.

Correction: allow only the known 16-hex `target/debug/deps/drive_sync-<hash>` or observed `target/debug/build/nexus-cli/<hash>/out/drive_sync-<same hash>` layout, using one validator for compiler-selected artifact and archive restore, preserving exact absolute path and fixed helper. Reject other package, mismatched hash, traversal, malformed/extra path and symlink parents before directory creation. Four local read-only in-memory tests (inventory, comparison, job timing and exact path forms) passed; the updated file-backed archive test with symlink-parent negative case runs on the hosted producer. Original experiment baseline and standard CI unchanged. Retry isolated exact revision only after the prior run completed; no premature speed claim.
