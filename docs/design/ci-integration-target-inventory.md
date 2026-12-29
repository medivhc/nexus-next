# Required CI integration target inventory (review-only)

Pinned baseline: e1d3bfcf7e0157f0f03a381f974f28164335d7ac.

Run `python3 tools/ci_test_inventory.py` (actual `cargo metadata --locked --no-deps --format-version 1`, no compilation), or pass `--metadata-json` with the exact checkout's captured metadata. Exit 1 means active targets lack a declared execution lane; exit 2 means metadata, selectors, or audit identities cannot be verified. This check is intentionally not attached to Required CI yet: existing unassigned targets must be repaired and actually exercised first.

The offline exact Git tree (nontruncated) contains 128 conventional integration-test files; the 24 pinned Cargo manifests add one explicit feature-gated test target, `nexus-cli:ci_l2_sim`. A synthesized metadata fixture from those sources (not actual Cargo metadata) returned 129 targets, 115 declared assigned, 12 active unassigned, one audited external ignored target and one separate opt-in grouping target. The build-only lane compiles the missing active targets but does not execute them.

| Package / target | Source evidence | Proposed added lane |
|---|---|---|
| nexus-cli / drive_delete | 2 sim + 2 real scenarios | l3-core-b, unfiltered |
| nexus-cli / drive_file_ops | 2 sim + 2 real | l3-core-b |
| nexus-cli / drive_replicas | 6 sim + 5 real; one real timer pending (5 min) | l3-core-b |
| nexus-cli / local_forward | 2 real loopback port; 2 sim pending | l3-core-b |
| nexus-cli / speedtest | 2 sim + 2 real device peer | l3-core-b |
| nexus-cli / status_revisions | 1 sim; real relay probe pending | l3-core-b |
| nexus-cli / web_inbox | 3 sim + 3 real | l3-core-c, unfiltered |
| nexus-cli / web_push | 2 sim + 2 real; synthetic local HTTP push service, validates VAPID/encryption | l3-core-c |
| nexus-cli / web_signed_approval | 1 sim + 1 real, software WebAuthn authenticator | l3-core-c |
| nexus-cli / web_upload | 4 sim + 4 real, workspace grants/version/conflict | l3-core-c |
| nexus-fabric-iroh / egress_dial | 1 actual loopback relay, fake scoped provider/DNS, zero connects on denial | l3-core-b, serial test threads |
| nexus-fabric-iroh / egress_proxy | 3 actual loopback proxy/relay tests, scoped env changes | l3-core-b, serial test threads |

All names are exact source files. `scenario!` defaults to sim unless explicitly pending (nexus-testkit/src/lib.rs 2430ff). Counts above are source inventories, not executions. Existing Product/browser workflows exercise related end-to-end features but do not name these Rust integration targets. The proposed commands add an expected 50 active tests and preserve four current ignored scenario arms, without modifying L2/L3 scenario arrays or grouping results. First run targeted tests on an isolated Linux runner with exact current main; check collected runnable names/counts and no regressions before activating formal mapping or the new gate. Do not change test assertions or convert active tests to ignored.

`nexus-fabric-iroh:public_rendezvous` only test explicitly ignores public network, and existing Required CI invokes it with continue-on-error for information. Its source hash is pinned; any change requires renewed audit. `nexus-cli:ci_l2_sim` remains a separate named explicit opt-in feature/path, not counted as a default target or test pass. Its promotion (e.g. the grouped lane) requires inventory policy revision and actual execution evidence.

This validator checks target-level declarations, not libtest case/filter execution, platform prerequisites, cache correctness or artifact identity. It intentionally parses the existing restricted literal cargo commands/target arrays and smoke/platform jobs, rejecting unsupported selector arguments. The required gate must later verify per-shard execution receipts (head/tree/toolchain, selected and executed targets/tests/status), including explicit ignored/zero counts; do not use this standalone declaration check as a substitute for that evidence.
