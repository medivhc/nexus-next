# Required CI integration target declaration inventory

Baseline audit: e1d3bfcf7e0157f0f03a381f974f28164335d7ac. Integrated with the default-off formal L2-A pilot at 4e504d634506407d0eb819fc4cb3aef2b8944943.

Run `python3 tools/ci_test_inventory.py` (actual `cargo metadata --locked --no-deps --format-version 1`, no compilation), or pass `--metadata-json` with the exact checkout's captured metadata. Exit 1 means active targets lack a declared execution lane; exit 2 means metadata, selectors, or audit identities cannot be verified. Required CI sanity now runs the declaration validator using actual Cargo metadata; no Rust compilation is performed by that check. The mapped L3 lanes run the exact unfiltered tests separately; neither declaration coverage nor diagnostic observations supply formal gate credit.

The offline exact Git tree (nontruncated) contains 128 conventional integration-test files; the 24 pinned Cargo manifests add one explicit feature-gated test target, `nexus-cli:ci_l2_sim`. A synthesized metadata fixture from those sources (not actual Cargo metadata) returned 129 targets, 115 declared assigned, 12 active unassigned, one audited external ignored target and one separate opt-in grouping target. The build-only lane compiles the missing active targets but does not execute them.

| Package / target | Source evidence | Mapped lane |
|---|---|---|
| nexus-cli / drive_delete | 3 sim + 3 real scenarios after the R259 fix + mixed-replica regression | l3-core-b, unfiltered |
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

All names are exact source files. `scenario!` defaults to sim unless explicitly pending (nexus-testkit/src/lib.rs 2430ff). Counts above are source inventories, not executions. Existing Product/browser workflows exercise related end-to-end features but do not name these Rust integration targets. The mapped commands add an expected 52 active tests (the original 50 plus two R259 regression arms) and preserve four current ignored scenario arms, without modifying L2/L3 scenario arrays or grouping results. Actual diagnostic run 52426572682 exposed two Drive failures and one egress_proxy failure; run 52429795599 after the Drive fix returned 51 passed, one failed, four ignored (six Drive cases passed); later targeted run 52432794096 returned three egress_proxy passes after the egress policy and distinct-key test fix. All diagnostic runs are separate, no formal gate credit. The integrated candidate has not yet run formal CI.

`nexus-fabric-iroh:public_rendezvous` only test explicitly ignores public network, and existing Required CI invokes it with continue-on-error for information. Its source hash is pinned; any change requires renewed audit. `nexus-cli:ci_l2_sim` remains a separate named explicit opt-in feature/path, not counted as a default target or test pass. `nexus-cli:ci_grouped_l2_a` is also a separate explicit default-off formal pilot target with feature `ci-l2-a-formal` and source `ci/grouped_l2_a.rs`. The declaration validator checks the exact default alias commands and owner-branch opt-in guard; the pilot's existing separate runtime receipt gate proves the alternate selection. Promoting either target to default execution requires an inventory policy revision and actual execution evidence. Expected integrated metadata: 130 total, 127 assigned, one audited ignored, two separate opt-ins, zero unassigned. The new 130-target count is derived from authenticated previous actual metadata plus the one explicit new target, pending actual integrated metadata.

This validator checks target-level declarations, not libtest case/filter execution, platform prerequisites, cache correctness or artifact identity. It intentionally parses the existing restricted literal cargo commands/target arrays and smoke/platform jobs, rejecting unsupported selector arguments. The required gate must later verify per-shard execution receipts (head/tree/toolchain, selected and executed targets/tests/status), including explicit ignored/zero counts; do not use this standalone declaration check as a substitute for that evidence.
