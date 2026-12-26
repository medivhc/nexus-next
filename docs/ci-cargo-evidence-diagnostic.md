# Cargo compiler-artifact census (offline diagnostic candidate)

Status: offline prototype, not wired into the required CI gate or any workflow. No authorization to reuse compile/test results. The intended baseline is main `d90bb46e68afb2f25c7e7727963e0f4cda850351`, current CI commands and shard map, not the old shadow branch. This PR candidate touches only new files so it does not overlap the CI-only #359/#366 integration.

## Why

Full main run 51970118870 exact ea771fdd, compile-only job 160683765676: standalone CLI binary build 180.8s; all-default-target no-run test build 2457.9s; runner 2790s. The other shards started independently and missed the same-checkout target cache before the warmer completed. Existing quiet logs do not say which exact binary/profile/features are duplicated, or which compile-only coverage is unique. The local warm shadow showed lower worker time but no critical-path improvement for parallel sim/real grouping. Do not drop required compile-only checks or serialize parallel shards based on those observations.

## Intended optional usage after reviewer and real Cargo compatibility validation

Replace just one selected existing command invocation in a diagnostic-enabled run, not add another compile/build:

```sh
python3 tools/ci_cargo_evidence.py --report target/ci/evidence-build.json -- cargo test --no-run --quiet
# Later, optionally instrument a selected existing step:
python3 tools/ci_cargo_evidence.py --report target/ci/evidence-drive-sync.json -- cargo test --quiet --test drive_sync -- real
```

Do not run these example commands in addition to normal gates. The wrapper accepts a narrow allowlist of existing dev build/test flags and exact sim/real filters, rejects existing explicit message format / unsupported target/manifest path flags, and introduces only the documented Cargo machine-message option `--message-format=json,json-render-diagnostics`, before the harness delimiter. See [Cargo test command reference](https://doc.rust-lang.org/stable/cargo/commands/cargo-test.html#display-options). Quiet, locked, package, targets, features and test selection are unchanged. Stderr stays inherited, ordinary output bytes and all post-build harness stdout pass through; only known Cargo protocol frames before build-finished are parsed and suppressed from human output. Rendered compiler diagnostics remain on stderr. Unsupported command forms must use original command outside this optional wrapper, not retry through it. No second cargo compilation or test rerun. Preserve exit status including failure; sidecar write failure is reported as unavailable but does not replace the Cargo result.

The sidecar has no raw log lines, raw paths, dependency URLs, env values, command args or build-script output. It records selected Cargo artifact fields: normalized workspace package key and safe best-effort package label, opaque external package-key digest, target name/kind/crate types, required features, actual profile/features, fresh counts, executable content digest/size and target-relative path digest. Executables are accepted only under canonical checkout target with no resolved path discrepancy. Checkout/tree/lock and compiler/tool/argv/environment fingerprints are recorded, with environment values hashed not emitted. Each receipt is exclusive-create to avoid overwriting old evidence. Missing/invalid protocol, no build-finished, invalid artifact, identity or empty census makes observation incomplete. A successful compilation observation is distinct from command exit; actual test failure still fails the command. Always `diagnostic_only=true` and `reuse_authorized=false`. Count normalized rows rather than equating packages merely by bare target name; actual rustc closure/argv and full independent target inventory still required before any artifact sharing. Source and executable hashing incurs measured overhead; compare `artifact_capture_s`, wall incl instrumentation, true existing step duration separately. No raw stdout in uploaded sidecar.

## Before connecting to CI

Seven offline Python unit tests pass (selector preservation; normalization/safe paths; malformed evidence; harness boundary spoof; mocked Cargo failure/sidecar write and exact exit). Actual Cargo/rustc binaries are absent in the current cloud executor; therefore actual supported Cargo-version JSON+quiet/diagnostic rendering, exact before/after case inventory, build/test failure output, and executable digest shape **are not locally verified**. The wrapper must not be wired into a required workflow until a small real Rust fixture independently establishes those semantics (normal compile/test, failed compile/test, existing --quiet and sim/real), with no paid/broad extra CI. Only then optionally use existing compile-only and selected shard commands and upload the sidecar through a non-gating diagnostics path, retaining all original checks and timing receipts. Production integration would be a later reviewed change; do not enable by default or add broad workflow. Continue to prioritize #366 opt-in event policy with nightly/manual/unknown full coverage preserved.

This is observation only, not a complete build graph, a proof of equivalent compiler closures, a verified test result, a measured speedup, or an artifact cache activation.
