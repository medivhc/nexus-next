# Lockfile reachability shadow (not a production gate)

This companion to the offline catalog observes package-level reachability. It
reads Cargo.lock v3/v4 and resolves each dependency reference to a unique
(name, version, source) identity; absent or ambiguous references fail closed.
The graph includes all lockfile edges, not just one chosen feature set.
Source-less vendored packages participate in the graph; unmapped paths and
build.rs, lockfiles, manifests, non-Rust inputs and paths outside workspace
package roots yield SHADOW_UNKNOWN. Explicit package-qualified test targets are roots only after checking that the
command has no dynamic tokens and no external manifest. Missing or unknown
flags keep the task unknown; otherwise use the existing catalog scope.

```sh
python3 tools/ci_lock_shadow.py --catalog docs/measurements/ci-evidence-catalog.json \
  --lockfile Cargo.lock --changed crates/nexus-mesh/src/node.rs
python3 -m unittest discover -s tools -p test_ci_lock_shadow.py
```

No task can skip: every receipt in this shadow report says FRESH, and
optimization_enabled, reuse_authorized and runtime_input_proof are false.
NO_PACKAGE_PATH means only that this specific lockfile graph has no package
edge to the changed workspace package. It says nothing about build script,
proc macro, native linker, include file, fixture, environment, or runtime
reads crossing package boundaries. No provenance assertion is trusted here.
The supplied lock bytes must exactly equal `Cargo.lock` at the claimed full
catalog source commit, and the local Git tree and the three CI/manifest input
digests must match the recorded catalog source. Pass `--repo` if the source
commit is in another local repository. Missing objects, mismatches, shallow
history or unavailable Git are rejected; no fetch is attempted. This binds
the claimed source but does not verify catalog derivation, signed provenance,
or actual compiler inputs. All rows remain FRESH.

## Historical local observation (2026-12-27 CST)

- Code tested in-memory on read-only cloud Python 3.12.16, seven unit tests
  passed, no cargo present and no hosted CI run started.
- Existing catalog at 36a861ee5512d6476ac0e6f4d925d2da810d6f30 records
  source 2690d368f83e648a0ab8fc4b377b561829523dec. Both Git trees have the
  identical lock blob 0be9abf58302e35b1ea44fb23bce498f358652b8. To fit
  execution argument limits, the in-memory replay used a graph-preserving
  projection: removed lock comments/checksums, preserved package IDs and
  dependencies, and removed unused catalog fields. This is not a full-lock
  artifact digest proof or actual Cargo metadata run.
- Actual lock/catalog graph: 644 package IDs, 24 workspace packages, six
  additional source-less packages (ipstack, iroh, iroh-relay, noq,
  noq-proto, noq-udp); all 45 task rows always FRESH.
- Hypothetical change to the existing nexus-mesh/src/node.rs path:
  3 affected, 30 no package path, 12 unknown. nexus-android/src/lib.rs:
  2 affected, 31 no package path, 12 unknown. Cargo.lock: 45 unknown.
- These are structural candidates, not measured test savings. Next validate
  by joining real Cargo metadata and observed compiler input/dependency data
  from the unchanged full backstop; any incomplete/global input keeps the
  original execution. No workflow wiring in this change.

## Source-binding correction

The previous graph-only projection intentionally lacked exact lock bytes; it
would now be rejected. Nine in-memory Python unit tests passed, including
explicit-target dynamic/external/unknown flags and a mocked exact Git-object
read contract (lock drift, claimed tree/input digest drift, invalid commit and
missing source). The additional temporary real-Git positive/negative fixture
was blocked before setup by the read-only execution environment (no writable
temporary directory); not a completed real-Git test. No additional hosted
CI or actual project compiler evidence was produced.
