# Formal L2-A grouped pilot (default off)

The current candidate does not enable grouped execution in main, nightly,
manual runs, local all-shards, or ordinary PRs. The only opt-in is a
same-repository PR whose head ref is exactly `test/ci-l2-a-formal-optin`,
and only its actual required `Full CI test (l2-sim-a)` matrix lane. The
existing required workflow/gate and shard ownership remain unchanged. Removing
the pilot branch/ref condition or setting a global default is a separate
future product decision, not authorized here.

The optional empty Cargo feature registers a test harness containing 13
existing integration modules; their original tests remain registered. Four
CLI test targets are retained because names also select five external
workspace integration targets. The gate checks exact Cargo default-member
metadata, source pins from latest base e1d3bfc, exact full and selected
libtest inventories, ignored cases, and original module invocation order.
Grouped modules use explicit exact OR filters, not substring matching.
The five known-zero external targets are actually invoked, not silently
dropped. All outcomes are freshly executed; valid Cargo compilation cache
is allowed but no prior PASS is read or replayed. A compile, inventory,
helper, source, test or residual failure fails the existing required lane.

The build shard's formal helper preamble and compile-only coverage are not
changed. The pilot records whether a helper was present from the normal
target cache and its digest before and after the grouped build. No alternate
target cache or warm-helper manipulation is introduced. The actual original
residual network_runtime and n3_dns_runtime selection remains, with pretty
output only in the pilot to verify the two named fresh outcomes. Normal
commands are unchanged outside the pilot.

Acceptance before considering any promotion:
1. Push only the dedicated opt-in branch and open the authorized PR against
   current main. The exact synthetic merge checkout must be identified, with
   PR head as its second parent, and all ordinary required gates selected.
2. Observe actual required L2-A lane success and authenticated artifact
   `ci-l2-a-formal-receipt` for that exact merge/run. Require status
   FORMAL_L2_A_PASS, 74 fresh sim + 2 fresh residual actual, 18 ignored,
   five known-zero invocations, ten selected executable identities, exact
   source/inventory and recorded helper transition. Cargo fresh flags are
   compilation evidence only, not test execution reuse.
3. Inspect actual full CI and Product outcomes independently; no gate may
   be skipped or weakened. Compare formal lane wall/compile time to actual
   baseline with comparable cache and runner conditions; the historical
   paired diagnostics are not a production guarantee.
4. Any failure or source inventory drift leaves default off; fix the
   specific cause and rerun exact candidate. Future test additions require
   reviewed inventory/source pin update before reusing pilot. Promotion
   needs explicit review and another change.

Previous pinned diagnostics: cold counterbalanced run 52396754513 produced
76 actual results in each arm and ~28–29% lower total wall time; formal warm
helper run 52406719071 produced exact same results and ~26% lower wall time.
Real deliberate schema assertion failure was detected by both actual test
executables with exit 101, one failed test, 21 other successes and one
ignored; those are diagnostic results, not the latest formal gate.
