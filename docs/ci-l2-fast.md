# Fast Rust simulation feedback

The Linux fast lane builds, enumerates and runs the existing L2 CLI simulations as
a single integration test executable. It is an additional PR signal, not a new
merge gate and not a substitute for full CI, real transport, browser, product or
Android acceptance. The normal `tools/ci.sh` workflow is unchanged.

The Cargo target lives outside the auto-discovered `tests/` directory and
requires the opt-in `ci-l2-bundle` feature. The lean CLI-only test profile is
scoped to the fast command. On Unix, reproduce with `python3 tools/ci_l2_fast.py`.
PRs restore only; successful trusted pushes to main publish the cache. A miss is
a valid cold run, not a reason to skip tests.

When changing scenario names or ignore status, update the two sorted arrays in
`tools/ci_l2_inventory.json` to reflect the intentional change. The script checks
both live libtest inventories and the execution counts, and requires the bundle
to match the existing L2 suite list minus the five real-only targets.

For performance use GitHub workflow creation to job completion (includes queue
and cache transfer), and separate warm runs from cold runs. The shadow pilot
[ran 135 existing simulations without dropping cases](https://github.com/medivhc/nexus-next/actions/runs/47494992244).
The two direct source-push samples were
[4:52](https://github.com/medivhc/nexus-next/actions/runs/47493376704) and
[4:03](https://github.com/medivhc/nexus-next/actions/runs/47494064328);
the eight matrix jobs used independent source edits in separate workspaces.
These results measure this Rust L2 lane, not full CI.
