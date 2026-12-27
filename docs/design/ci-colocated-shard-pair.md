# Co-located full-shard pair diagnostic (not production replacement)

Purpose: the selected-target protected A/B saved runner time but added queue
delay between producer and consumers. Test whether two existing overlapping
shards can safely reuse Cargo's target graph by executing sequentially on one
host, eliminating one runner slot and avoiding binary upload/download.

Exact base: 42b31b56ee807209c58d9be2237db4d4c5316eca. Three independent hosted
jobs only, fresh target directories and matched registry/git restore-only
cache policy, Rust stable, Ubuntu 24.04, production FUSE/sudo preparation.
No sccache or restored target cache in either arm: this is intentionally a cold
target benchmark, not a claim about deployed warm production performance.
No workflow trigger on ordinary PRs or main; first attempt and one named
diagnostic branch only. No production workflow/gate changes or cached PASS.

Traditional: one runner calls original l2-sim-a, another original l3-real-b.
Co-located: one runner calls both in the same target directory, with distinct
logs, timing files and TMPDIR. The script is unchanged on disk; only the
measurement function is replaced in-memory. Each original cargo command is
recorded, the quiet output flag is removed, compiler JSON added; selection,
filter, package/features, recipe, profile, test sequence, and capability setup
are unchanged. No extra Cargo invocations. Each executed target is obtained
from Cargo's compiler-artifact records, then exact libtest inventory is listed
with original filter and ignored inventory separately; measured output must
match all test names/statuses and summary, no missing or extra target.
Ignored items are recorded explicitly, never counted as fresh passes.
Non-Cargo worker E2E requires all six actual proof markers and zero exit.
All step names and original command arrays must match ci_shards and real
timing receipts. Original real prebuild/setcap and worker helper rebuild stay
intact; individual checks prove helper capability before real execution.
Compile freshness counts are compiler-artifact event counts, not rustc
invocation counts; number of Cargo commands remains the same.

Do not compare receipts from different images/toolchains/lock/tree/cache
conditions. After all three jobs are green, download the three exact receipt
artifacts from the authenticated same run (not a name search across runs).
Offline, on verified candidate checkout, run:
python3 -B tools/ci_colocated_pair.py compare sim.json real.json pair.json
The comparator fails closed on different group/step/command/test/worker
proof inventory. Compare selected exact API job IDs and started_at/completed_at
against same run created_at: queue delay per job, traditional sum of runner
durations vs one co-located duration, wall critical span=max end-min start
(and run creation to completion separately); script seconds don't include
runner setup. All three jobs execute the real tests, no separate compare job.

Only measured data can justify changing production matrix and required gate
mapping atomically. Time and test equivalence are NOT_RUN for this candidate.
Possible issues: full pair could run longer than independent lanes, cache/image
mismatch, parser differences on Cargo output, ignored targets, leftover global
test state or test nondeterminism. A failed measurement does not authorize
skipping any tests. For eventual production switch validate warm target and
sccache behavior separately and preserve nightly full backstop.

## 2026-12-27 worker fixture path boundary

Run 52113698633 sim passed, while both real and pair reached the original
worker suite and timed out starting its replacement daemon after the first
local worker PASS. The runner temporary root plus nested diagnostic TMPDIR
makes the replacement owner data/ctl.sock pathname 109 bytes (one-byte NUL
required), exceeding Linux sockaddr_un.sun_path 108. The authority and original
paths are 107 and 106 bytes, respectively. Actual daemon stderr was not retained;
this arithmetic and identical failure points strongly support, but do not prove,
the exact historical bind error. A short unique owner-private /tmp per group
preserves fixture isolation, and is removed by TemporaryDirectory. It does not
alter test commands, gates, timeouts, or original worker code. The worker-only
smoke must pass native pathname boundary checks and all six original worker
proof markers before repeating any full-shard comparison. No full comparison
result is claimed from the failed run.
