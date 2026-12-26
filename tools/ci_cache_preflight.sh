#!/usr/bin/env bash
# Only choose the compiler wrapper before compilation. Never retry a failed
# build or test as "uncached"; a real compiler/test failure still fails CI.
set -euo pipefail
: "${GITHUB_ENV:?must run in a GitHub Actions step}"
: "${CACHE_SETUP_OUTCOME:?cache setup outcome required}"

# First confirm the installed compiler is independently usable. This must
# fail the job rather than masquerade as a transient cache service outage.
timeout --kill-after=5s 30s rustc -vV

# The wrapper's first rustc invocation starts its server and checks remote
# storage. A plain rustc version check does not exercise that path.
if [[ "$CACHE_SETUP_OUTCOME" == success ]] &&
   timeout --kill-after=5s 30s sccache rustc -vV >/dev/null 2>&1; then
    printf 'RUSTC_WRAPPER=sccache\n' >> "$GITHUB_ENV"
    echo "Compiler cache startup probe passed."
else
    # No dynamic fallback during actual compilation. Keep all existing
    # compile/test steps and their original exit status with plain rustc.
    printf 'RUSTC_WRAPPER=\n' >> "$GITHUB_ENV"
    echo "::warning::Compiler cache setup/startup unavailable; running this job without a compiler wrapper."
fi
