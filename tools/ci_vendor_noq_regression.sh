#!/usr/bin/env bash
set -euo pipefail
# The crate is excluded from the workspace. An exact name and positive
# executed-test count prevent a silently stale filter from passing.
name=tests::multipath::nexus_interactive_duplicate_delivered_once_and_datagram_priority_not_duplicated
if output=$(CARGO_TERM_COLOR=never CARGO_TARGET_DIR=target/vendor-noq-proto cargo test --locked --quiet --manifest-path vendor/noq-proto/Cargo.toml --lib "$name" -- --exact 2>&1); then
  printf '%s\n' "$output"
else
  printf '%s\n' "$output" >&2
  exit 1
fi
grep -Fxq 'running 1 test' <<< "$output"
grep -Eq '^test result: ok\. 1 passed; 0 failed; 0 ignored;' <<< "$output"
