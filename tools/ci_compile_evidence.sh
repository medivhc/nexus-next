#!/usr/bin/env bash
# Optional compile-only diagnostic. The original Cargo command remains the
# authority for its exit status. Never retry/fallback after it has started.
compile_evidence_ready() {
  local dir=$1 report=$2
  [[ -n "${RUNNER_TEMP:-}" && "$dir" == "$RUNNER_TEMP"/nexus-ci-compile-evidence.* &&
     -d "$dir" && ! -L "$dir" && ! -e "$dir/$report" && ! -L "$dir/$report" &&
     -r tools/ci_cargo_evidence.py ]]
}

run_ci_command() {
  local name=$1; shift
  local report=""
  if [[ "${CI_GROUP:-}" == build && "${GITHUB_ACTIONS:-}" == true &&
        "${NEXUS_CI_COMPILE_EVIDENCE:-}" == 1 ]]; then
    case "$name" in
      "构建运行二进制")
        if [[ $# == 7 && "$1" == cargo && "$2" == build && "$3" == --quiet &&
              "$4" == -p && "$5" == nexus-cli && "$6" == --bin && "$7" == nexus ]]; then
          report=helper.json
        else
          echo "Compile evidence unavailable: helper command changed; executing original" >&2
        fi
        ;;
      "编译测试")
        if [[ $# == 4 && "$1" == cargo && "$2" == test && "$3" == --no-run && "$4" == --quiet ]]; then
          report=tests.json
        else
          echo "Compile evidence unavailable: test command changed; executing original" >&2
        fi
        ;;
    esac
  fi
  if [[ -n "$report" ]]; then
    local dir="${NEXUS_CI_COMPILE_EVIDENCE_DIR:-}"
    # The workflow supplies a new mktemp directory outside target/cache.
    # Do not reuse a prior sidecar or silently broaden command/target scope.
    if compile_evidence_ready "$dir" "$report"; then
      python3 -B tools/ci_cargo_evidence.py --hosted-safe-output --report "$dir/$report" -- "$@"
      return $?
    fi
    echo "Compile evidence unavailable: no fresh diagnostic path; executing original" >&2
  fi
  "$@"
}
