#!/usr/bin/env bash
set -euo pipefail

# Build standalone Nexus Forest Android app (link.bewith.nexus.forest).
# Optionally copies prebuilt libnexus_android.so from target/<triple>/release/ into jniLibs/.
# Usage:
#   bash tools/build-android-forest.sh [--with-so] [--tests]

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
APP_DIR="$ROOT/android-forest"
WITH_SO=0
RUN_TESTS=1

for arg in "$@"; do
  case "$arg" in
    --with-so) WITH_SO=1 ;;
    --no-tests) RUN_TESTS=0 ;;
    *) echo "Unknown flag: $arg" >&2; exit 2 ;;
  esac
done

if [[ "$WITH_SO" -eq 1 ]]; then
  copy_so() {
    local src="$1" abi="$2"
    if [[ -f "$src" ]]; then
      mkdir -p "$APP_DIR/app/src/main/jniLibs/$abi"
      cp "$src" "$APP_DIR/app/src/main/jniLibs/$abi/libnexus_android.so"
      echo "Copied $src -> jniLibs/$abi/libnexus_android.so"
    fi
  }
  copy_so "$ROOT/target/aarch64-linux-android/release/libnexus_android.so" "arm64-v8a"
  copy_so "$ROOT/target/x86_64-linux-android/release/libnexus_android.so" "x86_64"
fi

TASKS=(assembleDebug)
if [[ "$RUN_TESTS" -eq 1 ]]; then
  TASKS=(testDebugUnitTest assembleDebug)
fi

cd "$APP_DIR"
gradle --no-daemon "${TASKS[@]}"
echo "APK: $APP_DIR/app/build/outputs/apk/debug/app-debug.apk"
