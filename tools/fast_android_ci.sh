#!/usr/bin/env bash
# Runs only on a disposable hosted runner; never accepts a device serial.
set -euo pipefail
mode=${1:?choose apk, profiles, approval, notice, or both}
case "$mode" in apk|profiles|approval|notice|both) ;; *) exit 2 ;; esac
if [[ "$mode" != apk ]]; then
  test "${GITHUB_ACTIONS:-}" = true
  if [[ "$mode" = profiles || "$mode" = both ]]; then grep -Fq -- --profile-enrollment tools/android_enrollment_e2e.py; fi
  if [[ "$mode" = approval || "$mode" = both ]]; then grep -Fq -- --delegated-approval tools/android_enrollment_e2e.py; fi
  if [[ "$mode" = notice ]]; then grep -Fq -- --delegated-notice tools/android_enrollment_e2e.py; fi
fi
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK is required}}
manager=$(find -L "$sdk/cmdline-tools" -path '*/bin/sdkmanager' -type f | sort -V | tail -1)
test -x "$manager"
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk"
export ANDROID_NDK_HOME="$sdk/ndk/27.3.13750724"
export ANDROID_BUILD_TOOLS="$sdk/build-tools/34.0.0"
export PATH="$sdk/platform-tools:$PATH"
(set +o pipefail; yes | "$manager" --sdk_root="$sdk" --licenses >/dev/null)
packages=('platform-tools' 'platforms;android-34' 'build-tools;34.0.0' 'ndk;27.3.13750724')
if [[ "$mode" != apk ]]; then packages+=('emulator' 'system-images;android-34;google_apis;x86_64'); fi
"$manager" --sdk_root="$sdk" "${packages[@]}"
tools/build-android.sh x86_64
test -s target/android/nexus-debug.apk
if [[ "$mode" = apk ]]; then exit 0; fi

export ANDROID_AVD_HOME="$RUNNER_TEMP/fast-acceptance-avd"
mkdir -p "$ANDROID_AVD_HOME"
"${manager%/*}/avdmanager" create avd -n Nexus_Fast_API34 -p "$ANDROID_AVD_HOME/Nexus_Fast_API34.avd" \
  -k 'system-images;android-34;google_apis;x86_64' <<< no
accel=()
if test -c /dev/kvm; then sudo chmod a+rw /dev/kvm; fi
if ! "$sdk/emulator/emulator" -accel-check; then
  export ANDROID_I_WANT_MY_TCG=yes
  accel=(-accel off)
fi
adb start-server
test -z "$(adb devices | awk 'NR>1 && NF {print $1}')"
"$sdk/emulator/emulator" -avd Nexus_Fast_API34 -port 5554 \
  -no-window -no-snapshot -no-audio -no-boot-anim -no-metrics -gpu swiftshader \
  -memory 2048 -cores 2 "${accel[@]}" >target/fast-android-emulator.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT

# Let emulator boot while compiling the two host fixtures.
cargo build --locked --release -p nexus-cli --bin nexus
cargo build --locked --release -p nexus-fabric-iroh --example local_relay
until [[ "$(timeout 4 adb -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null | tr -d '\r' || true)" = 1 ]]; do
  if ! kill -0 "$pid" 2>/dev/null || (( SECONDS >= 1200 )); then
    tail -80 target/fast-android-emulator.log
    exit 1
  fi
  sleep 2
done
adb -s emulator-5554 shell settings put global captive_portal_mode 0
relay_host=$(ip -4 route get 192.0.2.1 | awk '{for(i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
test -n "$relay_host"

run_one() {
  python3 -u tools/android_enrollment_e2e.py "$1" --serial emulator-5554 \
    --relay-host "$relay_host" --bin target/release/nexus \
    --relay-bin target/release/examples/local_relay 2>&1 | tee "target/fast-android-$2.log"
}
status=0
if [[ "$mode" = profiles || "$mode" = both ]]; then run_one --profile-enrollment profiles || status=1; fi
if [[ "$mode" = approval || "$mode" = both ]]; then run_one --delegated-approval approval || status=1; fi
if [[ "$mode" = notice ]]; then run_one --delegated-notice notice || status=1; fi
exit "$status"
