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
stage_since=$SECONDS
stage() {
  local elapsed=$((SECONDS - stage_since))
  printf 'NEXUS_FAST_ANDROID_STAGE %s %ss\n' "$1" "$elapsed"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then printf '| %s | %ss |\n' "$1" "$elapsed" >> "$GITHUB_STEP_SUMMARY"; fi
  stage_since=$SECONDS
}
reuse=${NEXUS_ANDROID_EXPERIMENT_SAME_RUN:-0}
if [[ "$reuse" = 1 ]]; then
  test "${GITHUB_ACTIONS:-}" = true
  test "$mode" != apk
  fixtures=${RUNNER_TEMP:?}/nexus-fast-android-fixtures
  expected="$(git rev-parse HEAD) ${GITHUB_RUN_ID:?} ${GITHUB_RUN_ATTEMPT:?} ${ImageOS:?} ${ImageVersion:?} $(uname -m)"
  test "$(cat "$fixtures/source.txt")" = "$expected"
  (cd "$fixtures"; sha256sum --check --strict SHA256SUMS)
  mkdir -p target/android/x86_64 target/release/examples
  install -m 644 "$fixtures/nexus.apk" target/android/nexus.apk
  install -m 755 "$fixtures/nexus-android-x86_64" target/android/x86_64/nexus
  install -m 755 "$fixtures/nexus" target/release/nexus
  install -m 755 "$fixtures/local_relay" target/release/examples/local_relay
fi
stage input
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Android SDK is required}}
manager=$(find -L "$sdk/cmdline-tools" -path '*/bin/sdkmanager' -type f | sort -V | tail -1)
test -x "$manager"
export ANDROID_HOME="$sdk" ANDROID_SDK_ROOT="$sdk"
export ANDROID_NDK_HOME="$sdk/ndk/27.3.13750724"
export ANDROID_BUILD_TOOLS="$sdk/build-tools/34.0.0"
export PATH="$sdk/platform-tools:$PATH"
(set +o pipefail; yes | "$manager" --sdk_root="$sdk" --licenses >/dev/null)
packages=('platform-tools')
if [[ "$reuse" != 1 ]]; then packages+=('platforms;android-34' 'build-tools;34.0.0' 'ndk;27.3.13750724'); fi
if [[ "$mode" != apk ]]; then packages+=('emulator' 'system-images;android-34;google_apis;x86_64'); fi
"$manager" --sdk_root="$sdk" "${packages[@]}"
stage sdk
if [[ "$reuse" != 1 ]]; then tools/build-android.sh x86_64; stage apk_build; fi
test -s target/android/nexus.apk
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
if [[ "$reuse" != 1 ]]; then
  cargo build --locked --release -p nexus-cli --bin nexus
  stage host_cli
  cargo build --locked --release -p nexus-fabric-iroh --example local_relay
  stage relay
fi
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
stage emulator_ready

run_one() {
  python3 -u tools/android_enrollment_e2e.py "$1" --serial emulator-5554 \
    --relay-host "$relay_host" --bin target/release/nexus \
    --relay-bin target/release/examples/local_relay 2>&1 | tee "target/fast-android-$2.log"
}
status=0
if [[ "$mode" = profiles || "$mode" = both ]]; then run_one --profile-enrollment profiles || status=1; fi
if [[ "$mode" = approval || "$mode" = both ]]; then run_one --delegated-approval approval || status=1; fi
if [[ "$mode" = notice ]]; then run_one --delegated-notice notice || status=1; fi
stage selected_scenarios
exit "$status"
