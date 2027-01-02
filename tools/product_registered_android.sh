#!/usr/bin/env bash
# Dedicated last Product scenario. Uses an exact checkout + existing native artifacts;
# never publishes a test APK, uses release keys, or changes the production checkout.
set -euo pipefail
cd "$(dirname "$0")/.."
test "${GITHUB_ACTIONS:-}" = true
test "$(git rev-parse HEAD)" = "$GITHUB_SHA"
test "${NEXUS_ANDROID_SIGNING:-debug}" = debug
root="$PWD"
prod="$root/target/android/nexus-debug.apk"
prod_digest=$(sha256sum "$prod" | cut -d' ' -f1)
private=$(mktemp -d "$RUNNER_TEMP/registered-product.XXXXXX")
chmod 700 "$private"
readonly tlsdir="$private/tls"
build="$private/tree"
fixture_pid=
emulator_pid=
cleanup() {
  status=$?
  trap - EXIT
  if test -n "$emulator_pid"; then kill "$emulator_pid" 2>/dev/null || true; wait "$emulator_pid" 2>/dev/null || true; fi
  if test -n "$fixture_pid"; then sudo kill "$fixture_pid" 2>/dev/null || true; wait "$fixture_pid" 2>/dev/null || true; fi
  if test -d "$build"; then git worktree remove --force "$build" || status=1; fi
  rm -rf "$private" || status=1
  if test -e "$private" || test -L "$private"; then echo REGISTERED_PRODUCT_CLEANUP_FAILED; status=1; fi
  test "$(sha256sum "$prod" | cut -d' ' -f1)" = "$prod_digest" || status=1
  git diff --exit-code -- android/AndroidManifest.xml android/res/xml/network_security_config.xml || status=1
  receipt_args=()
  if test "$status" -eq 0; then receipt_args+=(--expect-success); fi
  python3 tools/check_android_registered_product_receipt.py target/registered-android/report.json "${receipt_args[@]}" || status=1
  exit "$status"
}
trap cleanup EXIT
mkdir -p target/registered-android
printf '%s\n' '{"diagnostic_only":true,"status":"NOT_RUN","jobs":[{"job":"registered-good","instrumentation":"NOT_RUN","disk":"NOT_RUN"},{"job":"registered-leaf","instrumentation":"NOT_RUN","disk":"NOT_RUN"},{"job":"registered-corrupt","instrumentation":"NOT_RUN","disk":"NOT_RUN"},{"job":"registered-revoked","instrumentation":"NOT_RUN","disk":"NOT_RUN"},{"job":"registered-cancel","instrumentation":"NOT_RUN","disk":"NOT_RUN"},{"job":"registered-wrong-profile","instrumentation":"NOT_RUN","disk":"NOT_RUN"}]}' > target/registered-android/report.json
# Host-only synthetic DNS and TCP server, no external download.
mkdir -m 700 "$tlsdir"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=DisposableScopeCA -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$tlsdir/ca.key" -out "$tlsdir/ca.pem" 2>/dev/null
for mode in GOOD WRONG_HOST ALTERNATE_LEAF; do
  name=scope-fixture.test
  if test "$mode" = WRONG_HOST; then name=wrong-fixture.test; fi
  openssl req -newkey rsa:2048 -nodes -subj "/CN=$name" -keyout "$tlsdir/$mode.key" -out "$tlsdir/$mode.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' "$name" > "$tlsdir/$mode.ext"
  openssl x509 -req -days 1 -in "$tlsdir/$mode.csr" -CA "$tlsdir/ca.pem" -CAkey "$tlsdir/ca.key" -CAcreateserial -extfile "$tlsdir/$mode.ext" -out "$tlsdir/$mode.pem" 2>/dev/null
done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=scope-fixture.test -addext 'subjectAltName=DNS:scope-fixture.test' -keyout "$tlsdir/UNTRUSTED.key" -out "$tlsdir/UNTRUSTED.pem" 2>/dev/null
leaf_pin=$(openssl x509 -in "$tlsdir/GOOD.pem" -outform DER | openssl dgst -sha256 -binary | base64 -w0)
alternate_pin=$(openssl x509 -in "$tlsdir/ALTERNATE_LEAF.pem" -outform DER | openssl dgst -sha256 -binary | base64 -w0)
test "$leaf_pin" != "$alternate_pin"
openssl verify -CAfile "$tlsdir/ca.pem" -purpose sslserver -verify_hostname scope-fixture.test "$tlsdir/GOOD.pem" "$tlsdir/ALTERNATE_LEAF.pem"
git worktree add --detach "$build" "$GITHUB_SHA"
python3 tools/prepare_android_registered_fixture.py --diagnostic-only --checkout "$build" --ca "$tlsdir/ca.pem"
test "$(git -C "$build" rev-parse HEAD)" = "$GITHUB_SHA"
"$ANDROID_HOME/build-tools/34.0.0/apksigner" verify "$prod"
bt="$ANDROID_HOME/build-tools/34.0.0"
jar="$ANDROID_HOME/platforms/android-34/android.jar"
mkdir "$private/probe" "$private/dex"
javac -nowarn -Xlint:-options -source 8 -target 8 -bootclasspath "$jar" \
  -classpath "$jar:$root/target/android/classes" -d "$private/probe" \
  "$build/android/src/link/bewith/nexus/RegisteredWorkspaceProbe.java"
mapfile -d '' classes < <(find "$root/target/android/classes" "$private/probe" -name '*.class' -print0)
test "${#classes[@]}" -gt 0
"$bt/d8" --min-api 26 --lib "$jar" --output "$private/dex" "${classes[@]}"
"$bt/aapt2" compile --dir "$build/android/res" -o "$private/resources.zip"
version_json=$(python3 tools/android_release.py version-info --cargo-toml Cargo.toml)
version_name=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["version"])' "$version_json")
version_code=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["version_code"])' "$version_json")
"$bt/aapt2" link -o "$private/unsigned.apk" --manifest "$build/android/AndroidManifest.xml" -I "$jar" \
  --min-sdk-version 26 --target-sdk-version 34 --version-code "$version_code" --version-name "$version_name" "$private/resources.zip"
# Only existing APK native libraries and assets are reused, byte-for-byte.
python3 - "$prod" "$private/unsigned.apk" "$private/dex" <<'PY'
import pathlib,re,sys,zipfile
src,dst,dex=sys.argv[1:]
with zipfile.ZipFile(src) as p, zipfile.ZipFile(dst,"a",zipfile.ZIP_DEFLATED) as t:
    names=[n for n in p.namelist() if n.startswith(("lib/","assets/management/")) and not n.endswith("/")]
    assert len(names)==len(set(names)) and "lib/x86_64/libnexus_android.so" in names
    assert not any("registered_fixture_ca" in n for n in p.namelist())
    for n in names: t.writestr(n,p.read(n))
    for f in sorted(pathlib.Path(dex).glob("*.dex")):
        assert re.fullmatch(r"classes(?:[2-9][0-9]*|1[0-9]+)?\.dex",f.name)
        t.write(f,f.name)
    assert "classes.dex" in t.namelist()
PY
"$bt/zipalign" -f -p 4 "$private/unsigned.apk" "$private/aligned.apk"
# Separate ephemeral signing key; never touch or read production/release signing key.
keytool -genkeypair -keystore "$private/fixture.keystore" -storepass android -keypass android \
  -alias debug -dname "CN=Nexus Registered Product TEST ONLY" -keyalg RSA -keysize 2048 -validity 1 >/dev/null 2>&1
"$bt/apksigner" sign --ks "$private/fixture.keystore" --ks-key-alias debug \
  --ks-pass pass:android --key-pass pass:android --out "$private/registered-fixture.apk" "$private/aligned.apk"
"$bt/apksigner" verify "$private/registered-fixture.apk"
python3 - "$prod" "$private/registered-fixture.apk" <<'PY'
import sys,zipfile
with zipfile.ZipFile(sys.argv[1]) as p, zipfile.ZipFile(sys.argv[2]) as t:
    def assets(z):
        return {n for n in z.namelist() if n.startswith(("lib/","assets/management/")) and not n.endswith("/")}
    assert assets(p)==assets(t)
    assert all(p.read(n)==t.read(n) for n in assets(p))
    assert not any("registered_fixture_ca" in n for n in p.namelist())
    assert any("registered_fixture_ca" in n for n in t.namelist())
PY
test "$(sha256sum "$prod" | cut -d' ' -f1)" = "$prod_digest"
host=$(ip -4 route get 192.0.2.1 | awk '{for(i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}')
test -n "$host"
adb="$ANDROID_HOME/platform-tools/adb"
sudo python3 -u tools/android_confirmation_scope_fixture.py --host "$host" --tls-dir "$tlsdir" --ready "$private/ready" --adb "$adb" --ui-marker "$private/ui-before-tls" > "$private/fixture.log" 2>&1 &
fixture_pid=$!
for i in $(seq 1 50); do test -s "$private/ready" && break; sleep .2; done
test -s "$private/ready"
read -r port tls_port bad_host_port untrusted_port alternate_leaf_port < <(cat "$private/ready"; echo)
accel=()
if ! "$ANDROID_HOME/emulator/emulator" -accel-check; then
  export ANDROID_I_WANT_MY_TCG=yes
  accel=(-accel off)
fi
"$adb" start-server
# Prior regular scenarios have ended and the original emulator exited.
# Wipe the same disposable AVD before restarting with controlled DNS.
"$ANDROID_HOME/emulator/emulator" -avd Nexus_API34 -port 5554 -wipe-data -no-window -no-snapshot -no-audio -no-boot-anim -no-metrics -gpu swiftshader -memory 2048 -cores 2 -dns-server "$host" "${accel[@]}" > "$private/emulator.log" 2>&1 &
emulator_pid=$!
deadline=$((SECONDS + 900))
while true; do
  if ! kill -0 "$emulator_pid" 2>/dev/null || (( SECONDS >= deadline )); then exit 1; fi
  if boot=$(timeout 5 "$adb" -s emulator-5554 shell getprop sys.boot_completed 2>/dev/null) && test "${boot//$'\r'/}" = 1; then break; fi
  sleep 3
done
# Exercise real NetworkMonitor HTTP validation against the isolated host fixture.
# Never mark a network validated, disable validation, or alter admission rules.
"$adb" -s emulator-5554 shell svc data disable
"$adb" -s emulator-5554 shell svc wifi disable
"$adb" -s emulator-5554 shell settings put global captive_portal_mode 1
# Modular Android NetworkMonitor gets mUseHttps from DeviceConfig, not
# Settings.Global. Configure the intended real HTTP-only fixture before creating
# the new Wi-Fi NetworkMonitor; this does not disable validation or grant VALIDATED.
"$adb" -s emulator-5554 shell device_config put connectivity captive_portal_use_https 0
test "$("$adb" -s emulator-5554 shell device_config get connectivity captive_portal_use_https | tr -d '\r')" = 0
"$adb" -s emulator-5554 shell settings put global captive_portal_http_url "http://$host:$port/scope-validation"
"$adb" -s emulator-5554 shell settings put global private_dns_mode off
"$adb" -s emulator-5554 shell svc wifi enable
for i in $(seq 1 90); do grep -Fxq VALIDATION_FIXTURE_HTTP_204 "$private/fixture.log" && break; sleep 1; done
grep -Fxq VALIDATION_FIXTURE_HTTP_204 "$private/fixture.log" || { echo 'NOT_RUN: Android validation fixture not reached'; exit 1; }
leaf_pin=$(openssl x509 -in "$tlsdir/GOOD.pem" -outform DER | openssl dgst -sha256 -r | awk '{print $1}')
rc=0
python3 -u tools/android_registered_source_e2e.py --serial emulator-5554 --relay-host "$host" \
  --adb "$adb" --sdk "$ANDROID_HOME" --apk "$private/registered-fixture.apk" \
  --bin target/release/nexus --android-bin target/android/x86_64/nexus \
  --relay-bin target/release/examples/local_relay --tls-port "$tls_port" --alternate-port "$alternate_leaf_port" \
  --leaf-sha256 "$leaf_pin" --fixture-log "$private/fixture.log" --report target/registered-android/report.json \
  > "$private/harness.log" 2>&1 || rc=$?
printf 'REGISTERED_SOURCE_FIXTURE_EXIT=%s\n' "$rc"
exit "$rc"
