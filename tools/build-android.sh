#!/usr/bin/env bash
# 构建 Android 应用（不用 Gradle）：核心交叉编译成 libnexus_android.so，外壳用 javac、d8、aapt2 打包。
# 默认 debug 使用 target/android/debug.keystore，只产出 target/android/nexus-debug.apk。
# 设置 NEXUS_ANDROID_SIGNING=release 时必须提供外部发布签名材料，只产出 target/android/nexus-release.apk；
# 缺材料或校验失败在任何编译/写入最终 APK 前失败，绝不回退 debug、绝不生成密钥。
#
# 用法：tools/build-android.sh [x86_64|arm64-v8a ...]     默认 x86_64（redroid）
# 需要：ANDROID_HOME（platforms;android-34、build-tools;34.0.0、ndk）、JDK 17、rustup 的 Android 目标、Node.js 和 npm。
# 产物：target/android/nexus-debug.apk 或 target/android/nexus-release.apk，target/android/<abi>/nexus
set -euo pipefail
cd "$(dirname "$0")/.."
ABIS=("${@:-x86_64}")
SDK=${ANDROID_HOME:-$HOME/android-sdk}
NDK=${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* | sort -V | tail -1)}
BT=${ANDROID_BUILD_TOOLS:-$(ls -d "$SDK"/build-tools/* | sort -V | tail -1)}
JAR=$SDK/platforms/android-34/android.jar
API=26
LLVM=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
OUT=target/android
MANAGEMENT=apps/nexus-management

# 一开始就移除遗留的旧混合产物路径；结束时断言它不存在。
rm -f "$OUT/nexus.apk"

# 签名模式：未设置（环境变量完全不存在）为 debug；显式空串或其它值都是 signing_mode_invalid。
if [ "${NEXUS_ANDROID_SIGNING+x}" != x ]; then
  SIGNING_MODE=debug
else
  case "${NEXUS_ANDROID_SIGNING}" in
    debug|release) SIGNING_MODE="$NEXUS_ANDROID_SIGNING" ;;
    *)
      echo "android build failed: invalid NEXUS_ANDROID_SIGNING (expected debug or release)" >&2
      exit 2
      ;;
  esac
fi
# 签名材料只保存在未 export 的 shell 变量中；进行任何第三方构建前从子进程环境移除。
RELEASE_KS_PATH="${NEXUS_ANDROID_KEYSTORE_PATH:-}"
RELEASE_ALIAS="${NEXUS_ANDROID_KEY_ALIAS:-}"
RELEASE_STORE_PASS="${NEXUS_ANDROID_KEYSTORE_PASSWORD:-}"
RELEASE_KEY_PASS="${NEXUS_ANDROID_KEY_PASSWORD:-}"
RELEASE_CERT_SHA256="${NEXUS_ANDROID_CERT_SHA256:-}"
unset NEXUS_ANDROID_SIGNING NEXUS_ANDROID_KEYSTORE_PATH NEXUS_ANDROID_KEY_ALIAS \
  NEXUS_ANDROID_KEYSTORE_PASSWORD NEXUS_ANDROID_KEY_PASSWORD NEXUS_ANDROID_CERT_SHA256 || true

# 版本来自 Cargo.toml 的 [workspace.package] version；非法版本在编译前退出 2。
if ! version_json=$(python3 tools/android_release.py version-info --cargo-toml Cargo.toml); then
  exit 2
fi
VERSION_NAME=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["version"])' "$version_json")
VERSION_CODE=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["version_code"])' "$version_json")

if [ "$SIGNING_MODE" = debug ]; then
  # debug 忽略任何发布签名环境变量；不打印值。
  if [ -n "$RELEASE_KS_PATH" ] || [ -n "$RELEASE_ALIAS" ] \
     || [ -n "$RELEASE_STORE_PASS" ] || [ -n "$RELEASE_KEY_PASS" ] \
     || [ -n "$RELEASE_CERT_SHA256" ]; then
    echo "ignoring release signing environment in debug mode" >&2
  fi
  KS_PATH="$OUT/debug.keystore"
  ALIAS=debug
  STORE_PASS=android
  KEY_PASS=android
  FINAL="$OUT/nexus-debug.apk"
else
  # release：先验证所有签名材料，全部通过前不编译、不生成 debug.keystore、不写任何 APK。
  missing=()
  [ -n "$RELEASE_KS_PATH" ] || missing+=(NEXUS_ANDROID_KEYSTORE_PATH)
  [ -n "$RELEASE_ALIAS" ] || missing+=(NEXUS_ANDROID_KEY_ALIAS)
  [ -n "$RELEASE_STORE_PASS" ] || missing+=(NEXUS_ANDROID_KEYSTORE_PASSWORD)
  [ -n "$RELEASE_KEY_PASS" ] || missing+=(NEXUS_ANDROID_KEY_PASSWORD)
  [ -n "$RELEASE_CERT_SHA256" ] || missing+=(NEXUS_ANDROID_CERT_SHA256)
  if [ "${#missing[@]}" -gt 0 ]; then
    echo "signing_material_missing: missing required environment: ${missing[*]}" >&2
    exit 2
  fi
  if ! python3 - "$RELEASE_CERT_SHA256" <<'PY' >/dev/null 2>&1
import re, sys
v = sys.argv[1].replace(":", "")
sys.exit(0 if re.fullmatch(r"[0-9a-fA-F]{64}", v) else 1)
PY
  then
    echo "signing_material_invalid: NEXUS_ANDROID_CERT_SHA256 must be 64 hex characters (optional colons)" >&2
    exit 2
  fi
  KS_PATH="$RELEASE_KS_PATH"
  ALIAS="$RELEASE_ALIAS"
  STORE_PASS="$RELEASE_STORE_PASS"
  KEY_PASS="$RELEASE_KEY_PASS"
  if [[ "$KS_PATH" != /* ]]; then
    echo "signing_material_invalid: keystore path must be absolute" >&2
    exit 2
  fi
  if [ ! -e "$KS_PATH" ]; then
    echo "signing_material_missing: keystore path does not exist" >&2
    exit 2
  fi
  if [ -L "$KS_PATH" ] || [ ! -f "$KS_PATH" ]; then
    echo "signing_material_invalid: keystore path must be a regular file, not a symlink or directory" >&2
    exit 2
  fi
  perm=$(stat -c '%a' "$KS_PATH")
  if [ "$(( 8#$perm & 8#077 ))" -ne 0 ]; then
    echo "signing_material_invalid: keystore file permissions must not allow group/other access (expected 0600)" >&2
    exit 2
  fi
  real_path=$(realpath -e -- "$KS_PATH" 2>/dev/null || true)
  repo_root=$(realpath -e -- .)
  if [ -z "$real_path" ] || [ "$real_path" = "$repo_root" ] || [[ "$real_path" == "$repo_root"/* ]]; then
    echo "signing_material_invalid: keystore path must be outside the repository" >&2
    exit 2
  fi
  alias_bytes=$(printf '%s' "$ALIAS" | wc -c | tr -d ' ')
  if [ "$alias_bytes" -lt 1 ] || [ "$alias_bytes" -gt 256 ]; then
    echo "signing_material_invalid: NEXUS_ANDROID_KEY_ALIAS must be 1..256 bytes" >&2
    exit 2
  fi
  if [ "$KEY_PASS" != "$STORE_PASS" ]; then
    echo "signing_material_invalid: PKCS12 key password must match store password" >&2
    exit 2
  fi
  if ! env NEXUS_ANDROID_KEYSTORE_PASSWORD="$STORE_PASS" keytool -list -alias "$ALIAS" -keystore "$KS_PATH" \
       -storepass:env NEXUS_ANDROID_KEYSTORE_PASSWORD >/dev/null 2>&1; then
    echo "signing_material_invalid: keystore alias or password verification failed" >&2
    exit 2
  fi
  if ! env NEXUS_ANDROID_KEYSTORE_PASSWORD="$STORE_PASS" NEXUS_ANDROID_KEY_PASSWORD="$KEY_PASS" \
       keytool -certreq -alias "$ALIAS" -keystore "$KS_PATH" \
       -storepass:env NEXUS_ANDROID_KEYSTORE_PASSWORD -keypass:env NEXUS_ANDROID_KEY_PASSWORD \
       -file /dev/null >/dev/null 2>&1; then
    echo "signing_material_invalid: key password verification failed" >&2
    exit 2
  fi
  FINAL="$OUT/nexus-release.apk"
fi

npm --prefix "$MANAGEMENT" ci --prefer-offline --no-audit --no-fund
npm --prefix "$MANAGEMENT" run build
rm -rf "$OUT/apk" && mkdir -p "$OUT/apk/lib" "$OUT/classes"

for abi in "${ABIS[@]}"; do
  case $abi in
    x86_64) triple=x86_64-linux-android ;;
    arm64-v8a) triple=aarch64-linux-android ;;
    *) echo "不认识的 ABI：$abi"; exit 1 ;;
  esac
  up=$(echo "$triple" | tr 'a-z-' 'A-Z_')
  export "CARGO_TARGET_${up}_LINKER=$LLVM/${triple}${API}-clang"
  export "CC_${triple//-/_}=$LLVM/${triple}${API}-clang"
  export "AR_${triple//-/_}=$LLVM/llvm-ar"
  cargo build --release --target "$triple" -p nexus-android -p nexus-cli --bin nexus --lib
  mkdir -p "$OUT/apk/lib/$abi" "$OUT/$abi"
  cp "target/$triple/release/libnexus_android.so" "$OUT/apk/lib/$abi/"
  cp "target/$triple/release/nexus" "$OUT/$abi/nexus"
  "$LLVM/llvm-strip" "$OUT/apk/lib/$abi/libnexus_android.so" "$OUT/$abi/nexus"
  clash_bin="${CLASH_RS_DIR:-target/clash-rs}/$abi/libclashrs.so"
  if [ -f "$clash_bin" ]; then
    cp "$clash_bin" "$OUT/apk/lib/$abi/libclashrs.so"
    "$LLVM/llvm-strip" "$OUT/apk/lib/$abi/libclashrs.so" 2>/dev/null || true
    echo "已打包本地代理引擎：$clash_bin"
  fi
done

javac -nowarn -Xlint:-options -source 8 -target 8 -bootclasspath "$JAR" -classpath "$JAR" -d "$OUT/classes" \
  $(find android/src -name '*.java')
"$BT/d8" --min-api $API --lib "$JAR" --output "$OUT/apk" $(find "$OUT/classes" -name '*.class')
"$BT/aapt2" compile --dir android/res -o "$OUT/resources.zip"
"$BT/aapt2" link -o "$OUT/unsigned.apk" --manifest android/AndroidManifest.xml -I "$JAR" \
  --min-sdk-version $API --target-sdk-version 34 --version-code "$VERSION_CODE" --version-name "$VERSION_NAME" "$OUT/resources.zip"
# 把 dex 和本地库加进 aapt2 给出的包（不依赖 zip 命令）。
python3 - "$OUT/unsigned.apk" "$OUT/apk" "$MANAGEMENT/dist" <<'PY'
import os, sys, zipfile
apk, root, management = sys.argv[1:]
with zipfile.ZipFile(apk, "a", zipfile.ZIP_DEFLATED) as z:
    for d, _, files in os.walk(root):
        for f in sorted(files):
            path = os.path.join(d, f)
            z.write(path, os.path.relpath(path, root))
    for d, _, files in os.walk(management):
        for f in sorted(files):
            path = os.path.join(d, f)
            z.write(path, f"assets/management/{os.path.relpath(path, management)}")
PY
"$BT/zipalign" -f -p 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"
if [ "$SIGNING_MODE" = debug ]; then
  KEY=$OUT/debug.keystore
  [ -f "$KEY" ] || env NEXUS_ANDROID_KEYSTORE_PASSWORD="$STORE_PASS" NEXUS_ANDROID_KEY_PASSWORD="$KEY_PASS" \
    keytool -genkeypair -keystore "$KEY" -storepass:env NEXUS_ANDROID_KEYSTORE_PASSWORD \
    -keypass:env NEXUS_ANDROID_KEY_PASSWORD -alias debug \
    -dname "CN=Nexus Debug" -keyalg RSA -keysize 2048 -validity 10000 >/dev/null 2>&1
fi
env NEXUS_ANDROID_KEYSTORE_PASSWORD="$STORE_PASS" NEXUS_ANDROID_KEY_PASSWORD="$KEY_PASS" \
  "$BT/apksigner" sign --ks "$KS_PATH" --ks-key-alias "$ALIAS" \
  --ks-pass env:NEXUS_ANDROID_KEYSTORE_PASSWORD --key-pass env:NEXUS_ANDROID_KEY_PASSWORD \
  --out "$FINAL" "$OUT/aligned.apk"
if [ -e "$OUT/nexus.apk" ]; then
  echo "android build failed: stale nexus.apk path was written" >&2
  exit 1
fi
echo "[android] signing=$SIGNING_MODE version=$VERSION_NAME versionCode=$VERSION_CODE output=$FINAL" >&2
echo "$FINAL"
