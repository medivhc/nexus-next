#!/usr/bin/env bash
# 独立构建精简版 clash-rs（Apache-2.0，纯 ring TLS，裁掉 tun/tproxy/ssh/tailscale/onion/dashboard）。
# 将 RUSTC_BOOTSTRAP=1 与 clash-rs 的 rustls patch 完全隔离在独立构建目录，不污染 nexus-next 主 workspace。
#
# 用法：
#   tools/build-clash-rs.sh linux-x86_64
#   tools/build-clash-rs.sh android-x86_64
#   tools/build-clash-rs.sh android-arm64-v8a
#
# 产物：
#   linux-x86_64     -> target/clash-rs/linux-x86_64/clash-rs
#   android-x86_64   -> target/clash-rs/x86_64/libclashrs.so
#   android-arm64-v8a -> target/clash-rs/arm64-v8a/libclashrs.so
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${CLASH_RS_REPO:-https://github.com/ibigbug/clash-rs.git}"
REF="${CLASH_RS_REF:-v0.10.12}"
FEATURES="${CLASH_RS_FEATURES:-ring,shadowsocks,tuic,wireguard}"
SRC_DIR="${CLASH_RS_SRC_DIR:-$ROOT/target/clash-rs-src}"
OUT_ROOT="$ROOT/target/clash-rs"

TARGETS=("${@:-linux-x86_64}")

known=
if [[ "$REPO" == "https://github.com/ibigbug/clash-rs.git" && "$REF" == v0.10.12 ]]; then
  known=2f62452678211746348b97e72fee0e78b8dc1b40
fi
if [ ! -d "$SRC_DIR/.git" ]; then
  mkdir -p "$SRC_DIR"
  git -C "$SRC_DIR" init --quiet
fi
if [[ -n "$known" ]] && git -C "$SRC_DIR" cat-file -e "${known}^{commit}" 2>/dev/null; then
  commit="$known"
else
  fetched=false
  for attempt in 1 2 3; do
    if git -C "$SRC_DIR" fetch --depth 1 --no-tags -- "$REPO" "$REF"; then fetched=true; break; fi
    if [[ "$attempt" != 3 ]]; then sleep "$attempt"; fi
  done
  if [[ "$fetched" != true ]]; then
    echo "错误：获取锁定的 clash-rs 版本失败；不会回落到其他版本。" >&2
    exit 1
  fi
  commit="$(git -C "$SRC_DIR" rev-parse 'FETCH_HEAD^{commit}')"
  if [[ -n "$known" && "$commit" != "$known" ]]; then
    echo "错误：clash-rs 标签不再指向锁定提交，拒绝继续。" >&2
    exit 1
  fi
fi
git -C "$SRC_DIR" checkout -q --detach --force "$commit"

# 应用仓库内置的 clash-rs 补丁（如 D-1 Android 回环 UDP bind 修复）。
PATCH_DIR="$ROOT/tools/patches"
if [ -d "$PATCH_DIR" ]; then
  for patch in "$PATCH_DIR"/clash-rs-*.patch; do
    [ -f "$patch" ] || continue
    if git -C "$SRC_DIR" apply --reverse --check "$patch" 2>/dev/null; then
      echo "补丁已应用：$(basename "$patch")"
    else
      echo "正在应用补丁：$(basename "$patch")"
      git -C "$SRC_DIR" apply --check "$patch"
      git -C "$SRC_DIR" apply "$patch"
    fi
  done
fi

# 精简版不走 clash-rs 锁死旧 toolchain 的配置，使用当前已安装的 rustc + RUSTC_BOOTSTRAP=1。
rm -f "$SRC_DIR/rust-toolchain.toml"

export RUSTC_BOOTSTRAP=1
export RUSTFLAGS="--cfg tokio_unstable"
export SENTRY_DSN="${SENTRY_DSN:-}"
export CARGO_PROFILE_RELEASE_LTO="${CLASH_RS_LTO:-thin}"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CLASH_RS_CGU:-4}"

for target in "${TARGETS[@]}"; do
  case "$target" in
    linux-x86_64)
      triple="x86_64-unknown-linux-gnu"
      out_dir="$OUT_ROOT/linux-x86_64"
      out_name="clash-rs"
      (cd "$SRC_DIR" && cargo build --release -p clash-rs --no-default-features --features "$FEATURES" --target "$triple")
      mkdir -p "$out_dir"
      cp "$SRC_DIR/target/$triple/release/clash-rs" "$out_dir/$out_name"
      strip "$out_dir/$out_name" 2>/dev/null || true
      echo "$out_dir/$out_name"
      ;;
    android-x86_64|android-arm64-v8a)
      SDK="${ANDROID_HOME:-$HOME/android-sdk}"
      NDK="${ANDROID_NDK_HOME:-$(ls -d "$SDK"/ndk/* 2>/dev/null | sort -V | tail -1)}"
      if [ -z "${NDK:-}" ] || [ ! -d "$NDK" ]; then
        echo "错误：未找到 Android NDK，请设置 ANDROID_NDK_HOME 或安装 NDK" >&2
        exit 1
      fi
      API=26
      LLVM="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
      if [ "$target" = "android-x86_64" ]; then
        abi="x86_64"
        triple="x86_64-linux-android"
      else
        abi="arm64-v8a"
        triple="aarch64-linux-android"
      fi
      up="$(echo "$triple" | tr 'a-z-' 'A-Z_')"
      out_dir="$OUT_ROOT/$abi"
      out_name="libclashrs.so"
      (
        cd "$SRC_DIR"
        export ANDROID_NDK_HOME="$NDK"
        export ANDROID_NDK_ROOT="$NDK"
        export "CARGO_TARGET_${up}_LINKER=$LLVM/${triple}${API}-clang"
        export "CC_${triple//-/_}=$LLVM/${triple}${API}-clang"
        export "CXX_${triple//-/_}=$LLVM/${triple}${API}-clang++"
        export "AR_${triple//-/_}=$LLVM/llvm-ar"
        export "RANLIB_${triple//-/_}=$LLVM/llvm-ranlib"
        cargo build --release -p clash-rs --no-default-features --features "$FEATURES" --target "$triple"
      )
      mkdir -p "$out_dir"
      cp "$SRC_DIR/target/$triple/release/clash-rs" "$out_dir/$out_name"
      "$LLVM/llvm-strip" "$out_dir/$out_name"
      echo "$out_dir/$out_name"
      ;;
    *)
      echo "不支持的目标：$target（支持 linux-x86_64 / android-x86_64 / android-arm64-v8a）" >&2
      exit 1
      ;;
  esac
done
