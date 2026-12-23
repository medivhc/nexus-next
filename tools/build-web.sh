#!/usr/bin/env bash
# 构建网页节点的页面到 web/dist：WebAssembly（cargo + wasm-bindgen）+ 页面文件 + xterm.js。
# 需要：rustup 的 wasm32-unknown-unknown 目标、与 Cargo.lock 同版本的 wasm-bindgen 命令行、
# clang（编译 ring）、binaryen ≥ 123 的 wasm-opt（旧版会生成浏览器加载不了的文件，用 WASM_OPT 指定路径）、npm。
set -euo pipefail
cd "$(dirname "$0")/.."
check_only=false
case "${1:-}" in
  --check) check_only=true; shift ;;
  -h|--help) echo "用法：bash tools/build-web.sh [--check]"; exit 0 ;;
esac
if (( $# != 0 )); then
  echo "用法：bash tools/build-web.sh [--check]" >&2
  exit 2
fi

# ring 编译成 WebAssembly 需要 clang。预检和正式打包必须使用同一组目标与编译选项。
export CC_wasm32_unknown_unknown="${CC_wasm32_unknown_unknown:-clang}"
export RUSTFLAGS="${RUSTFLAGS:-} --cfg getrandom_backend=\"wasm_js\""
if "$check_only"; then
  # 只做跨目标类型/依赖检查；不写 web/dist，也不需要 npm、wasm-bindgen CLI 或 binaryen。
  cargo check --locked --profile wasm --target wasm32-unknown-unknown -p nexus-web -p nexus-web-ssh
  exit 0
fi
cargo build --locked --profile wasm --target wasm32-unknown-unknown -p nexus-web -p nexus-web-ssh
out=web/dist
mkdir -p "$out/vendor"
wasm-bindgen --target web --no-typescript --out-dir "$out/pkg" target/wasm32-unknown-unknown/wasm/nexus_web.wasm
# 对主模块重复缩小优化直到收敛，保留浏览器 E2E 的原体积门禁。
"${WASM_OPT:-wasm-opt}" -Oz --converge --enable-bulk-memory --enable-nontrapping-float-to-int -o "$out/pkg/nexus_web_bg.wasm" "$out/pkg/nexus_web_bg.wasm"
# 网页 SSH 终端（R164）：单独的模块，访客点开 SSH 终端时才加载，不计入主模块的体积预算。
wasm-bindgen --target web --no-typescript --out-dir "$out/ssh-pkg" target/wasm32-unknown-unknown/wasm/nexus_web_ssh.wasm
"${WASM_OPT:-wasm-opt}" -Oz --enable-bulk-memory --enable-nontrapping-float-to-int -o "$out/ssh-pkg/nexus_web_ssh_bg.wasm" "$out/ssh-pkg/nexus_web_ssh_bg.wasm"

cp web/index.html web/app.js web/portal.mjs web/share.mjs web/desktop.mjs web/questions.mjs web/inbox.mjs web/signer.mjs web/upload.mjs web/terminal-ui.mjs web/ssh.mjs web/app.css web/push.mjs web/sw.js web/svc-ws.js web/manifest.webmanifest "$out/"
mkdir -p "$out/icons" && cp web/icons/*.png "$out/icons/"
(cd web && npm ci --include=dev --no-audit --no-fund && npm run build:diagnostics)

# xterm.js：版本固定，文件放进页面目录，不从第三方站点加载。
tmp=$(mktemp -d)
(cd "$tmp" && npm pack --silent @xterm/xterm@5.5.0 @xterm/addon-fit@0.10.0 >/dev/null && for f in *.tgz; do tar xzf "$f" && mv package "${f%.tgz}"; done)
cp "$tmp"/xterm-xterm-5.5.0/css/xterm.css "$out/vendor/"
cp "$tmp"/xterm-xterm-5.5.0/lib/xterm.js "$out/vendor/"
cp "$tmp"/xterm-addon-fit-0.10.0/lib/addon-fit.js "$out/vendor/"

echo "页面已构建到 $out："
ls -la "$out" "$out/pkg" "$out/ssh-pkg"
gzip -9 -c "$out/pkg/nexus_web_bg.wasm" | wc -c | awk '{printf "wasm gzip 后 %d KB\n", $1/1024}'
gzip -9 -c "$out/ssh-pkg/nexus_web_ssh_bg.wasm" | wc -c | awk '{printf "SSH 模块 wasm gzip 后 %d KB（按需加载）\n", $1/1024}'
