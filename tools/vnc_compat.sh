#!/usr/bin/env bash
# 网页远程桌面和真实 VNC 服务端的兼容性（M11.6，R78）：Xvfb 上跑 x11vnc、再跑 TigerVNC 的 Xvnc（各自不认证、VNC 密码各一次），
# 用测试工具里的浏览器（页面用的同一份网页节点核心）经 Nexus 打开，检查画面颜色和鼠标位置。
# Xvfb 要 -noreset：不然最后一个客户端（xsetroot）一断开，服务器就复位，根窗口颜色没了。
# 需要：Xvfb、x11vnc、Xtigervnc（tigervnc-standalone-server、tigervnc-tools）、xsetroot、xdotool。用法：tools/vnc_compat.sh
set -euo pipefail
cd "$(dirname "$0")/.."
display=":${VNC_COMPAT_DISPLAY:-77}"
port=${VNC_COMPAT_PORT:-5977}
tmp=$(mktemp -d)
Xvfb "$display" -screen 0 640x480x24 -noreset >/dev/null 2>&1 &
xvfb=$!
vnc=""
trap 'kill $xvfb ${vnc:-} 2>/dev/null; rm -rf "$tmp"' EXIT
sleep 1
DISPLAY=$display xsetroot -solid '#336699'
export NEXUS_VNC_COLOR=336699 NEXUS_VNC_POINTER_CMD="DISPLAY=$display xdotool getmouselocation"
run() {
  cargo test --quiet -p nexus-cli --test web_desktop -- --ignored --exact web_desktop_works_with_a_real_vnc_server::real --nocapture
}
echo "== x11vnc $(x11vnc -version 2>/dev/null | head -1)，不认证"
x11vnc -display "$display" -localhost -rfbport "$port" -nopw -forever -shared -quiet >"$tmp/vnc.log" 2>&1 &
vnc=$!
sleep 2
NEXUS_VNC_COMPAT=$port run
kill $vnc; wait $vnc 2>/dev/null || true
echo "== x11vnc，VNC 密码"
x11vnc -storepasswd s3cret "$tmp/passwd" >/dev/null 2>&1
x11vnc -display "$display" -localhost -rfbport "$port" -rfbauth "$tmp/passwd" -forever -shared -quiet >"$tmp/vnc.log" 2>&1 &
vnc=$!
sleep 2
NEXUS_VNC_COMPAT=$port:s3cret run
kill $vnc $xvfb; wait $vnc $xvfb 2>/dev/null || true
vnc=""

# TigerVNC：Xvnc 自己就是 X 服务器。
tdisplay=":$(( ${display#:} + 1 ))"
tport=$((port + 1))
tiger() {
  Xtigervnc "$tdisplay" -geometry 640x480 -depth 24 -rfbport "$tport" -localhost -noreset "$@" >"$tmp/tiger.log" 2>&1 &
  xvfb=$!
  sleep 2
  DISPLAY=$tdisplay xsetroot -solid '#336699'
}
export NEXUS_VNC_POINTER_CMD="DISPLAY=$tdisplay xdotool getmouselocation"
echo "== $(Xtigervnc -version 2>&1 | grep -m1 -i tigervnc)，不认证"
tiger -SecurityTypes None
NEXUS_VNC_COMPAT=$tport run
kill $xvfb; wait $xvfb 2>/dev/null || true
echo "== TigerVNC，VNC 密码"
echo s3cret | vncpasswd -f >"$tmp/tpasswd"
tiger -SecurityTypes VncAuth -PasswordFile "$tmp/tpasswd"
NEXUS_VNC_COMPAT=$tport:s3cret run
echo "兼容性检查通过"
