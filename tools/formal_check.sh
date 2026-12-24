#!/usr/bin/env bash
# 检查 specs/*.tla 的结构；有 java + tla2tools.jar 时用 TLC 跑有界模型。
# 用法：
#   tools/formal_check.sh --static-only
#   TLA2TOOLS_JAR=/path/to/tla2tools.jar tools/formal_check.sh
# 没装 java 或找不到 tla2tools.jar 时如实输出 NOT_RUN（不会伪装 PASS）；--strict 下返回 2。
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STATIC_ONLY=0
STRICT=0
for arg in "$@"; do
  case "$arg" in
    --static-only) STATIC_ONLY=1 ;;
    --strict) STRICT=1 ;;
    *) echo "未知参数：$arg" >&2; exit 64 ;;
  esac
done

SPECS_DIR="$ROOT/specs"
specs=(ctl_tcp relay_home)
status=0

for name in "${specs[@]}"; do
  tla="$SPECS_DIR/$name.tla"
  cfg="$SPECS_DIR/$name.cfg"
  if [ ! -f "$tla" ] || [ ! -f "$cfg" ]; then
    echo "FAIL: 缺少 specs/$name.tla 或 specs/$name.cfg" >&2
    status=1
    continue
  fi
  if ! head -1 "$tla" | grep -q -- "---- MODULE $name ----"; then
    echo "FAIL: specs/$name.tla 缺少匹配的 MODULE 头" >&2
    status=1
  fi
  if ! grep -q '^SPECIFICATION Spec' "$cfg"; then
    echo "FAIL: specs/$name.cfg 缺少 SPECIFICATION Spec" >&2
    status=1
  fi
  # 不允许把 TLC 探索产物（TTrace/*.bin）留在 specs/。
  if find "$SPECS_DIR" -maxdepth 1 \( -name '*.bin' -o -name '*TTrace*' \) | grep -q .; then
    echo "FAIL: specs/ 下有 TLC 临时产物（*.bin / *TTrace*），请清理" >&2
    status=1
  fi
done
[ "$status" -eq 0 ] && echo "formal static check PASS（${#specs[@]} 个规格）"

if [ "$STATIC_ONLY" -eq 1 ]; then
  exit "$status"
fi

JAR="${TLA2TOOLS_JAR:-}"
if [ -z "$JAR" ]; then
  for candidate in "$ROOT/target/formal/tla2tools.jar" "$HOME/.cache/nexus/tla2tools.jar" "/tmp/tla/tla2tools.jar"; do
    if [ -f "$candidate" ]; then JAR="$candidate"; break; fi
  done
fi
if ! command -v java >/dev/null 2>&1 || [ -z "$JAR" ] || [ ! -f "$JAR" ]; then
  echo "NOT_RUN: 缺少 java 或 tla2tools.jar（设置 TLA2TOOLS_JAR=/path/to/tla2tools.jar 后可跑 TLC）"
  if [ "$STRICT" -eq 1 ]; then exit 2; fi
  exit "$status"
fi

tmp="$(mktemp -d "${TMPDIR:-/tmp}/nexus-tla.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
for name in "${specs[@]}"; do
  echo "== TLC $name =="
  if java -XX:+UseParallelGC -cp "$JAR" tlc2.TLC -metadir "$tmp/$name" -config "$SPECS_DIR/$name.cfg" "$SPECS_DIR/$name.tla" >"$tmp/$name.log" 2>&1; then
    grep -E 'Model checking completed|No error|states generated' "$tmp/$name.log" | tail -2
  else
    echo "FAIL: TLC $name" >&2
    tail -40 "$tmp/$name.log" >&2
    status=1
  fi
done
exit "$status"
