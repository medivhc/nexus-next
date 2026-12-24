#!/usr/bin/env bash
#
# Nexus 自建发现服务一键部署脚本（R276 · P0-2 一键自建）。
#
# 支持两条路径：
#   1. Docker Compose + Caddy 自动 TLS 签发/反代（默认，有 docker 时优先）；
#   2. 无 Docker：单二进制 `nexus discovery serve` + 本机 Caddy。
#
# 默认安全姿态：后端只绑定 127.0.0.1，不对公网暴露；Caddy 是唯一对外入口；
# 不内置任何密钥、ACME 邮箱或域名。邮箱仅作为可选 ACME 联系人传入。
#
# 用法见文件末尾 `--help` 或 docs/discovery-self-hosted.md「5 分钟自建」。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---------- 默认参数 ----------
DOMAIN=""
MODE="auto"                 # auto | docker | binary
BACKEND_PORT="8080"
CADDY_HTTP_PORT="80"
CADDY_HTTPS_PORT="443"
EMAIL=""
NO_TLS=0
NEXUS_BIN="nexus"
STATE_DIR="$(pwd)/.nexus-selfhost"
HEALTH_TIMEOUT="30"
ACTION="up"
FAILURE=0

log()  { printf '[selfhost] %s\n' "$*"; }
warn() { printf '[selfhost] 警告：%s\n' "$*" >&2; }
die()  { printf '[selfhost] 错误：%s\n' "$*" >&2; FAILURE=1; exit 1; }

usage() {
    sed -n '2,30p' "$0"
    cat <<'EOF'

选项：
  --domain <域名>        对外发现服务域名（TLS 模式必填，如 discovery.example.com）
  --mode docker|binary   部署路径；auto（默认）在有 docker 时用 docker，否则用单二进制
  --backend-port <端口>  后端回环端口（默认 8080），仅绑 127.0.0.1
  --caddy-http-port <p>  Caddy  HTTP 端口（默认 80）
  --caddy-https-port <p> Caddy HTTPS 端口（默认 443）
  --email <邮箱>         可选 ACME 联系人邮箱（不写入任何配置文件默认值）
  --no-tls               纯回环 HTTP，不起 Caddy；仅限本机/隔离测试，不可用于生产
  --binary <路径>        单二进制模式使用的 nexus 可执行文件（默认 PATH 中的 nexus）
  --state-dir <目录>      生成的 Caddyfile、pidfile 与覆盖编排文件目录
  --health-timeout <秒>  等待 /v1/health 就绪的最长秒数（默认 30）
  --stop                 停止本脚本启动的后端与 Caddy
  -h, --help             显示本帮助
EOF
}

# ---------- 参数解析 ----------
while [ $# -gt 0 ]; do
    case "$1" in
        --domain) DOMAIN="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        --backend-port) BACKEND_PORT="$2"; shift 2 ;;
        --caddy-http-port) CADDY_HTTP_PORT="$2"; shift 2 ;;
        --caddy-https-port) CADDY_HTTPS_PORT="$2"; shift 2 ;;
        --email) EMAIL="$2"; shift 2 ;;
        --no-tls) NO_TLS=1; shift ;;
        --binary) NEXUS_BIN="$2"; shift 2 ;;
        --state-dir) STATE_DIR="$2"; shift 2 ;;
        --health-timeout) HEALTH_TIMEOUT="$2"; shift 2 ;;
        --stop) ACTION="stop"; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "未知参数：$1（用 --help 查看用法）" ;;
    esac
done

# ---------- 前置检查 ----------
command -v curl >/dev/null 2>&1 || die "缺少 curl（健康检查与 TLS 探测需要）"
if [ "$NO_TLS" -eq 0 ]; then
    command -v openssl >/dev/null 2>&1 || die "缺少 openssl（提取证书指纹需要；或用 --no-tls 仅做回环测试）"
fi

case "$MODE" in auto|docker|binary) ;; *) die "--mode 仅支持 auto、docker、binary" ;; esac
case "$BACKEND_PORT" in ''|*[!0-9]*) die "--backend-port 必须是数字端口" ;; esac
[ "$BACKEND_PORT" -ge 1024 ] && [ "$BACKEND_PORT" -le 65535 ] || die "--backend-port 需在 1024–65535 之间"

is_valid_hostname() {
    case "$1" in
        ''|*[!A-Za-z0-9.-]*) return 1 ;;
        *) return 0 ;;
    esac
}

mkdir -p "$STATE_DIR"
BACKEND_PIDFILE="$STATE_DIR/backend.pid"
CADDY_PIDFILE="$STATE_DIR/caddy.pid"
COMPOSE_OVERRIDE="$STATE_DIR/docker-compose.override.yml"

# ---------- 停止逻辑 ----------
stop_all() {
    if [ -f "$CADDY_PIDFILE" ]; then
        local caddy_pid
        caddy_pid="$(cat "$CADDY_PIDFILE" 2>/dev/null || true)"
        if [ -n "$caddy_pid" ] && kill -0 "$caddy_pid" 2>/dev/null; then
            log "停止 Caddy（pid $caddy_pid）"
            kill "$caddy_pid" 2>/dev/null || true
            wait "$caddy_pid" 2>/dev/null || true
        fi
        rm -f "$CADDY_PIDFILE"
    fi
    if [ -f "$BACKEND_PIDFILE" ]; then
        local backend_pid
        backend_pid="$(cat "$BACKEND_PIDFILE" 2>/dev/null || true)"
        if [ -n "$backend_pid" ] && kill -0 "$backend_pid" 2>/dev/null; then
            log "停止发现服务后端（pid $backend_pid）"
            kill "$backend_pid" 2>/dev/null || true
            wait "$backend_pid" 2>/dev/null || true
        fi
        rm -f "$BACKEND_PIDFILE"
    fi
    if [ -f "$COMPOSE_OVERRIDE" ] && command -v docker >/dev/null 2>&1; then
        log "停止 Docker Compose 服务"
        docker compose -f "$SCRIPT_DIR/docker-compose.yml" -f "$COMPOSE_OVERRIDE" down --remove-orphans || true
    fi
}

# 失败回滚：本次启动的后端进程/容器与 Caddy 在退出时清理；正常退出不做处理。
rollback_on_failure() {
    if [ "$FAILURE" -ne 0 ]; then
        warn "部署失败，回滚本次启动的进程/容器"
        stop_all || true
    fi
}
trap rollback_on_failure EXIT

if [ "$ACTION" = "stop" ]; then
    stop_all
    log "已停止。"
    exit 0
fi

# ---------- 路径选择 ----------
if [ "$MODE" = "auto" ]; then
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        MODE="docker"
    else
        MODE="binary"
    fi
    log "未指定 --mode，选择：$MODE"
fi

if [ "$NO_TLS" -eq 0 ]; then
    [ -n "$DOMAIN" ] || die "TLS 模式需要 --domain <域名>；纯回环测试请加 --no-tls"
    is_valid_hostname "$DOMAIN" || die "域名格式无效：$DOMAIN"
else
    [ -z "$DOMAIN" ] || warn "--no-tls 下 --domain 被忽略，仅回环 HTTP"
fi

HTTPS_URL_SUFFIX=""
if [ "$CADDY_HTTPS_PORT" != "443" ]; then
    HTTPS_URL_SUFFIX=":${CADDY_HTTPS_PORT}"
fi

# ---------- 后端健康等待 ----------
wait_health() {
    local url="$1" timeout="$2"
    local i
    for i in $(seq 1 "$timeout"); do
        if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# ---------- 生成 Caddyfile（TLS 模式） ----------
FINGERPRINT=""
if [ "$NO_TLS" -eq 0 ]; then
    # Docker 里 Caddy 固定监听容器内 80/443，由 Compose 映射到对外端口；
    # 单二进制模式由 Caddy 直接监听 --caddy-*-port 指定的端口。
    if [ "$MODE" = "binary" ]; then
        CADDYFILE_HTTP_PORT="$CADDY_HTTP_PORT"
        CADDYFILE_HTTPS_PORT="$CADDY_HTTPS_PORT"
    else
        CADDYFILE_HTTP_PORT="80"
        CADDYFILE_HTTPS_PORT="443"
    fi
    ACME_LINE=""
    if [ -n "$EMAIL" ]; then
        ACME_LINE="email $EMAIL"
    fi
    sed -e "s|{{ACME_EMAIL}}|${ACME_LINE}|" \
        -e "s|{{DOMAIN}}|${DOMAIN}|g" \
        -e "s|{{BACKEND_PORT}}|${BACKEND_PORT}|g" \
        -e "s|{{HTTP_PORT}}|${CADDYFILE_HTTP_PORT}|g" \
        -e "s|{{HTTPS_PORT}}|${CADDYFILE_HTTPS_PORT}|g" \
        "$SCRIPT_DIR/Caddyfile.tmpl" > "$STATE_DIR/Caddyfile"
fi

# ---------- 启动后端 ----------
if [ "$MODE" = "docker" ]; then
    command -v docker >/dev/null 2>&1 || die "当前环境没有 docker，改用 --mode binary"
    docker compose version >/dev/null 2>&1 || die "当前 docker 不支持 compose 子命令，改用 --mode binary"

    # 生成覆盖编排：后端只发布到回环；TLS 模式额外加入 Caddy 反代服务。
    if [ "$NO_TLS" -eq 0 ]; then
        cat > "$COMPOSE_OVERRIDE" <<EOF
services:
  nexus-discovery:
    ports:
      - "127.0.0.1:${BACKEND_PORT}:8080"
  caddy:
    image: caddy:2-alpine
    depends_on:
      nexus-discovery:
        condition: service_healthy
    ports:
      - "${CADDY_HTTP_PORT}:80"
      - "${CADDY_HTTPS_PORT}:443"
    volumes:
      - "${STATE_DIR}/Caddyfile:/etc/caddy/Caddyfile:ro"
      - caddy_data:/data
      - caddy_config:/config
volumes:
  caddy_data:
  caddy_config:
EOF
    else
        cat > "$COMPOSE_OVERRIDE" <<EOF
services:
  nexus-discovery:
    ports:
      - "127.0.0.1:${BACKEND_PORT}:8080"
EOF
        log "Docker 模式（--no-tls）：不起 Caddy，后端仅回环暴露"
    fi

    # Compose 需要读取这些变量做插值。
    export STATE_DIR BACKEND_PORT CADDY_HTTP_PORT CADDY_HTTPS_PORT
    log "启动 Docker Compose 发现服务（后端 127.0.0.1:$BACKEND_PORT）"
    docker compose -f "$SCRIPT_DIR/docker-compose.yml" -f "$COMPOSE_OVERRIDE" up -d --build
else
    command -v "$NEXUS_BIN" >/dev/null 2>&1 || die "找不到 nexus 二进制：$NEXUS_BIN（用 --binary 指定路径）"
    log "启动单二进制发现服务：127.0.0.1:$BACKEND_PORT（mode=self-hosted）"
    "$NEXUS_BIN" discovery serve --listen "127.0.0.1:$BACKEND_PORT" --mode self-hosted \
        >"$STATE_DIR/backend.log" 2>&1 &
    echo $! > "$BACKEND_PIDFILE"
fi

# 后端失败回滚：健康检查不过则清理本次启动的进程/容器。
if ! wait_health "http://127.0.0.1:$BACKEND_PORT/v1/health" "$HEALTH_TIMEOUT"; then
    die "后端发现服务在 ${HEALTH_TIMEOUT}s 内未通过 http://127.0.0.1:$BACKEND_PORT/v1/health 检查（见 $STATE_DIR/backend.log）"
fi
log "后端健康检查通过：http://127.0.0.1:$BACKEND_PORT/v1/health"

# ---------- Caddy / TLS ----------
if [ "$NO_TLS" -eq 0 ]; then
    if [ "$MODE" = "binary" ]; then
        command -v caddy >/dev/null 2>&1 || die "单二进制模式需要本机 caddy（PATH 中找不到）；或改用 Docker 模式"
        log "启动本机 Caddy，配置：$STATE_DIR/Caddyfile"
        caddy run --adapter caddyfile --config "$STATE_DIR/Caddyfile" --pidfile "$CADDY_PIDFILE" \
            >"$STATE_DIR/caddy.log" 2>&1 &
        echo $! > "$CADDY_PIDFILE"
    else
        log "Caddy 由 Compose 启动，监听 :${CADDY_HTTP_PORT}/:${CADDY_HTTPS_PORT}，反代到 127.0.0.1:$BACKEND_PORT"
    fi

    if ! wait_health "https://${DOMAIN}${HTTPS_URL_SUFFIX}/v1/health" "$HEALTH_TIMEOUT"; then
        die "HTTPS 端点 https://${DOMAIN}${HTTPS_URL_SUFFIX}/v1/health 未就绪：检查域名解析到本机、防火墙放行 ${CADDY_HTTP_PORT}/${CADDY_HTTPS_PORT}，以及 $STATE_DIR/caddy.log"
    fi
    log "HTTPS 健康检查通过：https://${DOMAIN}${HTTPS_URL_SUFFIX}/v1/health"

    # 提取服务端叶证书 SHA-256 指纹（小写十六进制，无冒号）。
    FINGERPRINT="$(openssl s_client -connect "${DOMAIN}:${CADDY_HTTPS_PORT}" \
        -servername "$DOMAIN" </dev/null 2>/dev/null \
        | openssl x509 -noout -fingerprint -sha256 \
        | cut -d= -f2 | tr -d ':[:space:]' | tr 'A-F' 'a-f' || true)"
    [ -n "$FINGERPRINT" ] || warn "未能从 TLS 握手提取叶证书指纹（证书链可能尚未就绪）"
fi

# ---------- 汇总 ----------
cat <<EOF

================ Nexus 自建发现服务已就绪 ================
EOF
if [ "$NO_TLS" -eq 1 ]; then
    warn "当前为 --no-tls 纯回环模式，仅本机/隔离测试可用；生产必须走 TLS。"
    cat <<EOF
发现服务地址（回环）：http://127.0.0.1:${BACKEND_PORT}
下一步（仅限本机测试）：
  nexus discovery migrate http://127.0.0.1:${BACKEND_PORT}
停止服务：$0 --stop --state-dir "$STATE_DIR"
EOF
else
    DISCOVERY_PUBLIC_URL="https://${DOMAIN}${HTTPS_URL_SUFFIX}"
    cat <<EOF
发现服务地址：${DISCOVERY_PUBLIC_URL}
EOF
    if [ -n "$FINGERPRINT" ]; then
        cat <<EOF
固定证书指纹（叶证书 SHA-256）：${FINGERPRINT}
下一步（在管理设备上迁移并锁定指纹，现有成员授权不作废）：
  nexus discovery migrate ${DISCOVERY_PUBLIC_URL} --pin-sha256 ${FINGERPRINT}
EOF
    else
        cat <<EOF
未能自动取得指纹：确认证书就绪后，用以下命令复核并迁移：
  openssl s_client -connect ${DOMAIN}:${CADDY_HTTPS_PORT} -servername ${DOMAIN} </dev/null \\
    | openssl x509 -noout -fingerprint -sha256
  nexus discovery migrate ${DISCOVERY_PUBLIC_URL} --pin-sha256 <指纹>
EOF
    fi
    cat <<EOF
停止服务：$0 --stop --state-dir "$STATE_DIR"
EOF
fi
