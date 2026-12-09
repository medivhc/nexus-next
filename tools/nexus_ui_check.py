#!/usr/bin/env python3
"""R157/R158 产品路径验收：真实常驻程序 + 真实 `nexus ui` + 无头 Chrome。

1. 起一个只在回环上的测试常驻程序，init，加两条规则和一个 Vault 条目；
2. 运行 `nexus ui --dir apps/nexus-management/dist`，从终端输出里取一次性登录链接；
3. 用浏览器打开链接：编辑第 2 条规则（预览差异 → 替换 → 恢复上一版），Vault 页只见元数据，
   新建分享先弹确认（取消不创建、确认后只创建一个），网络参数页的启动参数标「需重启生效」；
   第二次打开同一链接被拒绝；
4. 用 curl 式原始请求核对错误 Host / Origin 被拒绝。

用法：python3 tools/nexus_ui_check.py --bin target/debug/nexus [--chrome /usr/bin/google-chrome]
需要先 cd apps/nexus-management && npm ci && npm run build。
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECRET = "sk-ui-check-value-should-not-render"


def raw(port, request):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall(request.encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    return int(data.split(b" ", 2)[1])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--chrome", default=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
    args = ap.parse_args()
    nexus = str(Path(args.bin).resolve())
    dist = ROOT / "apps/nexus-management/dist"
    if not (dist / "index.html").is_file():
        sys.exit("先构建 apps/nexus-management（npm ci && npm run build）")
    with tempfile.TemporaryDirectory() as tmp:
        data = os.path.join(tmp, "data")
        os.makedirs(data)
        env = dict(os.environ, HOME=tmp, NEXUS_DATA_DIR=data)
        env.pop("NEXUS_AGENT", None)
        log = open(os.path.join(tmp, "daemon.log"), "ab")
        daemon = subprocess.Popen([nexus, "daemon", "--name", "uicheck", "--local-only", "--rendezvous", "disabled"],
                                  env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
        ui = None
        try:
            deadline = time.time() + 20
            while not os.path.exists(os.path.join(data, "ctl.sock")):
                if daemon.poll() is not None or time.time() > deadline:
                    sys.exit("常驻程序没能启动")
                time.sleep(0.05)

            def cli(*a):
                p = subprocess.run([nexus, *a], env=env, capture_output=True, text=True, timeout=30)
                if p.returncode != 0:
                    sys.exit(f"nexus {' '.join(a)} 失败：{p.stderr}")
                return p.stdout

            cli("init", "--name", "uicheck", "--skip-recovery-check", "--json")
            cli("route", "add", "--domain-exact", "a.example.org", "--reject")
            cli("route", "add", "--cidr", "10.20.0.0/16", "--direct")
            cli("vault", "put", "ui_token", "--value", SECRET)
            cli("publish", "ui-ssh", "--port", "22", "--proto", "tcp")

            ui = subprocess.Popen([nexus, "ui", "--dir", str(dist)], env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, start_new_session=True)
            link = None
            for _ in range(20):
                line = ui.stdout.readline()
                m = re.search(r"http://127\.0\.0\.1:(\d+)/login\?token=([0-9a-f]{64})", line)
                if m:
                    link, port = m.group(0), int(m.group(1))
                    break
            if not link:
                sys.exit("nexus ui 没有打印登录链接")
            print(f"nexus ui 在端口 {port}（令牌不记录）")
            host = f"127.0.0.1:{port}"
            assert raw(port, f"GET / HTTP/1.1\r\nHost: {host}\r\n\r\n") == 401
            assert raw(port, f"GET /login?token=x HTTP/1.1\r\nHost: rebind.example:{port}\r\n\r\n") == 421

            browser = subprocess.run(
                ["node", str(ROOT / "tools/nexus_ui_browser.mjs"), link, args.chrome, SECRET],
                cwd=ROOT / "apps/nexus-management", capture_output=True, text=True, timeout=180)
            print(browser.stdout, end="")
            if browser.returncode != 0:
                print(browser.stderr, file=sys.stderr)
                sys.exit("浏览器验收失败")
            # 浏览器里先取消一次、再确认一次：只应当多出一个分享。
            shares = json.loads(cli("share", "ls", "--json"))
            rows = shares if isinstance(shares, list) else shares.get("shares", [])
            assert len(rows) == 1, f"取消不应创建分享，确认只创建一个：{shares}"
            routes = json.loads(cli("route", "ls", "--json"))
            print("route ls:", json.dumps(routes, ensure_ascii=False))
            # 一次性链接：浏览器用过之后再用被拒绝。
            token = link.rsplit("=", 1)[1]
            assert raw(port, f"GET /login?token={token} HTTP/1.1\r\nHost: {host}\r\n\r\n") == 403
            print("PASS nexus_ui_check")
        finally:
            for p in (ui, daemon):
                if p and p.poll() is None:
                    p.terminate()
                    try:
                        p.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p.kill()


if __name__ == "__main__":
    main()
