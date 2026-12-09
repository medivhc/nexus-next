#!/usr/bin/env python3
"""R165 产品路径验收：真实 nexus 二进制 + 真实 `nexus ui` + 无头 Chrome 走一遍恢复分片页。

四台本地节点（--local-only）：laptop 是管理设备，home、office、nas 是成员。
1. laptop 上 `nexus ui`：恢复分片页显示「未分发」；打开分发确认、先取消（不分发）、再勾选三台、确认 → 3/3 就位；
2. laptop 停掉（失联）；office `nexus recover --from-shares` 第一次 124；
3. home 上 `nexus ui`：页面列出 office 的放片请求；输入请求编号确认放片；
4. office 再运行一次收齐接管；home 页面显示本机分片已失效；审计里有 allow。

用法：python3 tools/recovery_shares_ui_check.py --bin target/debug/nexus [--chrome /usr/bin/google-chrome]
需要先 cd apps/nexus-management && npm ci && npm run build。
"""
# covers: R165
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recovery_pty_check import Node, check  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "apps/nexus-management/dist"


def run(node, *args):
    p = subprocess.run([node.bin, *args], env=node.env, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def browse(node, chrome, step, *extra):
    """在 node 上起 `nexus ui`，用一次性链接让浏览器走一步，然后结束 `nexus ui`。"""
    ui = subprocess.Popen([node.bin, "ui", "--dir", str(DIST)], env=node.env, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        link = None
        for _ in range(20):
            m = re.search(r"http://127\.0\.0\.1:\d+/login\?token=[0-9a-f]{64}", ui.stdout.readline())
            if m:
                link = m.group(0)
                break
        check(link is not None, f"{node.name}：nexus ui 没有打印登录链接")
        b = subprocess.run(["node", str(ROOT / "tools/recovery_shares_ui_browser.mjs"), link, chrome, step, *extra],
                           cwd=DIST.parent, capture_output=True, text=True, timeout=180)
        print(b.stdout, end="")
        check(b.returncode == 0, f"{node.name}：浏览器步骤 {step} 失败", b.stderr)
    finally:
        ui.terminate()
        try:
            ui.wait(timeout=5)
        except subprocess.TimeoutExpired:
            ui.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.environ.get("NEXUS_BIN", "target/debug/nexus"))
    ap.add_argument("--chrome", default=os.environ.get("CHROMIUM", "/usr/bin/chromium"))
    args = ap.parse_args()
    binary = str(Path(args.bin).resolve())
    if not (DIST / "index.html").is_file():
        sys.exit("先构建 apps/nexus-management（npm ci && npm run build）")
    tmp = tempfile.mkdtemp(prefix="nexus-recovery-shares-ui-")
    nodes = {}
    try:
        for name in ["laptop", "home", "office", "nas"]:
            nodes[name] = Node(tmp, name, binary)
        laptop, home, office, nas = (nodes[n] for n in ["laptop", "home", "office", "nas"])
        laptop.json("init", "--skip-recovery-check", "--name", "laptop")
        for m in [home, office, nas]:
            laptop.json("device", "approve", m.json("join")["code"], "--name", m.name)

        browse(laptop, args.chrome, "distribute")
        st = laptop.json("status")["recovery_shares"]
        check((st["placed"], st["total"], st["threshold"]) == (3, 3, 2), f"页面分发后应当 3/3 就位：{st}")
        print("PASS 1/3 管理设备页面：取消不分发，确认后 2-of-3 放置 3/3")

        laptop.stop()
        rc, _, err = run(office, "recover", "--from-shares", "--skip-recovery-check", "--json")
        check(rc == 124, f"第一次收集应当 124（{rc}）", err)
        browse(home, args.chrome, "release", "office")
        print("PASS 2/3 持片设备页面：核对请求设备、输入请求编号后放片")

        rc, out, err = run(office, "recover", "--from-shares", "--skip-recovery-check", "--json")
        check(rc == 0, f"放片后收集应当接管（{rc}）", out + err)
        outcomes = {e["outcome"] for e in home.json("audit")["events"] if e["capability"] == "recovery.share.release"}
        check({"ask", "allow"} <= outcomes, f"home 审计应当有 ask 与 allow：{outcomes}")
        browse(home, args.chrome, "stale")
        print("PASS 3/3 office 接管并轮换根；home 页面显示本机分片已失效，审计有 ask/allow")
    finally:
        for n in nodes.values():
            n.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    print("全部通过（真实二进制，真实 nexus ui，无头 Chrome）")


if __name__ == "__main__":
    main()
