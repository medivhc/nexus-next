#!/usr/bin/env python3
"""用真实的 nexus 二进制走一遍恢复码门限分片的用户旅程（R162）：分发 → 管理设备失联 → 收集（持片主人确认放片）
→ 接管并轮换根（真实伪终端里回填新恢复码）→ 旧分片作废 → 重新分发。

四台本地节点（--local-only）：laptop 是管理设备，home、office、nas 持片（2-of-3）。

用法：tools/recovery_shares_pty_check.py [nexus 可执行文件]（默认 $NEXUS_BIN 或 target/debug/nexus）
"""
# covers: R162
import os
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from recovery_pty_check import ANSI, Node, Pty, check  # noqa: E402


def run(node, *args):
    p = subprocess.run([node.bin, *args], env=node.env, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def role(node, name):
    return next(d["role"] for d in node.json("ls")["devices"] if d["name"] == name)


def main():
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NEXUS_BIN", "target/debug/nexus"))
    tmp = tempfile.mkdtemp(prefix="nexus-recovery-shares-")
    nodes = {}
    try:
        for name in ["laptop", "home", "office", "nas"]:
            nodes[name] = Node(tmp, name, binary)
        laptop, home, office, nas = (nodes[n] for n in ["laptop", "home", "office", "nas"])
        old_code = laptop.json("init", "--skip-recovery-check", "--name", "laptop")["recovery_code"]
        for m in [home, office, nas]:
            code = m.json("join")["code"]
            laptop.json("device", "approve", code, "--name", m.name)

        # 1. 分发与就位
        rc, out, err = run(laptop, "recovery", "shares", "create", "--to", "home,office,nas")
        check(rc == 0 and "已确认放置 3/3 片" in out, f"分发应当放置 3 片（{rc}）", out + err)
        print(out.strip())
        rc, out, _ = run(laptop, "status")
        check("恢复分片：已确认放置 3/3 片（还原需要 2 片）" in out, "管理设备 status 应当显示就位", out)
        rc, out, _ = run(home, "status")
        check("本机持有第 1 片" in out, "持片设备 status 应当显示本机一片", out)
        print("PASS 1/5 分发 2-of-3，status 显示 3/3 就位")

        # 2. 管理设备失联；office 第一次收集只有自己的一片
        laptop.stop()
        rc, out, err = run(office, "recover", "--from-shares", "--skip-recovery-check")
        check(rc == 124 and "已收到 1/2 片" in err, f"第一次应当 124 等待确认（{rc}）", out + err)
        print(ANSI.sub("", err).strip())
        rc, out, _ = run(home, "status")
        check("放片请求等你确认" in out, "持片设备 status 应当提示有放片请求", out)
        rc, out, _ = run(home, "recovery", "shares", "requests")
        check("office" in out and "待确认" in out, "requests 应当列出 office 的请求", out)
        print(out.strip())
        req = out.split()[0]
        rc, out, err = run(home, "recovery", "shares", "release", req)
        check(rc == 0 and "已放片" in out, f"release 应当成功（{rc}）", out + err)
        print("PASS 2/5 失联后收集：先 124，持片主人在本机确认放片")

        # 3. 终端里再运行：收齐、接管、轮换，回填新恢复码
        t = Pty(office, "recover", "--from-shares")
        t.expect("抄写好后按回车", timeout=60)
        new_code = t.code()
        check(new_code != old_code and "已用恢复分片接管" in t.out, "应当接管并显示新恢复码", t.out)
        t.send("")
        t.expect("请输入恢复码")
        t.send(new_code)
        rc = t.finish()
        check(rc == 0, f"回填新恢复码应当成功（{rc}）", t.out)
        check(role(office, "office") == "admin" and role(home, "office") == "admin", "office 应当成为管理设备")
        check(office.json("status")["recovery"]["state"] == "confirmed", "新恢复码应当已确认")
        print("PASS 3/5 收齐 2 片：office 接管，根已轮换，新恢复码在伪终端回填确认")

        # 4. 旧分片与旧恢复码作废
        rc, out, _ = run(home, "status")
        check("已因根轮换失效" in out, "home 的旧分片应当显示失效", out)
        rc, _, err = run(home, "recover", old_code)
        check(rc == 107, f"旧恢复码应当被拒（{rc}）", err)
        audit = home.json("audit")["events"]
        outcomes = {e["outcome"] for e in audit if e["capability"] == "recovery.share.release"}
        check({"ask", "allow"} <= outcomes, f"home 审计应当有 ask 与 allow：{outcomes}")
        print("PASS 4/5 旧分片显示失效、旧恢复码 107、持片设备审计有 ask/allow")

        # 5. 按提示重新分发；之后 rotate-root 提示分片失效
        rc, out, _ = run(office, "status")
        check("恢复分片：未分发" in out, "新管理设备应当提示未分发", out)
        rc, out, err = run(office, "recovery", "shares", "create", "--to", "home,nas")
        check(rc == 0 and "已确认放置 2/2 片" in out, f"重新分发应当成功（{rc}）", out + err)
        rc, out, err = run(office, "rotate-root", "--skip-recovery-check")
        check(rc == 0 and "原来分发的恢复分片已随旧根失效" in out, f"rotate-root 应当提示重新分发（{rc}）", out + err)
        rc, out, _ = run(office, "status")
        check("根已轮换，已全部失效" in out and "重新分发" in out, "status 应当显示失效并给出命令", out)
        print("PASS 5/5 重新分发 2/2 就位；rotate-root 后提示旧分片失效")
    finally:
        for n in nodes.values():
            n.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    print("全部通过（真实二进制，真实伪终端）")


if __name__ == "__main__":
    main()
