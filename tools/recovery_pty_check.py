#!/usr/bin/env python3
"""在真实伪终端里驱动真实的 nexus 二进制，验证恢复码的交互式抄写校验（R144，FP-R144-03）。

三条路径各用一个全新的本地节点：
  1. 正确回填：init → 回车 → 输入恢复码 → 退出码 0，status 显示 confirmed；再交互 rotate-root 一次。
  2. 抄错后重显：init → 回车 → 错误恢复码 → show（重新显示）→ 回车 → 分组大写的正确恢复码 → 0，confirmed。
  3. 放弃：init → 回车 → 直接回车 → 退出码 107，提示 recovery confirm / rotate-root 两条后路，status 为 unconfirmed。

用法：tools/recovery_pty_check.py [nexus 可执行文件]（默认 $NEXUS_BIN 或 target/debug/nexus）
"""
# covers: R144
import json
import os
import pty
import re
import select
import shutil
import subprocess
import sys
import tempfile
import time

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
CODE = re.compile(r"\b[0-9a-f]{64}\b")


class Node:
    def __init__(self, tmp, name, binary):
        self.name, self.bin = name, binary
        self.home = os.path.join(tmp, name)
        self.data = os.path.join(self.home, "data")
        os.makedirs(self.data)
        self.env = dict(os.environ, HOME=self.home, NEXUS_DATA_DIR=self.data)
        self.env.pop("NEXUS_AGENT", None)
        log = open(os.path.join(self.home, "daemon.log"), "ab")
        self.proc = subprocess.Popen(
            [binary, "daemon", "--name", name, "--local-only", "--rendezvous", "disabled"],
            env=self.env, cwd=self.home, stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True,
        )
        sock = os.path.join(self.data, "ctl.sock")
        deadline = time.time() + 15
        while not os.path.exists(sock):
            if self.proc.poll() is not None or time.time() > deadline:
                raise SystemExit(f"{name}：常驻程序没能启动")
            time.sleep(0.05)

    def json(self, *args):
        p = subprocess.run([self.bin, *args, "--json"], env=self.env, capture_output=True, text=True, timeout=30)
        return json.loads(p.stdout)

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


class Pty:
    """在伪终端里运行一条命令：stdin、stdout、stderr 都是终端。"""

    def __init__(self, node, *args):
        self.master, slave = pty.openpty()
        self.proc = subprocess.Popen([node.bin, *args], env=node.env, cwd=node.home,
                                     stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
        os.close(slave)
        self.out = ""

    def _read(self, timeout):
        r, _, _ = select.select([self.master], [], [], timeout)
        if not r:
            return False
        try:
            chunk = os.read(self.master, 4096)
        except OSError:
            return False
        if not chunk:
            return False
        self.out += chunk.decode("utf-8", errors="replace")
        return True

    def expect(self, text, count=1, timeout=20):
        deadline = time.time() + timeout
        while self.out.count(text) < count:
            if time.time() > deadline or (not self._read(0.2) and self.proc.poll() is not None):
                raise SystemExit(f"等不到 {text!r}（第 {count} 次）。输出：\n{ANSI.sub('', self.out)}")

    def send(self, line):
        os.write(self.master, (line + "\n").encode())

    def finish(self, timeout=20):
        deadline = time.time() + timeout
        while self.proc.poll() is None and time.time() < deadline:
            self._read(0.2)
        while self._read(0.1):
            pass
        os.close(self.master)
        return self.proc.wait(timeout=5)

    def code(self):
        found = CODE.findall(ANSI.sub("", self.out))
        if not found:
            raise SystemExit(f"输出里没有恢复码：\n{self.out}")
        return found[0]


def grouped(code):
    return "-".join(code.upper()[i:i + 8] for i in range(0, 64, 8))


def state(node):
    return node.json("status")["recovery"]["state"]


def check(cond, msg, out=""):
    if not cond:
        raise SystemExit(f"FAIL：{msg}\n{ANSI.sub('', out)}")


def main():
    binary = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.environ.get("NEXUS_BIN", "target/debug/nexus"))
    tmp = tempfile.mkdtemp(prefix="nexus-recovery-pty-")
    nodes = []
    try:
        # 1. 正确回填
        a = Node(tmp, "a", binary)
        nodes.append(a)
        t = Pty(a, "init", "--name", "a")
        t.expect("抄写好后按回车")
        code = t.code()
        check("离线" in t.out, "应当有离线保存引导", t.out)
        t.send("")
        t.expect("请输入恢复码")
        check("\x1b[2J" in t.out and "\x1b[3J" in t.out, "回车后应当清屏并清掉回滚区", t.out)
        t.send(code)
        rc = t.finish()
        check(rc == 0, f"正确回填应当退出码 0，实际 {rc}", t.out)
        check(state(a) == "confirmed", "正确回填后 status 应当是 confirmed")
        print("PASS 1/4 正确回填：退出码 0，status confirmed")

        t = Pty(a, "rotate-root")
        t.expect("抄写好后按回车")
        new = t.code()
        check(new != code, "轮换后应当是新恢复码", t.out)
        t.send("")
        t.expect("请输入恢复码")
        t.send(new)
        rc = t.finish()
        check(rc == 0 and state(a) == "confirmed", f"交互 rotate-root 应当确认成功（退出码 {rc}）", t.out)
        print("PASS 2/4 交互 rotate-root：新恢复码回填确认")

        # 2. 抄错 → show 重新显示 → 正确
        b = Node(tmp, "b", binary)
        nodes.append(b)
        t = Pty(b, "init", "--name", "b")
        t.expect("抄写好后按回车")
        code = t.code()
        t.send("")
        t.expect("请输入恢复码")
        t.send("0" * 64)
        t.expect("不一致")
        t.expect("请输入恢复码", count=2)
        check("show" in t.out, "不一致时应当提示可以 show 重新显示", t.out)
        t.send("show")
        t.expect("抄写好后按回车", count=2)
        check(ANSI.sub("", t.out).count(code) == 2, "show 后应当重新显示恢复码", t.out)
        t.send("")
        t.expect("请输入恢复码", count=3)
        t.send(grouped(code))
        rc = t.finish()
        check(rc == 0 and state(b) == "confirmed", f"重显后正确回填应当确认（退出码 {rc}）", t.out)
        print("PASS 3/4 抄错后 show 重显再回填：退出码 0，status confirmed")

        # 3. 放弃
        c = Node(tmp, "c", binary)
        nodes.append(c)
        t = Pty(c, "init", "--name", "c")
        t.expect("抄写好后按回车")
        t.send("")
        t.expect("请输入恢复码")
        t.send("")
        rc = t.finish()
        plain = ANSI.sub("", t.out)
        check(rc == 107, f"放弃时应当退出码 107，实际 {rc}", t.out)
        check("recovery_unconfirmed" in plain and "nexus recovery confirm" in plain and "nexus rotate-root" in plain,
              "放弃时应当给出 recovery confirm / rotate-root 两条后路", t.out)
        st = c.json("status")
        check(st["roster_version"] == 1 and st["recovery"]["state"] == "unconfirmed", f"放弃后网络已建立且 unconfirmed：{st}")
        print("PASS 4/4 放弃：退出码 107，给出后路，网络已建立，status unconfirmed")
    finally:
        for n in nodes:
            n.stop()
        shutil.rmtree(tmp, ignore_errors=True)
    print("全部通过（真实伪终端，真实二进制）")


if __name__ == "__main__":
    main()
