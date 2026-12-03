#!/usr/bin/env python3
"""R146 真实服务管理器验收：nexus daemon install/uninstall 在本机的 systemd / launchd / 计划任务下的完整流程。

会真的注册、启动、结束和删除系统服务，只在一次性的 CI runner 或你愿意改动的机器上运行：

    sudo python3 tools/autostart_check.py --bin target/release/nexus            # Linux：systemd 系统级（默认）
    python3 tools/autostart_check.py --bin target/release/nexus                 # macOS：launchd 用户级（默认）
    python tools/autostart_check.py --bin target/release/nexus.exe              # Windows：计划任务（默认系统级，要管理员）

流程：
1. 前台启动一个常驻程序；`daemon install` 必须拒绝（daemon_running，退出码 106），前台进程不受影响。
2. `daemon install --replace`：请前台进程退出，交给服务管理器（Windows 不支持 --replace，改为先手动结束）。
3. 常驻程序由服务启动，`nexus status` 的 supervisor 是对应的守护方式。
4. Linux / macOS：从外部向服务的主进程发 SIGTERM，断言在限定时间内被重新拉起（主进程号变了、控制通道可用）。
   Windows：查询计划任务的状态（5 分钟看门狗的重启不在 CI 里等）。
5. `daemon uninstall`：服务停止、定义删除，`daemon status` 回到 none。
无论成功失败都会尽力卸载。结果逐步打印，最后一行是 PASS 或 FAIL。
"""

import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

# Windows runner 的控制台默认 cp1252：输出中文前统一成 UTF-8。
for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        _stream.reconfigure(encoding="utf-8", errors="replace")

EXIT_INVALID_STATE = 106
SYSTEM = platform.system()


def log(msg):
    print(msg, flush=True)


class Check:
    def __init__(self, bin_path, data_dir, scope):
        self.bin = bin_path
        self.data = data_dir
        self.scope = scope

    def nexus(self, *args, timeout=60):
        cmd = [self.bin, "--data-dir", self.data, *args]
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return p.returncode, p.stdout, p.stderr

    def nexus_json(self, *args):
        code, out, err = self.nexus(*args, "--json")
        if code != 0:
            raise AssertionError(f"nexus {' '.join(args)} 失败（{code}）：{out}{err}")
        return json.loads(out)

    def status_ok(self):
        try:
            code, out, _ = self.nexus("status", "--json", timeout=15)
        except subprocess.TimeoutExpired:
            return None
        return json.loads(out) if code == 0 else None

    def scope_flag(self):
        return "--system" if self.scope == "system" else "--user"


def wait_until(what, pred, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = pred()
        if v:
            return v
        time.sleep(0.5)
    raise AssertionError(f"{timeout} 秒内没有等到：{what}")


def sh(*cmd, check=False):
    p = subprocess.run(list(cmd), capture_output=True, text=True, encoding="utf-8", errors="replace")
    if check and p.returncode != 0:
        raise AssertionError(f"{' '.join(cmd)} 失败（{p.returncode}）：{p.stdout}{p.stderr}")
    return p


def expected_manager(scope):
    if SYSTEM == "Linux":
        return "systemd-system" if scope == "system" else "systemd-user"
    return "launchd" if SYSTEM == "Darwin" else "schtasks"


def service_pid(scope):
    """服务管理器眼里的主进程号；没有为 0。"""
    if SYSTEM == "Linux":
        user = [] if scope == "system" else ["--user"]
        p = sh("systemctl", *user, "show", "-p", "MainPID", "--value", "nexus.service")
        return int(p.stdout.strip() or 0)
    if SYSTEM == "Darwin":
        domain = "system" if scope == "system" else f"gui/{os.getuid()}"
        p = sh("launchctl", "print", f"{domain}/link.bewith.nexus")
        for line in p.stdout.splitlines():
            line = line.strip()
            if line.startswith("pid = "):
                return int(line[len("pid = "):])
        return 0
    return 0


def kill_service(scope, pid):
    if SYSTEM == "Linux":
        user = [] if scope == "system" else ["--user"]
        sh("systemctl", *user, "kill", "-s", "TERM", "nexus.service", check=True)
    else:
        os.kill(pid, signal.SIGTERM)


def run(args):
    bin_path = os.path.abspath(args.bin)
    data = tempfile.mkdtemp(prefix="nexus-autostart-")
    c = Check(bin_path, data, args.scope)
    manager = expected_manager(args.scope)
    daemon_args = ["--local-only", "--name", "autostart-ci"]
    fg = None
    steps = []
    try:
        # 1. 前台常驻程序在跑时拒绝安装
        fg = subprocess.Popen([bin_path, "--data-dir", data, "daemon", *daemon_args],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_until("前台常驻程序可用", c.status_ok, 60)
        code, out, err = c.nexus("daemon", "install", c.scope_flag(), "--json", *daemon_args)
        assert code == EXIT_INVALID_STATE, f"前台常驻程序在跑时应拒绝（{code}）：{out}{err}"
        assert json.loads(err.strip())["error"] == "daemon_running", err
        assert fg.poll() is None and c.status_ok(), "拒绝时前台常驻程序应不受影响"
        steps.append("refuse-unmanaged")
        log("PASS 前台常驻程序在跑时 install 拒绝（daemon_running）")

        # 2. --replace 接管（Windows 拿不到对端进程号，先手动结束）
        if SYSTEM == "Windows":
            fg.terminate()
            fg.wait(30)
            v = c.nexus_json("daemon", "install", c.scope_flag(), *daemon_args)
        else:
            v = c.nexus_json("daemon", "install", c.scope_flag(), "--replace", *daemon_args)
            assert v["replaced_pid"] == fg.pid, v
            fg.wait(30)
            steps.append("replace")
            log(f"PASS --replace 让前台常驻程序（{fg.pid}）退出")
        assert v["manager"] == manager and v["action"] == "installed", v
        log(f"安装：{json.dumps(v, ensure_ascii=False)}")

        # 3. 由服务启动
        st = wait_until("服务里的常驻程序可用", c.status_ok, 90)
        assert st.get("supervisor") == manager, st
        steps.append("service-started")
        log(f"PASS 服务启动了常驻程序，nexus status 的 supervisor={st.get('supervisor')}")

        # 4. 外部结束后自动拉起
        if SYSTEM in ("Linux", "Darwin"):
            pid1 = wait_until("服务的主进程号", lambda: service_pid(args.scope), 30)
            kill_service(args.scope, pid1)
            log(f"已向服务主进程 {pid1} 发 SIGTERM")
            pid2 = wait_until("被重新拉起（主进程号变化）",
                              lambda: (lambda p: p if p and p != pid1 else 0)(service_pid(args.scope)), 90)
            wait_until("重新拉起后的常驻程序可用", c.status_ok, 60)
            steps.append("restart-after-sigterm")
            log(f"PASS SIGTERM 后被重新拉起：{pid1} -> {pid2}")
        else:
            q = sh("schtasks", "/Query", "/TN", "Nexus", "/FO", "LIST", "/V")
            assert q.returncode == 0, q.stdout + q.stderr
            log(q.stdout)
            steps.append("task-registered")
            log("PASS 计划任务已注册并在运行（5 分钟看门狗重启未在 CI 里等待：NOT_RUN）")
        ds = c.nexus_json("daemon", "status")
        assert ds["installed"] is True and ds["manager"] == manager, ds
        log(f"daemon status：{json.dumps(ds, ensure_ascii=False)}")

        # 5. 卸载
        u = c.nexus_json("daemon", "uninstall", c.scope_flag())
        assert u["action"] == "removed", u
        wait_until("卸载后常驻程序停止", lambda: c.status_ok() is None, 60)
        ds = c.nexus_json("daemon", "status")
        assert ds["manager"] == "none", ds
        steps.append("uninstall")
        log("PASS 卸载后服务停止、定义移除")
        log(f"PASS ({SYSTEM}, {manager}): {', '.join(steps)}")
        return 0
    except Exception as e:  # noqa: BLE001 —— 任何失败都要打印并卸载
        log(f"FAIL ({SYSTEM}, {manager}) 已完成 {steps}：{e}")
        return 1
    finally:
        try:
            c.nexus("daemon", "uninstall", c.scope_flag(), "--json", timeout=60)
        except Exception:  # noqa: BLE001
            pass
        if fg and fg.poll() is None:
            fg.kill()
        log_file = os.path.join(data, "daemon.log")
        if os.path.exists(log_file):
            log("---- daemon.log（launchd）末尾 ----")
            with open(log_file, encoding="utf-8", errors="replace") as f:
                log("".join(f.readlines()[-40:]))
        shutil.rmtree(data, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--bin", required=True, help="nexus 可执行文件")
    default_scope = "user" if SYSTEM == "Darwin" else "system"
    ap.add_argument("--scope", choices=["user", "system"], default=default_scope)
    args = ap.parse_args()
    sys.exit(run(args))


if __name__ == "__main__":
    main()
