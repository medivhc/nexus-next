#!/usr/bin/env python3
"""R158：发布包附带 `nexus ui` 的管理页面，装好就能直接 `nexus ui`。

检查一个发布包目录（解开后的 nexus-<版本>-<系统>-<架构>/）：
  - 有 nexus（Windows 上 nexus.exe）、management/index.html，index.html 引用的 /assets/* 都在包里；
  - 原地运行：不带 --dir、不设 NEXUS_UI_DIR，`nexus ui` 找到旁边的 management/，登录后首页和资源都是 200；
  - 安装布局：按发布说明把 nexus 放进 <前缀>/bin、页面放进 <前缀>/share/nexus/management 后同样能用。

用法：
  python3 tools/check_release_layout.py --package dist/nexus-0.6.4-linux-x86_64
      检查真实发布包（release.yml 打包后在能运行该二进制的 runner 上跑）。
  python3 tools/check_release_layout.py --package <目录> --files-only
      只查文件（交叉编译、本机不能运行的二进制）。
  python3 tools/check_release_layout.py --bin target/debug/nexus [--dist apps/nexus-management/dist]
      用本地二进制临时拼一个发布包再检查；不给 --dist 时用一个最小的假页面（只验证查找顺序与服务，tools/ci.sh 用）。
"""

import argparse
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

EXE = "nexus.exe" if os.name == "nt" else "nexus"


def fail(message):
    print(f"失败：{message}", file=sys.stderr)
    sys.exit(1)


def http_get(port, path, cookie=None):
    head = f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n"
    if cookie:
        head += f"Cookie: {cookie}\r\n"
    with socket.create_connection(("127.0.0.1", port), timeout=10) as s:
        s.sendall((head + "\r\n").encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    header, _, body = data.partition(b"\r\n\r\n")
    lines = header.decode("utf-8", "replace").split("\r\n")
    status = int(lines[0].split(" ", 2)[1])
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status, headers, body


def asset_refs(index_html):
    """index.html 引用的 assets/*（Vite 产物写成 ./assets/…，也接受 /assets/…），统一成 /assets/…。"""
    return sorted({"/" + ref for ref in re.findall(r'(?:src|href)="\.?/(assets/[^"?#]+)"', index_html)})


def check_files(package):
    exe = package / EXE
    if not exe.is_file():
        fail(f"发布包里没有 {EXE}：{package}")
    index = package / "management" / "index.html"
    if not index.is_file():
        fail(f"发布包里没有 management/index.html：{package}")
    refs = asset_refs(index.read_text(encoding="utf-8"))
    if not refs:
        fail("management/index.html 没有引用任何 assets/ 下的脚本或样式，像是没构建好的页面")
    for ref in refs:
        if not (package / "management" / ref.lstrip("/")).is_file():
            fail(f"index.html 引用的 {ref} 不在发布包里")
    return exe, refs


def serve_and_check(exe, refs, label):
    """不带 --dir、不设 NEXUS_UI_DIR 运行 `nexus ui`，登录后取首页与资源。"""
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, HOME=tmp, NEXUS_DATA_DIR=os.path.join(tmp, "data"), LOCALAPPDATA=tmp)
        for var in ("NEXUS_UI_DIR", "NEXUS_AGENT"):
            env.pop(var, None)
        proc = subprocess.Popen([str(exe), "ui", "--listen", "127.0.0.1:0"], env=env, cwd=tmp,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                encoding="utf-8")
        try:
            url = None
            deadline = time.time() + 30
            while time.time() < deadline:
                line = proc.stdout.readline()
                if not line:
                    break
                m = re.search(r"http://127\.0\.0\.1:(\d+)/login\?token=([0-9a-f]{64})", line)
                if m:
                    url = m
                    break
            if not url:
                proc.kill()
                fail(f"[{label}] nexus ui 没有打印登录链接：{proc.stderr.read().strip()}")
            port, token = int(url.group(1)), url.group(2)
            status, headers, _ = http_get(port, f"/login?token={token}")
            if status != 303 or "set-cookie" not in headers:
                fail(f"[{label}] 登录链接应当 303 并设置会话，实际 {status}")
            cookie = headers["set-cookie"].split(";", 1)[0]
            status, headers, body = http_get(port, "/", cookie)
            text = body.decode("utf-8", "replace")
            if status != 200 or 'name="nexus-transport" content="http"' not in text:
                fail(f"[{label}] 首页应当是注入了 nexus-transport 的管理页，实际 {status}")
            if "frame-ancestors 'none'" not in headers.get("content-security-policy", ""):
                fail(f"[{label}] 首页缺少严格 CSP")
            for ref in refs:
                status, _, _ = http_get(port, ref, cookie)
                if status != 200:
                    fail(f"[{label}] {ref} 返回 {status}")
            print(f"[{label}] nexus ui 找到页面：首页与 {len(refs)} 个资源 200")
        finally:
            proc.kill()
            proc.wait()


def check_package(package, files_only=False):
    exe, refs = check_files(package)
    if files_only:
        print(f"文件齐全（{len(refs)} 个资源）；该二进制不能在本机运行，跳过 nexus ui 实测")
        return
    serve_and_check(exe, refs, "原地运行")
    # 发布说明里的安装方式：<前缀>/bin/nexus + <前缀>/share/nexus/management。
    with tempfile.TemporaryDirectory() as prefix:
        prefix = Path(prefix)
        (prefix / "bin").mkdir()
        shutil.copy2(exe, prefix / "bin" / EXE)
        shutil.copytree(package / "management", prefix / "share" / "nexus" / "management")
        serve_and_check(prefix / "bin" / EXE, refs, "安装布局")


def fake_dist(root):
    (root / "assets").mkdir(parents=True)
    (root / "assets" / "app-check.js").write_text("console.log('nexus ui');\n")
    (root / "assets" / "app-check.css").write_text("body{}\n")
    (root / "index.html").write_text(
        '<!doctype html><html><head><script type="module" src="/assets/app-check.js"></script>'
        '<link rel="stylesheet" href="/assets/app-check.css"></head><body></body></html>\n')


def main():
    ap = argparse.ArgumentParser()
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument("--package", help="解开后的发布包目录")
    group.add_argument("--bin", help="本地 nexus 二进制：临时拼一个发布包再检查")
    ap.add_argument("--files-only", action="store_true", help="只查文件（交叉编译、本机不能运行的二进制）")
    ap.add_argument("--dist", help="与 --bin 一起：管理页构建产物（apps/nexus-management/dist）；不给时用假页面")
    args = ap.parse_args()
    if args.package:
        check_package(Path(args.package).resolve(), args.files_only)
    else:
        with tempfile.TemporaryDirectory() as tmp:
            package = Path(tmp) / "nexus-check"
            package.mkdir()
            shutil.copy2(args.bin, package / EXE)
            if args.dist:
                shutil.copytree(args.dist, package / "management")
            else:
                fake_dist(package / "management")
            check_package(package)
    print("发布包布局检查通过")


if __name__ == "__main__":
    main()
