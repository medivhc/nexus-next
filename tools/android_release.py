#!/usr/bin/env python3
"""Android 发布版本派生与 APK 验收（R297）。

纯逻辑函数可被单测导入；CLI 由 `tools/build-android.sh` 与发布 workflow 调用：
  python3 tools/android_release.py version-info --cargo-toml Cargo.toml
  python3 tools/android_release.py verify-apk --apk ... --build-tools ... \
      --expected-sha256 ... --expected-version-name ... --expected-version-code ...
"""
# covers: R297 F297-1 F297-2 F297-3
from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tomllib
import zipfile

VERSION_RE = re.compile(r"^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
DEFAULT_PACKAGE = "link.bewith.nexus"


def parse_android_version(version: str) -> tuple[str, int]:
    """返回 (规范 versionName, versionCode)；非法输入抛 ValueError，消息不含秘密。"""
    if not isinstance(version, str) or version == "":
        raise ValueError("版本号不能为空（需要 MAJOR.MINOR.PATCH）")
    if "\n" in version or "\r" in version or version != version.strip():
        raise ValueError("版本号不能包含空白或首尾空白")
    m = VERSION_RE.fullmatch(version)
    if not m:
        raise ValueError(
            f"版本号格式不合法 {version!r}：需要 MAJOR.MINOR.PATCH，不允许前导零、v 前缀、预发布或构建元数据"
        )
    major, minor, patch = (int(g) for g in m.groups())
    if major > 2000:
        raise ValueError(f"主版本 {major} 超出上限 2000")
    if minor > 999:
        raise ValueError(f"次版本 {minor} 超出上限 999")
    if patch > 999:
        raise ValueError(f"修订版本 {patch} 超出上限 999")
    return version, major * 1_000_000 + minor * 1000 + patch


def workspace_version(cargo_toml: pathlib.Path) -> str:
    try:
        data = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ValueError(f"找不到 Cargo.toml：{cargo_toml}") from exc
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"无法读取 Cargo.toml：{exc}") from exc
    try:
        version = data["workspace"]["package"]["version"]
    except (KeyError, TypeError) as exc:
        raise ValueError("Cargo.toml 缺少 [workspace.package] version") from exc
    if not isinstance(version, str):
        raise ValueError("[workspace.package] version 不是字符串")
    return version


def normalize_sha256(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("SHA-256 必须是字符串")
    compact = value.replace(":", "")
    if not HEX64_RE.fullmatch(compact):
        raise ValueError("SHA-256 必须正好是 64 位十六进制（可带冒号）")
    return compact.lower()


def _run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    except FileNotFoundError as exc:
        raise RuntimeError(f"找不到命令：{cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"命令超时：{cmd[0]}") from exc


def verify_apk(
    apk: pathlib.Path,
    build_tools: pathlib.Path,
    expected_sha256: str,
    expected_version_name: str,
    expected_version_code: int,
) -> None:
    """调用 apksigner/aapt2 校验 APK；失败抛 RuntimeError，成功返回 None。"""
    try:
        expected = normalize_sha256(expected_sha256)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    apk = pathlib.Path(apk)
    build_tools = pathlib.Path(build_tools)
    if not apk.is_file():
        raise RuntimeError(f"APK 不存在：{apk}")
    apksigner = build_tools / "apksigner"
    aapt2 = build_tools / "aapt2"
    if not apksigner.is_file():
        raise RuntimeError(f"找不到 apksigner：{apksigner}")
    if not aapt2.is_file():
        raise RuntimeError(f"找不到 aapt2：{aapt2}")

    signed = _run([str(apksigner), "verify", "--verbose", "--print-certs", "--min-sdk-version", "26", str(apk)])
    if signed.returncode != 0:
        detail = (signed.stderr or signed.stdout or "").strip().splitlines()
        reason = detail[-1] if detail else "apksigner verify 失败"
        raise RuntimeError(f"apksigner verify 失败：{reason[:200]}")
    out = signed.stdout

    def scheme_true(version: str) -> bool:
        m = re.search(rf"Verified using v{version} scheme[^\n]*:\s*(true|false)", out)
        return bool(m and m.group(1) == "true")

    if not scheme_true("2"):
        raise RuntimeError("APK 缺少有效的 v2 签名")
    if not scheme_true("3"):
        raise RuntimeError("APK 缺少有效的 v3 签名")
    signers = {int(x) for x in re.findall(r"Signer #(\d+)\b", out)}
    if signers != {1}:
        raise RuntimeError(f"APK 必须恰好有一个签名者（实际：{sorted(signers)}）")
    m = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-fA-F:]+)", out)
    if not m:
        raise RuntimeError("apksigner 输出缺少签名证书 SHA-256")
    try:
        actual = normalize_sha256(m.group(1).strip())
    except ValueError as exc:
        raise RuntimeError(f"签名证书 SHA-256 无法解析：{exc}") from exc
    if actual != expected:
        raise RuntimeError(f"签名证书 SHA-256 不匹配：期望 {expected}，实际 {actual}")

    badging = _run([str(aapt2), "dump", "badging", str(apk)])
    if badging.returncode != 0:
        raise RuntimeError("aapt2 dump badging 失败")
    badging_out = badging.stdout
    pkg = re.search(
        r"^package: name='([^']*)' versionCode='([^']*)' versionName='([^']*)'",
        badging_out,
        re.MULTILINE,
    )
    if not pkg:
        raise RuntimeError("aapt2 输出缺少 package 行")
    name, version_code, version_name = pkg.groups()
    if name != DEFAULT_PACKAGE:
        raise RuntimeError(f"包名不匹配：{name}")
    if version_name != expected_version_name:
        raise RuntimeError(f"versionName 不匹配：期望 {expected_version_name}，实际 {version_name}")
    try:
        code_int = int(version_code)
    except ValueError as exc:
        raise RuntimeError(f"versionCode 不是整数：{version_code}") from exc
    if code_int != expected_version_code:
        raise RuntimeError(f"versionCode 不匹配：期望 {expected_version_code}，实际 {code_int}")
    if "application-label:'Nexus'" not in badging_out:
        raise RuntimeError("应用 label 必须是 Nexus")
    if "sdkVersion:'26'" not in badging_out:
        raise RuntimeError("minSdk 必须为 26")
    if "targetSdkVersion:'34'" not in badging_out:
        raise RuntimeError("targetSdk 必须为 34")
    if re.search(r"^application-debuggable$", badging_out, re.MULTILINE):
        raise RuntimeError("APK 不得为 debuggable")
    try:
        with zipfile.ZipFile(apk) as z:
            names = set(z.namelist())
    except (OSError, zipfile.BadZipFile) as exc:
        raise RuntimeError(f"APK 不是有效 zip：{exc}") from exc
    for abi in ("arm64-v8a", "x86_64"):
        required = f"lib/{abi}/libnexus_android.so"
        if required not in names:
            raise RuntimeError(f"APK 缺少 {required}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Nexus Android 发布辅助")
    sub = parser.add_subparsers(dest="command", required=True)
    vi = sub.add_parser("version-info")
    vi.add_argument("--cargo-toml", default="Cargo.toml")
    va = sub.add_parser("verify-apk")
    va.add_argument("--apk", required=True)
    va.add_argument("--build-tools", required=True)
    va.add_argument("--expected-sha256", required=True)
    va.add_argument("--expected-version-name", required=True)
    va.add_argument("--expected-version-code", required=True, type=int)
    args = parser.parse_args(argv)

    if args.command == "version-info":
        try:
            raw = workspace_version(pathlib.Path(args.cargo_toml))
            version, code = parse_android_version(raw)
        except ValueError as exc:
            print(f"android build failed: invalid workspace version: {exc}", file=sys.stderr)
            return 2
        print(json.dumps({"version": version, "version_code": code}, ensure_ascii=False, separators=(",", ":")))
        return 0

    if args.command == "verify-apk":
        try:
            verify_apk(
                pathlib.Path(args.apk),
                pathlib.Path(args.build_tools),
                args.expected_sha256,
                args.expected_version_name,
                args.expected_version_code,
            )
        except (RuntimeError, ValueError) as exc:
            print(f"android signing check failed: {exc}", file=sys.stderr)
            return 3
        expected = normalize_sha256(args.expected_sha256)
        print(f"android signing verified: {expected}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
