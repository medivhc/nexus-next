#!/usr/bin/env python3
"""改动的本地验收计划器（改动 → 建议步骤 → 可执行证据）。

和 tools/ci_plan.py 共用 tools/change_plan.py 的路径分类与风险通道，但这里面向
本地开发：从 git diff（或 --paths-json）得到改动路径，推导受影响的 workspace crate
（按 Cargo.toml 依赖做反向闭包），生成定向的 clippy / cargo test 步骤，以及按仓库
实际存在的测试 target 映射出的 Web / Android / 协议附加检查。

用法：
  python3 tools/verify_changed.py --base origin/main            # dry-run，只打印计划
  python3 tools/verify_changed.py --base origin/main --json     # dry-run，JSON
  python3 tools/verify_changed.py --base origin/main --run      # 执行并写证据
  python3 tools/verify_changed.py --paths-json '["web/index.html"]'

证据写到 target/verify/<sha>.json（每步 command / exit_code / duration_s）以及
target/verify/<sha>.log（完整输出）；任何步骤非零退出时本命令也非零退出。
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shlex
import subprocess
import sys
import time
import tomllib

from change_plan import (
    EXECUTED_DOCS,
    WEB_DIRS,
    WIRE_CRATES,
    Plan,
    classify,
    is_document,
)

ROOT = Path(__file__).resolve().parent.parent

# crates/nexus-cli/src 下的文件到 tests/<target>.rs 的显式映射（仓库里同名 target
# 之外的补充，来源：.github/workflows/fast-acceptance.yml 与 ci.sh 的实际步骤）。
CLI_TEST_HINTS = {
    "crates/nexus-cli/src/management.rs": ("management", "management_settings"),
    "crates/nexus-cli/src/management_settings.rs": ("management_settings", "management"),
    "crates/nexus-cli/src/ui_server.rs": ("management", "management_settings"),
}


@dataclass(frozen=True)
class Step:
    name: str
    command: tuple[str, ...]
    kind: str  # l0 / clippy / test / web / android / protocol


@dataclass(frozen=True)
class Advisory:
    name: str
    command: str
    reason: str


@dataclass(frozen=True)
class VerifyPlan:
    plan: Plan
    affected_crates: tuple[str, ...]
    steps: tuple[Step, ...]
    advisories: tuple[Advisory, ...]


def _step_json(step: Step) -> dict:
    return {
        "name": step.name,
        "kind": step.kind,
        "command": list(step.command),
        "shell": shlex.join(step.command),
    }


def _advisory_json(advisory: Advisory) -> dict:
    return {"name": advisory.name, "command": advisory.command, "reason": advisory.reason}


# ---------------------------------------------------------------------------
# workspace 依赖图与受影响 crate
# ---------------------------------------------------------------------------

def _dependency_names(manifest: dict) -> set[str]:
    """收集 [dependencies]/[dev-dependencies]/[build-dependencies] 以及 target.* 下的同名表。"""
    names: set[str] = set()
    sections = ("dependencies", "dev-dependencies", "build-dependencies")
    for section in sections:
        for alias, spec in manifest.get(section, {}).items():
            names.add(spec.get("package", alias) if isinstance(spec, dict) else alias)
    for target in manifest.get("target", {}).values():
        if isinstance(target, dict):
            names.update(_dependency_names(target))
    return names


def workspace_crates(root: Path) -> set[str]:
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return set()
    return {p.parent.name for p in crates_dir.glob("*/Cargo.toml")}


def reverse_dependencies(root: Path, crates: set[str]) -> dict[str, set[str]]:
    """返回 dep -> {直接依赖它的 workspace crate}。"""
    reverse: dict[str, set[str]] = {crate: set() for crate in crates}
    for crate in crates:
        manifest_path = root / "crates" / crate / "Cargo.toml"
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
            raise ValueError(f"无法读取依赖图 {manifest_path}: {exc}") from exc
        for dep in _dependency_names(manifest):
            if dep in crates:
                reverse[dep].add(crate)
    return reverse


def is_web_extra_path(path: str) -> bool:
    return path.startswith(WEB_DIRS) or path == "tools/build-web.sh"


ANDROID_TOOL_SCRIPTS = frozenset({
    "tools/android_app_routing_e2e.py",
    "tools/android_approval_e2e.py",
    "tools/android_e2e.py",
    "tools/android_enrollment_e2e.py",
    "tools/android_ia_theme_e2e.py",
    "tools/android_join_e2e.py",
    "tools/android_management_e2e.py",
    "tools/android_multipath.py",
    "tools/android_n1_n2_e2e.py",
    "tools/android_proxy_e2e.py",
    "tools/android_proxy_engine_e2e.py",
    "tools/android_proxy_fixtures.py",
    "tools/android_relay_egress_e2e.py",
    "tools/android_release.py",
    "tools/android_remote_management_e2e.py",
    "tools/android_scope_fixture.py",
    "tools/android_security_overview_e2e.py",
    "tools/android_sensor_pilot_e2e.py",
    "tools/android_share_link_e2e.py",
    "tools/android_upgrade_continuity_e2e.py",
    "tools/android_workspace_download_e2e.py",
    "tools/fast_android_ci.sh",
})


def is_android_path(path: str) -> bool:
    return (
        path.startswith("android/")
        or path.startswith("crates/nexus-android/")
        or path in ANDROID_TOOL_SCRIPTS
    )


def is_management_app_path(path: str) -> bool:
    return path.startswith("apps/nexus-management/")


def affected_crates(paths: list[str], root: Path) -> tuple[set[str], set[str]]:
    """返回 (直接改动 crate 集合, 受影响 crate 闭包)。

    文档、纯前端页面、Android 应用资源不改变 Rust crate；未知路径 / 根配置 / CI /
    tools 脚本 / 未知 crate 目录一律 fail closed，视为全部 workspace crate 受影响。
    """
    workspace = workspace_crates(root)
    direct: set[str] = set()
    global_change = False
    for path in paths:
        if is_document(path) or path in EXECUTED_DOCS:
            continue
        parts = PurePosixPath(path).parts
        if parts[0] == "crates" and len(parts) >= 3 and parts[1] in workspace:
            direct.add(parts[1])
            continue
        if is_web_extra_path(path) or is_android_path(path) or is_management_app_path(path):
            continue
        # crates/<未知>/...、crates 根文件、根配置、.github、vendor、tools 脚本、未知目录：fail closed。
        global_change = True
    if global_change:
        direct = set(workspace)
    affected = set(direct)
    reverse = reverse_dependencies(root, workspace)
    stack = list(direct)
    while stack:
        crate = stack.pop()
        for dependent in reverse.get(crate, ()):
            if dependent not in affected:
                affected.add(dependent)
                stack.append(dependent)
    if global_change:
        affected = set(workspace)
    return direct, affected


def widen_plan(plan: Plan, direct: set[str], affected: set[str]) -> Plan:
    """Promote lane flags for transitive consumers, including dev/build edges.

    Treat each newly affected crate like a changed source path. Unknown crates
    fall back to every lane through the shared path classifier.
    """
    dependent = classify([f"crates/{crate}/Cargo.toml" for crate in sorted(affected - direct)],
                         "pull_request")
    return Plan(smoke=plan.smoke or dependent.smoke, full=plan.full or dependent.full,
                compat=plan.compat or dependent.compat, web=plan.web or dependent.web,
                platforms=plan.platforms or dependent.platforms)


def classify_with_dependencies(paths: list[str], event: str, root: Path = ROOT) -> Plan:
    plan = classify(paths, event)
    if event != "pull_request":
        return plan
    direct, affected = affected_crates(paths, root)
    return widen_plan(plan, direct, affected)


def dependency_closure(targets: set[str], root: Path) -> set[str]:
    """targets 及其传递依赖（只看 workspace 内 crate）。"""
    workspace = workspace_crates(root)
    forward: dict[str, set[str]] = {crate: set() for crate in workspace}
    for crate in workspace:
        manifest_path = root / "crates" / crate / "Cargo.toml"
        try:
            manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
            raise ValueError(f"无法读取依赖图 {manifest_path}: {exc}") from exc
        forward[crate] = {d for d in _dependency_names(manifest) if d in workspace}
    result: set[str] = set()
    stack = [t for t in targets if t in workspace]
    while stack:
        crate = stack.pop()
        if crate in result:
            continue
        result.add(crate)
        stack.extend(forward.get(crate, ()))
    return result


# ---------------------------------------------------------------------------
# 步骤规划
# ---------------------------------------------------------------------------

def _existing_test_targets(root: Path, crate: str) -> set[str]:
    tests_dir = root / "crates" / crate / "tests"
    if not tests_dir.is_dir():
        return set()
    return {p.stem for p in tests_dir.glob("*.rs")}


def _crate_test_steps(crate: str, paths: list[str], root: Path) -> list[Step]:
    """按仓库实际测试 target 生成 crate 定向测试命令。"""
    base = ["cargo", "test", "--locked", "--quiet", "-p", crate]
    if crate == "nexus-cli":
        existing = _existing_test_targets(root, crate)
        changed_paths = [p for p in paths if p.startswith("crates/nexus-cli/")]
        src_changed = [p for p in changed_paths if p.startswith("crates/nexus-cli/src/")]
        targets: list[str] = []
        # 改到哪个 tests/<target>.rs 就只跑哪个集成测试 target。
        for path in changed_paths:
            parts = PurePosixPath(path).parts
            if len(parts) == 4 and parts[2] == "tests" and parts[3].endswith(".rs"):
                target = PurePosixPath(path).stem
                if target in existing and target not in targets:
                    targets.append(target)
        # 改到 src/<x>.rs 时：同名 tests/<x>.rs（真实存在才加）加上显式补充映射。
        if src_changed:
            for path in src_changed:
                stem = PurePosixPath(path).stem
                candidates = [stem] if stem in existing else []
                candidates += list(CLI_TEST_HINTS.get(path, ()))
                for target in candidates:
                    if target in existing and target not in targets:
                        targets.append(target)
        cmd = list(base)
        # 有源码改动（或只是被上游依赖波及）时先跑 lib/bins 单测；只改测试文件时只跑对应 target。
        if src_changed or not targets:
            cmd += ["--lib", "--bins"]
        for target in targets:
            cmd += ["--test", target]
        return [Step("test:nexus-cli", tuple(cmd), "test")]

    if crate == "nexus-android":
        # Android 仪器测试/JAVA 层不在本机跑；crate 内单测用 --lib。
        return [Step("test:nexus-android", tuple(base + ["--lib"]), "test")]

    if crate == "nexus-wire":
        # 协议 fixture 兼容检查（--test compat）由 protocol 附加步骤单独负责，避免重复运行。
        existing = sorted(_existing_test_targets(root, crate) - {"compat"})
        cmd = list(base) + ["--lib"]
        for target in existing:
            cmd += ["--test", target]
        return [Step("test:nexus-wire", tuple(cmd), "test")]

    steps = [Step(f"test:{crate}", tuple(base), "test")]
    if crate == "nexus-web-ssh" and (root / "crates/nexus-cli/tests/share_ssh.rs").exists():
        # ci.sh：nexus-web-ssh 的浏览器终端模块同时被 nexus-cli 的 share_ssh 场景直接运行。
        steps.append(Step(
            "test:nexus-web-ssh->nexus-cli:share_ssh",
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-cli", "--test", "share_ssh"),
            "test",
        ))
    return steps


def _web_steps(paths: list[str], plan: Plan, affected: set[str], root: Path) -> list[Step]:
    if not plan.web:
        return []
    steps: list[Step] = []
    web_tests = sorted(
        str(p.relative_to(root)) for p in (root / "web").glob("*.test.mjs")
    ) if (root / "web").is_dir() else []
    if web_tests:
        steps.append(Step("web:node-tests", tuple(["node", "--test", *web_tests]), "web"))

    wasm_crates = dependency_closure({"nexus-web", "nexus-web-ssh"}, root) | {"nexus-web", "nexus-web-ssh"}
    wasm_related = (
        any(p in {"Cargo.toml", "Cargo.lock", "tools/build-web.sh"} or p.startswith("vendor/") for p in paths)
        or bool(affected & wasm_crates)
    )
    if wasm_related and (root / "tools/build-web.sh").exists():
        steps.append(Step("web:build-check", ("bash", "tools/build-web.sh", "--check"), "web"))

    if any(is_management_app_path(p) for p in paths) and (root / "apps/nexus-management/package.json").exists():
        steps.append(Step(
            "web:management-app-tests",
            ("npm", "--prefix", "apps/nexus-management", "test"),
            "web",
        ))
    return steps


def _android_steps(paths: list[str], affected: set[str], root: Path) -> list[Step]:
    if not any(is_android_path(p) for p in paths):
        return []
    # crates/nexus-android 改动时 crate 测试步骤已经包含同一条命令，这里按命令去重。
    if "nexus-android" in affected:
        return []
    if "nexus-android" in workspace_crates(root):
        return [Step(
            "android:nexus-android-unit",
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-android", "--lib"),
            "android",
        )]
    return []


def _vendor_steps(paths: list[str], root: Path) -> list[Step]:
    """vendor 被 workspace exclude；改到 iroh 或其 vendored 依赖时跑路径选择与交互冗余回归单测门禁。"""
    watched = ("vendor/iroh/", "vendor/iroh-relay/", "vendor/noq/", "vendor/noq-proto/", "vendor/noq-udp/")
    if not any(p.startswith(watched) for p in paths):
        return []
    steps: list[Step] = []
    if (root / "vendor/iroh/Cargo.toml").exists():
        steps.append(Step(
            "vendor:iroh-path-selector-tests",
            ("env", "CARGO_TARGET_DIR=target/vendor-iroh",
             "cargo", "test", "--locked", "--quiet", "--manifest-path", "vendor/iroh/Cargo.toml",
             "--lib", "socket::biased_rtt_path_selector::"),
            "test",
        ))
    if (root / "vendor/noq-proto/Cargo.toml").exists():
        # 交互冗余回归：优先级 8 副本在接收端只交付一次、优先级 7 不多发。
        # 与 crates/nexus-wire 的 TrafficClass::priority / tests/class.rs 阈值断言耦合。
        steps.append(Step(
            "vendor:noq-proto-interactive-redundancy-tests",
            ("env", "CARGO_TARGET_DIR=target/vendor-noq-proto",
             "cargo", "test", "--locked", "--quiet", "--manifest-path", "vendor/noq-proto/Cargo.toml",
             "--lib", "nexus_interactive_duplicate_delivered_once_and_datagram_priority_not_duplicated"),
            "test",
        ))
    return steps


def _protocol_steps(plan: Plan, affected: set[str], root: Path) -> list[Step]:
    protocol = plan.compat or bool(affected & WIRE_CRATES)
    if not protocol:
        return []
    if (root / "crates/nexus-wire/tests/compat.rs").exists():
        return [Step(
            "protocol:wire-compat-fixtures",
            ("cargo", "test", "--locked", "--quiet", "-p", "nexus-wire", "--test", "compat"),
            "protocol",
        )]
    return []


def build_plan(paths: list[str], root: Path = ROOT) -> VerifyPlan:
    direct, affected = affected_crates(paths, root)
    plan = widen_plan(classify(paths, "pull_request"), direct, affected)
    steps: list[Step] = [
        Step("l0:structure-trace-license", ("python3", "tools/check.py"), "l0"),
        Step("l0:check-self-test", ("python3", "tools/check.py", "--self-test"), "l0"),
    ]

    if affected:
        ordered = sorted(affected)
        workspace = workspace_crates(root)
        if affected == workspace:
            clippy_cmd = ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"]
        else:
            clippy_cmd = ["cargo", "clippy"]
            for crate in ordered:
                clippy_cmd += ["-p", crate]
            clippy_cmd += ["--all-targets", "--", "-D", "warnings"]
        steps.append(Step("clippy", tuple(clippy_cmd), "clippy"))

        for crate in ordered:
            steps.extend(_crate_test_steps(crate, sorted(p for p in paths if p.startswith(f"crates/{crate}/")), root))

    steps.extend(_vendor_steps(paths, root))
    steps.extend(_web_steps(paths, plan, affected, root))
    steps.extend(_android_steps(paths, affected, root))
    steps.extend(_protocol_steps(plan, affected, root))

    # 按命令行去重，保持首次出现的顺序与名称。
    deduped: list[Step] = []
    seen_commands: set[tuple[str, ...]] = set()
    for step in steps:
        if step.command in seen_commands:
            continue
        seen_commands.add(step.command)
        deduped.append(step)

    advisories: list[Advisory] = []
    if plan.web:
        advisories.append(Advisory(
            "web:browser-e2e",
            "cd tools/web-e2e && npm install && node run.mjs --nexus ../../target/release/nexus "
            "--dist ../../web/dist --sshd ../../target/release/examples/test_sshd --chrome <chrome>",
            "需要先 bash tools/build-web.sh 构建页面、构建 release 二进制并有 Chrome；本地无浏览器时跳过",
        ))
    if any(is_android_path(p) for p in paths):
        advisories.append(Advisory(
            "android:fast-ci",
            "bash tools/fast_android_ci.sh apk",
            "需要 Android SDK/NDK 构建 APK；emulator 场景（profiles/approval/notice）仅限一次性 runner",
        ))
    if plan.compat:
        advisories.append(Advisory(
            "protocol:compat-check",
            "python3 tools/compat_check.py --old-bin target/debug/nexus",
            "L3 新旧版本混跑自检，需要已构建的 target/debug/nexus；CI 的 compat job 会做真正的新旧 tag 混跑",
        ))
    if plan.platforms:
        advisories.append(Advisory(
            "platforms:platform-check",
            "python3 tools/platform_check.py --bin target/release/nexus",
            "跨平台检查在 CI 的 macOS/Windows runner 上执行；本地 Linux 只能做脚本自检",
        ))
    if "docs/manual.md" in paths:
        advisories.append(Advisory(
            "manual:manual-check",
            "python3 tools/manual_check.py",
            "L3 用户手册照着执行，需要已构建的 target/debug/nexus",
        ))

    return VerifyPlan(
        plan=plan,
        affected_crates=tuple(sorted(affected)),
        steps=tuple(deduped),
        advisories=tuple(advisories),
    )


# ---------------------------------------------------------------------------
# git 改动、执行与证据
# ---------------------------------------------------------------------------

def _git(args: list[str], root: Path, check: bool = False) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", *args], cwd=root, check=check,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def git_changed_paths(base: str, root: Path = ROOT) -> list[str]:
    """相对 base 的改动：已提交 + 已修改（工作区对 base 的 diff）+ 未跟踪文件。"""
    if not base:
        raise ValueError("--base 不能为空")
    rev = _git(["rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"], root)
    if rev.returncode != 0:
        raise ValueError(f"无法解析基线 {base!r}，请确认本地存在该引用（例如先 git fetch origin）")
    base_sha = os.fsdecode(rev.stdout.strip())
    diff = _git(["diff", "--no-renames", "--name-only", "-z", base_sha, "--"], root)
    if diff.returncode != 0:
        raise ValueError(f"git diff 失败：{os.fsdecode(diff.stderr).strip()[:300]}")
    untracked = _git(["ls-files", "--others", "--exclude-standard", "-z"], root)
    if untracked.returncode != 0:
        raise ValueError(f"git ls-files 失败：{os.fsdecode(untracked.stderr).strip()[:300]}")
    paths: list[str] = []
    for raw in diff.stdout.split(b"\0") + untracked.stdout.split(b"\0"):
        if not raw:
            continue
        path = os.fsdecode(raw)
        if path not in paths:
            paths.append(path)
    return paths


def git_sha(root: Path = ROOT) -> str:
    try:
        out = _git(["rev-parse", "HEAD"], root)
    except OSError:
        return "unknown"
    if out.returncode != 0:
        return "unknown"
    sha = os.fsdecode(out.stdout.strip())
    return sha if re.fullmatch(r"[0-9a-fA-F]{7,64}", sha) else "unknown"


def git_dirty(root: Path = ROOT) -> bool | None:
    try:
        out = _git(["status", "--porcelain"], root)
    except OSError:
        return None
    if out.returncode != 0:
        return None
    return bool(out.stdout.strip())


def env_tags() -> dict[str, object]:
    """证据里的环境标签：只记与本工具相关的平台信息，不收集用户身份。"""
    return {
        "os": sys.platform,
        "machine": platform.machine(),
        "python": platform.python_version(),
        "ci": os.environ.get("CI", "").lower() in {"true", "1"},
        "cargo_in_path": bool(os.environ.get("PATH") and any(
            (Path(d) / "cargo").exists() for d in os.environ["PATH"].split(os.pathsep) if d
        )),
        "node_in_path": bool(os.environ.get("PATH") and any(
            (Path(d) / "node").exists() for d in os.environ["PATH"].split(os.pathsep) if d
        )),
    }


def execute_step(step: Step, root: Path = ROOT) -> tuple[int, float, str]:
    start = time.monotonic()
    try:
        proc = subprocess.run(
            list(step.command), cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace",
        )
        exit_code = proc.returncode
        output = proc.stdout or ""
    except OSError as exc:
        exit_code = 127
        output = f"无法执行命令：{exc}\n"
    return exit_code, round(time.monotonic() - start, 3), output


def main(argv: list[str] | None = None, root: Path = ROOT, out=None, err=None) -> int:
    out = out if out is not None else sys.stdout
    err = err if err is not None else sys.stderr
    ap = argparse.ArgumentParser(description="改动 → 本地验收计划器（默认 dry-run）")
    ap.add_argument("--base", default="origin/main", help="git diff 的基线引用（默认 origin/main）")
    ap.add_argument("--paths-json", help="直接给出改动路径的 JSON 数组（不调用 git diff，便于测试/回放）")
    ap.add_argument("--run", action="store_true", help="实际执行计划步骤并写入 target/verify/<sha>.json")
    ap.add_argument("--json", action="store_true", help="输出 JSON（dry-run 为计划，--run 为含结果的报告）")
    args = ap.parse_args(argv)

    try:
        if args.paths_json is not None:
            paths = json.loads(args.paths_json)
            if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
                raise ValueError("--paths-json 必须是字符串数组")
        else:
            paths = git_changed_paths(args.base, root)
        verify_plan = build_plan(paths, root)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"错误：{exc}", file=err)
        return 2

    sha = git_sha(root)
    report: dict[str, object] = {
        "schema": 1,
        "base": args.base if args.paths_json is None else None,
        "sha": sha,
        "dirty": git_dirty(root),
        "paths": paths,
        "plan": asdict(verify_plan.plan),
        "affected_crates": list(verify_plan.affected_crates),
        "advisories": [_advisory_json(a) for a in verify_plan.advisories],
    }

    if not args.run:
        report["dry_run"] = True
        report["steps"] = [_step_json(s) for s in verify_plan.steps]
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2), file=out)
        else:
            print(format_plan(verify_plan, paths, args.base if args.paths_json is None else "<paths-json>", sha), file=out)
        return 0

    verify_dir = root / "target" / "verify"
    log_path = verify_dir / f"{sha}.log"
    evidence_path = verify_dir / f"{sha}.json"
    verify_dir.mkdir(parents=True, exist_ok=True)
    started_at = datetime.now(timezone.utc).isoformat()
    results: list[dict] = []
    with open(log_path, "w", encoding="utf-8") as log:
        for step in verify_plan.steps:
            exit_code, duration, output = execute_step(step, root)
            log.write(f"$ {shlex.join(step.command)}\n# exit={exit_code} duration={duration}s\n{output}\n\n")
            entry = _step_json(step)
            entry["exit_code"] = exit_code
            entry["duration_s"] = duration
            results.append(entry)
    failed = [entry["name"] for entry in results if entry["exit_code"] != 0]
    report.update({
        "dry_run": False,
        "started_at": started_at,
        "env": env_tags(),
        "ok": not failed,
        "failed_steps": failed,
        "log": str(log_path.relative_to(root)),
        "evidence": str(evidence_path.relative_to(root)),
        "steps": results,
    })
    evidence_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2), file=out)
    else:
        print(format_plan(verify_plan, paths, args.base if args.paths_json is None else "<paths-json>", sha), file=out)
        print("\n执行结果：", file=out)
        for entry in results:
            status = "PASS" if entry["exit_code"] == 0 else f"FAIL(exit={entry['exit_code']})"
            print(f"  {status:14} {entry['duration_s']:8.2f}s  [{entry['kind']}] {entry['shell']}", file=out)
        print(f"\n证据：{evidence_path.relative_to(root)}（日志：{log_path.relative_to(root)}）", file=out)
        print("结论：全部通过" if not failed else f"结论：失败步骤 {', '.join(failed)}", file=out)
    return 1 if failed else 0


def format_plan(plan: VerifyPlan, paths: list[str], base_label: str, sha: str) -> str:
    lines = [
        f"基线 {base_label}，HEAD {sha}，改动 {len(paths)} 个文件",
        "风险通道：" + ", ".join(
            f"{name}={str(value).lower()}" for name, value in asdict(plan.plan).items()
        ),
        "受影响 crate：" + (", ".join(plan.affected_crates) or "无"),
        "计划步骤（dry-run 只打印，加 --run 执行并落盘 target/verify/<sha>.json）：",
    ]
    for index, step in enumerate(plan.steps, 1):
        lines.append(f"  {index:2d}. [{step.kind}] {shlex.join(step.command)}")
    if plan.advisories:
        lines.append("附加建议（需额外环境，不自动执行）：")
        for advisory in plan.advisories:
            lines.append(f"  - {advisory.name}: {advisory.command}（{advisory.reason}）")
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())