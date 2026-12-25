#!/usr/bin/env python3
"""Nexus 的静态检查（测试方案中的 L0）。

检查四件事，任何一件不满足都以非零退出码失败：
  1. 结构约束：纯逻辑层不碰系统；各层只依赖允许的 crate。
  2. 需求追溯：FEATURES.md 里已实现的需求都有测试覆盖；测试引用的编号都存在。
  3. 依赖许可证：都在允许清单内。
  4. （--self-test）以上检查本身有效：故意制造违规，确认能被拦住。

用法：tools/check.py [--self-test] [--no-license]
"""
# covers: R25
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 纯逻辑层：crate 名 -> 允许的依赖
PURE = {
    # argon2、blake3：短加入码的密钥派生和加密（M6.1），纯计算。
    "nexus-core-proto": {"serde", "postcard", "ed25519-dalek", "p256", "sha2", "serde_json", "argon2", "blake3", "aes-gcm", "base64"},
    "nexus-wire": {"nexus-core-proto", "nexus-term-proto", "nexus-net-core", "serde", "postcard"},
    "nexus-term-proto": {"serde", "vt100"},
    # des：VNC 密码认证（R78），纯计算；sha1：WebSocket 握手的 Accept（R114），纯计算；
    # sha2：SSH 主机密钥指纹（R164），纯计算。
    "nexus-net-core": {"serde", "des", "sha1", "sha2"},
    # 哈希和分块是纯计算：不读系统时间、不做 I/O。
    "nexus-drive-core": {"serde", "postcard", "blake3", "fastcdc"},
    # Mesh v2 纯逻辑内核（R401–R405）：加密/哈希/DH 均由外部注入熵与时间戳，零 I/O、零 unsafe。
    "nexus-mesh-core": {"serde", "postcard", "blake3", "curve25519-dalek", "ed25519-dalek", "ring", "zeroize"},
    # Mesh v2 单进程原生代理纯逻辑核（R406–R408）：规则 Trie/MRS/SNI 嗅探/DNS/FakeIP/统一决策，零 I/O、零 unsafe。
    "nexus-proxy-core": {"serde", "aho-corasick", "ring"},
    # Mesh v2 移动端轻量纯逻辑内核（R409–R410）：4 档电源、单长连 Push、UID 缓存与 25 MiB 预算，零 I/O、零 unsafe。
    "nexus-mobile-core": {"serde", "nexus-mesh-core"},
}
PURE_DEV_EXTRA = {"proptest"}

# 纯逻辑层源码里不允许出现的东西
BANNED_IN_PURE = [
    (r"\bSystemTime\b", "系统时间"),
    (r"\bInstant\b", "系统时钟"),
    (r"\bstd::(net|thread|fs|process|env|os)\b", "操作系统接口"),
    (r"\b(tokio|futures|futures_util|async_std)\b", "异步运行时"),
    (r"\b(rand|getrandom)::", "随机数源"),
    (r"\bunsafe\b", "unsafe"),
]

# 其他层禁止直接依赖的 crate
FORBIDDEN_DEPS = {
    "nexus-runtime": {
        "iroh", "portable-pty", "turmoil", "russh",
        "nexus-sys-real", "nexus-sys-sim", "nexus-fabric-sim", "nexus-fabric-iroh",
    },
    # 接缝和 nexus-fabric 一样可以用 tokio 的读写接口（本机 TCP 连接的类型），不能碰仿真和网络实现。
    "nexus-sys": {"turmoil", "iroh"},
    "nexus-fabric": {"turmoil", "iroh"},
    "nexus-mesh": {"turmoil", "iroh", "nexus-runtime"},
    "nexus-dataplane": {"turmoil", "iroh", "nexus-runtime"},
    "nexus-proxy": {"turmoil", "iroh", "nexus-runtime"},
    "nexus-cli": {"turmoil", "nexus-sys-sim", "nexus-fabric-sim"},
    # Android 应用里的核心：和命令行一样只用真实的驱动。
    "nexus-android": {"turmoil", "nexus-sys-sim", "nexus-fabric-sim", "nexus-testkit"},
    # 网页节点核心要编译进浏览器：只能依赖接缝和纯逻辑。
    # 浏览器绑定：和网页节点核心一样不能碰仿真、系统驱动和运行时。
    "nexus-web": {
        "turmoil", "portable-pty", "russh", "nexus-runtime",
        "nexus-sys-real", "nexus-sys-sim", "nexus-fabric-sim",
    },
    # 网页 SSH 终端（R164）：单独的浏览器模块，只做 SSH 客户端，不碰传输、系统和运行时。
    "nexus-web-ssh": {
        "iroh", "turmoil", "portable-pty", "nexus-runtime", "nexus-fabric", "nexus-fabric-iroh",
        "nexus-sys-real", "nexus-sys-sim", "nexus-fabric-sim", "nexus-wire",
    },
    "nexus-web-core": {
        "iroh", "turmoil", "portable-pty", "russh", "nexus-runtime",
        "nexus-sys-real", "nexus-sys-sim", "nexus-fabric-sim", "nexus-fabric-iroh",
    },
}

ALLOWED_LICENSES = {
    "MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception", "BSD-2-Clause", "BSD-3-Clause",
    "ISC", "Unicode-3.0", "Unicode-DFS-2016", "Zlib", "Unlicense", "CC0-1.0", "BSL-1.0", "0BSD",
    # 根证书数据使用的宽松数据许可证
    "CDLA-Permissive-2.0",
}

# 逐个批准的例外：crate 名 -> (许可证, 理由)。新增例外需要写明理由。
LICENSE_EXCEPTIONS = {
    "attohttpc": ("MPL-2.0", "iroh 端口映射功能的依赖；未修改使用，MPL 的约束限于该 crate 自身的文件"),
}


def strip_comments(text):
    return "\n".join(line.split("//", 1)[0] for line in text.splitlines())


def check_arch(root):
    errors = []
    crates = root / "crates"
    for name, allowed in PURE.items():
        manifest = tomllib.loads((crates / name / "Cargo.toml").read_text(encoding="utf-8"))
        for dep in manifest.get("dependencies", {}):
            if dep not in allowed:
                errors.append(f"{name}: 纯逻辑层不允许依赖 {dep}（如确有必要，修改 tools/check.py 的白名单）")
        for dep in manifest.get("dev-dependencies", {}):
            if dep not in allowed | PURE_DEV_EXTRA:
                errors.append(f"{name}: 纯逻辑层的测试不允许依赖 {dep}")
        for path in sorted((crates / name / "src").rglob("*.rs")):
            code = strip_comments(path.read_text(encoding="utf-8"))
            for lineno, line in enumerate(code.splitlines(), 1):
                if "forbid(unsafe_code)" in line:
                    continue
                for pattern, what in BANNED_IN_PURE:
                    if re.search(pattern, line):
                        errors.append(f"{path.relative_to(root)}:{lineno}: 纯逻辑层不允许使用{what}：{line.strip()}")
    for name, forbidden in FORBIDDEN_DEPS.items():
        manifest_path = crates / name / "Cargo.toml"
        if not manifest_path.exists():
            continue
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        for dep in manifest.get("dependencies", {}):
            if dep in forbidden:
                errors.append(f"{name}: 不允许直接依赖 {dep}，请通过接缝 trait 使用")
    return errors


def parse_features(root):
    """返回 {编号: 是否已实现}。"""
    reqs = {}
    current = None
    for line in (root / "FEATURES.md").read_text(encoding="utf-8").splitlines():
        m = re.match(r"###\s+(R\d{2,3})\b", line)
        if m:
            current = m.group(1)
            reqs[current] = None
            continue
        m = re.match(r"-\s*状态：(已实现|待实现)", line)
        if m and current and reqs[current] is None:
            reqs[current] = m.group(1) == "已实现"
    return reqs


FEATURE_POINT_RE = re.compile(r"\b(F\d{2,3}-\d+|FP-R\d{2,3}-\d+)\b")


def _cover_files(root):
    # 浏览器端到端测试（tools/web-e2e/*.mjs）也算：有些需求只能在真实浏览器里验证。
    return (
        list((root / "crates").rglob("*.rs"))
        + list((root / "tools").glob("*.py"))
        + list((root / "tools").glob("*/*.mjs"))
        + list((root / "apps").glob("*/tests/*.mjs"))
        + list((root / "android" / "tests").rglob("*.java"))
    )


def collect_covers(root):
    """返回 {编号: [引用它的文件]}。识别 `covers: "R01, R02"` 和 `// covers: R01 F279-1`。"""
    found = {}
    for path in _cover_files(root):
        if "target" in path.parts or "node_modules" in path.parts:
            continue
        for m in re.finditer(r"covers:\s*\"?([^\n\"']*)", path.read_text(encoding="utf-8")):
            for rid in re.findall(r"R\d{2,3}", m.group(1)):
                found.setdefault(rid, []).append(str(path.relative_to(root)))
    return found


def collect_covered_points(root):
    """返回 {R编号: {F点: [引用文件]}}：从 covers 行中抽取 Fxxx-n / FP-Rxxx-nn。"""
    covered = {}
    for path in _cover_files(root):
        if "target" in path.parts or "node_modules" in path.parts:
            continue
        for m in re.finditer(r"covers:\s*\"?([^\n\"']*)", path.read_text(encoding="utf-8")):
            line = m.group(1)
            for token in FEATURE_POINT_RE.findall(line):
                rid = "R" + re.search(r"(\d{2,3})-", token).group(1)
                covered.setdefault(rid, {}).setdefault(token, []).append(str(path.relative_to(root)))
    return covered


def parse_feature_points(root):
    """解析 docs/feature-points/*.md 里的功能点编号（F169-1 或 FP-R176-01）。"""
    points = {}
    docs = root / "docs" / "feature-points"
    if not docs.is_dir():
        return points
    for path in sorted(docs.glob("*.md")):
        for token in FEATURE_POINT_RE.findall(path.read_text(encoding="utf-8")):
            rid = "R" + re.search(r"(\d{2,3})-", token).group(1)
            points.setdefault(rid, set()).add(token)
    return points


def parse_trace_baseline(root):
    """历史 R 的 F 点基线：这些 R 暂不强制 F 点级覆盖，只保留 R 级检查。"""
    path = root / "tools" / "check_trace_baseline.json"
    if not path.is_file():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return set(data.get("legacy_r_ids", []))


def check_trace(root):
    errors = []
    reqs = parse_features(root)
    covers = collect_covers(root)
    covered_points = collect_covered_points(root)
    feature_points = parse_feature_points(root)
    baseline = parse_trace_baseline(root)
    for rid, implemented in sorted(reqs.items()):
        if implemented is None:
            errors.append(f"FEATURES.md: {rid} 没有写状态")
        elif implemented and rid not in covers:
            errors.append(f"FEATURES.md: {rid} 标为已实现，但没有任何测试用 covers 标注它")
    for rid, tokens in sorted(feature_points.items()):
        if rid in baseline:
            continue
        if rid not in reqs:
            errors.append(f"docs/feature-points: 功能点 {sorted(tokens)[0]} 引用了 FEATURES.md 中不存在的需求 {rid}")
            continue
        if not reqs[rid]:
            continue
        missing = sorted(tokens - set(covered_points.get(rid, {})))
        if missing:
            errors.append(
                f"{rid} 的功能点缺少 covers 标注：{', '.join(missing)}（在测试中用 `// covers: {rid} {' '.join(missing[:2])}` 标注，或把历史 R 加入 tools/check_trace_baseline.json）"
            )
    for rid, files in sorted(covers.items()):
        if rid not in reqs:
            errors.append(f"{files[0]}: 引用了 FEATURES.md 中不存在的需求 {rid}")
    return errors


def check_notes(root):
    """TODO/FIXME/HACK 必须带 R 编号或 #issue 号，避免临时补丁无跟踪地扩散。"""
    errors = []
    pattern = re.compile(r"\b(TODO|FIXME|HACK)\b")
    files = list((root / "crates").rglob("*.rs")) + list((root / "tools").glob("*.py")) + list((root / "tools").glob("*/*.mjs")) + list((root / "apps").glob("*/src/**/*.ts")) + list((root / "apps").glob("*/src/**/*.tsx"))
    for path in files:
        if "target" in path.parts or "node_modules" in path.parts:
            continue
        if path.name == "check.py" or path.name.startswith("test_"):
            continue
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line) and not re.search(r"(?:R\d{2,3}|#\d+)", line):
                errors.append(f"{path.relative_to(root)}:{lineno}: TODO/FIXME/HACK 必须带 R 编号或 #issue 号：{line.strip()}")
    return errors


def license_ok(expr):
    expr = expr.replace("(", " ").replace(")", " ")
    for part in re.split(r"\s+AND\s+", expr.strip()):
        options = [o.strip() for o in re.split(r"\s+OR\s+|/", part)]
        if not any(o in ALLOWED_LICENSES for o in options):
            return False
    return True


def check_licenses(root):
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--locked"],
        cwd=root, capture_output=True, text=True,
    )
    if out.returncode != 0:
        return [f"cargo metadata 失败：{out.stderr.strip()[:200]}"]
    errors = []
    for pkg in json.loads(out.stdout)["packages"]:
        lic = pkg.get("license")
        exception = LICENSE_EXCEPTIONS.get(pkg["name"])
        if exception and lic == exception[0]:
            continue
        if not lic or not license_ok(lic):
            errors.append(f"依赖 {pkg['name']} {pkg['version']} 的许可证不在允许清单内：{lic}")
    return errors



STALE_APK_PATH = "target/android/nexus" + ".apk"
STALE_APK_SCAN_PREFIXES = ("tools/", ".github/", "android/", "crates/", "apps/", "docs/")
STALE_APK_ALLOW_PREFIXES = ("docs/evidence/",)
STALE_APK_ALLOW_FILES = {"tools/check.py", "tools/test_android_release.py"}


def _controlled_files(root):
    """Return repo-controlled relative paths; fall back to walking scan dirs in self-test copies."""
    if (root / ".git").exists():
        out = subprocess.run(["git", "ls-files", "-z"], cwd=root, capture_output=True)
        if out.returncode == 0:
            return [os.fsdecode(raw) for raw in out.stdout.split(b"\0") if raw]
    found = []
    for prefix in STALE_APK_SCAN_PREFIXES:
        base = root / prefix.rstrip("/")
        if base.is_dir():
            for path in base.rglob("*"):
                if path.is_file() and not ({"node_modules", "target", "__pycache__"} & set(path.parts)) and path.suffix != ".pyc":
                    found.append(path.relative_to(root).as_posix())
    return found


def check_stale_apk_paths(root):
    errors = []
    for rel in _controlled_files(root):
        if not rel.startswith(STALE_APK_SCAN_PREFIXES):
            continue
        if rel in STALE_APK_ALLOW_FILES or rel.startswith(STALE_APK_ALLOW_PREFIXES):
            continue
        path = root / rel
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if STALE_APK_PATH in text:
            errors.append(f"{rel}: 活动内容仍引用旧混合 APK 路径 {STALE_APK_PATH}（改用 nexus-debug.apk / nexus-release.apk）")
    return errors

def self_test():
    """故意制造违规，确认每一类都能被拦住。"""
    failures = []

    def scratch():
        tmp = pathlib.Path(tempfile.mkdtemp(prefix="nexus-check-"))
        shutil.copytree(ROOT / "crates", tmp / "crates", ignore=shutil.ignore_patterns("target"))
        shutil.copytree(ROOT / "tools", tmp / "tools", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        for tests in (ROOT / "apps").glob("*/tests"):
            shutil.copytree(tests, tmp / "apps" / tests.parent.name / "tests")
        if (ROOT / "android" / "tests").is_dir():
            shutil.copytree(ROOT / "android" / "tests", tmp / "android" / "tests")
        shutil.copy(ROOT / "FEATURES.md", tmp / "FEATURES.md")
        if (ROOT / "docs" / "feature-points").is_dir():
            shutil.copytree(ROOT / "docs" / "feature-points", tmp / "docs" / "feature-points")
        return tmp

    def expect(label, mutate, check, needle):
        tmp = scratch()
        try:
            if check(tmp):
                failures.append(f"{label}: 未改动的副本就已经报错")
                return
            mutate(tmp)
            errors = check(tmp)
            if not any(needle in e for e in errors):
                failures.append(f"{label}: 违规没有被发现（得到 {errors}）")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def append(rel, text):
        def go(tmp):
            with open(tmp / rel, "a", encoding="utf-8") as f:
                f.write(text)
        return go

    expect("纯逻辑层读系统时间",
           append("crates/nexus-core-proto/src/lib.rs",
                  "\npub fn bad() -> u64 { std::time::SystemTime::now().elapsed().unwrap().as_secs() }\n"),
           check_arch, "系统时间")
    expect("纯逻辑层使用异步运行时",
           append("crates/nexus-wire/src/lib.rs", "\npub async fn bad() { tokio::task::yield_now().await }\n"),
           check_arch, "异步运行时")
    expect("纯逻辑层新增依赖",
           append("crates/nexus-core-proto/Cargo.toml", 'tokio = "1"\n'),
           check_arch, "不允许依赖 tokio")
    expect("纯逻辑层绕过加密白名单新增依赖",
           append("crates/nexus-core-proto/Cargo.toml", 'getrandom = "0.3"\n'),
           check_arch, "不允许依赖 getrandom")
    expect("运行时直接依赖具体传输",
           append("crates/nexus-runtime/Cargo.toml", 'turmoil = "0.7"\n'),
           check_arch, "不允许直接依赖 turmoil")

    def add_untested(tmp):
        p = tmp / "FEATURES.md"
        p.write_text(p.read_text(encoding="utf-8") + "\n### R998 自检用的需求\n- 状态：已实现（自检）\n- 没有任何测试覆盖它。\n", encoding="utf-8")
    expect("已实现的需求没有测试", add_untested, check_trace, "R998 标为已实现")
    expect("测试引用不存在的需求",
           append("crates/nexus-cli/tests/scenarios.rs", "\n// covers" + ": R" + "999\n"),
           check_trace, "不存在的需求 R" + "999")

    def add_missing_feature_point(tmp):
        with open(tmp / "FEATURES.md", "a", encoding="utf-8") as f:
            f.write("\n### R997 自检用的功能点需求\n- 状态：已实现（自检）\n")
        with open(tmp / "docs/feature-points/selftest.md", "w", encoding="utf-8") as f:
            f.write("# 自检\n### R997 自检\n- F997-1 Given x, Then y。\n")
        with open(tmp / "crates/nexus-cli/tests/scenarios.rs", "a", encoding="utf-8") as f:
            f.write("\n// covers" + ": R" + "997\n")
    expect("功能点缺少 covers", add_missing_feature_point, check_trace, "F997-1")

    expect("TODO 没有票据号",
           append("crates/nexus-core-proto/src/lib.rs", "\n// TODO 以后清理\n"),
           check_notes, "TODO/FIXME/HACK")
    expect("活动脚本引用旧 APK 路径",
           append("tools/build-android.sh", "\n# target/android/nexus.apk\n"),
           check_stale_apk_paths, "旧混合 APK 路径")

    if license_ok("GPL-3.0") or not license_ok("MIT OR Apache-2.0") or license_ok("MIT AND GPL-3.0"):
        failures.append("许可证表达式的判断不正确")
    return failures


def main():
    args = set(sys.argv[1:])
    if "--self-test" in args:
        failures = self_test()
        for f in failures:
            print(f"自检失败  {f}")
        print("自检通过：11 类故意制造的违规都被拦住" if not failures else f"自检失败：{len(failures)} 项")
        return 1 if failures else 0

    errors = check_arch(ROOT) + check_trace(ROOT) + check_notes(ROOT) + check_stale_apk_paths(ROOT)
    if "--no-license" not in args:
        errors += check_licenses(ROOT)
    for e in errors:
        print(e)
    reqs = parse_features(ROOT)
    done = sum(1 for v in reqs.values() if v)
    if errors:
        print(f"\n检查失败：{len(errors)} 个问题")
        return 1
    print(f"检查通过：结构约束、需求追溯（{done}/{len(reqs)} 条需求已实现并有测试）、依赖许可证")
    return 0


if __name__ == "__main__":
    sys.exit(main())
