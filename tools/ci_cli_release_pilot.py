"""Protected standalone CLI l3-core-b release-layout pilot candidate.

No workflow wiring or formal CI gate. One exact standalone Cargo build per
producer and independent traditional lane, same-run authenticated artifact
consumer. Fresh original layout test, no cached PASS/sudo/capability transfer.
Failure after an execution starts is a failure. This caller has no fallback.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import re
import selectors
import signal
import stat
import subprocess
import tempfile
import time
import tomllib

from ci_artifact_preflight import MAX_BUNDLE, hex_digest
from ci_cli_artifact import (BUILD, SCHEMA, WORKFLOW, canonical, identity_check, package,
                             parse_json, prepare, open_verified_cli, provenance,
                             select_cli, selected_file, secure_parent)
from ci_cli_runtime import SCHEMA as RUNTIME_SCHEMA, collect_runtime
from ci_protected_artifact_pilot import api

REPO = "medivhc/nexus-next"
LANE = "l3-core-b"
LAYOUT = "tools/check_release_layout.py"
LAYOUT_LINES = [
    "[原地运行] nexus ui 找到页面：首页与 2 个资源 200",
    "[安装布局] nexus ui 找到页面：首页与 2 个资源 200",
    "发布包布局检查通过",
]
# Exact current workspace dev profile and no default CLI features. Actual
# Cargo output must match these; don't infer profile from artifact metadata.
PROFILE = {"opt_level": "1", "debuginfo": 0, "debug_assertions": True,
           "overflow_checks": True, "test": False}
EXPECTED_STDOUT = ("\n".join(LAYOUT_LINES) + "\n").encode()
MAX_CAPTURE = 64 * 1024**2
PRODUCTION_TRUST = "root-owned-system"


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha_file(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def validate_context(env):
    expected = {"GITHUB_REPOSITORY": REPO, "GITHUB_EVENT_NAME": "workflow_dispatch",
                "GITHUB_REF": "refs/heads/main", "GITHUB_REF_PROTECTED": "true",
                "GITHUB_RUN_ATTEMPT": "1", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64",
                "GITHUB_WORKFLOW_REF": REPO + "/" + WORKFLOW + "@refs/heads/main",
                "PILOT_ENABLED": "true", "PILOT_TIMINGS_DISABLED": "true",
                "ImageOS": "ubuntu24"}
    if (any(env.get(k) != v for k, v in expected.items())
            or not re.fullmatch(r"[0-9a-f]{40}", env.get("GITHUB_SHA", ""))
            or env.get("GITHUB_WORKFLOW_SHA") != env["GITHUB_SHA"]
            or not env.get("ImageVersion")
            or not re.fullmatch(r"1\.\d+\.\d+", env.get("PILOT_RUST_VERSION", ""))):
        raise ValueError("not the protected standalone pilot context")


def capture(argv, root, env, *, timeout, pass_fds=(), executable=None):
    """Run only trusted fixed command vectors; bound capture and kill group."""
    start = time.monotonic()
    p = subprocess.Popen(argv, executable=executable, cwd=root, env=env,
                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, start_new_session=True,
                         close_fds=True, pass_fds=pass_fds)
    sel = selectors.DefaultSelector()
    out = {p.stdout: bytearray(), p.stderr: bytearray()}
    try:
        for f in out:
            sel.register(f, selectors.EVENT_READ)
        while sel.get_map():
            wait = start + timeout - time.monotonic()
            if wait <= 0 or not (ready := sel.select(wait)):
                raise ValueError("pilot command timed out")
            for key, _ in ready:
                f = key.fileobj
                buf = out[f]
                chunk = os.read(f.fileno(), min(65536, MAX_CAPTURE - len(buf) + 1))
                if not chunk:
                    sel.unregister(f)
                    continue
                buf.extend(chunk)
                if len(buf) > MAX_CAPTURE:
                    raise ValueError("pilot command output exceeds bound")
        rc = p.wait(timeout=max(0.001, start + timeout - time.monotonic()))
        return {"argv": list(argv), "returncode": rc,
                "stdout": bytes(out[p.stdout]), "stderr": bytes(out[p.stderr]),
                "seconds": round(time.monotonic() - start, 6)}
    except BaseException:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.wait()
        raise
    finally:
        sel.close()
        p.stdout.close()
        p.stderr.close()


def checked(argv, root, env, *, timeout=60, executable=None):
    result = capture(argv, root, env, timeout=timeout, executable=executable)
    if result["returncode"] != 0:
        raise ValueError("pilot input command failed: " + argv[0])
    return result["stdout"].decode("utf-8", "strict").strip()


def private_dir(value):
    p = Path(value)
    fd = secure_parent(p)
    os.close(fd)
    return p


def exact_root(env):
    root = Path(env["GITHUB_WORKSPACE"])
    if root.resolve(strict=True) != root or Path.cwd() != root:
        raise ValueError("wrong pilot checkout")
    fd = secure_parent(root)
    os.close(fd)
    return root


def toolchain_env(env):
    """Construct, not copy, executable env. Caller prepares a private isolated
    CARGO_HOME containing only trusted locked public registry inputs; no prior
    target/source restore. Rust installed separately on protected image.
    """
    validate_context(env)
    home = private_dir(env["PILOT_HOME"])
    cargo_home = private_dir(env["PILOT_CARGO_HOME"])
    if home == cargo_home or any(home.iterdir()):
        raise ValueError("fresh private HOME required")
    rustup_home = Path(env["PILOT_RUSTUP_HOME"])
    if rustup_home.resolve(strict=True) != rustup_home or not rustup_home.is_dir():
        raise ValueError("wrong pinned Rustup home")
    version = env["PILOT_RUST_VERSION"]
    toolbin = rustup_home / "toolchains" / (version + "-x86_64-unknown-linux-gnu") / "bin"
    tools = {name: toolbin / name for name in ("cargo", "rustc")}
    for name, path in tools.items():
        for parent in (path.parent, *path.parents[1:]):
            st = parent.lstat()
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.getuid())
                    or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX)):
                raise ValueError("unsafe pinned toolchain ancestor")
        st = path.lstat()
        if (path.resolve(strict=True) != path or not stat.S_ISREG(st.st_mode)
                or st.st_uid not in (0, os.getuid()) or st.st_mode & (0o022 | stat.S_ISUID | stat.S_ISGID)
                or os.listxattr(path, follow_symlinks=False) or not os.access(path, os.X_OK)):
            raise ValueError("missing exact pinned toolchain binary: " + name)
    for name in ("config", "config.toml", "credentials", "credentials.toml"):
        if os.path.lexists(cargo_home / name):
            raise ValueError("uncontrolled Cargo home config or credentials")
    # Public Cargo.lock verified by Cargo during the separately recorded fetch.
    # CARGO_HOME may contain verified locked registry cache, but not a prior
    # expanded src tree before fetch. Workflow must set it up from empty cache.
    result = {"HOME": str(home), "PATH": str(toolbin) + ":/usr/bin:/bin",
              "CARGO_HOME": str(cargo_home), "RUSTUP_HOME": str(rustup_home),
              "RUSTUP_TOOLCHAIN": version, "RUSTC": str(tools["rustc"]),
              "CARGO_PROFILE_DEV_DEBUG": "0", "CARGO_INCREMENTAL": "0",
              "CARGO_TERM_COLOR": "never", "CARGO_NET_OFFLINE": "true",
              "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
    return result, tools


def fetch_registry(root, env, tools):
    """Genuine controlled prefetch, initially empty CARGO_HOME. No restored
    extracted source/target. Only checksum-pinned public registry crates.
    Compare prefetch time separately from build. No consumer fetch required.
    """
    home = Path(env["CARGO_HOME"])
    if any(home.iterdir()):
        raise ValueError("fresh Cargo home required before registry fetch")
    packages = tomllib.loads((root / "Cargo.lock").read_text())["package"]
    allowed = {}
    for row in packages:
        if "source" not in row:
            continue
        if row["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError("unexpected remote Cargo dependency")
        digest = row.get("checksum")
        hex_digest(digest)
        name = row["name"] + "-" + row["version"] + ".crate"
        if name in allowed or not re.fullmatch(r"[A-Za-z0-9_.+-]+\.crate", name):
            raise ValueError("ambiguous locked dependency name")
        allowed[name] = digest
    online = dict(env, CARGO_NET_OFFLINE="false")
    argv = ["cargo", "fetch", "--locked", "--target", "x86_64-unknown-linux-gnu"]
    result = capture(argv, root, online, timeout=1200, executable=str(tools["cargo"]))
    if result["returncode"] != 0 or result["argv"] != argv:
        raise ValueError("locked public Cargo prefetch failed")
    found = {}
    for archive in (home / "registry/cache").glob("*/*.crate"):
        if (archive.is_symlink() or not archive.is_file()
                or archive.name in found or archive.name not in allowed):
            raise ValueError("foreign Cargo cache entry")
        digest = sha_file(archive)
        if allowed[archive.name] != digest:
            raise ValueError("Cargo cache checksum mismatch")
        found[archive.name] = digest
    if not found:
        raise ValueError("no verified locked registry artifacts")
    return {"argv": argv, "returncode": 0, "seconds": result["seconds"],
            "count": len(found), "cache_sha256": sha_bytes(canonical(found).encode())}



def exact_tracked_bytes(root, env):
    """HEAD tree is content authority, not editable worktree index flags.
    Narrow current repo has regular files only. Unknown types fail closed.
    Verify actual tracked bytes/mode and reject any symlink ancestor.
    """
    result = capture(["/usr/bin/git", "ls-tree", "-r", "-z", "HEAD"], root, env, timeout=60)
    if result["returncode"] != 0 or not result["stdout"].endswith(b"\0"):
        raise ValueError("cannot read exact HEAD tree")
    seen = set()
    for row in result["stdout"][:-1].split(b"\0"):
        meta, sep, raw_name = row.partition(b"\t")
        mode, kind, oid = meta.split(b" ")
        name = raw_name.decode("utf-8", "strict")
        parts = name.split("/")
        if (not sep or any(x in ("", ".", "..") for x in parts)
                or kind != b"blob" or mode not in (b"100644", b"100755")
                or not re.fullmatch(rb"[0-9a-f]{40}", oid) or name in seen):
            raise ValueError("unsupported or ambiguous tracked entry")
        seen.add(name)
        path = root.joinpath(*parts)
        if path.resolve(strict=True) != path:
            raise ValueError("tracked path has symlink ancestor or leaf")
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode)
                    or bool(before.st_mode & 0o111) != (mode == b"100755")):
                raise ValueError("tracked file mode differs from HEAD")
            h = hashlib.sha1()
            h.update(b"blob " + str(before.st_size).encode() + b"\0")
            read = 0
            while chunk := os.read(fd, 1024**2):
                read += len(chunk)
                if read > before.st_size:
                    raise ValueError("tracked file grew during verification")
                h.update(chunk)
            after = os.fstat(fd)
            if (read != before.st_size or h.hexdigest().encode() != oid
                    or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                    != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                raise ValueError("tracked bytes differ from HEAD: " + name)
        finally:
            os.close(fd)
    if not seen:
        raise ValueError("empty HEAD tree")


def checkout(root, context, env):
    git_env = dict(env, GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    git = lambda *args: checked(["/usr/bin/git", *args], root, git_env)
    if git("rev-parse", "HEAD") != context["GITHUB_SHA"]:
        raise ValueError("wrong checkout SHA")
    if git("status", "--porcelain", "--untracked-files=all") or git("clean", "-ndx"):
        raise ValueError("fresh exact checkout required")
    index = capture(["/usr/bin/git", "ls-files", "-v", "-z"], root, git_env, timeout=60)
    if (index["returncode"] != 0 or not index["stdout"].endswith(b"\0")
            or any(not row.startswith(b"H ") for row in index["stdout"][:-1].split(b"\0"))):
        raise ValueError("nonordinary worktree index entry")
    exact_tracked_bytes(root, git_env)
    if os.path.lexists(root / "target"):
        raise ValueError("cold target required")
    for folder in (root, *root.parents):
        for name in ("config", "config.toml"):
            if os.path.lexists(folder / ".cargo" / name):
                raise ValueError("uncontrolled Cargo config in ancestor")
    return git("rev-parse", "HEAD^{tree}")


def pinned_target(root, metadata):
    expected_manifest = str(root / "crates/nexus-cli/Cargo.toml")
    matches = [item for item in metadata["packages"]
               if item["name"] == "nexus-cli" and item["manifest_path"] == expected_manifest]
    if len(matches) != 1 or metadata["target_directory"] != str(root / "target"):
        raise ValueError("wrong Cargo package or output directory")
    item = matches[0]
    targets = [t for t in item["targets"] if t["name"] == "nexus" and t["kind"] == ["bin"]]
    if (len(targets) != 1 or targets[0]["src_path"] != str(root / "crates/nexus-cli/src/main.rs")
            or targets[0]["crate_types"] != ["bin"] or "default" in item["features"]
            or targets[0].get("required-features")):
        raise ValueError("unexpected CLI target/default features")
    return item["id"], targets[0]


def collect_identity(context, root, env, tools):
    tree = checkout(root, context, env)
    root_toml = tomllib.loads((root / "Cargo.toml").read_text())
    package_toml = tomllib.loads((root / "crates/nexus-cli/Cargo.toml").read_text())
    if (root_toml.get("profile", {}).get("dev") != {"opt-level": 1, "package": {"*": {"opt-level": 2}}}
            or "default" in package_toml.get("features", {})):
        raise ValueError("current narrow CLI profile/features changed")
    version = context["PILOT_RUST_VERSION"]
    cargo_v = checked(["cargo", "-V"], root, env, executable=str(tools["cargo"]))
    rustc_v = checked(["rustc", "-vV"], root, env, executable=str(tools["rustc"]))
    if not cargo_v.startswith("cargo " + version + " ") or "\nrelease: " + version + "\n" not in rustc_v + "\n":
        raise ValueError("wrong pinned compiler version")
    metadata = parse_json(checked(["cargo", "metadata", "--locked", "--offline",
                                  "--no-deps", "--format-version", "1"],
                                 root, env, executable=str(tools["cargo"])))
    package_id, target = pinned_target(root, metadata)
    # Exact Git tree binds source and vendored dependencies. Fixed image +
    # isolated env and tool identities supplement source inputs; independent
    # traditional binary SHA equality remains mandatory, not inferred here.
    tool_hashes = {name: sha_file(path) for name, path in tools.items()}
    for name in ("cc", "c++", "ar", "ld", "pkg-config", "cmake", "git", "python3"):
        path = Path("/usr/bin") / name
        if not path.is_file():
            raise ValueError("required native build/runner tool missing: " + name)
        tool_hashes[name] = sha_file(path.resolve(strict=True))
    config = {"root_manifest": sha_file(root / "Cargo.toml"),
              "cli_manifest": sha_file(root / "crates/nexus-cli/Cargo.toml"),
              "tools": tool_hashes, "profile": PROFILE,
              "execution_script": sha_file(root / LAYOUT)}
    result = {"checkout": context["GITHUB_SHA"], "tree": tree, "root": str(root),
              "lock_sha256": sha_file(root / "Cargo.lock"),
              "config_sha256": sha_bytes(canonical(config).encode()), "rustc": rustc_v,
              "cargo": cargo_v, "machine": platform.machine(), "libc": list(platform.libc_ver()),
              "runner_os": context["ImageOS"], "runner_image": context["ImageVersion"],
              "cargo_command": BUILD, "environment": dict(env), "package_id": package_id,
              "target": target, "features": [], "profile": PROFILE}
    identity_check(result)
    return result


def recheck_source(root, identity, env):
    git_env = dict(env, GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0")
    if (checked(["/usr/bin/git", "rev-parse", "HEAD"], root, git_env) != identity["checkout"]
            or checked(["/usr/bin/git", "rev-parse", "HEAD^{tree}"], root, git_env) != identity["tree"]):
        raise ValueError("source checkout changed after admission")
    exact_tracked_bytes(root, git_env)


def build_cli(root, identity, env, tools):
    if os.path.lexists(root / "target"):
        raise ValueError("cold CLI build required")
    result = capture(BUILD, root, env, timeout=3600, executable=str(tools["cargo"]))
    if result["returncode"] != 0 or result["argv"] != BUILD:
        raise ValueError("actual Cargo build failed")
    # Complete stdout must be valid newline-delimited Cargo JSON.
    events = [parse_json(line) for line in result["stdout"].splitlines() if line]
    path = select_cli(events, identity, argv=result["argv"], returncode=result["returncode"])
    recheck_source(root, identity, env)
    return events, path, result


def actual_runtime(fd, env):
    receipt = collect_runtime(fd, env)
    validate_runtime(receipt)
    return receipt


def validate_runtime(receipt):
    fields = {"schema", "trust_mode", "glibc", "entry_sha256", "interpreter",
              "cache_sha256", "inspection_tools", "runtime_libraries", "declared_graph"}
    if (type(receipt) is not dict or set(receipt) != fields or receipt["schema"] != RUNTIME_SCHEMA
            or receipt["trust_mode"] != PRODUCTION_TRUST
            or type(receipt["runtime_libraries"]) is not dict or not receipt["runtime_libraries"]
            or receipt["interpreter"] not in receipt["runtime_libraries"]
            or type(receipt["inspection_tools"]) is not dict
            or set(receipt["inspection_tools"]) != {"readelf", "ldconfig"}
            or type(receipt["declared_graph"]) is not dict
            or set(receipt["declared_graph"]) != {"@cli", *receipt["runtime_libraries"]}):
        raise ValueError("not complete production runtime closure receipt")
    for digest in (receipt["entry_sha256"], receipt["cache_sha256"],
                   *receipt["inspection_tools"].values(), *receipt["runtime_libraries"].values()):
        hex_digest(digest)
    canonical(receipt)


def runtime_digest(receipt):
    validate_runtime(receipt)
    return sha_bytes(canonical(receipt).encode())


def match_runtime(expected, actual, file_sha):
    validate_runtime(expected)
    validate_runtime(actual)
    if (canonical(expected) != canonical(actual)
            or actual["entry_sha256"] != file_sha):
        raise ValueError("staged runtime closure/ELF differs from trusted producer")


def layout_env(root, env):
    # Neither Cargo env nor GitHub bearer token/credentials reach the tested
    # executable. Original script itself uses a temp HOME and loopback UI.
    return {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8", "LANG": "C.UTF-8",
            "TZ": "UTC", "HOME": env["HOME"], "TMPDIR": env["HOME"]}


def layout_receipt(result):
    if result["returncode"] != 0:
        raise ValueError("real layout test failed; no retry or cached PASS")
    if result["stdout"] != EXPECTED_STDOUT or result["stderr"]:
        raise ValueError("missing exact fresh layout test receipts")
    return {"status": "PASS", "markers": list(LAYOUT_LINES),
            "stdout_sha256": sha_bytes(result["stdout"]),
            "seconds": result["seconds"], "returncode": 0}


def run_layout_held(root, fd, env):
    # Original release layout script copies the --bin bytes via shutil.copy2;
    # pass the exact held fd into that trusted Python subprocess, not a mutable
    # pathname. Its nested Nexus subprocess closes inherited fds by default.
    argv = ["/usr/bin/python3", LAYOUT, "--bin", f"/proc/self/fd/{fd}"]
    result = capture(argv, root, env, pass_fds=(fd,), timeout=120)
    return layout_receipt(result)


def release_producer(root, ident, env, tools, bundle, prefetch):
    events, path, actual = build_cli(root, ident, env, tools)
    runtime_env = layout_env(root, env)
    with selected_file(path) as selected:
        runtime = actual_runtime(selected.fileno(), runtime_env)
    manifest, bundle_sha = package(bundle, ident, events, runtime["runtime_libraries"],
                                   argv=actual["argv"], returncode=actual["returncode"])
    if runtime["entry_sha256"] != manifest["file"]["sha256"]:
        raise ValueError("selected runtime ELF differs from packaged ELF")
    return {"kind": "producer", "lane": LANE, "identity": ident,
            "runtime": runtime, "runtime_sha256": runtime_digest(runtime),
            "manifest": manifest, "bundle_sha256": bundle_sha, "prefetch": prefetch,
            "cargo": [{"argv": BUILD, "returncode": 0, "seconds": actual["seconds"],
                       "fresh": False}], "status": "PASS"}


def release_traditional(root, ident, env, tools, prefetch):
    _, path, actual = build_cli(root, ident, env, tools)
    runtime_env = layout_env(root, env)
    with selected_file(path) as selected:
        runtime = actual_runtime(selected.fileno(), runtime_env)
        receipt = run_layout_held(root, selected.fileno(), runtime_env)
        recheck_source(root, ident, env)
    return {"kind": "traditional", "lane": LANE, "identity": ident,
            "runtime": runtime, "runtime_sha256": runtime_digest(runtime),
            "receipt": receipt, "prefetch": prefetch, "cargo": [{"argv": BUILD, "returncode": 0,
                                          "seconds": actual["seconds"], "fresh": False}],
            "status": "PASS"}


def authenticate_producer(context, outputs):
    validate_context(context)
    workflow = api("actions/workflows/" + Path(WORKFLOW).name)
    if workflow.get("path") != WORKFLOW:
        raise ValueError("wrong actual workflow path")
    run_id = int(context["GITHUB_RUN_ID"])
    artifact_id = outputs["artifact_id"]
    run = api(f"actions/runs/{run_id}")
    jobs = api(f"actions/runs/{run_id}/attempts/1/jobs?per_page=100")
    if jobs["total_count"] != len(jobs["jobs"]) or len(jobs["jobs"]) > 100:
        raise ValueError("incomplete job inventory")
    artifact = api(f"actions/artifacts/{artifact_id}")
    ctx = {"repository": REPO, "repository_id": int(context["GITHUB_REPOSITORY_ID"]),
           "run_id": run_id, "attempt": 1, "head_sha": context["GITHUB_SHA"],
           "workflow_sha": context["GITHUB_WORKFLOW_SHA"], "workflow_id": workflow["id"]}
    return provenance(ctx, outputs, run, jobs["jobs"], artifact)


def release_consumer(root, ident, env, stage, bundle_stream, expected, observed,
                     trusted_runtime, trusted_runtime_sha):
    """Call only after authenticate_producer and exact artifact-ID download.
    needs output carries complete runtime receipt and digest independently
    from archive, authenticated by protected workflow; no archive-derived trust.
    """
    if runtime_digest(trusted_runtime) != trusted_runtime_sha:
        raise ValueError("independent runtime receipt digest mismatch")
    prepared = prepare(stage, bundle_stream, expected, observed, ident,
                       trusted_runtime["runtime_libraries"])
    manifest = parse_json(prepared.manifest_json)
    runtime_env = layout_env(root, env)
    fd, _ = open_verified_cli(stage, prepared, expected, observed)
    try:
        actual = actual_runtime(fd, runtime_env)
        match_runtime(trusted_runtime, actual, manifest["file"]["sha256"])
        recheck_source(root, ident, env)
        receipt = run_layout_held(root, fd, runtime_env)
        recheck_source(root, ident, env)
    finally:
        os.close(fd)
    return {"kind": "consumer", "lane": LANE, "identity": ident,
            "runtime": actual, "runtime_sha256": runtime_digest(actual),
            "manifest": manifest, "bundle_sha256": expected["bundle_sha256"],
            "provenance": expected, "receipt": receipt, "cargo": [], "status": "PASS"}


ROLES = ("producer", "traditional", "consumer")
REPORT_STEPS = {
    "producer": ("Build and package standalone CLI", "Upload standalone CLI producer receipt"),
    "traditional": ("Build and run traditional standalone CLI", "Upload standalone CLI traditional receipt"),
    "consumer": ("Run verified standalone CLI layout", "Upload standalone CLI consumer receipt"),
}


def receipt_context(context, role):
    validate_context(context)
    if role not in ROLES:
        raise ValueError("invalid report role")
    def positive(name):
        value = context.get(name, "")
        if not re.fullmatch(r"[1-9][0-9]*", value):
            raise ValueError("invalid report context ID")
        return int(value)
    return {"repository": REPO, "repository_id": positive("GITHUB_REPOSITORY_ID"),
            "workflow": WORKFLOW + "@" + context["GITHUB_WORKFLOW_SHA"],
            "head_sha": context["GITHUB_SHA"], "run_id": positive("GITHUB_RUN_ID"),
            "attempt": 1, "role": role}


def authenticate_report_refs(context, outputs, expected_bundle_artifact_id):
    """Future trusted comparison job must supply real immutable needs outputs:
    result, exact receipt artifact ID and exact canonical inner receipt SHA per
    role. The control plane independently binds all three successful jobs and
    artifact IDs to this first protected run. Never infer refs from downloaded
    reports; never use latest-by-name or a self-declared PASS.
    """
    contexts = {role: receipt_context(context, role) for role in ROLES}
    common = contexts["producer"]
    def matches(actual, wanted):
        return type(actual) is dict and all(type(actual.get(k)) is type(v) and actual[k] == v
                                             for k,v in wanted.items())
    workflow = api("actions/workflows/" + Path(WORKFLOW).name)
    if (workflow.get("path") != WORKFLOW or type(workflow.get("id")) is not int
            or workflow["id"] <= 0):
        raise ValueError("wrong report workflow identity")
    run = api(f"actions/runs/{common['run_id']}")
    if not matches(run, {"id": common["run_id"], "run_attempt": 1, "head_sha": common["head_sha"],
                         "head_branch": "main", "event": "workflow_dispatch",
                         "path": WORKFLOW, "workflow_id": workflow["id"]}):
        raise ValueError("foreign report workflow run")
    for key in ("repository", "head_repository"):
        if not matches(run.get(key), {"full_name": REPO, "id": common["repository_id"]}):
            raise ValueError("foreign report repository")
    jobs = api(f"actions/runs/{common['run_id']}/attempts/1/jobs?per_page=100")
    if (type(jobs.get("jobs")) is not list or jobs["total_count"] != len(jobs["jobs"])
            or len(jobs["jobs"]) > 100 or any(type(j) is not dict for j in jobs["jobs"])):
        raise ValueError("incomplete report job inventory")
    if type(outputs) is not dict or set(outputs) != set(ROLES):
        raise ValueError("missing independent immutable report outputs")
    seen_jobs, seen_artifacts = set(), {expected_bundle_artifact_id}
    refs = {}
    for role in ROLES:
        out = outputs[role]
        if (type(out) is not dict or set(out) != {"result", "receipt_sha256", "artifact_id"}
                or out["result"] != "success" or type(out["artifact_id"]) is not int
                or out["artifact_id"] <= 0 or out["artifact_id"] in seen_artifacts):
            raise ValueError("foreign, duplicate or unsuccessful report artifact")
        hex_digest(out["receipt_sha256"])
        seen_artifacts.add(out["artifact_id"])
        candidates = [j for j in jobs["jobs"] if j.get("name") == role]
        if len(candidates) != 1:
            raise ValueError("missing or ambiguous report job")
        job = candidates[0]
        if (not matches(job, {"run_id": common["run_id"], "run_attempt": 1,
                              "head_sha": common["head_sha"], "status": "completed",
                              "conclusion": "success"})
                or type(job.get("id")) is not int or job["id"] <= 0 or job["id"] in seen_jobs):
            raise ValueError("wrong or unsuccessful same-run report job")
        seen_jobs.add(job["id"])
        steps = job.get("steps")
        if type(steps) is not list or any(type(s) is not dict for s in steps):
            raise ValueError("invalid report job steps")
        for name in REPORT_STEPS[role]:
            matched = [s for s in steps if s.get("name") == name]
            if len(matched) != 1 or not matches(matched[0], {"status": "completed", "conclusion": "success"}):
                raise ValueError("missing actual successful report step")
        artifact = api(f"actions/artifacts/{out['artifact_id']}")
        if (not matches(artifact, {"id": out["artifact_id"],
                                    "name": "standalone-cli-" + role + "-receipt", "expired": False})
                or not matches(artifact.get("workflow_run"),
                               {"id": common["run_id"], "head_sha": common["head_sha"],
                                "head_branch": "main", "repository_id": common["repository_id"],
                                "head_repository_id": common["repository_id"]})):
            raise ValueError("foreign or stale report artifact")
        refs[role] = {"context": contexts[role], "job_id": job["id"], **out}
    return refs


def compare(report_bytes, expected_bundle_sha, expected_artifact_id, expected_run_id,
            *, context, report_outputs):
    hex_digest(expected_bundle_sha)
    if any(type(x) is not int or x <= 0 for x in (expected_artifact_id, expected_run_id)):
        raise ValueError("wrong expected artifact/run ID")
    if context.get("GITHUB_JOB") != "compare":
        raise ValueError("not the protected comparison job")
    refs = authenticate_report_refs(context, report_outputs, expected_artifact_id)
    if refs["producer"]["context"]["run_id"] != expected_run_id:
        raise ValueError("wrong current comparison run")
    if type(report_bytes) is not list or len(report_bytes) != 3:
        raise ValueError("missing independent lane evidence")
    rows = []
    seen = set()
    for data in report_bytes:
        if type(data) is not bytes or not 0 < len(data) <= MAX_CAPTURE:
            raise ValueError("invalid report file")
        row = parse_json(data)
        role = row.get("kind") if type(row) is dict else None
        if (role not in refs or role in seen or sha_bytes(data) != refs[role]["receipt_sha256"]
                or data != (canonical(row) + "\n").encode()
                or canonical(row.get("report_context")) != canonical(refs[role]["context"])):
            raise ValueError("wrong report bytes, digest or authenticated same-run role")
        identity_check(row["identity"])
        if row["identity"]["checkout"] != refs[role]["context"]["head_sha"]:
            raise ValueError("report checkout differs from current protected run")
        seen.add(role)
        rows.append(row)
    by = {r["kind"]: r for r in rows}
    prod, base, cons = by["producer"], by["traditional"], by["consumer"]
    if any(r["status"] != "PASS" or r["lane"] != LANE or canonical(r["identity"]) != canonical(prod["identity"])
           or runtime_digest(r["runtime"]) != r["runtime_sha256"] for r in rows):
        raise ValueError("identity/runtime/status differs")
    for r in (prod, base):
        if (type(r["prefetch"]["returncode"]) is not int or r["prefetch"]["returncode"] != 0
                or type(r["prefetch"]["count"]) is not int or r["prefetch"]["count"] <= 0
                or r["prefetch"]["argv"] != ["cargo", "fetch", "--locked", "--target", "x86_64-unknown-linux-gnu"]
                or r["prefetch"]["cache_sha256"] != prod["prefetch"]["cache_sha256"]
                or r["prefetch"]["count"] != prod["prefetch"]["count"]):
            raise ValueError("independent locked prefetch differs")
        hex_digest(r["prefetch"]["cache_sha256"])
        if (len(r["cargo"]) != 1 or r["cargo"][0]["argv"] != BUILD
                or r["cargo"][0]["returncode"] != 0 or r["cargo"][0]["fresh"] is not False):
            raise ValueError("missing actual cold CLI build receipt")
    if (cons["cargo"] or prod["bundle_sha256"] != expected_bundle_sha
            or cons["bundle_sha256"] != expected_bundle_sha
            or canonical(prod["manifest"]) != canonical(cons["manifest"])
            or canonical(prod["manifest"]["identity"]) != canonical(prod["identity"])
            or canonical(prod["manifest"]["runtime_libraries"]) != canonical(prod["runtime"]["runtime_libraries"])
            or cons["provenance"]["repository"] != REPO
            or cons["provenance"]["workflow"] != WORKFLOW + "@" + prod["identity"]["checkout"]
            or cons["provenance"]["bundle_sha256"] != expected_bundle_sha
            or cons["provenance"]["artifact_id"] != expected_artifact_id
            or cons["provenance"]["run_id"] != expected_run_id
            or cons["provenance"]["attempt"] != 1
            or cons["provenance"].get("producer_job_id") != refs["producer"]["job_id"]):
        raise ValueError("wrong actual consumer artifact/Cargo evidence")
    if (prod["manifest"]["schema"] != SCHEMA
            or type(prod["manifest"]["file"]["size"]) is not int
            or prod["manifest"]["file"]["size"] <= 0):
        raise ValueError("invalid exact producer manifest")
    file_sha = prod["manifest"]["file"]["sha256"]
    hex_digest(file_sha)
    for r in (base, cons):
        match_runtime(prod["runtime"], r["runtime"], file_sha)
        rcpt = r["receipt"]
        if (rcpt["status"] != "PASS" or rcpt["returncode"] != 0
                or rcpt["markers"] != LAYOUT_LINES
                or rcpt["stdout_sha256"] != sha_bytes(EXPECTED_STDOUT)):
            raise ValueError("layout test evidence incomplete")
    if base["receipt"]["stdout_sha256"] != cons["receipt"]["stdout_sha256"]:
        raise ValueError("fresh baseline/consumer layout output differs")
    return {"status": "PASS", "lane": LANE, "fresh_layout_checks": 4,
            "producer_cli_builds": 1, "traditional_cli_builds": 1,
            "consumer_cli_builds": 0, "same_binary_and_runtime": True}


def open_exact_bundle(runner_temp):
    """Exact single-ID v4 download layout; no recursive artifact search."""
    base = Path(runner_temp)
    download = base / "pilot-download"
    nested = download / "standalone-cli-bundle"
    for folder, member in ((download, "standalone-cli-bundle"),
                           (nested, "standalone-cli-bundle.tar.gz")):
        fd = secure_parent(folder)
        try:
            if os.listdir(fd) != [member]:
                raise ValueError("unexpected downloaded artifact inventory")
        finally:
            os.close(fd)
    fd = secure_parent(nested)
    try:
        bf = os.open("standalone-cli-bundle.tar.gz",
                     os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    finally:
        os.close(fd)
    try:
        st = os.fstat(bf)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_nlink != 1 or not 0 < st.st_size <= MAX_BUNDLE):
            raise ValueError("unsafe actual artifact file")
        return os.fdopen(bf, "rb")
    except BaseException:
        os.close(bf)
        raise


def consumer_entry(context, root, ident, env, runner_temp):
    outputs = {"result": context["PILOT_PRODUCER_RESULT"],
               "artifact_id": int(context["PILOT_ARTIFACT_ID"]),
               "bundle_sha": context["PILOT_BUNDLE_SHA"]}
    expected, observed = authenticate_producer(context, outputs)
    # Artifact authentication relies on the actual control plane before opening
    # the exact downloaded artifact. Python worker never inherits token to CLI.
    trusted_runtime = parse_json(context["PILOT_RUNTIME_JSON"])
    trusted_runtime_sha = context["PILOT_RUNTIME_SHA"]
    with tempfile.TemporaryDirectory(prefix="cli-stage-", dir=runner_temp) as stage:
        with open_exact_bundle(runner_temp) as bundle:
            return release_consumer(root, ident, env, stage, bundle, expected, observed,
                                    trusted_runtime, trusted_runtime_sha)


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("producer", "traditional", "consumer"))
    args = parser.parse_args()
    context = dict(os.environ)
    validate_context(context)
    if context.get("GITHUB_JOB") != args.mode:
        raise ValueError("wrong protected report job role")
    root = exact_root(context)
    runner_temp = private_dir(context["RUNNER_TEMP"])
    env, tools = toolchain_env(context)
    started = time.monotonic()
    checkout(root, context, env)
    prefetch = None if args.mode == "consumer" else fetch_registry(root, env, tools)
    ident = collect_identity(context, root, env, tools)
    if args.mode == "producer":
        result = release_producer(root, ident, env, tools,
                                  runner_temp / "standalone-cli-bundle.tar.gz", prefetch)
    elif args.mode == "traditional":
        result = release_traditional(root, ident, env, tools, prefetch)
    else:
        result = consumer_entry(context, root, ident, env, runner_temp)
    result["report_context"] = receipt_context(context, args.mode)
    result["wall_seconds"] = round(time.monotonic() - started, 6)
    # Expected fixed role name, exclusive publication. A failure exits nonzero,
    # never writes a PASS receipt and never retries a failed execution.
    with (runner_temp / ("standalone-cli-" + args.mode + ".json")).open("x") as f:
        f.write(canonical(result) + "\n")


if __name__ == "__main__":
    main()
