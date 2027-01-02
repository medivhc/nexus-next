"""Standalone CLI artifact candidate; not wired to formal CI.

Only for a protected, first-attempt, same-run pilot. The caller must obtain
independent expected build identity and successful producer outputs from the
trusted control plane, not this archive. No cached PASS or capability transfer.
"""
from __future__ import annotations

from dataclasses import dataclass
import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import tarfile

from ci_artifact_preflight import (
    MAX_BUNDLE, MAX_FILE, MAX_MANIFEST, digest, exact_fields, exact_read,
    hex_digest, padding, strict_obj,
)
from ci_artifact_stage import (DIR_FLAGS, FILE_FLAGS, checked_file, inode,
                               private_root, rename_noreplace, trusted_context)

SCHEMA = "nexus-cli-standalone/v1"
BUILD = ["cargo", "build", "--locked", "-p", "nexus-cli", "--bin",
         "nexus", "--message-format=json"]
CLI_NAME = "nexus"
WORKFLOW = ".github/workflows/ci-protected-cli-artifact-pilot.yml"
IDENTITY_FIELDS = ("checkout", "tree", "root", "lock_sha256", "rustc", "cargo",
                   "machine", "libc", "runner_os", "runner_image",
                   "cargo_command", "environment", "package_id", "target",
                   "features", "profile", "config_sha256")


def canonical(value):
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def parse_json(data):
    def invalid_constant(_):
        raise ValueError("invalid JSON constant")
    return json.loads(data, object_pairs_hook=strict_obj, parse_constant=invalid_constant)


def plain_file(path, *, staged=False):
    if not path.is_absolute() or path.resolve(strict=True) != path:
        raise ValueError("noncanonical executable path")
    st = path.lstat()
    if (not stat.S_ISREG(st.st_mode) or (staged and st.st_nlink != 1)
            or st.st_uid != os.getuid() or not st.st_mode & stat.S_IXUSR
            or st.st_mode & (stat.S_ISUID | stat.S_ISGID)):
        raise ValueError("unsafe executable inode")
    if os.listxattr(path, follow_symlinks=False):
        raise ValueError("executable has extended attributes")
    if not 0 < st.st_size <= MAX_FILE:
        raise ValueError("invalid executable size")
    return st


def identity_check(identity):
    exact_fields(identity, IDENTITY_FIELDS)
    for key in ("checkout", "tree"):
        if not isinstance(identity[key], str) or not re.fullmatch(r"[0-9a-f]{40}", identity[key]):
            raise ValueError("invalid git identity")
    for key in ("lock_sha256", "config_sha256"):
        hex_digest(identity[key])
    for key in ("root", "rustc", "cargo", "machine", "runner_os",
                "runner_image", "package_id"):
        if not isinstance(identity[key], str) or not identity[key]:
            raise ValueError("missing identity field")
    if not Path(identity["root"]).is_absolute() or identity["machine"] != "x86_64":
        raise ValueError("pilot requires explicit x86_64 checkout")
    if identity["cargo_command"] != BUILD:
        raise ValueError("wrong build command")
    if type(identity["libc"]) is not list or len(identity["libc"]) != 2 or not all(
            isinstance(x, str) and x for x in identity["libc"]):
        raise ValueError("missing libc identity")
    if type(identity["environment"]) is not dict or not identity["environment"]:
        raise ValueError("missing independently collected build environment")
    if (type(identity["features"]) is not list
            or not all(isinstance(x, str) for x in identity["features"])
            or identity["features"] != sorted(set(identity["features"]))):
        raise ValueError("invalid feature set")
    target, profile = identity["target"], identity["profile"]
    if (type(target) is not dict or target.get("name") != CLI_NAME
            or target.get("kind") != ["bin"] or target.get("crate_types") != ["bin"]
            or type(profile) is not dict or profile.get("test") is not False):
        raise ValueError("not the standalone CLI build")
    canonical(identity)


def select_cli(events, identity, *, argv, returncode):
    """Exactly one successful Cargo compiler-artifact for the pinned package.
    Reject duplicate rows even when the pathname is identical. Never glob.
    Root, package ID, target metadata, features and profile are trusted inputs.
    """
    identity_check(identity)
    if argv != BUILD or type(returncode) is not int or returncode != 0:
        raise ValueError("exact Cargo subprocess did not succeed")
    root = Path(identity["root"])
    expected = root / "target/debug/nexus"
    events = list(events)
    if (not events or type(events[-1]) is not dict
            or events[-1].get("reason") != "build-finished"
            or events[-1].get("success") is not True
            or sum(type(x) is dict and x.get("reason") == "build-finished" for x in events) != 1):
        raise ValueError("missing successful terminal Cargo build message")
    hits = []
    for row in events:
        if type(row) is not dict:
            raise ValueError("invalid Cargo message")
        if row.get("reason") != "compiler-artifact" or not row.get("executable"):
            continue
        if row.get("executable") == str(expected):
            hits.append(row)
        elif (row.get("package_id") == identity["package_id"]
              and isinstance(row.get("target"), dict)
              and row["target"].get("name") == CLI_NAME
              and row["target"].get("kind") == ["bin"]
              and row.get("profile", {}).get("test") is False):
            raise ValueError("unexpected alternate CLI executable")
    if len(hits) != 1:
        raise ValueError("missing or ambiguous Cargo CLI output")
    row = hits[0]
    features = row.get("features")
    if (row.get("fresh") is not False
            or row.get("package_id") != identity["package_id"]
            or row.get("manifest_path") != str(root / "crates/nexus-cli/Cargo.toml")
            or canonical(row.get("target")) != canonical(identity["target"])
            or canonical(row.get("profile")) != canonical(identity["profile"])
            or type(features) is not list
            or not all(isinstance(x, str) for x in features)
            or sorted(features) != identity["features"]
            or type(row.get("filenames")) is not list
            or row["filenames"].count(str(expected)) != 1):
        raise ValueError("Cargo executable metadata mismatch")
    plain_file(expected)
    return expected


def library_check(libraries):
    if type(libraries) is not dict or not libraries:
        raise ValueError("nonempty independently inspected runtime libraries required")
    for key, val in libraries.items():
        if not isinstance(key, str) or not key.startswith("/") or Path(key).as_posix() != key or ".." in Path(key).parts:
            raise ValueError("invalid runtime library path")
        hex_digest(val)


def selected_file(path):
    """Open the selected file and bind validation to its exact inode."""
    before = plain_file(path)
    fd = os.open(path, FILE_FLAGS)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode)
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                or after.st_uid != os.getuid() or not after.st_mode & stat.S_IXUSR
                or after.st_mode & (stat.S_ISUID | stat.S_ISGID)
                or not 0 < after.st_size <= MAX_FILE or os.listxattr(fd)):
            raise ValueError("selected executable changed or unsafe")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def member(name, mode, size):
    header = tarfile.TarInfo(name)
    header.size = size
    header.mode = mode
    return header


def strict_header(stream, name, mode):
    """Accept only the exact canonical USTAR header emitted by this schema."""
    raw = exact_read(stream, 512)
    try:
        actual = tarfile.TarInfo.frombuf(raw, "utf-8", "strict")
    except (tarfile.HeaderError, UnicodeError) as exc:
        raise ValueError("invalid standalone tar header") from exc
    if raw != member(name, mode, actual.size).tobuf(format=tarfile.USTAR_FORMAT,
                                                     encoding="utf-8", errors="strict"):
        raise ValueError("noncanonical standalone tar header")
    return actual


def strict_end(stream):
    if exact_read(stream, 1024) != bytes(1024):
        raise ValueError("unexpected standalone tar member or terminator")
    tail = stream.read(10241)
    if len(tail) > 10240 or any(tail):
        raise ValueError("unexpected standalone tar tail")


def package(bundle, identity, events, libraries, *, argv, returncode):
    """Producer only: select from the actual successful cold Cargo subprocess.
    The caller must ensure the subprocess is run in a fresh isolated checkout
    without a restored target cache, and collect its complete stdout/metadata.
    Hash and archive the same open object, not a second pathname lookup.
    """
    cli = select_cli(events, identity, argv=argv, returncode=returncode)
    library_check(libraries)
    with selected_file(cli) as f:
        sha, size = digest(f, MAX_FILE)
        if size == 0:
            raise ValueError("empty CLI")
        m = {"schema": SCHEMA, "identity": identity,
             "file": {"sha256": sha, "size": size},
             "runtime_libraries": libraries}
        data = canonical(m).encode()
        if not 0 < len(data) <= MAX_MANIFEST:
            raise ValueError("invalid manifest size")
        f.seek(0)
        with bundle.open("xb") as dst:
            with tarfile.open(fileobj=dst, mode="w:gz", format=tarfile.USTAR_FORMAT,
                              compresslevel=1) as tar:
                tar.addfile(member("manifest.json", 0o600, len(data)), io.BytesIO(data))
                tar.addfile(member(CLI_NAME, 0o500, size), f)
            dst.flush()
            os.fsync(dst.fileno())
        f.seek(0)
        current_sha, current_size = digest(f, MAX_FILE)
        if (current_sha, current_size) != (sha, size):
            raise ValueError("selected executable changed during packaging")
    with bundle.open("rb") as f:
        bundle_sha, _ = digest(f, MAX_BUNDLE)
    # Verify what was actually written, including the canonical headers.
    with bundle.open("rb") as f:
        verify(f, bundle_sha, identity, libraries)
    return m, bundle_sha


def verify(stream, bundle_sha, expected_identity, expected_libraries, *, sink=None):
    """Preflight only. Trusted inputs must be independently established."""
    identity_check(expected_identity)
    library_check(expected_libraries)
    hex_digest(bundle_sha)
    stream.seek(0)
    actual, _ = digest(stream, MAX_BUNDLE)
    if not hmac.compare_digest(actual, bundle_sha):
        raise ValueError("bundle hash mismatch")
    stream.seek(0)
    with gzip.GzipFile(fileobj=stream, mode="rb") as tar:
        mi = strict_header(tar, "manifest.json", 0o600)
        if not 0 < mi.size <= MAX_MANIFEST:
            raise ValueError("invalid first entry")
        data = exact_read(tar, mi.size)
        m = parse_json(data)
        if data != canonical(m).encode():
            raise ValueError("noncanonical manifest JSON")
        padding(tar, mi.size)
        exact_fields(m, ("schema", "identity", "file", "runtime_libraries"))
        if (m["schema"] != SCHEMA or canonical(m["identity"]) != canonical(expected_identity)
                or canonical(m["runtime_libraries"]) != canonical(expected_libraries)):
            raise ValueError("foreign manifest identity")
        exact_fields(m["file"], ("size", "sha256"))
        row = m["file"]
        hex_digest(row["sha256"])
        if type(row["size"]) is not int or not 0 < row["size"] <= MAX_FILE:
            raise ValueError("invalid file size")
        bi = strict_header(tar, CLI_NAME, 0o500)
        if bi.size != row["size"]:
            raise ValueError("missing or incorrect CLI entry")
        h = hashlib.sha256()
        remaining = bi.size
        while remaining:
            block = exact_read(tar, min(remaining, 1024**2))
            h.update(block)
            if sink is not None:
                sink.write(block)
            remaining -= len(block)
        padding(tar, bi.size)
        if not hmac.compare_digest(h.hexdigest(), row["sha256"]):
            raise ValueError("CLI hash mismatch")
        strict_end(tar)
    return m


def provenance(context, outputs, run, jobs, artifact):
    """Inputs must come from authenticated GitHub REST and needs outputs.
    The inner bundle hash is bound only by the successful producer output.
    No archive metadata is used for this check.
    """
    exact_fields(context, ("repository", "repository_id", "run_id", "attempt",
                           "head_sha", "workflow_sha", "workflow_id"))
    for key in ("repository_id", "run_id", "attempt", "workflow_id"):
        if type(context[key]) is not int or context[key] <= 0:
            raise ValueError("invalid runner context")
    if (context["attempt"] != 1
            or not isinstance(context["repository"], str)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", context["repository"])
            or not isinstance(context["head_sha"], str)
            or not re.fullmatch(r"[0-9a-f]{40}", context["head_sha"])
            or context["workflow_sha"] != context["head_sha"]):
        raise ValueError("unexpected protected workflow revision")
    exact_fields(outputs, ("result", "bundle_sha", "artifact_id"))
    if outputs["result"] != "success" or type(outputs["artifact_id"]) is not int or outputs["artifact_id"] <= 0:
        raise ValueError("producer output missing")
    hex_digest(outputs["bundle_sha"])

    def matches(actual, wanted):
        return type(actual) is dict and all(
            type(actual.get(k)) is type(v) and actual[k] == v for k, v in wanted.items())

    if not matches(run, {"id": context["run_id"], "run_attempt": 1,
                         "head_sha": context["head_sha"], "head_branch": "main",
                         "event": "workflow_dispatch", "path": WORKFLOW,
                         "workflow_id": context["workflow_id"]}):
        raise ValueError("foreign run")
    for role in ("repository", "head_repository"):
        if not matches(run.get(role), {"id": context["repository_id"], "full_name": context["repository"]}):
            raise ValueError("foreign repository")
    if type(jobs) is not list or any(type(x) is not dict for x in jobs):
        raise ValueError("invalid job list")
    producers = [j for j in jobs if j.get("name") == "producer"]
    if len(producers) != 1:
        raise ValueError("missing or ambiguous producer")
    job = producers[0]
    if (not matches(job, {"run_id": context["run_id"], "run_attempt": 1,
                          "head_sha": context["head_sha"], "status": "completed",
                          "conclusion": "success"})
            or type(job.get("id")) is not int or job["id"] <= 0):
        raise ValueError("producer not successful in this attempt")
    steps = job.get("steps")
    if type(steps) is not list or any(type(x) is not dict for x in steps):
        raise ValueError("invalid job step list")
    for name in ("Build and package standalone CLI", "Upload standalone CLI bundle"):
        selected = [x for x in steps if x.get("name") == name]
        if len(selected) != 1 or not matches(selected[0], {"status": "completed", "conclusion": "success"}):
            raise ValueError("producer step missing or unsuccessful")
    if not matches(artifact, {"id": outputs["artifact_id"], "name": "standalone-cli-bundle",
                              "expired": False}):
        raise ValueError("foreign or expired artifact")
    if not matches(artifact.get("workflow_run"), {"id": context["run_id"],
                   "repository_id": context["repository_id"],
                   "head_repository_id": context["repository_id"], "head_branch": "main",
                   "head_sha": context["head_sha"]}):
        raise ValueError("foreign artifact run")
    expected = {"repository": context["repository"], "workflow": WORKFLOW + "@" + context["workflow_sha"],
                "run_id": context["run_id"], "attempt": context["attempt"],
                "producer_job_id": job["id"], "artifact_id": outputs["artifact_id"],
                "bundle_sha256": outputs["bundle_sha"]}
    observed = {"repository": run["repository"]["full_name"], "workflow": run["path"] + "@" + run["head_sha"],
                "run_id": run["id"], "attempt": run["run_attempt"],
                "producer_job_id": job["id"], "artifact_id": artifact["id"],
                "bundle_sha256": outputs["bundle_sha"]}
    trusted_context(expected, observed)
    return expected, observed


@dataclass(frozen=True)
class PreparedCLI:
    ready: str
    provenance_json: str
    manifest_json: str
    root_identity: tuple
    stage_identity: tuple
    file_identity: tuple


def secure_parent(path):
    """Walk from / with no-follow dirfds and validate every ancestor.
    A trusted sticky directory such as /tmp is permitted; arbitrary writable
    ancestors and untrusted directory owners are not. Same-UID attackers
    remain explicitly out of scope.
    """
    path = Path(path)
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts or len(path.parts) == 1:
        raise ValueError("noncanonical stage parent")
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            st = os.fstat(fd)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.getuid())
                    or (st.st_mode & 0o022 and not st.st_mode & stat.S_ISVTX)):
                raise ValueError("unsafe stage ancestor")
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        private_root(fd)
        return fd
    except BaseException:
        os.close(fd)
        raise


def prepare(parent, archive, expected, observed, identity, libraries):
    """Stage private owner-only bytes and publish an immutable descriptor-bound
    record. No execution authorization: callers must independently establish
    actual trusted context, identity, runtime libraries, and isolation.
    """
    identity_check(identity)
    trusted_context(expected, observed)
    if (expected["attempt"] != 1
            or expected["workflow"] != WORKFLOW + "@" + identity["checkout"]):
        raise ValueError("wrong workflow/attempt for standalone pilot")
    rootfd = secure_parent(parent)
    tag = secrets.token_hex(16)
    stage, ready, snap = ".stage-" + tag, "ready-" + tag, ".archive-" + tag
    sfd = None
    created = renamed = published = False
    try:
        os.mkdir(stage, 0o700, dir_fd=rootfd)
        created = True
        sfd = os.open(stage, DIR_FLAGS, dir_fd=rootfd)
        private_root(sfd)
        afd = os.open(snap, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR,
                      0o600, dir_fd=rootfd)
        with os.fdopen(afd, "w+b") as snapshot:
            os.unlink(snap, dir_fd=rootfd)
            archive.seek(0)
            total = 0
            while True:
                block = archive.read(min(1024**2, MAX_BUNDLE - total + 1))
                if not block:
                    break
                total += len(block)
                if total > MAX_BUNDLE:
                    raise ValueError("bundle too large")
                snapshot.write(block)
            snapshot.flush()
            fd = os.open(CLI_NAME, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                         0o600, dir_fd=sfd)
            with os.fdopen(fd, "wb") as out:
                m = verify(snapshot, expected["bundle_sha256"], identity, libraries, sink=out)
                out.flush()
                os.fchmod(out.fileno(), 0o500)
                os.fsync(out.fileno())
        fd = checked_file(sfd, CLI_NAME, m["file"])
        try:
            if os.listxattr(fd):
                raise ValueError("staged executable has extended attributes")
            file_identity = inode(fd)
        finally:
            os.close(fd)
        os.fsync(sfd)
        rename_noreplace(rootfd, stage, ready)
        renamed = True
        os.fsync(rootfd)
        check = secure_parent(parent)
        try:
            if inode(check) != inode(rootfd):
                raise ValueError("stage parent changed before publication")
        finally:
            os.close(check)
        result = PreparedCLI(ready, canonical(expected), canonical(m),
                             inode(rootfd), inode(sfd), file_identity)
        published = True
        return result
    finally:
        try:
            if sfd is not None:
                os.close(sfd)
        finally:
            try:
                if created and not published:
                    shutil.rmtree(ready if renamed else stage, dir_fd=rootfd)
                    os.fsync(rootfd)
            finally:
                os.close(rootfd)


def open_verified_cli(parent, prepared, expected, observed):
    """Immediately re-open exact staged inode and hash its content.
    Returns fd (caller owns it) and its path contract; actual runner must
    preserve isolation and verify runtime dependencies before each command.
    This does not launch a binary or authorize sudo/capabilities.
    """
    trusted_context(expected, observed)
    root = secure_parent(parent)
    stage = None
    fd = None
    try:
        if (not isinstance(prepared, PreparedCLI)
                or prepared.provenance_json != canonical(expected)
                or prepared.root_identity != inode(root)
                or not re.fullmatch(r"ready-[0-9a-f]{32}", prepared.ready)):
            raise ValueError("stale or foreign prepared CLI")
        stage = os.open(prepared.ready, DIR_FLAGS, dir_fd=root)
        private_root(stage)
        if inode(stage) != prepared.stage_identity:
            raise ValueError("stage directory identity changed")
        manifest = parse_json(prepared.manifest_json)
        if manifest.get("schema") != SCHEMA:
            raise ValueError("foreign prepared schema")
        fd = checked_file(stage, CLI_NAME, manifest["file"])
        if inode(fd) != prepared.file_identity or os.listxattr(fd):
            raise ValueError("staged executable changed identity or attributes")
        result = fd, Path(parent) / prepared.ready / CLI_NAME
        fd = None
        return result
    finally:
        if fd is not None:
            os.close(fd)
        if stage is not None:
            os.close(stage)
        os.close(root)


def consumer_commands(lane, cli, *, relay=None, lib_test=None):
    """Explicit original test command vectors; do not run, setcap or fallback.
    Privileged callers still own original sudo/CAP_NET_ADMIN and cleanup policy.
    Relay and library-test artifacts are independent, locally built inputs.
    """
    cli = Path(cli)
    if not cli.is_absolute():
        raise ValueError("CLI path must be absolute")
    b = str(cli)
    py = ["python3"]
    if lane == "l3-core-b":
        return [py + ["tools/check_release_layout.py", "--bin", b]]
    if lane == "l3-real-b":
        return [py + ["tools/job_worker_e2e.py", "--bin", b]]
    if lane != "l3-infra":
        raise ValueError("unrecognized CLI-only consumer lane")
    if relay is None or lib_test is None or not Path(relay).is_absolute() or not Path(lib_test).is_absolute():
        raise ValueError("local relay and library-test inputs required")
    mp = py + ["tools/multipath_check.py", "--bin", b, "--relay-bin", str(relay), "--require"]
    return [
        py + ["tools/manual_check.py", "--bin", b],
        py + ["tools/compat_check.py", "--old-bin", b, "--new-bin", b],
        py + ["tools/sched_bench.py", "--bin", b, "--only-scheduled", "--attempts", "3", "--require"],
        mp,
        py + ["tools/drive_http_bound_paths.py", "--directory-bin", str(lib_test), b],
        mp + ["--delay-ms", "20", "--only", "failover,redundancy,relay,bulk"],
    ]
