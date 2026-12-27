"""Linux-only private-stage prototype. Never authorizes or executes tests."""
import ctypes
import errno
import json
from dataclasses import dataclass
import hmac
import os
import secrets
import shutil
import stat

from ci_artifact_preflight import MAX_BUNDLE, MAX_FILE, digest, verify, hex_digest

DIR_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
FILE_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
PROVENANCE_FIELDS = {"repository", "workflow", "run_id", "attempt", "producer_job_id", "artifact_id", "bundle_sha256"}

def trusted_context(expected, observed):
    # Observed MUST originate from trusted Actions control plane, not archive.
    # Caller establishes successful producer and immutable workflow identity.
    if type(expected) is not dict or type(observed) is not dict or set(expected) != PROVENANCE_FIELDS or set(observed) != PROVENANCE_FIELDS:
        raise ValueError("missing provenance")
    for key in PROVENANCE_FIELDS:
        if key in ("repository", "workflow", "bundle_sha256"):
            if not isinstance(expected[key], str) or not expected[key]:
                raise ValueError("invalid provenance")
        elif type(expected[key]) is not int or expected[key] <= 0:
            raise ValueError("invalid provenance")
        if type(expected[key]) is not type(observed[key]) or expected[key] != observed[key]:
            raise ValueError("stale or foreign producer")
    hex_digest(expected["bundle_sha256"])

@dataclass(frozen=True)
class Prepared:
    ready: str
    provenance_json: str
    manifest_json: str
    root_identity: tuple
    stage_identity: tuple

def inode(fd):
    s = os.fstat(fd)
    return s.st_dev, s.st_ino

def private_root(fd):
    s = os.fstat(fd)
    if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077:
        raise ValueError("expected private owner-only directory descriptor")

def parent_fd(root, path, create=False):
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("unsafe path")
    fd = os.dup(root)
    try:
        for part in parts[:-1]:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            other = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = other
        return fd, parts[-1]
    except BaseException:
        os.close(fd)
        raise

def rename_noreplace(root, source, dest, *, dest_root=None):
    # Linux atomic directory publication, fail closed on missing support.
    lib = ctypes.CDLL(None, use_errno=True)
    func = getattr(lib, "renameat2", None)
    if func is None:
        raise OSError(errno.ENOSYS, "renameat2 required")
    func.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    func.restype = ctypes.c_int
    if func(root, os.fsencode(source), root if dest_root is None else dest_root, os.fsencode(dest), 1) != 0:
        raise OSError(ctypes.get_errno(), "atomic no-replace publish failed")

def sync_dirs(fd):
    # Stage tree contains only our known owner-only directories and regular files.
    for name in os.listdir(fd):
        entry = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(entry.st_mode):
            child = os.open(name, DIR_FLAGS, dir_fd=fd)
            try:
                sync_dirs(child)
            finally:
                os.close(child)
        elif not stat.S_ISREG(entry.st_mode):
            raise ValueError("unexpected staged entry")
    os.fsync(fd)

def checked_file(root, path, row):
    parent, leaf = parent_fd(root, path)
    try:
        fd = os.open(leaf, FILE_FLAGS, dir_fd=parent)
    finally:
        os.close(parent)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid() or stat.S_IMODE(st.st_mode) != 0o500:
            raise ValueError("unexpected staged file type or mode")
        with os.fdopen(os.dup(fd), "rb") as f:
            got, size = digest(f, MAX_FILE)
        if size != row["size"] or not hmac.compare_digest(got, row["sha256"]):
            raise ValueError("staged hash mismatch")
        os.lseek(fd, 0, os.SEEK_SET)
        return fd
    except BaseException:
        os.close(fd)
        raise

def prepare(root, archive, expected, observed, identity, inventory, expected_libraries):
    """Publish verified input under root via random name. root is trusted private dirfd.
    expected and observed are trusted caller data, not inferred from the artifact.
    Returns an immutable prepared record; never invokes a binary. No partial ready directory.
    Caller must own an isolated uid/runner; same-uid malicious writers are NOT contained.
    """
    private_root(root)
    trusted_context(expected, observed)
    tag = secrets.token_hex(16)
    stage, ready, snap = ".stage-" + tag, "ready-" + tag, ".archive-" + tag
    os.mkdir(stage, 0o700, dir_fd=root)
    sfd = None
    writers = {}
    published = False
    renamed = False
    try:
        sfd = os.open(stage, DIR_FLAGS, dir_fd=root)
        afd = os.open(snap, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR, 0o600, dir_fd=root)
        with os.fdopen(afd, "w+b") as copy:
            os.unlink(snap, dir_fd=root)
            archive.seek(0)
            size = 0
            while True:
                block = archive.read(min(1024**2, MAX_BUNDLE - size + 1))
                if not block:
                    break
                size += len(block)
                if size > MAX_BUNDLE:
                    raise ValueError("archive exceeds limit")
                copy.write(block)
            copy.flush()
            def sink(path, block):
                if path not in writers:
                    folder, leaf = parent_fd(sfd, path, create=True)
                    try:
                        fd = os.open(leaf, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=folder)
                    finally:
                        os.close(folder)
                    writers[path] = os.fdopen(fd, "wb")
                writers[path].write(block)
            manifest = verify(copy, expected["bundle_sha256"], identity, inventory, member_sink=sink)
        if manifest["runtime_libraries"] != expected_libraries:
            raise ValueError("runtime library identity mismatch")
        for f in writers.values():
            f.flush()
            os.fchmod(f.fileno(), 0o500)
            os.fsync(f.fileno())
            f.close()
        for path, row in manifest["files"].items():
            fd = checked_file(sfd, path, row)
            os.close(fd)
        sync_dirs(sfd)
        rename_noreplace(root, stage, ready)
        renamed = True
        os.fsync(root)
        published = True
        return Prepared(ready, json.dumps(expected, sort_keys=True), json.dumps(manifest, sort_keys=True), inode(root), inode(sfd))
    finally:
        try:
            for f in writers.values():
                f.close()
        finally:
            try:
                if sfd is not None:
                    os.close(sfd)
            finally:
                if not published:
                    shutil.rmtree(ready if renamed else stage, dir_fd=root)
                    os.fsync(root)

def open_verified_pair(root, prepared, expected, observed):
    """Immediately before execution, hash the exact open objects.
    Returns descriptors; the use of these descriptors and helper path contract
    must be integrated by the real runner. No arbitrary path execution here.
    """
    private_root(root)
    trusted_context(expected, observed)
    if not isinstance(prepared, Prepared) or prepared.provenance_json != json.dumps(expected, sort_keys=True) or prepared.root_identity != inode(root):
        raise ValueError("stale stage provenance")
    ready, manifest = prepared.ready, json.loads(prepared.manifest_json)
    if not isinstance(ready, str) or not ready.startswith("ready-") or len(ready) != 38 or any(c not in "0123456789abcdef" for c in ready[6:]):
        raise ValueError("invalid ready name")
    fd = os.open(ready, DIR_FLAGS, dir_fd=root)
    a = None
    try:
        private_root(fd)
        if inode(fd) != prepared.stage_identity:
            raise ValueError("stage directory identity changed")
        a = checked_file(fd, manifest["test"], manifest["files"][manifest["test"]])
        b = checked_file(fd, manifest["helper"], manifest["files"][manifest["helper"]])
        return a, b
    except BaseException:
        if a is not None:
            os.close(a)
        raise
    finally:
        os.close(fd)
