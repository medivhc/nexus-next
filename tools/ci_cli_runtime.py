"""Standalone CLI pilot runtime closure collector, not an execution authority.

Narrow Linux x86_64/glibc >=2.37, default loader paths only. Rejects ambiguous
cache/default-dir/hwcaps choices and nondefault search semantics rather than
emulate arbitrary dynamic-loader rules. Does not execute an inspected ELF.
Run after authenticated artifact admission, inside protected isolated runner.
Same-UID/root malicious writers and runtime dlopen/plugin/NSS behavior are
outside declared DT_NEEDED closure; feature tests still execute freshly.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import selectors
import stat
import struct
import subprocess
import time

from ci_artifact_preflight import MAX_FILE

SCHEMA = "nexus-cli-runtime-closure/v1"
INTERP = "/lib64/ld-linux-x86-64.so.2"
CACHE = Path("/etc/ld.so.cache")
PRELOAD = Path("/etc/ld.so.preload")
READELF = Path("/usr/bin/readelf")
LDCONFIG = Path("/usr/sbin/ldconfig")
DEFAULT_DIRS = tuple(Path(p) for p in (
    "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu",
    "/lib64", "/usr/lib64", "/lib", "/usr/lib"))
TOOL_ENV = {"LC_ALL": "C", "LANG": "C", "PATH": "/usr/bin:/bin"}
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
DYNAMIC_ROW = re.compile(r"^\s*0x[0-9a-f]+\s+\(([^)]+)\)\s+(.*)$")
CACHE_ROW = re.compile(r"^\s*(\S+) \(([^)]*)\) => (\S+)$")
MAX_OUTPUT = 2 * 1024**2
MAX_NODES = 64
FORBIDDEN_TAGS = {"RPATH", "RUNPATH", "AUDIT", "DEPAUDIT", "FILTER",
                  "AUXILIARY", "CONFIG", "POSFLAG_1"}


def require_environment(env):
    if any(k.startswith("LD_") or k == "GLIBC_TUNABLES" for k in env):
        raise ValueError("nondefault loader environment")
    glibc = os.confstr("CS_GNU_LIBC_VERSION")
    m = re.fullmatch(r"glibc (\d+)\.(\d+)", glibc or "")
    if os.uname().sysname != "Linux" or os.uname().machine != "x86_64" or not m:
        raise ValueError("native Linux x86_64 glibc required")
    if tuple(map(int, m.groups())) < (2, 37):
        raise ValueError("legacy glibc hardware-capability paths unsupported")
    return glibc


def checked_name(name):
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise ValueError("unsafe ELF dependency name")
    return name


def trusted_path(path, owners, *, directory=False):
    """Walk lexical symlink targets and every ancestor; require trusted ownership.

    Production threat model: root-owned system paths cannot be mutated by a job
    UID. Reject a symlink chain through an untrusted directory even when its
    eventual canonical target is an ordinary trusted system file.
    """
    path = Path(path)
    if not path.is_absolute() or path.anchor != "/" or ".." in path.parts:
        raise ValueError("noncanonical system path")
    pending = list(path.parts[1:])
    cur = Path("/")
    root = cur.lstat()
    if root.st_uid not in owners or root.st_mode & 0o022:
        raise ValueError("untrusted system root")
    links = 0
    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        candidate = cur / part
        st = candidate.lstat()
        if st.st_uid not in owners:
            raise ValueError("untrusted system path owner")
        if stat.S_ISLNK(st.st_mode):
            links += 1
            if links > 32:
                raise ValueError("system symlink limit")
            target = Path(os.readlink(candidate))
            if target.is_absolute():
                if target.anchor != "/":
                    raise ValueError("noncanonical absolute system symlink")
                cur = Path("/")
                pending = list(target.parts[1:]) + pending
            else:
                pending = list(target.parts) + pending
            continue
        if st.st_mode & 0o022:
            raise ValueError("writable system path")
        if pending and not stat.S_ISDIR(st.st_mode):
            raise ValueError("unexpected system ancestor")
        cur = candidate
    st = cur.lstat()
    if directory:
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError("unsafe system directory")
    elif not stat.S_ISREG(st.st_mode) or st.st_mode & (stat.S_ISUID | stat.S_ISGID):
        raise ValueError("unsafe system file")
    return cur


def system_fd(path, owners):
    resolved = trusted_path(path, owners)
    before = resolved.stat()
    fd = os.open(resolved, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or (after.st_dev, after.st_ino) !=
                (before.st_dev, before.st_ino)):
            raise ValueError("system file changed identity")
        return resolved, fd
    except BaseException:
        os.close(fd)
        raise


def file_digest(fd):
    before = os.fstat(fd)
    if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= MAX_FILE:
        raise ValueError("invalid bounded ELF/input size")
    h = hashlib.sha256()
    position = 0
    while position < before.st_size:
        block = os.pread(fd, min(1024**2, before.st_size - position), position)
        if not block:
            raise ValueError("truncated input")
        h.update(block)
        position += len(block)
    after = os.fstat(fd)
    if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
            before.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size,
                                   after.st_mtime_ns, after.st_ctime_ns):
        raise ValueError("input changed during read")
    return h.hexdigest()


def path_digest(path, owners):
    _, fd = system_fd(path, owners)
    try:
        return file_digest(fd)
    finally:
        os.close(fd)


def run_tool(argv, *, pass_fds=(), timeout=15):
    """Only fixed trusted system tools; bounded output/time and fixed locale."""
    p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, env=TOOL_ENV, cwd="/",
                         close_fds=True, pass_fds=pass_fds)
    sel = selectors.DefaultSelector()
    data = bytearray()
    try:
        sel.register(p.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout
        while True:
            wait = deadline - time.monotonic()
            if wait <= 0 or not sel.select(wait):
                raise ValueError("runtime inspection timeout")
            part = os.read(p.stdout.fileno(), min(65536, MAX_OUTPUT - len(data) + 1))
            if not part:
                break
            data.extend(part)
            if len(data) > MAX_OUTPUT:
                raise ValueError("runtime inspection output limit")
        if p.wait(timeout=max(0.001, deadline - time.monotonic())) != 0:
            raise ValueError("runtime inspection tool failed")
        result = data.decode("utf-8", "strict")
        if re.search(r"(?im)^\s*(?:readelf:\s*)?(?:Error|Warning):", result):
            raise ValueError("runtime inspection warning or error")
        return result
    except BaseException:
        if p.poll() is None:
            p.kill()
        p.wait()
        raise
    finally:
        sel.close()
        p.stdout.close()


def parse_readelf(text, *, entry):
    def one(pattern):
        hits = re.findall(pattern, text, re.M)
        if len(hits) != 1:
            raise ValueError("missing or ambiguous ELF header")
        return hits[0]
    if (one(r"^\s*Class:\s*(\S+)\s*$") != "ELF64"
            or one(r"^\s*Data:\s*(.*?)\s*$") != "2's complement, little endian"
            or one(r"^\s*Machine:\s*(.*?)\s*$") != "Advanced Micro Devices X86-64"
            or one(r"^\s*Type:\s*(\S+).*$") not in (("DYN", "EXEC") if entry else ("DYN",))):
        raise ValueError("unsupported ELF class/architecture/type")
    interp_segments = re.findall(r"^\s*INTERP\s+0x", text, re.M)
    interps = re.findall(r"^\s*\[Requesting program interpreter: ([^\]\n]+)\]\s*$", text, re.M)
    if (len(interps) != len(interp_segments) or len(interps) > 1
            or (entry and interps != [INTERP]) or (interps and interps != [INTERP])):
        raise ValueError("missing/static or nondefault interpreter")
    if len(re.findall(r"^\s*DYNAMIC\s+0x", text, re.M)) != 1:
        raise ValueError("missing or ambiguous dynamic segment")
    count = int(one(r"^Dynamic section at offset 0x[0-9a-f]+ contains (\d+) entries:\s*$"))
    rows = [DYNAMIC_ROW.fullmatch(line) for line in text.splitlines()
            if re.match(r"^\s*0x[0-9a-f]+\s+\(", line)]
    if (not 0 < count <= 4096 or len(rows) != count or any(r is None for r in rows)
            or rows[-1].group(1) != "NULL"):
        raise ValueError("malformed or unsupported dynamic table")
    needs, sonames = [], []
    for row in rows:
        tag, val = row.groups()
        if tag in FORBIDDEN_TAGS or (tag == "FLAGS_1" and "NODEFLIB" in val.split()):
            raise ValueError("unsupported ELF loader search semantics")
        if tag in ("NEEDED", "SONAME"):
            pattern = r"Shared library: \[([^\]]+)\]" if tag == "NEEDED" else r"Library soname: \[([^\]]+)\]"
            m = re.fullmatch(pattern, val.strip())
            if not m:
                raise ValueError("malformed ELF dependency")
            (needs if tag == "NEEDED" else sonames).append(checked_name(m.group(1)))
    if len(set(needs)) != len(needs) or len(sonames) > 1 or (entry and sonames):
        raise ValueError("duplicate ELF dependency or unsupported SONAME")
    return {"interpreter": interps[0] if interps else None,
            "needed": sorted(needs), "soname": sonames[0] if sonames else None}


# Read loader-visible bytes directly, not just readelf's textual report.
# Restrict to ordinary ELF64 little-endian program headers and non-overlapping
# PT_LOAD mappings. The system page size defines actual mapping boundaries.
PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
RAW_FORBIDDEN = {15, 29, 0x6ffffefa, 0x6ffffefb, 0x6ffffefc,
                 0x6ffffdfd, 0x7ffffffd, 0x7fffffff}
MAX_DYNSTR = 16 * 1024**2


def mapped_dynamic(fd, *, entry):
    size = os.fstat(fd).st_size
    def at(offset, count):
        if not 0 <= offset <= size or not 0 <= count <= size - offset:
            raise ValueError("ELF offset/range outside file")
        data = os.pread(fd, count, offset)
        if len(data) != count:
            raise ValueError("truncated ELF range")
        return data

    hdr = struct.unpack("<16sHHIQQQIHHHHHH", at(0, 64))
    ident, kind, machine, version, _, phoff, _, _, ehsize, phentsize, phnum, *_ = hdr
    if (ident[:7] != b"\x7fELF\x02\x01\x01" or machine != 62 or version != 1
            or kind not in ((2, 3) if entry else (3,)) or ehsize != 64
            or phentsize != 56 or not 0 < phnum <= 256 or phoff < 64):
        raise ValueError("unsupported ELF program header format")
    phdr = at(phoff, phentsize * phnum)
    parts = [struct.unpack_from("<IIQQQQQQ", phdr, i*phentsize) for i in range(phnum)]
    load = [p for p in parts if p[0] == PT_LOAD and p[6]]
    page = os.sysconf("SC_PAGE_SIZE")
    if not load or page != 4096:
        raise ValueError("unsupported load mapping/page size")
    ranges = []
    for _, flags, off, va, _, filesz, memsz, alignment in load:
        if (not flags & 4 or filesz > memsz or off > size or filesz > size-off
                or va+memsz >= 2**64 or not alignment
                or alignment & (alignment-1)
                or off % alignment != va % alignment or off % page != va % page):
            raise ValueError("invalid PT_LOAD mapping")
        ranges.append((va - va % page, ((va+memsz+page-1)//page)*page))
    # Reject page-level overlap, including BSS or a different backing mapping.
    ranges.sort()
    if any(a[1] > b[0] for a, b in zip(ranges, ranges[1:])):
        raise ValueError("ambiguous PT_LOAD page mapping")

    def mapped_offset(va, count):
        hits = [off + va - base for _, _, off, base, _, n, _, _ in load
                if base <= va and 0 < count <= n - (va-base)]
        if len(hits) != 1:
            raise ValueError("ELF range not uniquely file-backed by PT_LOAD")
        return hits[0]

    def mapped_segment(p, bound):
        _, _, off, va, _, n, memsz, _ = p
        if not 0 < n <= bound or n != memsz or mapped_offset(va,n) != off:
            raise ValueError("ELF segment file and virtual mappings disagree")
        return at(off,n)

    dyn = [p for p in parts if p[0] == PT_DYNAMIC]
    interps = [p for p in parts if p[0] == PT_INTERP]
    if len(dyn) != 1 or len(interps) > 1 or (entry and len(interps) != 1):
        raise ValueError("missing or ambiguous raw dynamic/interpreter segment")
    interp = None
    if interps:
        data = mapped_segment(interps[0], 4096)
        if data != INTERP.encode() + b"\0":
            raise ValueError("nondefault raw interpreter")
        interp = INTERP
    data = mapped_segment(dyn[0], 4096*16)
    if len(data) % 16:
        raise ValueError("misaligned raw dynamic entries")
    rows = list(struct.iter_unpack("<qQ", data))
    ends = [i for i,(tag,val) in enumerate(rows) if tag == 0]
    if not ends or any((tag,val) != (0,0) for tag,val in rows[ends[0]:]):
        raise ValueError("missing canonical raw dynamic terminator")
    rows = rows[:ends[0]]
    if any(tag in RAW_FORBIDDEN or (tag == 0x6ffffffb and val & 0x800)
           for tag,val in rows):
        raise ValueError("unsupported raw dynamic loader flags")

    def once(tag):
        vals = [val for t,val in rows if t == tag]
        if len(vals) != 1:
            raise ValueError("missing or duplicate raw dynamic tag")
        return vals[0]
    strtab, strsz = once(5), once(10)
    if not 0 < strsz <= MAX_DYNSTR:
        raise ValueError("unsupported raw dynamic string table size")
    strings = at(mapped_offset(strtab,strsz), strsz)
    def name(index):
        if not 0 <= index < strsz:
            raise ValueError("raw dependency string index outside table")
        end = strings.find(b"\0", index)
        if end < 0:
            raise ValueError("unterminated raw dependency name")
        return checked_name(strings[index:end].decode("ascii","strict"))
    needed = [name(val) for tag,val in rows if tag == 1]
    soname = [name(val) for tag,val in rows if tag == 14]
    if len(set(needed)) != len(needed) or len(soname) > 1 or (entry and soname):
        raise ValueError("duplicate or unsupported raw dynamic names")
    return {"interpreter": interp, "needed": sorted(needed),
            "soname": soname[0] if soname else None}


def inspect_elf(fd, readelf, *, entry):
    before = file_digest(fd)
    text = run_tool([str(readelf), "-W", "-h", "-l", "-d", f"/proc/self/fd/{fd}"],
                    pass_fds=(fd,))
    info = parse_readelf(text, entry=entry)
    if mapped_dynamic(fd, entry=entry) != info:
        raise ValueError("readelf differs from loader-mapped dynamic inputs")
    if file_digest(fd) != before:
        raise ValueError("ELF changed during inspection")
    return before, info


def cache_entries(text):
    rows = {}
    lines = text.splitlines()
    heading = re.fullmatch(r"(\d+) libs found in cache .+", lines[0] if lines else "")
    if not heading:
        raise ValueError("unrecognized loader cache header")
    total = 0
    for line in lines[1:]:
        if line.startswith("Cache generated by:"):
            continue
        m = CACHE_ROW.fullmatch(line)
        if not m:
            raise ValueError("unrecognized glibc cache entry")
        name, flags, path = m.groups()
        rows.setdefault(name, []).append((flags, Path(path)))
        total += 1
    if not rows or total != int(heading.group(1)):
        raise ValueError("incomplete loader cache")
    return rows


def resolve_needed(name, rows, dirs, owners):
    checked_name(name)
    choices = set()
    for flags, path in rows.get(name, []):
        # Conservative pilot: reject any other ABI or qualifiers for the
        # relevant name, including multilib and hwcaps ranking. Do not infer
        # which entry a different loader implementation would select.
        if flags != "libc6,x86-64" or path.parent not in DEFAULT_DIRS:
            raise ValueError("nondefault or hwcaps loader cache candidate")
        target = trusted_path(path, owners)
        if target.parent not in dirs:
            raise ValueError("cache target escapes default library directories")
        choices.add(target)
    for folder in DEFAULT_DIRS:
        candidate = folder / name
        if os.path.lexists(candidate):
            target = trusted_path(candidate, owners)
            if target.parent not in dirs:
                raise ValueError("library escapes default directories")
            choices.add(target)
        # Modern glibc searches hardware-specific subdirectories before default
        # candidates. Reject any alternate instead of predicting CPU ordering.
        hw = folder / "glibc-hwcaps"
        if os.path.lexists(hw):
            hw = trusted_path(hw, owners, directory=True)
            for sub in hw.iterdir():
                sub = trusted_path(sub, owners, directory=True)
                if os.path.lexists(sub / name):
                    raise ValueError("hardware-capability library candidate")
    if len(choices) != 1:
        raise ValueError("missing or ambiguous default runtime dependency: " + name)
    return choices.pop()


def _collect(fd, env, *, owners, trust_mode):
    glibc = require_environment(env)
    require_environment(os.environ)
    if os.path.lexists(PRELOAD):
        resolved = trusted_path(PRELOAD, owners)
        if resolved.stat().st_size:
            raise ValueError("system preload unsupported")
    st = os.fstat(fd)
    if st.st_mode & (stat.S_ISUID | stat.S_ISGID) or os.listxattr(fd):
        raise ValueError("privileged or attributed entry ELF")
    readelf = trusted_path(READELF, owners)
    ldconfig = trusted_path(LDCONFIG, owners)
    cache = path_digest(CACHE, owners)
    tools = {"readelf": path_digest(readelf, owners),
             "ldconfig": path_digest(ldconfig, owners)}
    rows = cache_entries(run_tool([str(ldconfig), "-p"]))
    dirs = {trusted_path(p, owners, directory=True) for p in DEFAULT_DIRS
            if os.path.lexists(p)}
    if not dirs or not dirs.issubset(set(DEFAULT_DIRS)):
        raise ValueError("default library directories redirected")
    elf_hash, entry = inspect_elf(fd, readelf, entry=True)
    loader = trusted_path(Path(INTERP), owners)
    if loader.parent not in dirs:
        raise ValueError("interpreter escapes default directories")
    graph = {"@cli": entry}
    libraries = {}
    pending = [(Path(INTERP).name, loader)] + [(name, resolve_needed(name, rows, dirs, owners))
                                         for name in entry["needed"]]
    while pending:
        name, path = pending.pop()
        key = str(path)
        if len(libraries) >= MAX_NODES and key not in libraries:
            raise ValueError("runtime dependency graph limit")
        if key in libraries:
            if graph[key]["soname"] != name:
                raise ValueError("unexpected runtime alias")
            continue
        resolved, libfd = system_fd(path, owners)
        try:
            digest, info = inspect_elf(libfd, readelf, entry=False)
        finally:
            os.close(libfd)
        if resolved != path or info["soname"] != name:
            raise ValueError("runtime SONAME/path mismatch")
        libraries[key] = digest
        graph[key] = info
        for child in info["needed"]:
            pending.append((child, resolve_needed(child, rows, dirs, owners)))
    if not libraries or file_digest(fd) != elf_hash or path_digest(CACHE, owners) != cache:
        raise ValueError("runtime inputs changed during inspection")
    if any(path_digest(Path(path), owners) != sha for path, sha in libraries.items()):
        raise ValueError("runtime library changed during inspection")
    return {"schema": SCHEMA, "trust_mode": trust_mode, "glibc": glibc,
            "entry_sha256": elf_hash, "interpreter": str(loader),
            "cache_sha256": cache, "inspection_tools": tools,
            "runtime_libraries": libraries, "declared_graph": graph}


def collect_runtime(fd, env):
    """Production-facing API: root-owned immutable-to-runner system files only.

    Caller must use actual execution environment and same open verified ELF.
    Compare complete receipt (excluding no fields) between protected producer
    and consumer; require production trust_mode. This is not a runtime lease.
    """
    return _collect(fd, env, owners=frozenset({0}), trust_mode="root-owned-system")
