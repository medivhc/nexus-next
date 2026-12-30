"""Opt-in timing projection for the two existing hosted compile-only commands.

Cargo's HTML UNIT_DATA is not a stable API. Pin the observed toolchain;
reject unsupported shape, and never upload raw HTML or claim gate/reuse credit.
"""
import hashlib
import json
import math
import os
from pathlib import Path
from collections import defaultdict
import re
import stat

CARGO_SHA = "b7ae4f16e567f3f11cf5298c6ea0d6ba00e4a0b3389bc5956e9a5fc216c0c050"
RUSTC_SHA = "ad38677067541b083a39b29c9d081f64252a4e0820a43f8881caced0b5838bc7"
ENV_SHA = "0cad261295f6385f67287cc80d85ff9d966e3b305ea86bf9f059d53c7c912bbf"
MARKER = "const UNIT_DATA = "
MAX_BYTES = 16 * 1024 * 1024
MAX_UNITS = 4096
MAX_EDGES = 65536
MAX_FEATURES = 128
MAX_PROJECTED_BYTES = 2 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}")
VERSION = re.compile(r"[0-9][A-Za-z0-9_.+-]{0,127}")
# Only the descriptor forms from Cargo source, not arbitrary HTML/path text.
DESCRIPTOR = re.compile(r'(?:(?P<name>[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}) "(?P<kind>lib|bin|test|example|bench|proc-macro|cdylib|staticlib|rlib|dylib)"|build-script)?(?: ?\((?P<mode>test|run|check|check-test|doc|doc test|doc scrape)\))?')
MODES = {"todo", "run-custom-build", "build", "test", "check"}
TIMESTAMP = re.compile(r"cargo-timing-(?:[0-9]{8}T[0-9]{9}Z-[0-9a-fA-F]{16}|[0-9]{8}T[0-9]{6}(?:\.[0-9]{1,9})?Z)\.html")
ORIGINAL = (["cargo", "build", "--quiet", "-p", "nexus-cli", "--bin", "nexus"],
            ["cargo", "test", "--no-run", "--quiet"])


def unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate")
        out[k] = v
    return out


def check(ok):
    if not ok:
        raise ValueError("unsupported_report")


def numeric(v, limit):
    check(type(v) in (float, int) and math.isfinite(v) and 0 <= v <= limit)
    return round(v, 3)


def projection(raw, receipt):
    check(len(raw) <= MAX_BYTES)
    text = raw.decode("utf8")
    check(text.count(MARKER) == 1 and "<h1>Cargo Build Timings</h1>" in text)
    tail = text.split(MARKER, 1)[1]
    units, end = json.JSONDecoder(object_pairs_hook=unique).raw_decode(tail)
    check(tail[end:end + 1] == ";" and type(units) is list and len(units) <= MAX_UNITS)
    check(receipt["complete_observation"] is True and receipt["command_exit"] == 0 and receipt["source_clean_after"] is True and receipt["source_identity_unchanged"] is True)
    wall = receipt["instrumented_command_wall_s"]
    original = receipt["artifacts"]
    check(type(original) is list and len(original)<=MAX_UNITS)
    candidate_index=defaultdict(list)
    for a in original:
        check(type(a["features"]) is list and len(a["features"])<=MAX_FEATURES)
        candidate_index[(a["package_label"],tuple(sorted(a["features"])))].append(a)
    out, seen = [], set()
    missing = 0
    links = []
    out_bytes = 0
    for u in units:
        check(type(u) is dict and all(k in u for k in ("i","name","version","mode","target","features","start","duration","unblocked_units","unblocked_rmeta_units")))
        idx=u["i"]
        check(type(idx) is int and 0<=idx<MAX_UNITS and idx not in seen)
        seen.add(idx)
        name, version, mode, target, features = (u[k] for k in ("name","version","mode","target","features"))
        check(type(name) is str and NAME.fullmatch(name) and type(version) is str and VERSION.fullmatch(version))
        check(type(mode) is str and mode in MODES and type(target) is str and len(target)<=200)
        desc = DESCRIPTOR.fullmatch(target.strip())
        check(desc is not None)
        check(type(features) is list and len(features)<=MAX_FEATURES and all(type(x) is str and 0<len(x)<=256 for x in features) and len(set(features))==len(features))
        start=numeric(u["start"],wall+5)
        duration=numeric(u["duration"],wall+5)
        check(start+duration<=wall+5)
        for k in ("unblocked_units","unblocked_rmeta_units"):
            check(type(u[k]) is list and len(u[k])<=MAX_UNITS and all(type(x) is int and 0<=x<MAX_UNITS for x in u[k]) and len(set(u[k]))==len(u[k]))
            check(len(links)+len(u[k])<=MAX_EDGES)
            links.extend((idx,x) for x in u[k])
        # Join conservatively. Use only already-reviewed package labels, feature
        # lists, and target fields from the existing hosted-safe receipt.
        candidates=candidate_index.get((name,tuple(sorted(features))),[])
        if desc["name"]:
            candidates=[a for a in candidates if a["target"]["name"]==desc["name"] and desc["kind"] in a["target"]["kind"]]
        elif target.strip().startswith("build-script"):
            candidates=[a for a in candidates if "custom-build" in a["target"]["kind"]]
        else:
            candidates=[a for a in candidates if "lib" in a["target"]["kind"]]
        if desc["mode"]=="test":
            candidates=[a for a in candidates if a["profile"]["test"]]
        # Not an exact unit proof: Cargo HTML omits package_id/profile/host
        # identity. Build-script-run may not have a compiler-artifact row.
        if not candidates:
            missing+=1
            continue
        projection={"index":idx,"start_s":start,"duration_s":duration,
                    "package_label":candidates[0]["package_label"],
                    "feature_count":len(features),"candidate_count":len(candidates),
                    "match":"unique_label_candidate" if len(candidates)==1 else "ambiguous"}
        if len(candidates)==1:
            a=candidates[0]
            projection.update(package_key=a["package_key"],target=a["target"],features=a["features"],profile=a["profile"],artifact_fresh=a["fresh"])
        else:
            # No falsely selected profile or arbitrary raw descriptor.
            projection["candidate_target_names"]=sorted(set(a["target"]["name"] for a in candidates))
        out_bytes += len(json.dumps(projection,ensure_ascii=True,separators=(",",":")))
        check(out_bytes<=MAX_PROJECTED_BYTES)
        out.append(projection)
    # Some Cargo timing references can be omitted by renderer; don't invent edges.
    dangling=sum(a not in seen or b not in seen for a,b in links)
    return {"schema":"nexus-cargo-html-unit-timing-v1","status":"observed" if units else "no_timed_units",
            "diagnostic_only":True,"reuse_authorized":False,"gate_credit":False,
            "toolchain_cargo_sha256":CARGO_SHA,"raw_report_sha256":hashlib.sha256(raw).hexdigest(),
            "timed_row_count":len(units),"projected_rows":len(out),"unknown_rows":missing,
            "ambiguous_rows":sum(r["match"]=="ambiguous" for r in out),"dangling_edge_count":dangling,
            "exact_unit_identity_proven":False,"rows":out}


def prepare(root, argv, ident, hosted):
    """Only the existing opt-in exact default target path. No Cargo retry."""
    if (not hosted or os.environ.get("NEXUS_CI_UNIT_TIMINGS")!="1" or
        argv not in ORIGINAL or not ident or ident.get("source_clean") is not True or
        ident.get("cargo_version_sha256")!=CARGO_SHA or ident.get("rustc_version_sha256")!=RUSTC_SHA or
        ident.get("compiler_environment_sha256")!=ENV_SHA):
        return None
    if not root.is_dir() or root.resolve()!=root:
        return None
    base=root/"target"
    dest=base/"cargo-timings"
    # Cold target-cache miss: Cargo creates target itself; do not precreate it.
    # Existing target must be a real directory under the resolved checkout.
    if os.path.lexists(base) and (not base.is_dir() or base.resolve()!=base):
        return None
    if os.path.lexists(dest):
        return None
    return dest


def stamp(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_nlink,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


def read_checked(dirfd,name,expected):
    flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK
    fd=os.open(name,flags,dir_fd=dirfd)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        check(stamp(before)==expected and stat.S_ISREG(before.st_mode) and before.st_size<=MAX_BYTES)
        raw=f.read(MAX_BYTES+1)
        check(len(raw)==before.st_size and stamp(before)==stamp(os.fstat(f.fileno())))
    return raw,stamp(before)


def cache_safe(root):
    """Matches the workflow's no-file/no-dangling-symlink cache-save guard."""
    return not os.path.lexists(root/"target"/"cargo-timings")


def finish(dest, receipt):
    """Collect once; remove only two independently verified regular report files."""
    status={"schema":"nexus-cargo-html-unit-timing-v1","status":"unavailable",
            "diagnostic_only":True,"reuse_authorized":False,"gate_credit":False,
            "exact_unit_identity_proven":False}
    if dest is None:
        return status
    dirfd=None
    try:
        check(dest.is_dir() and dest.resolve()==dest)
        dirfd=os.open(dest,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        origin=os.fstat(dirfd)
        names=set(os.listdir(dirfd))
        current="cargo-timing.html"
        timestamps=[n for n in names if TIMESTAMP.fullmatch(n)]
        check(len(timestamps)==1 and names=={current,timestamps[0]})
        # Cargo link_or_copy prefers hardlinks on Linux. A pair is safe only
        # if exactly the two expected names share an inode with link count 2,
        # or each is a separate regular one-link file. Reject any external link
        # before reading. O_NOFOLLOW and fstat then check the exact files.
        a=os.stat(current,dir_fd=dirfd,follow_symlinks=False)
        b=os.stat(timestamps[0],dir_fd=dirfd,follow_symlinks=False)
        check(all(stat.S_ISREG(x.st_mode) and x.st_size<=MAX_BYTES for x in (a,b)))
        same=(a.st_dev,a.st_ino)==(b.st_dev,b.st_ino)
        check(a.st_nlink==b.st_nlink==(2 if same else 1))
        raw,first=read_checked(dirfd,current,stamp(a))
        copy,second=read_checked(dirfd,timestamps[0],stamp(b))
        check(copy==raw)
        try:
            status=projection(raw,receipt)
        except (ValueError,KeyError,TypeError,UnicodeError,OverflowError,RecursionError):
            pass
        # Check both before deleting either. No recursive deletion.
        check(set(os.listdir(dirfd))==names)
        check(stamp(os.stat(current,dir_fd=dirfd,follow_symlinks=False))==first)
        check(stamp(os.stat(timestamps[0],dir_fd=dirfd,follow_symlinks=False))==second)
        check((dest.lstat().st_dev,dest.lstat().st_ino)==(origin.st_dev,origin.st_ino))
        os.unlink(current,dir_fd=dirfd)
        os.unlink(timestamps[0],dir_fd=dirfd)
        check((dest.lstat().st_dev,dest.lstat().st_ino)==(origin.st_dev,origin.st_ino))
        os.rmdir(dest)
    except (OSError,ValueError,KeyError,TypeError,UnicodeError,OverflowError,RecursionError):
        pass
    finally:
        if dirfd is not None:
            os.close(dirfd)
    status["raw_cleanup_verified"]=not os.path.lexists(dest)
    # A recognized projection remains a diagnostic even if cleanup fails,
    # but cache save must be suppressed for the opt-in job.
    return status
