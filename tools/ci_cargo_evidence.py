#!/usr/bin/env python3
"""Optional Cargo evidence sidecar; diagnostic only, never a test/gate substitute.

Not wired into CI. Intended for the selected existing cargo build/test command,
with its original flags, environment, working directory and exit status. The
only added Cargo option is --message-format=json,json-render-diagnostics.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import unquote, urlsplit

BOOL_FLAGS = {"--quiet", "--locked", "--no-run", "--lib", "--bins"}
VALUE_FLAGS = {"-p", "--package", "--test", "--bin", "--features"}
KNOWN_EVENTS = {"compiler-artifact", "compiler-message", "build-script-executed", "build-finished"}
SAFE_TOKEN = re.compile(r"[A-Za-z0-9_.+/?-]{1,200}\Z")
MAX_ROWS = 20000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def token(value):
    if type(value) is not str or not SAFE_TOKEN.fullmatch(value):
        raise ValueError("invalid_normalized_token")
    return value


def tokens(values):
    if type(values) is not list or len(values)>256:
        raise ValueError("invalid_token_list")
    return sorted(token(v) for v in values)


def instrument(argv):
    """Only supported exact dev build/test forms; never rewrite other Cargo modes."""
    if not argv or argv[0]!="cargo" or len(argv)<2 or argv[1] not in ("build","test"):
        raise ValueError("unsupported_command")
    flags, sep, tail = argv[2:], [], []
    if "--" in flags:
        i=flags.index("--")
        flags,sep,tail=flags[:i],["--"],flags[i+1:]
    if sep and (argv[1]!="test" or tail not in (["sim"],["real"])):
        raise ValueError("unsupported_test_filter")
    i=0
    while i<len(flags):
        arg=flags[i]
        if arg in BOOL_FLAGS:
            i+=1
        elif arg in VALUE_FLAGS and i+1<len(flags):
            # Exact existing selector forms; no path or environment operands.
            value=flags[i+1]
            if value.startswith("-"):
                raise ValueError("unsupported_selector")
            if arg=="--features":
                for item in value.split(","):
                    token(item)
            else:
                token(value)
                if "/" in value or ".." in value:
                    raise ValueError("unsupported_selector")
            i+=2
        else:
            raise ValueError("unsupported_flag")
    return argv[:2]+flags+["--message-format=json,json-render-diagnostics"]+sep+tail


def package_identity(raw, root):
    if type(raw) is not str or not raw or len(raw)>4096:
        raise ValueError("invalid_package_id")
    # Normalize workspace-local package IDs to remove machine path.
    # External source IDs are opaque digests; no raw URL or embedded token.
    if raw.startswith("path+file://"):
        try:
            uri,frag=raw.split("#",1)
            u=urlsplit(uri[5:])
            if u.netloc not in ("","localhost") or u.query:
                raise ValueError()
            local=Path(unquote(u.path)).relative_to(root)
            return "workspace:"+digest((local.as_posix()+"#"+frag).encode())
        except (ValueError, TypeError):
            pass
    return "opaque:"+digest(raw.encode())


def package_label(raw, root):
    """Best-effort safe label only; package_key remains authoritative."""
    if raw.startswith("path+file://"):
        try:
            path=Path(unquote(urlsplit(raw.split("#",1)[0][5:]).path))
            rel=path.relative_to(root)
            value=rel.name if rel.parts else "workspace-root"
            return token(value) if "/" not in value else None
        except (ValueError,TypeError):
            return None
    # Modern Cargo registry identifiers have #name@version, but do not
    # expose any remote URL or opaque fragment if it is a different form.
    frag=raw.rsplit("#",1)[-1]
    match=re.fullmatch(r"([A-Za-z0-9_-]{1,128})@[0-9][A-Za-z0-9.+-]{0,100}",frag)
    return match[1] if match else None


def executable_digest(raw, root):
    if raw is None:
        return None
    if type(raw) is not str:
        raise ValueError("invalid_executable")
    candidate=Path(raw)
    base=root/"target"
    # Never follow paths outside the default checkout target or through symlinks.
    if not candidate.is_absolute() or candidate.resolve()!=candidate or base.resolve()!=base:
        raise ValueError("unsafe_executable")
    try:
        rel=candidate.relative_to(base)
    except ValueError:
        raise ValueError("unsafe_executable") from None
    if not rel.parts or not candidate.is_file():
        raise ValueError("missing_executable")
    # Relative path is opaque as well: no path/URL in uploaded sidecar.
    return {"target_path_sha256":digest(rel.as_posix().encode()),
            "sha256":file_digest(candidate),"size":candidate.stat().st_size}


def artifact(event, root):
    target=event["target"]
    profile=event["profile"]
    if type(target) is not dict or type(profile) is not dict or type(event["fresh"]) is not bool:
        raise ValueError("invalid_artifact_shape")
    # Whitelist Cargo profile fields; no arbitrary payload is copied.
    for key in ("debug_assertions","overflow_checks","test"):
        if type(profile[key]) is not bool:
            raise ValueError("invalid_profile")
    if type(profile["opt_level"]) is not str or profile["opt_level"] not in ("0","1","2","3","s","z"):
        raise ValueError("invalid_profile")
    debug=profile["debuginfo"]
    if not (debug is None or type(debug) is int and debug in (0,1,2) or
            type(debug) is str and debug in ("none","limited","full","line-tables-only","line-directives-only")):
        raise ValueError("invalid_profile")
    return {"package_key":package_identity(event["package_id"],root),
            "package_label":package_label(event["package_id"],root),
            "target":{"name":token(target["name"]),"kind":tokens(target["kind"]),
                      "crate_types":tokens(target["crate_types"]),
                      "required_features":tokens(target.get("required-features",[]))},
            "profile":{k:profile[k] for k in ("opt_level","debuginfo","debug_assertions","overflow_checks","test")},
            "features":tokens(event["features"]),"fresh":event["fresh"],
            "executable":executable_digest(event.get("executable"),root)}


class Capture:
    def __init__(self,root):
        self.root=root
        self.rows=[]
        self.finished=None
        self.errors=set()
        self.artifact_capture_s=0.0

    def consume(self,line):
        """Return True for Cargo protocol, False for ordinary output.

        Cargo build-finished is the boundary; later harness output, even
        JSON-looking lines, is always forwarded unchanged.
        """
        if self.finished is not None:
            return False
        try:
            event=json.loads(line)
        except (ValueError,UnicodeError,RecursionError):
            return False
        if type(event) is not dict or type(event.get("reason")) is not str:
            return False
        reason=event["reason"]
        if reason not in KNOWN_EVENTS:
            return False
        if reason=="build-finished":
            if type(event.get("success")) is not bool:
                self.errors.add("invalid_build_finished")
                self.finished=False
            else:
                self.finished=event["success"]
        elif reason=="compiler-artifact":
            if len(self.rows)>=MAX_ROWS:
                self.errors.add("artifact_limit")
            else:
                start=time.monotonic()
                try:
                    self.rows.append(artifact(event,self.root))
                except (ValueError,KeyError,TypeError,OSError,RuntimeError):
                    self.errors.add("invalid_artifact")
                finally:
                    self.artifact_capture_s+=time.monotonic()-start
        elif reason=="compiler-message":
            # json-render-diagnostics should put rendered human diagnostics
            # on stderr; if Cargo emits a rendered record, preserve it too.
            rendered=event.get("message",{}).get("rendered") if isinstance(event.get("message"),dict) else None
            if isinstance(rendered,str):
                sys.stderr.write(rendered)
                sys.stderr.flush()
        return True

    def report(self,returncode):
        if self.finished is None:
            self.errors.add("missing_build_finished")
        if not self.rows:
            self.errors.add("empty_inventory")
        return {"schema":1,"diagnostic_only":True,"reuse_authorized":False,
                "command_exit":returncode,"build_finished":self.finished,
                "complete_observation":not self.errors and self.finished is True,
                "errors":sorted(self.errors),"artifact_count":len(self.rows),
                "artifact_capture_s":round(self.artifact_capture_s,3),
                "fresh_count":sum(r["fresh"] for r in self.rows),
                "nonfresh_count":sum(not r["fresh"] for r in self.rows),
                "artifacts":self.rows}


def identity(root,argv):
    def command(*args):
        return subprocess.check_output(args,cwd=root,stderr=subprocess.DEVNULL,timeout=10).strip()
    checkout=command("git","rev-parse","HEAD").decode()
    tree=command("git","rev-parse","HEAD^{tree}").decode()
    if not all(re.fullmatch(r"[0-9a-f]{40}",x) for x in (checkout,tree)):
        raise ValueError("invalid_git_identity")
    env={k:v for k,v in os.environ.items() if k.startswith(("CARGO_PROFILE_","CARGO_TARGET_")) or k in
         ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_TARGET","CARGO_INCREMENTAL","CARGO_TARGET_DIR")}
    return {"checkout":checkout,
            "tree":tree,
            "compiler_environment_sha256":digest(json.dumps(env,sort_keys=True).encode()),
            "lock_sha256":file_digest(root/"Cargo.lock"),
            "cargo_version_sha256":digest(command("cargo","-V")),
            "rustc_version_sha256":digest(command("rustc","-vV")),
            "command_sha256":digest(json.dumps(argv,separators=(",",":")).encode())}


def run(argv, output):
    root=Path.cwd().resolve()
    instrumented=instrument(argv)
    begin=time.monotonic()
    capture=Capture(root)
    try:
        ident=identity(root,argv)
    except (OSError,subprocess.SubprocessError,UnicodeError,ValueError):
        ident=None
        capture.errors.add("input_identity_unavailable")
    # No second compilation, no test rerun, no fallback on failure.
    command_start=time.monotonic()
    with subprocess.Popen(instrumented,cwd=root,stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if not capture.consume(line):
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
        rc=proc.wait()
    report=capture.report(rc)
    report.update(identity=ident,elapsed_s=round(time.monotonic()-begin,3),
                  instrumented_command_wall_s=round(time.monotonic()-command_start,3))
    # Optional diagnostics must not mask or replace Cargo's exit status.
    # Exclusive create prevents accidentally overwriting a prior receipt.
    try:
        with output.open("x",encoding="utf8") as f:
            json.dump(report,f,sort_keys=True)
            f.write("\n")
    except OSError:
        print("Cargo evidence sidecar unavailable; command result unchanged",file=sys.stderr)
    return rc if rc>=0 else 128-rc


def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--report",type=Path,required=True)
    ap.add_argument("command",nargs=argparse.REMAINDER)
    args=ap.parse_args()
    argv=args.command[1:] if args.command[:1]==["--"] else args.command
    try:
        return run(argv,args.report)
    except ValueError:
        print("Unsupported diagnostic command; no Cargo invocation or evidence produced",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
