#!/usr/bin/env python3
"""Optional Cargo evidence sidecar; diagnostic only, never a test/gate substitute.

Not wired into CI. Intended for the selected existing cargo build/test command,
with its original flags, environment, working directory and exit status. The
standard added option is --message-format=json,json-render-diagnostics. The
separately opt-in pinned unit timing diagnostic may also add --timings.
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
# Metadata grammars are intentionally narrower than arbitrary Cargo display
# strings: unrecognized forms make this diagnostic observation incomplete.
IDENTIFIER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}\Z")
TARGET_KINDS = {"lib","rlib","dylib","cdylib","staticlib","proc-macro","bin",
                "test","bench","example","custom-build"}
CRATE_TYPES = {"lib","rlib","dylib","cdylib","staticlib","proc-macro","bin"}
PROTOCOL_LOOKING = re.compile(rb'"reason"\s*:\s*"(?:compiler-artifact|build-finished|compiler-message|build-script-executed)(?:"|[^A-Za-z0-9_-]|$)')
JSON_PAIR_LOOKING = re.compile(rb'("(?:[^"\\]|\\.)*")\s*:\s*("(?:[^"\\]|\\.)*")')

MAX_ROWS = 20000


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_digest(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def token(value):
    if type(value) is not str or not IDENTIFIER.fullmatch(value) or ".." in value:
        raise ValueError("invalid_normalized_token")
    return value


def feature(value):
    if type(value) is not str or len(value)>200:
        raise ValueError("invalid_feature")
    if value.startswith("dep:"):
        token(value[4:])
    elif "/" in value:
        parts=value.split("/")
        if len(parts)!=2:
            raise ValueError("invalid_feature")
        dependency, enabled=parts
        token(dependency.removesuffix("?"))
        token(enabled)
    else:
        token(value)
    return value


def tokens(values, validator=token):
    if type(values) is not list or len(values)>256:
        raise ValueError("invalid_token_list")
    return sorted(validator(v) for v in values)


def enum_token(value, allowed):
    value=token(value)
    if value not in allowed:
        raise ValueError("unknown_artifact_enum")
    return value


def unique_json_object(pairs):
    obj={}
    for key,value in pairs:
        if key in obj:
            raise ValueError("duplicate_json_key")
        obj[key]=value
    return obj


def protocol_looking(line):
    raw=line.encode("utf8",errors="replace") if isinstance(line,str) else line
    if not raw.lstrip().startswith(b"{"):
        return False
    if PROTOCOL_LOOKING.search(raw):
        return True
    # Handle escaped but complete reason key/value pairs in a damaged frame.
    for pair in JSON_PAIR_LOOKING.finditer(raw):
        try:
            key,value=(json.loads(x) for x in pair.groups())
            if key=="reason" and isinstance(value,str) and value in KNOWN_EVENTS:
                return True
        except (ValueError,UnicodeError,RecursionError):
            pass
    return False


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
                    feature(item)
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
            if ".." in local.parts:
                raise ValueError()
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
            if ".." in rel.parts:
                return None
            value=rel.name if rel.parts else "workspace-root"
            return token(value) if "/" not in value else None
        except (ValueError,TypeError):
            return None
    # Modern Cargo registry identifiers have #name@version, but do not
    # expose any remote URL or opaque fragment if it is a different form.
    frag=raw.rsplit("#",1)[-1]
    match=re.fullmatch(r"([A-Za-z0-9_-]{1,128})@[0-9][A-Za-z0-9.+-]{0,100}",frag)
    return token(match[1]) if match else None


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
            "target":{"name":token(target["name"]),"kind":tokens(target["kind"],lambda v:enum_token(v,TARGET_KINDS)),
                      "crate_types":tokens(target["crate_types"],lambda v:enum_token(v,CRATE_TYPES)),
                      "required_features":tokens(target.get("required-features",[]),feature)},
            "profile":{k:profile[k] for k in ("opt_level","debuginfo","debug_assertions","overflow_checks","test")},
            "features":tokens(event["features"],feature),"fresh":event["fresh"],
            "executable":executable_digest(event.get("executable"),root)}


class Capture:
    def __init__(self,root,hosted_safe_output=False):
        self.root=root
        self.hosted_safe_output=hosted_safe_output
        self.rows=[]
        self.finished=None
        self.errors=set()
        self.artifact_capture_s=0.0

    def invalid_protocol(self,label):
        """Suppress only recognized pre-build protocol metadata in hosted mode."""
        first=label not in self.errors
        self.errors.add(label)
        if self.hosted_safe_output and first:
            sys.stderr.write("Cargo evidence: suppressed invalid protocol metadata ("+label+")\n")
            sys.stderr.flush()
        return self.hosted_safe_output

    def consume(self,line):
        """Return True for Cargo protocol, False for ordinary output.

        Cargo build-finished is the boundary; later harness output, even
        JSON-looking lines, is always forwarded unchanged.
        """
        if self.finished is not None:
            return False
        try:
            event=json.loads(line,object_pairs_hook=unique_json_object)
        except (ValueError,UnicodeError,RecursionError):
            if protocol_looking(line):
                return self.invalid_protocol("malformed_protocol_frame")
            return False
        if type(event) is not dict or type(event.get("reason")) is not str:
            return False
        reason=event["reason"]
        if reason not in KNOWN_EVENTS:
            return False
        if reason=="build-finished":
            if type(event.get("success")) is not bool:
                # Invalid frame is not a valid harness boundary. Keep scanning
                # until the first valid bool build-finished marker.
                return self.invalid_protocol("invalid_build_finished")
            else:
                self.finished=event["success"]
        elif reason=="compiler-artifact":
            if len(self.rows)>=MAX_ROWS:
                self.invalid_protocol("artifact_limit")
            else:
                start=time.monotonic()
                try:
                    self.rows.append(artifact(event,self.root))
                except (ValueError,KeyError,TypeError,OSError,RuntimeError):
                    return self.invalid_protocol("invalid_artifact")
                finally:
                    self.artifact_capture_s+=time.monotonic()-start
        elif reason=="compiler-message":
            # json-render-diagnostics should put rendered human diagnostics
            # on stderr; if Cargo emits a rendered record, preserve it too.
            rendered=event.get("message",{}).get("rendered") if isinstance(event.get("message"),dict) else None
            if isinstance(rendered,str):
                # Only the human-rendered diagnostic, never its raw JSON fields.
                sys.stderr.write(rendered)
                sys.stderr.flush()
            elif not isinstance(event.get("message"),dict):
                self.invalid_protocol("invalid_compiler_message")
        # Valid build-script records contain raw linked paths/env, never relay.
        return True

    def report(self,returncode):
        if self.finished is None:
            self.errors.add("missing_build_finished")
        if not self.rows:
            self.errors.add("empty_inventory")
        return {"schema":1,"diagnostic_only":True,"reuse_authorized":False,
                "command_exit":returncode,"build_finished":self.finished,
                "hosted_safe_output":self.hosted_safe_output,
                "complete_observation":not self.errors and self.finished is True,
                "errors":sorted(self.errors),"artifact_count":len(self.rows),
                "artifact_capture_s":round(self.artifact_capture_s,3),
                "fresh_count":sum(r["fresh"] for r in self.rows),
                "nonfresh_count":sum(not r["fresh"] for r in self.rows),
                "artifacts":self.rows}


def command(root,*args):
    return subprocess.check_output(args,cwd=root,stderr=subprocess.DEVNULL,timeout=10).strip()


def clean_status(raw):
    # NUL-delimited porcelain records. Only the known ignored Cargo target
    # output is excluded. Tracked changes, untracked and other ignored files
    # make the source observation incomplete; never emit their paths.
    return all(not row or row==b"!! target/" or row.startswith(b"!! target/")
               for row in raw.split(b"\x00"))


def source_state(root):
    checkout=command(root,"git","rev-parse","HEAD").decode()
    tree=command(root,"git","rev-parse","HEAD^{tree}").decode()
    if not all(re.fullmatch(r"[0-9a-f]{40}",x) for x in (checkout,tree)):
        raise ValueError("invalid_git_identity")
    status=command(root,"git","status","--porcelain=v1","-z","--untracked-files=all","--ignored=matching")
    return {"checkout":checkout,"tree":tree,"lock_sha256":file_digest(root/"Cargo.lock"),
            "source_clean":clean_status(status)}


def identity(root,argv):
    source=source_state(root)
    env={k:v for k,v in os.environ.items() if k.startswith(("CARGO_PROFILE_","CARGO_TARGET_")) or k in
         ("RUSTFLAGS","CARGO_ENCODED_RUSTFLAGS","RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_BUILD_TARGET","CARGO_INCREMENTAL","CARGO_TARGET_DIR")}
    return {**source,
            "compiler_environment_sha256":digest(json.dumps(env,sort_keys=True).encode()),
            "cargo_version_sha256":digest(command(root,"cargo","-V")),
            "rustc_version_sha256":digest(command(root,"rustc","-vV")),
            "command_sha256":digest(json.dumps(argv,separators=(",",":")).encode())}


def run(argv, output, hosted_safe_output=False):
    root=Path.cwd().resolve()
    instrumented=instrument(argv)
    begin=time.monotonic()
    capture=Capture(root,hosted_safe_output=hosted_safe_output)
    try:
        ident=identity(root,argv)
        if ident["source_clean"] is not True:
            capture.errors.add("source_dirty_before")
    except (OSError,subprocess.SubprocessError,UnicodeError,ValueError):
        ident=None
        capture.errors.add("input_identity_unavailable")
    timing_dest = None
    timing_module = None
    if hosted_safe_output and os.environ.get("NEXUS_CI_UNIT_TIMINGS") == "1":
        try:
            import ci_cargo_unit_timings as timing_module
            timing_dest = timing_module.prepare(root, argv, ident, hosted_safe_output)
            if timing_dest is not None:
                instrumented.append("--timings")
        except (ImportError, OSError, ValueError):
            timing_dest = None
    # No second compilation, no test rerun, no fallback on failure.
    command_start=time.monotonic()
    with subprocess.Popen(instrumented,cwd=root,stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if not capture.consume(line):
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
        rc=proc.wait()
    command_wall=round(time.monotonic()-command_start,3)
    after=None
    unchanged=False
    try:
        after=source_state(root)
        if after["source_clean"] is not True:
            capture.errors.add("source_dirty_after")
        unchanged=ident is not None and all(ident.get(k)==after[k] for k in ("checkout","tree","lock_sha256"))
        if not unchanged:
            capture.errors.add("source_identity_changed_or_unavailable")
    except (OSError,subprocess.SubprocessError,UnicodeError,ValueError):
        capture.errors.add("post_source_identity_unavailable")
    report=capture.report(rc)
    report.update(identity=ident,source_clean_after=after["source_clean"] if after else None,
                  source_identity_unchanged=unchanged,elapsed_s=round(time.monotonic()-begin,3),
                  instrumented_command_wall_s=command_wall)
    if timing_module is not None:
        try:
            report["unit_timing"] = timing_module.finish(timing_dest, report)
        except Exception:
            # No raw exception text, path, or fallback invocation.
            report["unit_timing"] = {"status":"unavailable", "diagnostic_only":True,
                                      "reuse_authorized":False,"gate_credit":False}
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
    ap.add_argument("--hosted-safe-output",action="store_true")
    ap.add_argument("command",nargs=argparse.REMAINDER)
    args=ap.parse_args()
    argv=args.command[1:] if args.command[:1]==["--"] else args.command
    try:
        return run(argv,args.report,hosted_safe_output=args.hosted_safe_output)
    except ValueError:
        print("Unsupported diagnostic command; no Cargo invocation or evidence produced",file=sys.stderr)
        return 2


if __name__=="__main__":
    sys.exit(main())
