#!/usr/bin/env python3
"""Owner-only tiny Cargo diagnostic fixture; NEVER grants cache/gate credit."""
from __future__ import annotations
import argparse, hashlib, json, os, re, selectors, signal, stat, subprocess, sys, tempfile, time
from pathlib import Path

CARGO_SHA="94932ba64f36893d35c9045b92e0e2412dd99f2d088af9398e5e44bbb347278b"
RUSTC_SHA="f7e796f38a878f4be6f05a8cea03f77e5eee535c0a0746589d6f93d1a534526b"
CARGO_COMMIT="6b5fa4792519f6f5da5af5cc67d7f00ae8170532"
RUSTC_COMMIT="4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25"
MAX_LOG=2*1024*1024
MAX_FILE=2*1024*1024
MAX_BINARY=128*1024*1024
MAX_META_BYTES=8*1024*1024
MAX_META_FILES=512
MAX_WALK=4096
TIMEOUT=120
RESULT_PATTERN=re.compile(rb"SCOUT_FIXTURE_RESULT:(D[01])\|(U[01])\|(DE[01])\|(UE[01])\|(M[01])\|(N[01])\|(L[01])\n")
BASE=["D0","U0","DE0","UE0","M0","N0","L0"]

FIXTURE={
"Cargo.toml":"""[workspace]
members=["app","mid","macro_fixture"]
resolver="2"
""",
"app/Cargo.toml":"""[package]
name="fixture-app"
version="0.1.0"
edition="2021"
[dependencies]
fixture-mid={path="../mid"}
""",
"app/src/lib.rs":"pub fn value()->String { fixture_mid::value() }\n",
"app/tests/receipt.rs":"""#[test]
fn receipt() { println!("SCOUT_FIXTURE_RESULT:{}",fixture_app::value()); }
""",
"mid/Cargo.toml":"""[package]
name="fixture-mid"
version="0.1.0"
edition="2021"
build="build.rs"
[dependencies]
fixture-macro={path="../macro_fixture"}
""",
"mid/src/lib.rs":"""include!(concat!(env!("OUT_DIR"),"/generated.rs"));
extern "C" { fn scout_native_value()->i32; }
pub fn value()->String {
 format!("{}|{}|{}|{}|{}|N{}|L0",DECLARED,UNDECLARED,DECLARED_ENV,UNDECLARED_ENV,
         fixture_macro::host_value!(),unsafe {scout_native_value()})
}
""",
"mid/native.c":"int scout_native_value(void) { return 0; }\n",
"mid/build.rs":"""use std::{env,fs,path::PathBuf,process::Command};
fn value(name:&str)->String {
 let s=fs::read_to_string(PathBuf::from(env::var("SCOUT_INPUT_DIR").unwrap()).join(name)).unwrap();
 s.trim().to_string()
}
fn run(c:&mut Command) { assert!(c.status().unwrap().success()); }
fn main() {
 let root=PathBuf::from(env::var("SCOUT_INPUT_DIR").unwrap());
 println!("cargo:rerun-if-changed={}",root.join("declared").display());
 println!("cargo:rerun-if-changed=native.c");
 println!("cargo:rerun-if-env-changed=SCOUT_DECLARED_ENV");
 // Deliberately omit undeclared file/env from rerun directives.
 let out=PathBuf::from(env::var("OUT_DIR").unwrap());
 let values=[("DECLARED",value("declared")),("UNDECLARED",value("undeclared")),
  ("DECLARED_ENV",env::var("SCOUT_DECLARED_ENV").unwrap()),
  ("UNDECLARED_ENV",env::var("SCOUT_UNDECLARED_ENV").unwrap())];
 let src=values.iter().map(|(k,v)|format!("const {}:&str={:?};\\n",k,v)).collect::<String>();
 fs::write(out.join("generated.rs"),src).unwrap();
 let obj=out.join("native.o"); let lib=out.join("libscout_fixture_native.a");
 run(Command::new(env::var("SCOUT_CC").unwrap()).arg("-c").arg("native.c").arg("-o").arg(&obj));
 run(Command::new(env::var("SCOUT_AR").unwrap()).arg("crs").arg(&lib).arg(&obj));
 println!("cargo:rustc-link-search=native={}",out.display());
 println!("cargo:rustc-link-lib=static=scout_fixture_native");
}
""",
"macro_fixture/Cargo.toml":"""[package]
name="fixture-macro"
version="0.1.0"
edition="2021"
[lib]
proc-macro=true
""",
"macro_fixture/src/lib.rs":"""use proc_macro::TokenStream;
#[proc_macro]
pub fn host_value(_:TokenStream)->TokenStream {
 let p=std::path::PathBuf::from(std::env::var("SCOUT_INPUT_DIR").unwrap()).join("macro");
 let s=std::fs::read_to_string(p).unwrap();
 format!("{:?}",s.trim()).parse().unwrap()
}
""",
"inputs/declared":"D0\n",
"inputs/undeclared":"U0\n",
"inputs/macro":"M0\n",
}

class Stop(Exception):
    def __init__(self,code,observation=None):
        self.code=code;self.observation=observation

def sha_bytes(b):return hashlib.sha256(b).hexdigest()
def hash_file(p,limit=MAX_BINARY):
    if not p.is_file() or p.is_symlink():raise Stop("regular_file_required")
    # Hash in bounded reads and verify stable identity around read.
    flags=os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW
    fd=os.open(p,flags)
    try:
        a=os.fstat(fd)
        if not stat.S_ISREG(a.st_mode) or (limit is not None and a.st_size>limit):raise Stop("file_budget")
        h=hashlib.sha256(); total=0
        with os.fdopen(fd,"rb",closefd=False) as f:
            while b:=f.read(65536):
                total+=len(b)
                if limit is not None and total>limit:raise Stop("file_budget")
                h.update(b)
        z=os.fstat(fd)
        if total!=a.st_size or (a.st_dev,a.st_ino,a.st_size,a.st_mtime_ns,a.st_ctime_ns)!=(z.st_dev,z.st_ino,z.st_size,z.st_mtime_ns,z.st_ctime_ns):
            raise Stop("file_changed")
        return h.hexdigest(),total
    finally:os.close(fd)

def norm_tool(value):
    p=Path(value).resolve(strict=True)
    if not p.is_absolute() or not p.is_file():raise Stop("tool_missing")
    return p

def check_tools(cargo,rustc,cc,ar,run):
    paths=[norm_tool(x) for x in (cargo,rustc,cc,ar)]
    hashes=[hash_file(x)[0] for x in paths]
    if hashes[:2]!=[CARGO_SHA,RUSTC_SHA]:raise Stop("runtime_digest_mismatch")
    ca=run([str(paths[0]),"-Vv"],"cargo_version")
    ru=run([str(paths[1]),"-vV"],"rustc_version")
    for b,commit,name in ((ca,CARGO_COMMIT,b"cargo"),(ru,RUSTC_COMMIT,b"rustc")):
        if not b.startswith(name+b" 1.101.0 ") or b"commit-hash: "+commit.encode()+b"\n" not in b:
            raise Stop("runtime_version_mismatch")
        if b"host: x86_64-unknown-linux-gnu\n" not in b:raise Stop("runtime_host_mismatch")
    return paths,hashes

def materialize(root):
    for rel,body in FIXTURE.items():
        p=root/rel;p.parent.mkdir(parents=True,exist_ok=True)
        p.write_text(body,encoding="utf8")
    (root/"target").mkdir()
    (root/"home").mkdir()
    (root/"cargo-home").mkdir()

def make_env(root,rustc,cc,ar):
    return {"PATH":"/usr/bin:/bin","HOME":str(root/"home"),"CARGO_HOME":str(root/"cargo-home"),
        "CARGO_TARGET_DIR":str(root/"target"),"CARGO_BUILD_BUILD_DIR":str(root/"target"),"RUSTC":str(rustc),"CARGO_INCREMENTAL":"0",
        "CARGO_NET_OFFLINE":"true","SCOUT_INPUT_DIR":str(root/"inputs"),
        "SCOUT_DECLARED_ENV":"DE0","SCOUT_UNDECLARED_ENV":"UE0",
        "SCOUT_CC":str(cc),"SCOUT_AR":str(ar),"LANG":"C","LC_ALL":"C","TZ":"UTC"}

def execute(argv,label,root,env):
    # Bounded stdout/stderr without constraining legitimate compiler artifact size.
    deadline=time.monotonic()+TIMEOUT
    p=subprocess.Popen(argv,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                       start_new_session=True)
    selector=selectors.DefaultSelector()
    bufs={"stdout":bytearray(),"stderr":bytearray()}
    try:
        for label2,stream in (("stdout",p.stdout),("stderr",p.stderr)):
            os.set_blocking(stream.fileno(),False)
            selector.register(stream,selectors.EVENT_READ,label2)
        while selector.get_map():
            remaining=deadline-time.monotonic()
            if remaining<=0:raise Stop(label+"_timeout")
            for key,_ in selector.select(min(remaining,.2)):
                chunk=os.read(key.fd,65536)
                if not chunk:
                    selector.unregister(key.fileobj);continue
                buf=bufs[key.data]
                if len(buf)+len(chunk)>MAX_LOG:raise Stop(label+"_log_budget")
                buf.extend(chunk)
        remaining=deadline-time.monotonic()
        if remaining<=0:raise Stop(label+"_timeout")
        try:rc=p.wait(timeout=remaining)
        except subprocess.TimeoutExpired:raise Stop(label+"_timeout")
        if rc:raise Stop(label+"_exit_nonzero")
        return bytes(bufs["stdout"])
    finally:
        # Even if main child exited, terminate any surviving process group.
        try:os.killpg(p.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        p.wait()
        selector.close();p.stdout.close();p.stderr.close()

def metadata_inventory(target):
    rows=[];total=0;visited=0
    for root,dirs,files in os.walk(target,followlinks=False):
        visited+=len(dirs)+len(files)
        if visited>MAX_WALK:raise Stop("metadata_walk_budget")
        for d in dirs:
            if (Path(root)/d).is_symlink():raise Stop("metadata_symlink")
        for name in files:
            p=Path(root)/name
            if p.is_symlink():raise Stop("metadata_symlink")
            rel=p.relative_to(target)
            parts=rel.parts
            unit_layout=(len(parts)==6 and parts[:2]==("debug","build")
                         and parts[2] in ("fixture-app","fixture-mid","fixture-macro")
                         and bool(re.fullmatch(r"[0-9a-f]{16}",parts[3])))
            if unit_layout and parts[4]=="fingerprint":kind="fingerprint"
            elif unit_layout and parts[4]=="out" and name.endswith(".d"):kind="dep_info"
            elif unit_layout and parts[4]=="run" and name in ("stdout","stderr","root-output","invoked.timestamp"):kind="build_script"
            else:continue
            digest,size=hash_file(p,MAX_FILE);total+=size
            if total>MAX_META_BYTES or len(rows)>=MAX_META_FILES:raise Stop("metadata_budget")
            # Private comparison only; never expose names or individual digests.
            rows.append((kind,rel.as_posix(),digest,size))
    counts={k:sum(r[0]==k for r in rows) for k in ("fingerprint","dep_info","build_script")}
    return {"counts":counts,"private_bytes":total,
        "private_aggregate_sha256":sha_bytes(json.dumps(sorted(rows),separators=(",",":")).encode())}

def relative_parent_kind(p,target):
    # A closed vocabulary only; no raw path, segment value or arbitrary count.
    try:parts=p.parent.relative_to(target).parts
    except ValueError:return "outside_target"
    if parts==("debug","deps"):return "legacy_deps"
    if parts==("debug",):return "debug_root"
    if parts==("x86_64-unknown-linux-gnu","debug","deps"):return "explicit_host_legacy"
    if len(parts)==5 and parts[:3]==("debug","build","fixture-app") and parts[4]=="out":
        return "fixture_app_unit_out" if re.fullmatch(r"[0-9a-f]{16}",parts[3]) else "fixture_app_unit_bad_hash"
    if len(parts)==6 and parts[:4]==("x86_64-unknown-linux-gnu","debug","build","fixture-app") and parts[5]=="out":
        return "explicit_host_app_unit_out"
    if parts[:2]==("debug","build"):return "other_debug_build"
    return "other_target"

def artifact_safety_observation(p,target):
    shape=bool(re.fullmatch(r"receipt-[0-9a-f]{16}",p.name))
    basename_kind="other"
    if shape:basename_kind="expected"
    elif re.fullmatch(r"receipt-[0-9a-f]{1,128}",p.name):basename_kind="receipt_hex_other_length"
    elif p.name=="receipt":basename_kind="unhashed_receipt"
    elif p.name=="receipt.exe" or re.fullmatch(r"receipt-[0-9a-f]{1,128}\.exe",p.name):basename_kind="windows_executable_shape"
    kind=relative_parent_kind(p,target)
    return {"absolute":p.is_absolute(),"canonical_exact":None,"regular_lstat":None,
        "nonsymlink_lstat":None,"expected_parent":kind=="fixture_app_unit_out",
        "relative_parent_kind":kind,"under_target_lexical":target in p.parents,
        "basename_exact":shape,"basename_kind":basename_kind,
        "inventory_status":"not_checked","inventory_count":"not_checked",
        "json_path_matches_inventory":None,"json_filenames_matches":None}

def checked_directory(p):
    # Never descend through symlinks, never follow a failed candidate.
    try:return stat.S_ISDIR(p.lstat().st_mode) and p.resolve(strict=True)==p
    except (OSError,RuntimeError):return False

def exact_fixture_executable(target,obs):
    # New Cargo 1.100+ build-unit directory layout (pinned Cargo 1.101).
    # Discover by fixed fixture package namespace, independently of the JSON path.
    package=target/"debug/build/fixture-app"
    for p in (target,target/"debug",target/"debug/build",package):
        if not checked_directory(p):
            obs["inventory_status"]="package_path_unsafe_or_missing"
            raise Stop("cargo_artifact_unsafe",obs)
    matches=[];visited=0
    try:
        for unit in package.iterdir():
            visited+=1
            if visited>128:
                obs["inventory_status"]="budget";raise Stop("cargo_artifact_unsafe",obs)
            if not re.fullmatch(r"[0-9a-f]{16}",unit.name):
                obs["inventory_status"]="unexpected_unit_name";raise Stop("cargo_artifact_unsafe",obs)
            if not checked_directory(unit):
                obs["inventory_status"]="unit_unsafe";raise Stop("cargo_artifact_unsafe",obs)
            out=unit/"out"
            try:out.lstat()
            except FileNotFoundError:continue
            if not checked_directory(out):
                obs["inventory_status"]="out_unsafe";raise Stop("cargo_artifact_unsafe",obs)
            for p in out.iterdir():
                visited+=1
                if visited>256:
                    obs["inventory_status"]="budget";raise Stop("cargo_artifact_unsafe",obs)
                if not re.fullmatch(r"receipt-[0-9a-f]{16}",p.name):continue
                st=p.lstat()
                if not stat.S_ISREG(st.st_mode) or p.resolve(strict=True)!=p or not st.st_mode & 0o111:
                    obs["inventory_status"]="candidate_unsafe";raise Stop("cargo_artifact_unsafe",obs)
                matches.append(p)
    except OSError:
        obs["inventory_status"]="inventory_io_error";raise Stop("cargo_artifact_unsafe",obs)
    obs["inventory_count"]="zero" if not matches else "one" if len(matches)==1 else "multiple"
    if len(matches)!=1:
        obs["inventory_status"]="ambiguous_or_missing";raise Stop("cargo_artifact_unsafe",obs)
    obs["inventory_status"]="unique"
    return matches[0]

def artifact_path(blob,target):
    root=target.parent
    expected_pkg="path+"+(root/"app").as_uri()+"#fixture-app@0.1.0"
    expected_target=root/"app/tests/receipt.rs"
    expected_manifest=root/"app/Cargo.toml"
    matches=[];finished=[]
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:raise Stop("cargo_json_duplicate")
            d[k]=v
        return d
    for line in blob.splitlines():
        try:e=json.loads(line,object_pairs_hook=unique)
        except (ValueError,UnicodeError):raise Stop("cargo_json_invalid")
        if not isinstance(e,dict):raise Stop("cargo_json_invalid")
        if e.get("reason")=="build-finished":finished.append(e.get("success"))
        if e.get("reason")=="compiler-artifact" and e.get("target",{}).get("name")=="receipt" and e.get("target",{}).get("kind")==["test"]:
            if (e.get("package_id")!=expected_pkg or e.get("manifest_path")!=str(expected_manifest)
                    or e["target"].get("src_path")!=str(expected_target)
                    or e["target"].get("crate_types")!=["bin"]
                    or not isinstance(e.get("profile"),dict) or e["profile"].get("test") is not True):
                raise Stop("cargo_artifact_identity")
            if type(e.get("executable")) is not str or type(e.get("fresh")) is not bool:raise Stop("cargo_artifact_shape")
            p=Path(e["executable"])
            obs=artifact_safety_observation(p,target)
            if not all(obs[k] for k in ("absolute","expected_parent","basename_exact")):
                raise Stop("cargo_artifact_unsafe",obs)
            selected=exact_fixture_executable(target,obs)
            obs["json_path_matches_inventory"]=p==selected
            filenames=e.get("filenames")
            obs["json_filenames_matches"]=(type(filenames) is list and len(filenames)<=64
                and all(type(v) is str for v in filenames) and filenames.count(str(selected))==1)
            if not obs["json_path_matches_inventory"] or not obs["json_filenames_matches"]:
                raise Stop("cargo_artifact_unsafe",obs)
            # The independently selected path is canonical, regular and non-symlink.
            obs.update(canonical_exact=True,regular_lstat=True,nonsymlink_lstat=True)
            matches.append((selected,e["fresh"]))
    if len(matches)!=1 or finished!=[True]:raise Stop("cargo_artifact_inventory")
    return matches[0]

def parse_result(raw):
    rows=RESULT_PATTERN.findall(raw)
    if len(rows)!=1:raise Stop("test_result_missing_or_ambiguous")
    return [v.decode("ascii") for v in rows[0]]

def stages(root,env):
    yield "cold",BASE[:]
    yield "warm",BASE[:]
    # Hidden changes are deliberately BEFORE any declared change.
    (root/"inputs/undeclared").write_text("U1\n")
    expected=BASE[:];expected[1]="U1"
    yield "undeclared_file",expected[:]
    env["SCOUT_UNDECLARED_ENV"]="UE1";expected[3]="UE1"
    yield "undeclared_env",expected[:]
    (root/"inputs/macro").write_text("M1\n");expected[4]="M1"
    yield "proc_macro_host_file",expected[:]
    (root/"inputs/declared").write_text("D1\n");expected[0]="D1"
    yield "declared_file",expected[:]
    env["SCOUT_DECLARED_ENV"]="DE1";expected[2]="DE1"
    yield "declared_env",expected[:]
    (root/"mid/native.c").write_text("int scout_native_value(void) { return 1; }\n");expected[5]="N1"
    yield "native",expected[:]
    p=root/"mid/src/lib.rs";p.write_text(p.read_text().replace("|L0","|L1"));expected[6]="L1"
    yield "transitive_lib",expected[:]

def collect(root,args,runner=execute,tool_checker=check_tools,rows=None):
    if rows is None:rows=[]
    materialize(root)
    baseenv={"PATH":"/usr/bin:/bin","HOME":str(root/"home"),"LANG":"C","LC_ALL":"C"}
    paths,hashes=tool_checker(args.cargo,args.rustc,args.cc,args.ar,lambda argv,label:runner(argv,label,root,baseenv))
    cargo,rustc,cc,ar=paths;env=make_env(root,rustc,cc,ar)
    runner([str(cargo),"generate-lockfile","--offline"],"lockfile",root,env)
    if not (root/"Cargo.lock").is_file():raise Stop("lockfile_missing")
    lock=hash_file(root/"Cargo.lock",MAX_FILE)[0]
    for stage,expected in stages(root,env):
        raw=runner([str(cargo),"test","--offline","--locked","--no-run","-p","fixture-app","--test","receipt","--message-format=json"],"compile",root,env)
        try:path,fresh=artifact_path(raw,root/"target")
        except Stop as e:
            if e.observation is not None:e.observation={"stage":stage,**e.observation}
            raise
        output_digest,size=hash_file(path)
        observed=parse_result(runner([str(path),"--nocapture","--test-threads=1"],"test",root,env))
        meta=metadata_inventory(root/"target")
        # The seven fixture fields are synthetic, but only match bits leave the private directory.
        bits=[a==b for a,b in zip(observed,expected)]
        rows.append({"stage":stage,"artifact_fresh":fresh,"artifact_size":size,
                     "artifact_parent_kind":relative_parent_kind(path,root/"target"),
                     "matching_inputs":bits,"metadata_counts":meta["counts"],
                     "metadata_changed":None if not rows else meta["private_aggregate_sha256"]!=last_meta,
                     "artifact_changed":None if not rows else output_digest!=last_output})
        last_meta=meta["private_aggregate_sha256"];last_output=output_digest
        if hash_file(root/"Cargo.lock",MAX_FILE)[0]!=lock:raise Stop("lockfile_changed")
        if stage in ("cold","warm") and not all(bits):raise Stop(stage+"_fixture_mismatch")
        positive={"declared_file":0,"declared_env":2,"native":5,"transitive_lib":6}
        if stage in positive and not bits[positive[stage]]:raise Stop(stage+"_positive_control_mismatch")
    if [hash_file(x)[0] for x in paths]!=hashes:raise Stop("runtime_changed")
    # A stale hidden-input result is a diagnostic finding, never successful closure.
    return rows

def run_report(args,collector=collect):
    base={"schema":1,"diagnostic_only":True,"closure_authenticated":False,
          "reuse_authorized":False,"gate_credit":False}
    temp=None;rows=[];reason=None;observation=None
    try:
        with tempfile.TemporaryDirectory(prefix="scout-cargo-fixture-") as temp:
            # Only canonicalize the root we created ourselves, never an artifact
            # candidate. Prevent harmless inherited TMPDIR aliases affecting exact
            # identity, while every artifact still must match the canonical path.
            root=Path(temp).resolve(strict=True)
            if not root.is_dir() or Path(temp).is_symlink():raise Stop("fixture_root_unsafe")
            collector(root,args,rows=rows)
    except Stop as e:reason=e.code;observation=e.observation
    except (OSError,ValueError,TypeError,KeyError,RecursionError):reason="collector_error"
    # Only measured sanitized rows survive; never infer completion or fabricate
    # the failed stage. Cleanup is verified separately, including on failure.
    clean=False
    if temp is not None:
        try:
            os.lstat(temp)
        except FileNotFoundError:clean=True
        except OSError:pass
    if not clean and reason is None:reason="cleanup_unverified"
    if not reason and len(rows)!=9:reason="stage_inventory_incomplete"
    report={**base,"complete_observation":reason is None,"cleanup_verified":clean,"rows":rows}
    if reason:report["reason"]=reason
    if reason=="cargo_artifact_unsafe" and observation is not None:
        report["artifact_rejection_observation"]=observation
    return (0 if reason is None else 2),report

def main():
    p=argparse.ArgumentParser()
    for k in ("cargo","rustc","cc","ar"):p.add_argument("--"+k,required=True)
    p.add_argument("--report",required=True,type=Path)
    a=p.parse_args()
    rc,report=run_report(a)
    try:
        fd=os.open(a.report,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as f:json.dump(report,f,sort_keys=True);f.write("\n")
    except OSError:return 2
    return rc
if __name__=="__main__":sys.exit(main())
