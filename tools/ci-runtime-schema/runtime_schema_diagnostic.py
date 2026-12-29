"""Owner-dispatched tiny Cargo runtime schema diagnostic; not an acceptance gate.
Requires exact trusted reviewed checkout pins supplied by the separate dispatcher.
No production repo build, no remote writes, no actual execution in proposal.
"""
import argparse, datetime, hashlib, json, os, pathlib, re, signal, stat, subprocess, tempfile, time
import cargo_timings_parser_v2 as parser
import cargo_timings_owned_dir as owned

CARGO_SOURCE="6b5fa4792519f6f5da5af5cc67d7f00ae8170532"
RUST_SOURCE="4fe83d837d4fb63f0c49e9bf5c74ea07cb8ced25"
TOOLCHAIN="1.101.0-x86_64-unknown-linux-gnu"
HOST="x86_64-unknown-linux-gnu"
MAX_META=16384
SHA40=re.compile(r"[0-9a-f]{40}\Z")
VERS=re.compile(r"(cargo|rustc) ([0-9]+\.[0-9]+\.[0-9]+) \(([0-9a-f]{9}) ([0-9]{4}-[0-9]{2}-[0-9]{2})\)\Z")
class Hold(ValueError):pass
def need(ok,code):
    if not ok:raise Hold(code)

def fields(raw,kind,pin):
    need(type(raw) is str and 0<len(raw)<=MAX_META,"metadata_size")
    lines=raw.splitlines();m=VERS.fullmatch(lines[0])
    need(m is not None and m[1]==kind and m[3]==pin[:9],"version_line")
    out={}
    for x in lines[1:]:
        k,sep,v=x.partition(": ")
        if k in ("commit-hash","commit-date","host","release","binary"):
            need(sep and k not in out,"duplicate_or_malformed_field");out[k]=v
    need(out.get("commit-hash")==pin and out.get("host")==HOST,"runtime_source_pin")
    need(out.get("release")==m[2] and out.get("commit-date")==m[4],"release_mismatch")
    try:datetime.date.fromisoformat(m[4])
    except ValueError:raise Hold("version_date")
    if kind=="rustc":need(m[2]=="1.101.0" and out.get("binary")=="rustc","rust_release")
    return {"version":m[2],"short_commit":m[3],"commit":pin,"date":m[4],"host":HOST}

def verify_metadata(cargo,rustc):
    return {"cargo":fields(cargo,"cargo",CARGO_SOURCE),"rustc":fields(rustc,"rustc",RUST_SOURCE)}

def file_identity(path):
    p=pathlib.Path(path)
    need(p.is_absolute() and p.resolve(strict=True)==p,"binary_alias")
    s=p.stat();need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_mode&0o111,"binary_owner")
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        orig=os.fstat(fd);need((orig.st_dev,orig.st_ino)==(s.st_dev,s.st_ino),"binary_changed")
        h=hashlib.sha256()
        while True:
            b=os.read(fd,1024*1024)
            if not b:break
            h.update(b)
        end=os.fstat(fd)
        need((orig.st_dev,orig.st_ino,orig.st_mtime_ns,orig.st_size,orig.st_ctime_ns)==
             (end.st_dev,end.st_ino,end.st_mtime_ns,end.st_size,end.st_ctime_ns),"binary_changed")
        return (orig.st_dev,orig.st_ino,orig.st_size,orig.st_mtime_ns,orig.st_ctime_ns,h.hexdigest())
    finally:os.close(fd)

def cmd(argv,*,cwd,env,timeout=10):
    r=subprocess.run(argv,cwd=cwd,env=env,capture_output=True,timeout=timeout,check=False)
    need(len(r.stdout)<=MAX_META and len(r.stderr)<=MAX_META,"metadata_size")
    need(r.returncode==0 and not r.stderr,"metadata_command_failed")
    return r.stdout.decode("utf-8","strict")

def trusted_checkout(root,expected,env):
    need(SHA40.fullmatch(expected) is not None,"expected_checkout")
    actual=cmd(["/usr/bin/git","-C",str(root),"rev-parse","HEAD"],cwd=root,env=env).strip()
    need(actual==expected,"checkout_mismatch")

def runtime_binary_pair(rustup,toolchains,*,cwd,env):
    # Dispatcher supplies preinstalled official rustup and exact toolchains directory
    # from owner-controlled runner. Never install or resolve a mutable 'stable' alias here.
    paths={}
    for name in ("cargo","rustc"):
        raw=cmd([str(rustup),"which","--toolchain",TOOLCHAIN,name],cwd=cwd,env=env).strip()
        p=pathlib.Path(raw)
        expected=toolchains/TOOLCHAIN/"bin"/name
        need(p==expected and p.resolve(strict=True)==expected,"toolchain_path")
        paths[name]=p
    need(paths["cargo"]!=paths["rustc"],"toolchain_path")
    return paths

FIXTURE_FILES={"Cargo.toml":'[package]\nname="timing_probe"\nversion="0.0.0"\nedition="2021"\nbuild="build.rs"\n\n[workspace]\n',
           "src/lib.rs":"pub fn answer()->u32{42}\n#[test] fn smoke(){assert_eq!(answer(),42);}\n",
           "src/main.rs":"fn main(){assert_eq!(timing_probe::answer(),42);}\n",
           "build.rs":"fn main(){println!(\"cargo:rerun-if-changed=build.rs\");}\n",
           "tests/check.rs":"#[test] fn integration(){assert_eq!(timing_probe::answer(),42);}\n",
           "examples/check.rs":"fn main(){assert_eq!(timing_probe::answer(),42);}\n"}

def create_fixture(root):
    # Explicit empty workspace prevents ancestor Cargo workspace inheritance.
    # Completely new no-dependency workspace; preexisting path is rejected.
    for name,value in FIXTURE_FILES.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True)
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,"w") as f:f.write(value)
    (root/"target").mkdir(mode=0o700)

def validated_projection(raw, *, cargo_version, command_wall_s, original_rc, runtime):
    # Keep original source-only parser unchanged. The exact runtime identity has already been
    # verified by this controlled process; never accept a user-supplied projection token.
    need(runtime["cargo"]["commit"]==CARGO_SOURCE and runtime["rustc"]["commit"]==RUST_SOURCE
         and cargo_version==runtime["cargo"]["version"],"runtime_source_pin")
    r=parser.project(raw,cargo_version=parser.SOURCE_ONLY,command_wall_s=command_wall_s,
                     original_rc=original_rc,source_commit=parser.MAIN_SOURCE)
    r["runtime_source_pin_verified"]=True
    # source parser still says fixture_only; this standalone wrapper separately labels actual raw.
    r["runtime_guarded_schema_parse_complete"]=bool(r.get("complete"))
    return r

def group_absent(pid):
    # Only probe our just-started isolated child group; never enumerate/kill other processes.
    try:os.killpg(pid,0)
    except ProcessLookupError:return True
    except OSError:return False
    return False

def one_arm(root,paths,env,runtime):
    session=owned.reserve(root);start=time.monotonic();rc=None
    p=None;timeout=False;quiescent=True
    try:
        p=subprocess.Popen([str(paths["cargo"]),"test","--no-run","--offline","--timings","--quiet"],
                           cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
                           start_new_session=True)
        try:rc=p.wait(timeout=90)
        except subprocess.TimeoutExpired:
            timeout=True
            # Kill only exact new process group created above while the child is still live.
            if p.poll() is None:
                try:os.killpg(p.pid,signal.SIGKILL)
                except ProcessLookupError:pass
            p.wait(timeout=5)
        quiescent=group_absent(p.pid)
        if not quiescent:
            # No collect/retry/cache; runner disposal is cleanup boundary for uncertain children.
            os.close(session.fd);os.close(session.target_fd);session.closed=True
            return {"complete":False,"original_command_exit":None if timeout else rc,
                    "incomplete_reason":"process_group_uncertain","cleanup_verified":False,
                    "target_cache_allowed":False,"gate_credit":False}
        if timeout:
            clean=session.cleanup() and owned.absence_guard(root)
            return {"complete":False,"original_command_exit":None,"incomplete_reason":"command_timeout",
                    "cleanup_verified":clean,"target_cache_allowed":False,"gate_credit":False}
    except BaseException:
        if p is not None and p.poll() is None:
            try:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):pass
        if p is None or group_absent(p.pid):session.cleanup()
        elif not session.closed:
            os.close(session.fd);os.close(session.target_fd);session.closed=True
        raise
    wall=time.monotonic()-start
    adapter=type("RuntimeAdapter",(),{"project":staticmethod(lambda raw,**kw:
                       validated_projection(raw,runtime=runtime,**kw))})
    r=session.collect(adapter,runtime["cargo"]["version"],wall,rc)
    r["target_cache_allowed"]=False # even clean diagnostics never populate target caches
    r["runtime_raw_schema_observed"]=bool(r.get("complete") and r.get("cleanup_verified"))
    return r

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--trusted-checkout",required=True,type=pathlib.Path)
    p.add_argument("--expected-checkout",required=True)
    p.add_argument("--rustup",required=True,type=pathlib.Path)
    p.add_argument("--toolchains",required=True,type=pathlib.Path)
    p.add_argument("--owner-dispatch-confirmed",action="store_true")
    a=p.parse_args()
    require={"diagnostic_only":True,"gate_credit":False,"reuse_authorized":False,"target_cache_allowed":False}
    try:
        need(a.owner_dispatch_confirmed,"not_owner_dispatched")
        need(parser.MAIN_SOURCE==CARGO_SOURCE,"parser_source_pin")
        root=a.trusted_checkout.resolve(strict=True)
        need(a.trusted_checkout==root,"checkout_alias")
        # Fresh private workspace and HOME/CARGO_HOME, separate from repo/target cache.
        os.umask(0o077)
        with tempfile.TemporaryDirectory(prefix="nexus-cargo-schema-") as work:
            w=pathlib.Path(work).resolve(strict=True)
            for name in ("home","cargo_home","fixture"):(w/name).mkdir(mode=0o700)
            fixture=w/"fixture"
            env={"PATH":"/usr/bin:/bin","HOME":str(w/"home"),"CARGO_HOME":str(w/"cargo_home"),
                 "LC_ALL":"C","LANG":"C","CARGO_NET_OFFLINE":"true","RUSTUP_HOME":str(a.toolchains.parent)}
            trusted_checkout(root,a.expected_checkout,env)
            need(a.toolchains.resolve(strict=True)==a.toolchains,"toolchain_alias")
            file_identity(a.rustup)
            paths=runtime_binary_pair(a.rustup,a.toolchains,cwd=w,env=env)
            ids={name:file_identity(path) for name,path in paths.items()}
            rust=cmd([str(paths["rustc"]),"-vV"],cwd=w,env=env)
            cargo=cmd([str(paths["cargo"]),"-Vv"],cwd=w,env=env)
            runtime=verify_metadata(cargo,rust)
            runtime["binary_sha256"]={k:v[-1] for k,v in ids.items()}
            env["RUSTC"]=str(paths["rustc"])
            # Parent and new CARGO_HOME config absent, default target layout.
            need(owned.no_config(fixture,w/"cargo_home"),"unexpected_config")
            create_fixture(fixture)
            cold=one_arm(fixture,paths,env,runtime)
            require.update({"runtime":runtime,"cold":cold})
            need(cold.get("complete") and cold.get("cleanup_verified") and cold.get("unit_count",0)>0,"cold_incomplete")
            need(all(file_identity(paths[k])==v for k,v in ids.items()),"binary_changed")
            warm=one_arm(fixture,paths,env,runtime)
            require["warm"]=warm
            need(warm.get("complete") and warm.get("cleanup_verified") and warm.get("no_started_units") is True,"warm_incomplete")
            need(all(file_identity(paths[k])==v for k,v in ids.items()),"binary_changed")
            need(owned.absence_guard(fixture),"raw_cleanup_uncertain")
        require["complete"]=True
        print(json.dumps(require,sort_keys=True,allow_nan=False));return 0
    except (Hold,owned.Hold) as exc:
        reason=str(exc)
        # Only known fixed errors from our guards; owned guards use fixed labels.
        require.update(complete=False,incomplete_reason=reason if re.fullmatch(r"[a-z_]+",reason) else "guard_rejected")
    except Exception:
        require.update(complete=False,incomplete_reason="diagnostic_error")
    print(json.dumps(require,sort_keys=True,allow_nan=False));return 2

if __name__=="__main__":raise SystemExit(main())
