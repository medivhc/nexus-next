#!/usr/bin/env python3
# Supplemental in-flight semantics: exact corrected disposable wrapper only.
import os,sys,stat,json,hashlib,subprocess,tempfile,time,pathlib,uuid,signal,shutil,pwd,grp,socket,errno,contextlib
if sys.flags.optimize:raise RuntimeError("fixture assertions must be enabled")
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from drive_delivery_two_nodes import Node
from drive_http_bound_paths import counters,BODY,ROUTES,PORT
B=BODY;FIRST=8192
def expected_cli():
 p=Path(__file__).parent/"bound-product-gate.json";st=p.lstat()
 assert stat.S_ISREG(st.st_mode) and not p.is_symlink() and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and st.st_nlink==1
 h=json.loads(p.read_text())["expected_cli_sha256"]
 assert isinstance(h,str) and len(h)==64 and all(c in "0123456789abcdef" for c in h)
 return h
def log(x):print(json.dumps(x,sort_keys=True),flush=True)
def sha(p):
 with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def run(*args,**kw):return subprocess.run(args,check=True,capture_output=True,text=True,timeout=20,**kw)
def guard_private_context():
 if sys.flags.optimize:raise RuntimeError("fixture assertions must be enabled")
 for kind in ("mnt","pid","net"):
  parent=os.environ.get("NEXUS_BOUND_DIAG_PARENT_"+kind.upper())
  if not parent or os.readlink("/proc/self/ns/"+kind)==parent:raise RuntimeError("use private disposable wrapper")
 if subprocess.check_output(["findmnt","-n","-o","FSTYPE","--mountpoint","/run"],text=True,timeout=5).strip()!="tmpfs":raise RuntimeError("private /run required")
def guard_root():
 if os.geteuid()!=0:raise RuntimeError("disposable VM root required")
 guard_private_context()
def guard_nonroot(root,uid):
 guard_private_context()
 if not 30000<=uid<31000:raise RuntimeError("unexpected dedicated UID")
 info=root.lstat()
 if root.parent!=Path("/tmp") or not root.name.startswith("nexus-bound-inflight.") or root.resolve()!=root or not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or stat.S_IMODE(info.st_mode)!=0o700:
  raise RuntimeError("unexpected disposable ordinary-owner scratch")
def wait_for(pred,seconds,msg):
 end=time.monotonic()+seconds
 while not pred():
  assert time.monotonic()<end,msg
  time.sleep(.01)
class Origin(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_GET(self):
  route=self.path.removeprefix("/")
  if route not in ("publish-a","next-a","next-b","unlink-a"):self.send_error(404);return
  self.send_response(200);self.send_header("Content-Length",str(len(B)));self.send_header("Connection","close");self.end_headers()
  endpoint=self.connection.getsockname()[0]
  log({"origin_request":route,"endpoint":endpoint})
  if route in ("publish-a","next-a","unlink-a"):
   self.wfile.write(B[:FIRST]);self.wfile.flush()
   root=self.server.latches;ready=root/(route+".ready");tmp=root/(route+".tmp")
   assert not ready.exists() and not tmp.exists()
   tmp.write_text(json.dumps({"route":route,"bytes":FIRST,"sha256":hashlib.sha256(B[:FIRST]).hexdigest()}));tmp.chmod(0o644);tmp.rename(ready)
   wait_for(lambda:(root/(route+".release")).is_file(),6,"origin latch release timeout")
   body=B[FIRST:]
  else:body=B
  self.wfile.write(body);self.wfile.flush()
  log({"origin_complete":route,"endpoint":endpoint,"bytes":len(B),"sha256":hashlib.sha256(B).hexdigest()})
def server(root):
 with ThreadingHTTPServer(("0.0.0.0",PORT),Origin) as s:
  s.latches=Path(root)
  print("READY",flush=True);s.serve_forever()
def process_creds(uid,gid):
 st={}
 for l in Path("/proc/self/status").read_text().splitlines():
  k,sep,v=l.partition(":")
  if sep and k in ("Uid","Gid","Groups","CapInh","CapPrm","CapEff","CapBnd","CapAmb","NoNewPrivs"):st[k]=v.strip()
 assert os.getuid()==os.geteuid()==uid and os.getgid()==os.getegid()==gid
 assert all(int(x)==uid for x in st["Uid"].split()) and all(int(x)==gid for x in st["Gid"].split())
 assert not st["Groups"] and st["NoNewPrivs"]=="1"
 assert all(int(st[k],16)==0 for k in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"))
 log({"ordinary_nonroot_credentials":st})
def owner_id(node):
 s=node.cli("status",budget=3)
 assert s["online"] is True and s["role"] is not None and isinstance(s["node_id"],str) and s["node_id"]
 return s["node_id"]
def socket_identity(p,uid):
 st=p.lstat();assert stat.S_ISSOCK(st.st_mode) and st.st_uid==uid and stat.S_IMODE(st.st_mode)==0o600
 return st.st_dev,st.st_ino
@contextlib.contextmanager
def swapped_owner(A,Bnode,ida,idb,uid):
 pa=A.root/"data"/"ctl.sock";pb=Bnode.root/"data"/"ctl.sock";saved=pa.with_name("ctl.sock.inflight-original")
 assert owner_id(A)==ida and owner_id(Bnode)==idb and ida!=idb
 ia=socket_identity(pa,uid);ib=socket_identity(pb,uid);assert ia!=ib and not saved.exists() and not saved.is_symlink()
 moved_a=moved_b=False
 try:
  pa.rename(saved);moved_a=True
  assert socket_identity(saved,uid)==ia and not pa.exists() and not pa.is_symlink()
  pb.rename(pa);moved_b=True
  assert socket_identity(pa,uid)==ib and not pb.exists() and not pb.is_symlink()
  actual=owner_id(A);assert actual==idb and actual!=ida,("live owner identity ambiguity",ida,idb,actual)
  log({"actual_live_owner_changed":True,"captured_owner":ida,"observed_owner":actual,"original_socket_inode":ia,"replacement_socket_inode":ib})
  yield
 finally:
  if moved_b:
   assert socket_identity(pa,uid)==ib and not pb.exists() and not pb.is_symlink();pa.rename(pb)
  if moved_a:
   assert socket_identity(saved,uid)==ia and not pa.exists() and not pa.is_symlink();saved.rename(pa)
  assert socket_identity(pa,uid)==ia and socket_identity(pb,uid)==ib
  assert owner_id(A)==ida and owner_id(Bnode)==idb
  log({"live_owner_socket_restore":"PASS"})
def nonroot(cli,user_root,uid,gid):
 uid=int(uid);gid=int(gid);root=Path(user_root);guard_nonroot(root,uid);process_creds(uid,gid);assert sha(Path(cli))==expected_cli()
 with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as s:
  s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"nx-a\0");assert s.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,16).rstrip(b"\0")==b"nx-a"
 A=Node(Path(cli),root/"node-a","inflight-owner-a");Bnode=Node(Path(cli),root/"node-b","inflight-owner-b")
 profile=A.root/"data";profile.chmod(0o700);(Bnode.root/"data").chmod(0o700)
 latches=root/"latches"
 with A.daemon("loopback"),Bnode.daemon("loopback"):
  A.cli("init","--name",A.name,"--skip-recovery-check");Bnode.cli("init","--name",Bnode.name,"--skip-recovery-check")
  ida=owner_id(A);idb=owner_id(Bnode);assert ida!=idb;log({"distinct_owned_live_NodeIds":[ida,idb]})
  def prepare_workspace(name,paths):
   A.cli("drive","create",name);A.cli("drive","mkdir",name+":/empty")
   for f in (*paths,"keep"):A.cli("drive","put",name+":/"+f,stdin=("old-"+f).encode())
   pin1=A.cli("drive","commit",name,"-m","base")["commit"]
   for f in paths:A.cli("drive","put",name+":/"+f,stdin=B)
   pin2=A.cli("drive","commit",name,"-m","pinned")["commit"]
   content={f:A.cli("drive","ls",name+":/"+f,"--at",pin2)["entries"][0]["content"] for f in paths}
   history=A.cli("drive","log",name)
   return pin1,pin2,content,history
  def baseline_ok(dst,paths):
   assert all((dst/f).read_bytes()==("old-"+f).encode() for f in paths)
   assert (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
  def prepare(name,tag,paths,pin1,pin2,content):
   dst=root/tag;A.cli("drive","deliver",name+":/",str(dst),"--at",pin1);baseline_ok(dst,paths)
   manifest={};pol=[]
   for i,f in enumerate(paths):
    iface,endpoint=ROUTES[i];url=f"http://{endpoint}:{PORT}/{name}-{f}"
    manifest[f]=[{"kind":"http","locator":url,"content":content[f]}]
    pol.append({"id":f,"file":f,"content":content[f],"url":url,"interface":iface,"endpoint":f"{endpoint}:{PORT}"})
   src=root/(tag+".json");src.write_text(json.dumps(manifest));src.chmod(0o600)
   pp=profile/("bound-egress-"+tag+".json");pp.write_text(json.dumps({"version":1,"workspace":name+":/","snapshot":pin2,"routes":pol}));pp.chmod(0o600)
   assert pp.stat().st_uid==uid and stat.S_IMODE(pp.stat().st_mode)==0o600
   args=["drive","deliver-bound",name+":/",str(dst),"--at",pin2,"--from",pin1,"--sources",str(src),"--policy",tag,"--approve-bound-egress","--json"]
   return dst,pp,args
  def latch_proc(name,args,before):
   p=subprocess.Popen([*A.prefix,*args],cwd=A.root,env=A.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   try:
    ready=latches/(name+".ready")
    wait_for(lambda:ready.is_file() or p.poll() is not None,5,"first body not received")
    assert p.poll() is None and ready.is_file()
    marker=json.loads(ready.read_text());assert marker=={"route":name,"bytes":FIRST,"sha256":hashlib.sha256(B[:FIRST]).hexdigest()}
    wait_for(lambda:counters()["nx-a"]-before["nx-a"]>=FIRST,2,"no actual first body RX")
    log({"latch_first_body_received":name,"origin_first_bytes":FIRST,"actual_rx":{k:v-before[k] for k,v in counters().items()}})
    return p
   except BaseException:
    if p.poll() is None:p.kill();p.wait(timeout=5)
    raise
  def release(name):
   marker=latches/(name+".release");assert not marker.exists();marker.write_text("release")
  for name,paths in (("publish",("a",)),("next",("a","b"))):
   pin1,pin2,content,history=prepare_workspace(name,paths)
   dst,pp,args=prepare(name,name,paths,pin1,pin2,content)
   before=counters();p=latch_proc(name+"-a",args,before)
   try:
    with swapped_owner(A,Bnode,ida,idb,uid):
     release(name+"-a")
     out,err=p.communicate(timeout=15)
   finally:
    if p.poll() is None:p.kill();p.wait(timeout=5)
   after=counters();delta={k:after[k]-before[k] for k in before}
   assert p.returncode==107 and not out,(name,p.returncode,out.decode(errors="replace"),err.decode(errors="replace"))
   baseline_ok(dst,paths);assert A.cli("drive","log",name)==history
   assert delta["nx-a"]>=len(B) and delta["nx-b"]<len(B)//10,(name,delta)
   errtext=err.decode(errors="replace")
   if name=="publish":assert "bound egress owner not current" in errtext,(name,errtext)
   else:assert "b（#1 HTTP: rejected, #2 Workspace: rejected）" in json.loads(errtext)["message"],(name,errtext)
   log({"inflight_case":name,"rc":p.returncode,"stderr":errtext[:500],"report":None,"rx":delta,"old_directory_preserved":True,"history_preserved":True})
  name="unlink";paths=("a",);pin1,pin2,content,history=prepare_workspace(name,paths)
  dst,pp,args=prepare(name,name,paths,pin1,pin2,content)
  before=counters();p=latch_proc(name+"-a",args,before)
  try:
   pp.unlink();assert not pp.exists() and owner_id(A)==ida
   release(name+"-a")
   out,err=p.communicate(timeout=15)
  finally:
   if p.poll() is None:p.kill();p.wait(timeout=5)
  delta={k:v-before[k] for k,v in counters().items()}
  assert p.returncode==0,(p.returncode,err.decode(errors="replace"))
  report=json.loads(out);assert report["snapshot"]==pin2 and report["transferred"]==["a"] and report["transferred_bytes"]==len(B) and report["reused"]==["keep"]
  receipts=report["bound_egress_receipts"];assert len(receipts)==1
  r=receipts[0];assert r["path"]==r["route_id"]=="a" and r["interface"]=="nx-a" and r["peer"]==f"192.0.2.2:{PORT}" and r["verified_bytes"]==len(B) and r["local"].startswith("192.0.2.1:") and 0<int(r["local"].rpartition(":")[2])<=65535
  assert (dst/"a").read_bytes()==B and (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
  assert delta["nx-a"]>=len(B) and delta["nx-b"]<len(B)//10;assert A.cli("drive","log",name)==history
  log({"inflight_case":"policy_unlink_after_latch","rc":0,"report":report,"rx":delta,"semantics":"ONE_SHOT_SNAPSHOT_CURRENT_INVOCATION_COMPLETED"})
  new=root/"unlink-new";A.cli("drive","deliver",name+":/",str(new),"--at",pin1);baseline_ok(new,paths)
  args2=list(args);args2[3]=str(new);before=counters()
  result=subprocess.run([*A.prefix,*args2],cwd=A.root,env=A.env,capture_output=True,timeout=10)
  delta={k:v-before[k] for k,v in counters().items()};assert result.returncode==105 and not result.stdout and all(v<len(B)//10 for v in delta.values())
  assert json.loads(result.stderr)["error"]=="denied" and json.loads(result.stderr)["message"]=="本机绑定交付授权未确认"
  baseline_ok(new,paths);assert A.cli("drive","log",name)==history
  log({"inflight_case":"new_invocation_after_unlink","rc":result.returncode,"report":None,"rx":delta,"stderr":result.stderr.decode(errors="replace")[:500],"old_directory_preserved":True})
  log({"inflight_semantics":"PASS"})
def choose_uid():
 config=Path(__file__).parent/"bound-product-gate.json";assert config.is_file() and not config.is_symlink() and config.stat().st_uid==0
 u=json.loads(config.read_text())["uid"];assert isinstance(u,int) and 30000<=u<31000
 try:pwd.getpwuid(u);raise AssertionError("uid exists")
 except KeyError:pass
 try:grp.getgrgid(u);raise AssertionError("gid exists")
 except KeyError:pass
 for p in Path("/proc").iterdir():
  if not p.name.isdecimal():continue
  try:
   for l in (p/"status").read_text().splitlines():
    if l.startswith(("Uid:","Gid:","Groups:")):assert u not in map(int,l.split()[1:])
  except (FileNotFoundError,ProcessLookupError):pass
 return u
def main(cli):
 guard_root();assert sha(Path(cli))==expected_cli() and shutil.which("setpriv")
 uid=gid=choose_uid();root=Path(tempfile.mkdtemp(prefix="nexus-bound-inflight.",dir="/tmp"));root.chmod(0o700)
 created=[];origin=None;child=None;tag=uuid.uuid4().hex[:8];a,b="nxla"+tag,"nxlb"+tag
 def cmd(*args):run(*args)
 try:
  for ns in (a,b):cmd("ip","netns","add",ns);created.append(ns);cmd("ip","-n",ns,"link","set","lo","up")
  for i,(base,dev) in enumerate((("192.0.2","nx-a"),("198.51.100","nx-b"))):
   va,vb="la"+tag+str(i),"lb"+tag+str(i);cmd("ip","-n",a,"link","add",va,"type","veth","peer","name",vb,"netns",b)
   for ns,old,new,host in ((a,va,dev,1),(b,vb,"srv-"+str(i),2)):
    cmd("ip","-n",ns,"link","set",old,"name",new);cmd("ip","-n",ns,"addr","add",f"{base}.{host}/24","dev",new);cmd("ip","-n",ns,"link","set",new,"up")
  latches=root/"latches";latches.mkdir(mode=0o700);os.chown(latches,uid,gid)
  origin=subprocess.Popen(["ip","netns","exec",b,sys.executable,os.path.abspath(__file__),"server",str(latches)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  import select
  assert select.select([origin.stdout],[],[],8)[0] and origin.stdout.readline().strip()=="READY"
  tools=root/"tools";tools.mkdir(mode=0o700);binp=root/"nexus";shutil.copyfile(cli,binp);binp.chmod(0o700);assert sha(binp)==expected_cli()
  for filename in (Path(__file__).name,"drive_delivery_two_nodes.py","drive_http_bound_paths.py","bound-product-gate.json"):
   target=tools/filename;shutil.copyfile(Path(__file__).parent/filename,target);target.chmod(0o600);os.chown(target,uid,gid)
  os.chown(tools,uid,gid);os.chown(binp,uid,gid);os.chown(root,uid,gid)
  env=["env","-i","PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME="+str(root),"TMPDIR="+str(root),"PYTHONNOUSERSITE=1","PYTHONDONTWRITEBYTECODE=1"]
  env += ["NEXUS_BOUND_DIAG_PARENT_"+kind.upper()+"="+os.environ["NEXUS_BOUND_DIAG_PARENT_"+kind.upper()] for kind in ("mnt","pid","net")]
  argv=["ip","netns","exec",a,"setpriv","--reuid",str(uid),"--regid",str(gid),"--clear-groups","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs",*env,sys.executable,str(tools/Path(__file__).name),"nonroot",str(binp),str(root),str(uid),str(gid)]
  child=subprocess.Popen(argv);assert child.wait(timeout=150)==0
  assert sha(binp)==expected_cli()
 finally:
  raw="";errors=[]
  if child and child.poll() is None:
   try:
    child.terminate()
    try:child.wait(timeout=5)
    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
   except (OSError,subprocess.SubprocessError) as e:errors.append(f"ordinary owner cleanup: {e}")
  if origin:
   try:
    origin.terminate()
    try:origin.wait(timeout=3)
    except subprocess.TimeoutExpired:origin.kill();origin.wait(timeout=5)
    raw=origin.stdout.read();print(raw,flush=True)
   except (subprocess.SubprocessError,OSError) as e:errors.append(f"origin cleanup: {e}")
  for ns in reversed(created):
   try:
    pids=run("ip","netns","pids",ns).stdout.split()
    if pids:errors.append(f"{ns}: live namespace processes {pids}")
    else:cmd("ip","netns","del",ns)
   except (subprocess.SubprocessError,OSError) as e:errors.append(f"{ns}: {e}")
  after={l.split()[0] for l in run("ip","netns","list").stdout.splitlines() if l.split()}
  if after.intersection(created):errors.append(f"owned namespaces remain: {after.intersection(created)}")
  assert root.resolve()==root and root.parent==Path("/tmp") and root.name.startswith("nexus-bound-inflight.") and root.stat().st_uid in (0,uid) and stat.S_IMODE(root.stat().st_mode)==0o700
  if errors:raise RuntimeError("; ".join(errors)+"; retain scratch until disposable VM deletion")
  shutil.rmtree(root)
  log({"inflight_namespace_cleanup":"PASS","owned":created,"user_scratch_removed":not root.exists()})
 events=[json.loads(l) for l in raw.splitlines() if l.startswith("{")]
 requests=[e["origin_request"] for e in events if "origin_request" in e];completions=[e for e in events if "origin_complete" in e]
 assert requests==["publish-a","next-a","unlink-a"],requests
 assert [e["origin_complete"] for e in completions]==requests and all(e["bytes"]==len(B) and e["sha256"]==hashlib.sha256(B).hexdigest() for e in completions)
 log({"inflight_origin_evidence":"PASS","requests":requests,"next_second_origin_payload":"NONE","new_invocation_after_unlink_payload":"NONE","verified_full_bodies":len(completions)})
if __name__=="__main__":
 if sys.argv[1]=="server":guard_root();server(sys.argv[2])
 elif sys.argv[1]=="nonroot":nonroot(*sys.argv[2:])
 else:
  def interrupted(signum,frame):raise SystemExit(128+signum)
  signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted);main(sys.argv[1])
