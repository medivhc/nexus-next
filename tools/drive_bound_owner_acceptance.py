#!/usr/bin/env python3
# Test-only: run inside a disposable isolated Linux VM through drive_bound_diagnostic.sh.
import os,sys,stat,json,hashlib,subprocess,tempfile,time,random,pathlib,uuid,signal
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from drive_delivery_two_nodes import Node
from drive_http_bound_paths import counters, BODY, ROUTES, PORT
B=BODY
def check_private_fixture():
 """Test-only guard against accidental host execution; not a security sandbox."""
 if sys.flags.optimize:raise RuntimeError("fixture assertions must be enabled")
 assert os.geteuid()==0, "disposable Linux VM root required"
 for kind,key in (("mnt","MNT"),("pid","PID"),("net","NET")):
  parent=os.environ.get("NEXUS_BOUND_DIAG_PARENT_"+key)
  assert parent and os.readlink("/proc/self/ns/"+kind)!=parent, "use drive_bound_diagnostic.sh"
 assert subprocess.check_output(["findmnt","-n","-o","FSTYPE","--mountpoint","/run"],text=True,timeout=5).strip()=="tmpfs"
 tmp=Path(os.environ["TMPDIR"])
 info=tmp.stat()
 assert tmp.is_dir() and not tmp.is_symlink() and info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o700
 assert tmp.resolve()==tmp and tmp.parent==Path("/tmp") and tmp.name.startswith("nexus-bound-diag.")
 assert Path("/run/netns").is_dir()
def delete_empty_namespace(ns,cmd):
 pids=subprocess.check_output(["ip","netns","pids",ns],text=True,timeout=10).split()
 if pids:
  # Do not hide live tasks by deleting their namespace name. The private
  # outer PID namespace will kill them when this failed diagnostic exits.
  return f"{ns}: live owned namespace processes remain: {pids}"
 cmd("ip","netns","del",ns)
 return None
def on_signal(signum,frame):
 raise SystemExit(128+signum)
def log(x): print(json.dumps(x,sort_keys=True),flush=True)
def verify_owner_origin_events(stdout):
 events=[json.loads(line) for line in stdout.splitlines() if line]
 stalled=[event for event in events if event.get("route")=="/stalled"]
 assert len(stalled)==1 and stalled[0].get("origin")==ROUTES[0][1] and stalled[0].get("cancelled_eof") is True, "stalled loser EOF not observed"
 bad=[event for event in events if event.get("route")=="/bad"]
 bad_body=bytes([B[0]^1])+B[1:]
 assert len(bad)==1 and bad[0].get("origin")==ROUTES[0][1] and bad[0].get("bytes")==len(B) and bad[0].get("hash")==hashlib.sha256(bad_body).hexdigest(), "corrupt origin body not observed"
class Origin(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def do_GET(self):
  if self.path not in ("/content","/bad","/stalled"): self.send_error(404);return
  self.send_response(200);self.send_header("Content-Length",str(len(B)));self.send_header("Connection","close");self.end_headers();self.wfile.flush()
  if self.path=="/stalled":
   self.connection.settimeout(7)
   try: eof=self.connection.recv(1)==b""
   except OSError: eof=False
   log({"origin":self.connection.getsockname()[0],"route":self.path,"cancelled_eof":eof});return
  data=B if self.path!="/bad" else bytes([B[0]^1])+B[1:]
  self.wfile.write(data);log({"origin":self.connection.getsockname()[0],"route":self.path,"bytes":len(data),"hash":hashlib.sha256(data).hexdigest()})
def owner(cli):
 with tempfile.TemporaryDirectory(prefix="nx-f11-owner-") as temp:
  root=Path(temp); node=Node(Path(cli),root/"owner","f11-owner")
  profile=node.root/"data";profile.chmod(0o700)
  with node.daemon("loopback"):
   node.cli("init","--name",node.name,"--skip-recovery-check")
   profile.chmod(0o700)
   node.cli("drive","create","bound")
   node.cli("drive","mkdir","bound:/empty")
   for f in ("a","b","keep"):node.cli("drive","put","bound:/"+f,stdin=("old-"+f).encode())
   pin1=node.cli("drive","commit","bound","-m","base")["commit"]
   for f in ("a","b"):node.cli("drive","put","bound:/"+f,stdin=B)
   pin2=node.cli("drive","commit","bound","-m","pinned")["commit"]
   content=node.cli("drive","ls","bound:/a","--at",pin2)["entries"][0]["content"]
   history=node.cli("drive","log","bound")
   node.cli("drive","put","bound:/a",stdin=b"uncommitted")
   def arm(name,routes,expected,opts=(),deny_rc=None,mode=0o600,grant=True,extra=()):
    dst=root/name
    baseline=node.cli("drive","deliver","bound:/",str(dst),"--at",pin1)
    assert "bound_egress_receipts" not in baseline
    manifest={};pol=[]
    for f,r,iface,endpoint in routes:
     url="http://"+endpoint+":"+str(PORT)+"/"+r
     manifest.setdefault(f,[]).append({"kind":"http","locator":url,"content":content})
     pol.append({"id":f+"-"+str(len(pol)),"file":f,"content":content,"url":url,"interface":iface,"endpoint":endpoint+":"+str(PORT)})
    src=root/(name+".json");src.write_text(json.dumps(manifest))
    pp=profile/("bound-egress-"+name+".json")
    pp.write_text(json.dumps({"version":1,"workspace":"bound:/","snapshot":pin2,"routes":pol}));pp.chmod(mode)
    args=["drive","deliver-bound","bound:/",str(dst),"--at",pin2,"--from",pin1,"--sources",str(src),"--policy",name]
    if grant: args+=["--approve-bound-egress"]
    args+=list(opts)+["--json"]
    before=counters();start=time.monotonic()
    p=subprocess.run([*node.prefix,*extra,*args],cwd=node.root,env=node.env,capture_output=True,timeout=30)
    after=counters();delta={k:after[k]-before[k] for k in before}
    if deny_rc is not None:
     assert p.returncode==deny_rc and not p.stdout,(name,p.returncode,p.stdout.decode(errors="replace"),p.stderr.decode(errors="replace"))
     assert all((dst/f).read_bytes()==("old-"+f).encode() for f in ("a","b"))
     assert all(v<len(B)//10 for v in delta.values()),(name,delta)
     report=None
    else:
     assert p.returncode==0,(name,p.stderr.decode(errors="replace"))
     report=json.loads(p.stdout)
     assert report["snapshot"]==pin2 and report["transferred"]==["a","b"] and report["reused"]==["keep"]
     assert report["transferred_bytes"]==len(B)*2
     receipts=report["bound_egress_receipts"];assert [x["path"] for x in receipts]==["a","b"]
     for x in receipts:
      assert x["interface"]==expected[x["path"]]
      rr=next(r for r in pol if r["id"]==x["route_id"])
      assert rr["interface"]==x["interface"] and x["peer"]==rr["endpoint"] and x["verified_bytes"]==len(B)
      assert (dst/x["path"]).read_bytes()==B
     for dev in set(expected.values()):assert delta[dev]>=len(B),(name,delta)
    assert (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
    assert node.cli("drive","log","bound")==history
    log({"owner_case":name,"rc":p.returncode,"elapsed":time.monotonic()-start,"rx":delta,"report":report})
   A,BIF=ROUTES
   good=[("a","content",*A),("b","content",*BIF)]
   arm("jobs",good,{"a":A[0],"b":BIF[0]},("--jobs","2","--parallel-body-budget-mib","1"))
   arm("corrupt",[("a","bad",*A),("a","content",*BIF),("b","content",*BIF)],{"a":BIF[0],"b":BIF[0]})
   arm("stall",[("a","stalled",*A),("a","content",*BIF),("b","content",*BIF)],{"a":BIF[0],"b":BIF[0]},("--race",))
   arm("missing",[("a","content","nx-missing",A[1]),("b","content","nx-missing",BIF[1])],{},deny_rc=107)
   arm("policy-missing",good[:1],{},deny_rc=107)
   arm("mode",good,{},deny_rc=105,mode=0o644)
   arm("noapproval",good,{},deny_rc=105,grant=False)
   # Explicit malformed agent identity must reject (CLI parsing or owner check);
   # exact generic owner bypass denial additionally covered by Rust unit test.
   arm("agent",good,{},deny_rc=102,extra=("--agent","nxa1-invalid"))
   log({"owner_cases":"PASS","commit":pin2})
def main(cli):
 tag=uuid.uuid4().hex[:8];a,b="nxfa"+tag,"nxfb"+tag;created=[];p=None;origin_stdout=""
 def cmd(*args):subprocess.run(args,check=True,capture_output=True,timeout=20)
 try:
  check_private_fixture()
  for ns in (a,b):
   cmd("ip","netns","add",ns);created.append(ns);cmd("ip","-n",ns,"link","set","lo","up")
  for i,(base,dev) in enumerate((("192.0.2","nx-a"),("198.51.100","nx-b"))):
   va,vb="xa"+tag+str(i),"xb"+tag+str(i)
   cmd("ip","-n",a,"link","add",va,"type","veth","peer","name",vb,"netns",b)
   for ns,old,new,host in ((a,va,dev,1),(b,vb,"srv-"+str(i),2)):
    cmd("ip","-n",ns,"link","set",old,"name",new);cmd("ip","-n",ns,"addr","add",f"{base}.{host}/24","dev",new);cmd("ip","-n",ns,"link","set",new,"up")
  p=subprocess.Popen(["ip","netns","exec",b,sys.executable,os.path.abspath(__file__),"server"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  import select
  assert select.select([p.stdout],[],[],8)[0] and p.stdout.readline().strip()=="READY"
  subprocess.run(["ip","netns","exec",a,sys.executable,os.path.abspath(__file__),"owner",cli],check=True,timeout=170)
 finally:
  errors=[]
  if p:
   try:
    p.terminate()
    try:p.wait(timeout=3)
    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    if p.stdout:
     origin_stdout=p.stdout.read();print(origin_stdout,flush=True)
   except (subprocess.SubprocessError,OSError) as exc:errors.append(f"origin cleanup: {exc}")
  for ns in reversed(created):
   try:
    failure=delete_empty_namespace(ns,cmd)
    if failure:errors.append(failure)
   except (subprocess.SubprocessError,OSError) as exc:errors.append(f"{ns}: {exc}")
  try:
   after={line.split()[0] for line in subprocess.check_output(["ip","netns","list"],text=True,timeout=10).splitlines() if line.split()}
   if after.intersection(created):errors.append(f"owned namespaces remain: {sorted(after.intersection(created))}")
  except (subprocess.SubprocessError,OSError) as exc:errors.append(f"cleanup verification: {exc}")
  if errors:raise RuntimeError("namespace cleanup failed: "+"; ".join(errors))
  log({"namespace_cleanup":"PASS","owned":created})
 # Only report whole owner diagnostic PASS after real loser EOF evidence.
 verify_owner_origin_events(origin_stdout)
 log({"owner":"PASS","stalled_loser_eof":True,"corrupt_body_observed":True})
if __name__=="__main__":
 check_private_fixture()
 if len(sys.argv)<2:raise SystemExit("use tools/drive_bound_diagnostic.sh")
 if sys.argv[1]!="server":
  signal.signal(signal.SIGTERM,on_signal)
  signal.signal(signal.SIGINT,on_signal)
 if sys.argv[1]=="server":
  with ThreadingHTTPServer(("0.0.0.0",PORT),Origin) as s:print("READY",flush=True);s.serve_forever()
 elif sys.argv[1]=="owner": owner(sys.argv[2])
 else:main(sys.argv[1])
