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
import time,threading
class BodyPacer:
    """Application-layer test limiter; not a kernel qdisc or physical-link measurement."""
    def __init__(self, rate_bytes_s):
        assert isinstance(rate_bytes_s,int) and rate_bytes_s>0
        self.rate=rate_bytes_s
        self.next_at=0.0
        self.lock=threading.Lock()
        self.scheduled=0
    def wait(self,size):
        assert 0<size<=8192
        with self.lock:
            end=max(time.monotonic(),self.next_at)+size/self.rate
            self.next_at=end
            self.scheduled+=size
        remaining=end-time.monotonic()
        if remaining>0:time.sleep(remaining)
    def write_body(self,out,body):
        for off in range(0,len(body),4096):
            chunk=body[off:off+4096]
            self.wait(len(chunk))
            out.write(chunk)
            out.flush()

import re, threading, statistics
LABEL="CONTROLLED_DIAGNOSTIC_ONLY"
PACERS={}
P_LOCK=threading.Lock()
RATE=65536
def get_pacer(group,trial,endpoint):
 key=(group,trial,endpoint if group=="independent" else "shared")
 with P_LOCK:
  if key not in PACERS:PACERS[key]=BodyPacer(RATE)
  return PACERS[key]
def publish_event(data):
 with open(os.environ["NEXUS_PACED_LOG"],"a",encoding="utf-8") as f:
  f.write(json.dumps(data,sort_keys=True)+"\n")
class Origin(BaseHTTPRequestHandler):
 def log_message(self,*a):pass
 def do_GET(self):
  match=re.fullmatch(r"/(independent|shared)/([a-z0-9-]+)/([ab])",self.path)
  if not match:self.send_error(404);return
  group,trial,f=match.groups();endpoint=self.connection.getsockname()[0]
  if endpoint not in {r[1] for r in ROUTES}: self.send_error(403);return
  pacer=get_pacer(group,trial,endpoint)
  start=time.monotonic();self.send_response(200);self.send_header("Content-Length",str(len(B)));self.send_header("Connection","close");self.end_headers();self.wfile.flush()
  try:pacer.write_body(self.wfile,B)
  except (BrokenPipeError,ConnectionResetError):
   publish_event({"group":group,"trial":trial,"file":f,"endpoint":endpoint,"cancelled":True});return
  publish_event({"group":group,"trial":trial,"file":f,"endpoint":endpoint,"bytes":len(B),"hash":hashlib.sha256(B).hexdigest(),"started":start,"finished":time.monotonic(),"scheduled_total":pacer.scheduled,"rate_Bps":RATE})
def owner(cli):
 with tempfile.TemporaryDirectory(prefix="nx-f11-paced-") as temp:
  root=Path(temp);node=Node(Path(cli),root/"owner","f11-paced")
  profile=node.root/"data";profile.chmod(0o700)
  with node.daemon("loopback"):
   node.cli("init","--name",node.name,"--skip-recovery-check");profile.chmod(0o700)
   node.cli("drive","create","bound");node.cli("drive","mkdir","bound:/empty")
   for f in ("a","b","keep"):node.cli("drive","put","bound:/"+f,stdin=("old-"+f).encode())
   pin1=node.cli("drive","commit","bound","-m","base")["commit"]
   for f in ("a","b"):node.cli("drive","put","bound:/"+f,stdin=B)
   pin2=node.cli("drive","commit","bound","-m","pinned")["commit"]
   content=node.cli("drive","ls","bound:/a","--at",pin2)["entries"][0]["content"]
   history=node.cli("drive","log","bound");node.cli("drive","put","bound:/a",stdin=b"uncommitted")
   report_rows=[]
   for group in ("independent","shared"):
    for ix,jobs in enumerate((1,2,2,1)):
     name=group+"-"+str(ix);dst=root/name
     node.cli("drive","deliver","bound:/",str(dst),"--at",pin1)
     manifest={};pol=[]
     for f,(iface,endpoint) in zip(("a","b"),ROUTES):
      url=f"http://{endpoint}:{PORT}/{group}/{name}/{f}"
      manifest[f]=[{"kind":"http","locator":url,"content":content}]
      pol.append({"id":f,"file":f,"content":content,"url":url,"interface":iface,"endpoint":endpoint+":"+str(PORT)})
     src=root/(name+".json");src.write_text(json.dumps(manifest))
     pp=profile/("bound-egress-"+name+".json");pp.write_text(json.dumps({"version":1,"workspace":"bound:/","snapshot":pin2,"routes":pol}));pp.chmod(0o600)
     args=["drive","deliver-bound","bound:/",str(dst),"--at",pin2,"--from",pin1,"--sources",str(src),"--policy",name,"--approve-bound-egress","--jobs",str(jobs)]
     if jobs>1:args+=["--parallel-body-budget-mib","1"]
     args+=["--json"]
     assert ("--parallel-body-budget-mib" in args)==(jobs>1)
     if group=="independent" and ix in (0,1):
      before_check=counters()
      denied=subprocess.run([*node.prefix,*[x for x in args if x!="--approve-bound-egress"]],cwd=node.root,env=node.env,capture_output=True,timeout=10)
      after_check=counters()
      assert denied.returncode==105,(name,denied.returncode,denied.stderr.decode(errors="replace"))
      assert all(after_check[k]-before_check[k]<len(B)//10 for k in before_check)
      assert (dst/"a").read_bytes()==b"old-a" and (dst/"b").read_bytes()==b"old-b"
      log({"label":LABEL,"cli_parameter_preflight":"PASS","jobs":jobs,"budget_option":jobs>1,"rc":denied.returncode})
     before=counters();t0=time.monotonic()
     p=subprocess.run([*node.prefix,*args],cwd=node.root,env=node.env,capture_output=True,timeout=35)
     t1=time.monotonic();after=counters();delta={k:after[k]-before[k] for k in before}
     assert p.returncode==0,(name,p.stderr.decode(errors="replace"))
     report=json.loads(p.stdout);assert report["snapshot"]==pin2 and report["transferred"]==["a","b"] and report["reused"]==["keep"] and report["transferred_bytes"]==len(B)*2
     assert [x["path"] for x in report["bound_egress_receipts"]]==["a","b"]
     for x,rr in zip(report["bound_egress_receipts"],pol):
      assert x["interface"]==rr["interface"] and x["peer"]==rr["endpoint"] and x["route_id"]==rr["id"] and x["verified_bytes"]==len(B)
      assert (dst/x["path"]).read_bytes()==B
     assert all(v>=len(B) for v in delta.values()),delta
     assert (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
     assert node.cli("drive","log","bound")==history
     deadline=time.monotonic()+2
     while True:
      requests=[json.loads(l) for l in Path(os.environ["NEXUS_PACED_LOG"]).read_text().splitlines() if l]
      requests=[r for r in requests if r["trial"]==name]
      if len(requests)>=2:break
      assert time.monotonic()<deadline,(name,requests);time.sleep(.01)
     assert len(requests)==2
     reqs=sorted(requests,key=lambda r:r["file"])
     for r,f,(_,endpoint) in zip(reqs,("a","b"),ROUTES):
      assert r["group"]==group and r["file"]==f and r["endpoint"]==endpoint and r["bytes"]==len(B) and r["hash"]==hashlib.sha256(B).hexdigest() and r["rate_Bps"]==RATE
     assert max(r["scheduled_total"] for r in reqs)==(len(B)*2 if group=="shared" else len(B))
     overlap=max(0,min(r["finished"] for r in reqs)-max(r["started"] for r in reqs))
     if jobs==1:assert overlap<0.05,(name,overlap)
     else:assert overlap>1,(name,overlap)
     row={"label":LABEL,"group":group,"arm":name,"jobs":jobs,"elapsed_seconds":t1-t0,"origin_overlap_seconds":overlap,"rx":delta,"report":report,"origin":reqs,"sha256":hashlib.sha256(B).hexdigest()}
     report_rows.append(row);log(row)
   for group in ("independent","shared"):
    serial=statistics.median(r["elapsed_seconds"] for r in report_rows if r["group"]==group and r["jobs"]==1)
    parallel=statistics.median(r["elapsed_seconds"] for r in report_rows if r["group"]==group and r["jobs"]==2)
    log({"label":LABEL,"group":group,"serial_median_seconds":serial,"parallel_median_seconds":parallel,"ratio":serial/parallel,"saved_seconds":serial-parallel,"same_snapshot":pin2})
   log({"label":LABEL,"paced_directory":"PASS_CORRECTNESS","cases":len(report_rows),"kernel_qdisc":"NOT_RUN"})
def main(cli):
 logtmp=tempfile.NamedTemporaryFile(prefix="nx-f11-paced-events-")
 os.environ["NEXUS_PACED_LOG"]=logtmp.name
 tag=uuid.uuid4().hex[:8];a,b="nxfa"+tag,"nxfb"+tag;created=[];p=None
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
  subprocess.run(["ip","netns","exec",a,sys.executable,os.path.abspath(__file__),"owner",cli],check=True,timeout=180)
 finally:
  errors=[]
  if p:
   try:
    p.terminate()
    try:p.wait(timeout=3)
    except subprocess.TimeoutExpired:p.kill();p.wait(timeout=5)
    if p.stdout: print(p.stdout.read(),flush=True)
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
  log({"namespace_cleanup":"PASS","owned":created});logtmp.close()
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
