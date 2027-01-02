#!/usr/bin/env python3
# Supplemental product gate: only through corrected disposable private wrapper.
import os,sys,stat,json,hashlib,subprocess,tempfile,time,pathlib,uuid,signal,shutil,pwd,grp,socket,ssl,threading,errno
if sys.flags.optimize:raise RuntimeError("fixture assertions must be enabled")
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from drive_delivery_two_nodes import Node
from drive_http_bound_paths import counters,BODY,ROUTES,PORT
B=BODY
V6="2001:db8:1::2";TLS_PORT=18882;V6_PORT=18883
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
 if root.parent!=Path("/tmp") or not root.name.startswith("nexus-bound-nonroot.") or root.resolve()!=root or not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or stat.S_IMODE(info.st_mode)!=0o700:
  raise RuntimeError("unexpected disposable ordinary-owner scratch")
class Origin(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_GET(self):
  if self.path not in ("/valid","/revoked","/owner-changed","/offline","/v6","/tls"):
   self.send_error(404);return
  self.send_response(200);self.send_header("Content-Length",str(len(B)));self.send_header("Connection","close");self.end_headers()
  self.wfile.write(B)
  log({"origin_request":self.path,"endpoint":self.connection.getsockname()[0],"bytes":len(B),"sha256":hashlib.sha256(B).hexdigest()})
class V6Server(ThreadingHTTPServer):address_family=socket.AF_INET6
class TLSServer(ThreadingHTTPServer):
 def get_request(self):
  sock,addr=super().get_request();sock.settimeout(5)
  try:
   conn=self.ctx.wrap_socket(sock,server_side=True);log({"tls_handshake":"ACCEPTED"});return conn,addr
  except (ssl.SSLError,OSError) as e:
   log({"tls_handshake":"REJECTED","error":str(e)});sock.close();raise
def server(config):
 conf=json.loads(config);servers=[ThreadingHTTPServer(("0.0.0.0",PORT),Origin)]
 if conf["ipv6"]:servers.append(V6Server((V6,V6_PORT),Origin))
 if conf["tls"]:
  s=TLSServer(("192.0.2.2",TLS_PORT),Origin);s.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);s.ctx.load_cert_chain(conf["cert"],conf["key"]);servers.append(s)
 threads=[threading.Thread(target=s.serve_forever,daemon=True) for s in servers]
 for t in threads:t.start()
 print("READY",flush=True)
 while True:time.sleep(1)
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
def bind_probe(family):
 with socket.socket(family,socket.SOCK_STREAM) as s:
  try:
   s.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b"nx-a\0")
   assert s.getsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,16).rstrip(b"\0")==b"nx-a"
  except OSError as e:
   assert e.errno in (errno.EPERM,errno.EACCES),("unexpected bind error",e.errno,str(e))
   log({"ordinary_bind_probe":"DENIED","family":family.name,"errno":e.errno,"detail":str(e)});return False
 log({"ordinary_bind_probe":"PASS","family":family.name});return True
def nonroot(cli,user_root,uid,gid,ipv6,tls):
 uid=int(uid);gid=int(gid);ipv6=ipv6=="1";tls=tls=="1";root=Path(user_root)
 guard_nonroot(root,uid);process_creds(uid,gid);assert sha(Path(cli))==expected_cli()
 probe=bind_probe(socket.AF_INET)
 node=Node(Path(cli),root/"node","ordinary-owner")
 profile=node.root/"data";profile.chmod(0o700)
 def wait_for(pred,what):
  end=time.monotonic()+10
  while not pred():
   assert time.monotonic()<end,what;time.sleep(.05)
 def baseline_ok(dst):
  assert (dst/"a").read_bytes()==b"old-a" and (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
 with node.daemon("loopback"):
  node.cli("init","--name",node.name,"--skip-recovery-check");profile.chmod(0o700)
  assert profile.stat().st_uid==uid and stat.S_IMODE(profile.stat().st_mode)==0o700
  node.cli("drive","create","bound");node.cli("drive","mkdir","bound:/empty")
  node.cli("drive","put","bound:/a",stdin=b"old-a");node.cli("drive","put","bound:/keep",stdin=b"old-keep")
  pin1=node.cli("drive","commit","bound","-m","base")["commit"]
  node.cli("drive","put","bound:/a",stdin=B);pin2=node.cli("drive","commit","bound","-m","pinned")["commit"]
  content=node.cli("drive","ls","bound:/a","--at",pin2)["entries"][0]["content"]
  history=node.cli("drive","log","bound");node.cli("drive","put","bound:/a",stdin=b"uncommitted")
  log({"ordinary_profile_uid":profile.stat().st_uid,"mode":oct(stat.S_IMODE(profile.stat().st_mode))})
  def prepare(name,route,endpoint,scheme="http",port=PORT):
   dst=root/name;node.cli("drive","deliver","bound:/",str(dst),"--at",pin1);baseline_ok(dst)
   host=f"[{endpoint}]" if ":" in endpoint else endpoint
   url=f"{scheme}://{host}:{port}/{route}"
   src=root/(name+".json");src.write_text(json.dumps({"a":[{"kind":"http","locator":url,"content":content}]}));src.chmod(0o600)
   pp=profile/("bound-egress-"+name+".json")
   pp.write_text(json.dumps({"version":1,"workspace":"bound:/","snapshot":pin2,"routes":[{"id":"a","file":"a","content":content,"url":url,"interface":"nx-a","endpoint":f"{host}:{port}"}]}));pp.chmod(0o600)
   assert pp.stat().st_uid==uid and stat.S_IMODE(pp.stat().st_mode)==0o600
   args=["drive","deliver-bound","bound:/",str(dst),"--at",pin2,"--from",pin1,"--sources",str(src),"--policy",name,"--approve-bound-egress","--json"]
   return dst,pp,args
  def invoke(name,dst,args,want,endpoint="192.0.2.2",port=PORT):
   before=counters();t=time.monotonic();p=subprocess.run([*node.prefix,*args],cwd=node.root,env=node.env,capture_output=True,timeout=30);elapsed=time.monotonic()-t;after=counters();delta={k:after[k]-before[k] for k in before}
   if want=="success":
    assert p.returncode==0,(name,p.returncode,p.stderr.decode(errors="replace"))
    report=json.loads(p.stdout);assert report["snapshot"]==pin2 and report["transferred"]==["a"] and report["reused"]==["keep"] and report["transferred_bytes"]==len(B)
    r=report["bound_egress_receipts"];assert len(r)==1 and r[0]["path"]=="a" and r[0]["route_id"]=="a" and r[0]["interface"]=="nx-a" and r[0]["peer"]==(f"[{endpoint}]:{port}" if ":" in endpoint else f"{endpoint}:{port}") and r[0]["verified_bytes"]==len(B)
    local_host,sep,local_port=r[0]["local"].rpartition(":");assert sep and local_host==("[2001:db8:1::1]" if ":" in endpoint else "192.0.2.1") and 0<int(local_port)<=65535
    assert (dst/"a").read_bytes()==B and (dst/"keep").read_bytes()==b"old-keep" and (dst/"empty").is_dir()
    assert delta["nx-a"]>=len(B) and delta["nx-b"]<len(B)//10
   else:
    expected_rc=105 if want in ("policy_removed_no_payload","profile_owner_changed_no_payload","owner_offline_no_payload") else 107
    assert p.returncode==expected_rc and not p.stdout,(name,p.returncode,p.stdout.decode(errors="replace"),p.stderr.decode(errors="replace"))
    err=json.loads(p.stderr);assert err["error"]==("denied" if expected_rc==105 else "invalid_input")
    if expected_rc==105:assert err["message"]=="本机绑定交付授权未确认"
    else:assert "HTTP: transport" in err["message"] and "Workspace: rejected" in err["message"]
    baseline_ok(dst);assert all(v<len(B)//10 for v in delta.values()),(name,delta)
    report=None
   log({"ordinary_case":name,"expected":want,"rc":p.returncode,"elapsed":elapsed,"rx":delta,"report":report,"stderr":p.stderr.decode(errors="replace")[:400]})
  if probe:(root/"valid-expected").write_text("yes")
  d,pp,args=prepare("valid","valid","192.0.2.2");invoke("valid",d,args,"success" if probe else "os_bind_fail_closed")
  d,pp,args=prepare("revoked","revoked","192.0.2.2");pp.unlink();invoke("revoked",d,args,"policy_removed_no_payload")
  d,pp,args=prepare("owner-changed","owner-changed","192.0.2.2")
  (root/"change-owner-ready").write_text("profile");wait_for(lambda:profile.stat().st_uid==0,"profile owner change")
  try:invoke("owner-changed",d,args,"profile_owner_changed_no_payload")
  finally:
   (root/"restore-owner-ready").write_text("restore");wait_for(lambda:profile.stat().st_uid==uid,"profile owner restore")
  assert node.cli("drive","log","bound")==history
  if tls and probe:
   (root/"tls-expected").write_text("yes")
   d,pp,args=prepare("tls","tls","192.0.2.2","https",TLS_PORT);invoke("tls",d,args,"self_signed_ip_rejected","192.0.2.2",TLS_PORT)
  else:log({"tls_ip_negative":"NOT_RUN","reason":"self-signed origin unavailable or unprivileged IPv4 bind denied"})
  if ipv6 and bind_probe(socket.AF_INET6):
   (root/"v6-expected").write_text("yes")
   d,pp,args=prepare("v6","v6",V6,"http",V6_PORT);invoke("v6",d,args,"success",V6,V6_PORT)
  else:log({"ipv6_private":"NOT_RUN","reason":"private IPv6 unsupported or unprivileged IPv6 bind denied"})
  assert node.cli("drive","log","bound")==history
  d,pp,args=prepare("offline","offline","192.0.2.2")
 # The enrolled owner daemon is now unavailable. No owner identity change
 # during an already-open attempt is inferred from this test.
 invoke("offline",d,args,"owner_offline_no_payload")
 log({"ordinary_owner_gate":"PASS","socket_bind_supported":probe,"same_history_before_offline":True})
def choose_uid():
 config=Path(__file__).parent/"bound-product-gate.json"
 assert config.is_file() and not config.is_symlink() and config.stat().st_uid==0
 u=json.loads(config.read_text())["uid"]
 assert isinstance(u,int) and 30000<=u<31000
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
 uid=gid=choose_uid();root=Path(tempfile.mkdtemp(prefix="nexus-bound-nonroot.",dir="/tmp"))
 root.chmod(0o700);created=[];origin=None;child=None;changed=False;profile=root/"node"/"data";profile_fd=None;profile_identity=None;tls_expected=False;v6_expected=False;valid_expected=False
 tag=uuid.uuid4().hex[:8];a,b="nxua"+tag,"nxub"+tag
 def cmd(*args):run(*args)
 try:
  for ns in (a,b):cmd("ip","netns","add",ns);created.append(ns);cmd("ip","-n",ns,"link","set","lo","up")
  for i,(base,dev) in enumerate((("192.0.2","nx-a"),("198.51.100","nx-b"))):
   va,vb="ua"+tag+str(i),"ub"+tag+str(i);cmd("ip","-n",a,"link","add",va,"type","veth","peer","name",vb,"netns",b)
   for ns,old,new,host in ((a,va,dev,1),(b,vb,"srv-"+str(i),2)):
    cmd("ip","-n",ns,"link","set",old,"name",new);cmd("ip","-n",ns,"addr","add",f"{base}.{host}/24","dev",new);cmd("ip","-n",ns,"link","set",new,"up")
  ipv6=False
  try:
   cmd("ip","-n",a,"-6","addr","add","2001:db8:1::1/64","dev","nx-a","nodad")
   cmd("ip","-n",b,"-6","addr","add",V6+"/64","dev","srv-0","nodad")
   cmd("ip","-n",a,"-6","route","get",V6)
   cmd("ip","netns","exec",b,sys.executable,"-c",f'import socket; s=socket.socket(socket.AF_INET6); s.bind(("{V6}",0)); s.close()')
   ipv6=True
  except subprocess.CalledProcessError as e:log({"ipv6_capability":"NOT_RUN","reason":e.stderr[:250]})
  tls=False;cert=Path(os.environ["TMPDIR"])/"nonroot-cert.pem";key=cert.with_suffix(".key")
  if shutil.which("openssl"):
   try:
    run("openssl","req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=192.0.2.2","-addext","subjectAltName=IP:192.0.2.2","-keyout",str(key),"-out",str(cert));tls=True
   except (subprocess.SubprocessError,OSError) as e:log({"tls_ip_capability":"NOT_RUN","reason":type(e).__name__})
  else:log({"tls_ip_capability":"NOT_RUN","reason":"openssl unavailable"})
  config=json.dumps({"ipv6":ipv6,"tls":tls,"cert":str(cert),"key":str(key)})
  origin=subprocess.Popen(["ip","netns","exec",b,sys.executable,os.path.abspath(__file__),"server",config],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
  import select
  assert select.select([origin.stdout],[],[],8)[0] and origin.stdout.readline().strip()=="READY"
  tools=root/"tools";tools.mkdir(mode=0o700);binp=root/"nexus";shutil.copyfile(cli,binp);binp.chmod(0o700);assert sha(binp)==expected_cli()
  for filename in (Path(__file__).name,"drive_delivery_two_nodes.py","drive_http_bound_paths.py","bound-product-gate.json"):
   target=tools/filename;shutil.copyfile(Path(__file__).parent/filename,target);target.chmod(0o600);os.chown(target,uid,gid)
  os.chown(tools,uid,gid);os.chown(binp,uid,gid);os.chown(root,uid,gid)
  env=["env","-i","PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME="+str(root),"TMPDIR="+str(root),"PYTHONNOUSERSITE=1","PYTHONDONTWRITEBYTECODE=1"]
  env += ["NEXUS_BOUND_DIAG_PARENT_"+kind.upper()+"="+os.environ["NEXUS_BOUND_DIAG_PARENT_"+kind.upper()] for kind in ("mnt","pid","net")]
  argv=["ip","netns","exec",a,"setpriv","--reuid",str(uid),"--regid",str(gid),"--clear-groups","--inh-caps=-all","--ambient-caps=-all","--bounding-set=-all","--no-new-privs",*env,sys.executable,str(tools/Path(__file__).name),"nonroot",str(binp),str(root),str(uid),str(gid),str(int(ipv6)),str(int(tls))]
  child=subprocess.Popen(argv)
  end=time.monotonic()+120;restored=False
  while child.poll() is None:
   assert time.monotonic()<end,"ordinary owner gate timeout"
   if not changed and not restored and (root/"change-owner-ready").is_file():
    assert profile.resolve()==profile and not profile.is_symlink() and profile.stat().st_uid==uid and stat.S_IMODE(profile.stat().st_mode)==0o700
    profile_fd=os.open(profile,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    meta=os.fstat(profile_fd);path_meta=profile.lstat();profile_identity=(meta.st_dev,meta.st_ino)
    assert profile_identity==(path_meta.st_dev,path_meta.st_ino) and meta.st_uid==uid and meta.st_gid==gid and stat.S_IMODE(meta.st_mode)==0o700
    os.fchown(profile_fd,0,0);changed=True;log({"test_profile_owner_before_dial":"changed_to_root","original_uid":uid})
   if changed and (root/"restore-owner-ready").is_file():
    assert profile.resolve()==profile and not profile.is_symlink() and profile.stat().st_uid==0
    meta=profile.lstat();assert profile_identity==(meta.st_dev,meta.st_ino)
    os.fchown(profile_fd,uid,gid);changed=False;restored=True;log({"test_profile_owner":"restored"})
    os.close(profile_fd);profile_fd=None
   time.sleep(.05)
  assert child.returncode==0 and restored,(child.returncode,restored)
  tls_expected=(root/"tls-expected").is_file();v6_expected=(root/"v6-expected").is_file();valid_expected=(root/"valid-expected").is_file()
  assert sha(binp)==expected_cli()
 finally:
  raw="";errors=[]
  if child and child.poll() is None:
   try:
    child.terminate()
    try:child.wait(timeout=5)
    except subprocess.TimeoutExpired:child.kill();child.wait(timeout=5)
   except (OSError,subprocess.SubprocessError) as e:errors.append(f"ordinary owner cleanup: {e}")
  if profile_fd is not None:
   try:
    if changed:os.fchown(profile_fd,uid,gid)
   except OSError as e:errors.append(f"exact profile inode restoration: {e}")
   finally:os.close(profile_fd)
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
  assert root.resolve()==root and root.parent==Path("/tmp") and root.name.startswith("nexus-bound-nonroot.") and root.stat().st_uid in (0,uid) and stat.S_IMODE(root.stat().st_mode)==0o700
  if errors:raise RuntimeError("; ".join(errors)+"; retain scratch until disposable VM deletion")
  shutil.rmtree(root)
  log({"nonroot_namespace_cleanup":"PASS","owned":created,"user_scratch_removed":not root.exists()})
 events=[json.loads(l) for l in raw.splitlines() if l.startswith("{")]
 assert not any(e.get("origin_request") in ("/revoked","/owner-changed","/offline","/tls") for e in events),events
 http=[e for e in events if "origin_request" in e];handshakes=[e for e in events if "tls_handshake" in e]
 assert sum(e["origin_request"]=="/valid" for e in http)==int(valid_expected)
 assert sum(e["origin_request"]=="/v6" for e in http)==int(v6_expected)
 if tls_expected:
  assert handshakes and all(e["tls_handshake"]=="REJECTED" for e in handshakes),handshakes
  assert any("unknown ca" in e.get("error","").lower() or "certificate" in e.get("error","").lower() for e in handshakes),handshakes
  log({"tls_ip_negative":"PASS_UNTRUSTED_SELF_SIGNED","origin_received_http_payload":False})
 log({"ordinary_denied_origin_payload":"NONE","http_requests":http,"tls_handshakes":handshakes})
if __name__=="__main__":
 if sys.argv[1]=="server":guard_root();server(sys.argv[2])
 elif sys.argv[1]=="nonroot":nonroot(*sys.argv[2:])
 else:
  def interrupted(signum,frame):raise SystemExit(128+signum)
  signal.signal(signal.SIGTERM,interrupted);signal.signal(signal.SIGINT,interrupted)
  main(sys.argv[1])
