#!/usr/bin/env python3
"""Unapplied APK-only disposable AOSP route diagnostic; not formal Product acceptance."""
import argparse, contextlib, hashlib, io, ipaddress, json, os, pathlib, re, shlex, subprocess, sys, tempfile, threading, time

HEAD="37958abe4e30fba1ba5b7bf112c8870c2805a8f1"
CONTROL="92f513b305a062071f1a71e1692c877402da026f"
APK_SHA="d04f7e6f1508a0ed88ee6c66717ae1627b31ac677e5176c68bb24113fd8ea46e"
APK_SIZE=16008459
PINS={"android_proxy_e2e.py":"9cb977bb42e68716a5a9d7e9cf39d4fd280461e8",
      "android_proxy_fixtures.py":"8ace4ed8f279b96a266175b4002e1c6687a837a1",
      "android_sensor_pilot_e2e.py":"11f12fc8baa758b5f42eed4fa934e86cd40117b5",
      "android-proxy-probe/ProbeActivity.java":"e060a0e1f8deb0547b221045603529c188b6d05c"}
APP="link.bewith.nexus"
PROBE=APP+".e2e.proxy"
ALIAS="10.0.2.2"
class Hold(RuntimeError): pass
def require(ok,why):
    if not ok: raise Hold(why)
def git_blob(p):
    b=p.read_bytes(); return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def run(argv,timeout=20):
    return subprocess.run(argv,capture_output=True,text=True,timeout=timeout,check=False)
def load_fixture(repo):
    require(run(["git","-C",str(repo),"rev-parse","HEAD"]).stdout.strip()==CONTROL,"wrong_control")
    for name,h in PINS.items():
        p=repo/"tools"/name
        require(p.is_file() and not p.is_symlink() and p.resolve().is_relative_to(repo/"tools") and git_blob(p)==h,"fixture_identity")
    sys.path.insert(0,str(repo/"tools"))
    import android_proxy_e2e as E
    import android_proxy_fixtures as F
    return E,F
def verify_apk(apk,sdk):
    require(apk.is_file() and not apk.is_symlink() and apk.stat().st_size==APK_SIZE,"apk_size")
    require(hashlib.sha256(apk.read_bytes()).hexdigest()==APK_SHA,"apk_hash")
    signer=sdk/"build-tools/34.0.0/apksigner"
    require(run([str(signer),"verify",str(apk)],timeout=30).returncode==0,"apk_signature")
def safe_state(d,host):
    # Never output raw dumpsys or route text; shell UID route is NOT app socket proof.
    try:
        r=run([str(d.adb_bin),"-s",d.serial,"shell",shlex.join(["ip","-4","route","get",host])])
        raw=r.stdout+r.stderr
        info=d.connectivity()
        active=re.search(r"Active default network: (\d+)",info)
        line=next((x for x in info.splitlines() if active and ("network{"+active[1]+"}") in x),"")
        caps="Capabilities:" in line
        return {"route_scope":"adb_shell","route_rc":r.returncode,
                "route_has_dev":bool(re.search(r"\bdev\s+\S+",raw)),
                "route_unreachable":bool(re.search(r"unreachable|network is unreachable|no route",raw,re.I)),
                "route_errno_inferred":101 if "network is unreachable" in raw.lower() else None,
                "default_wifi":d.default_is("WIFI"),"default_mobile":d.default_is("MOBILE"),"nexus_vpn":d.vpn_id() is not None,
                "netcaps_observed":caps,"internet":("INTERNET" in line) if caps else None,
                "validated":("VALIDATED" in line) if caps else None}
    except Exception:return {"route_scope":"adb_shell","state_observed":False}

def installed_packages(d):
    r=run([str(d.adb_bin),"-s",d.serial,"shell","pm list packages"])
    require(r.returncode==0,"package_inventory")
    return {x[8:].strip() for x in r.stdout.splitlines() if x.startswith("package:")}
def wait_fact(fn,timeout):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        if fn():return True
        time.sleep(.5)
    return False
def echo_pair(stack,F,bind):
    # One TCP and one UDP socket, exact same ephemeral port, local controlled IP only.
    records=[]; lock=threading.Lock()
    def record(kind,_target,data):
        with lock:
            if len(records)<32: records.append((kind,data))
            elif len(records)==32:records.append(("overflow",b""))
    tcp=stack.enter_context(F.TcpServer((bind,0),F.EchoTcp))
    port=tcp.server_address[1]
    udp=stack.enter_context(F.UdpServer((bind,port),F.EchoUdp))
    for server in (tcp,udp):
        server.record=record
        threading.Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
    def counts(token):
        with lock:
            return {k: sum(p==k and data==token for p,data in records)
                    for k in ("direct-tcp","direct-udp")} | {"overflow":len(records)>32}
    return port,counts
def probe_once(d,stage,role,host,port,counts):
    token=(d.tag+"-"+stage+"-"+role).encode("ascii")
    s=token.decode()
    receipt={"stage":stage,"role":role,"network_before":safe_state(d,host),
             "activity_started":False,"tcp_ok":False,"udp_ok":False,"probe_result":"not_observed"}
    try:
        # One start, no reattempt. Poll only log receipt.
        d.shell("am force-stop "+PROBE)
        cmd=["am","start","-n",PROBE+"/"+APP+".probe.ProbeActivity","--es","host",host,"--es","token",s,"--ei","port",str(port)]
        r=run([str(d.adb_bin),"-s",d.serial,"shell",shlex.join(cmd)])
        receipt["activity_started"]=r.returncode==0
        require(receipt["activity_started"],"probe_start")
        end=time.monotonic()+90 # preserve existing fixture default wait budget
        while time.monotonic()<end:
            raw=run([str(d.adb_bin),"-s",d.serial,"logcat","-d","-s","NexusProxyE2E:I","*:S"],timeout=10)
            rows=[x.partition(s+" ")[2] for x in raw.stdout.splitlines() if s+" dns=" in x]
            if rows:
                require(len(rows)==1,"duplicate_probe_result")
                fields=dict(x.split("=",1) for x in rows[0].split() if "=" in x)
                receipt["tcp_ok"]=fields.get("tcp")=="direct-tcp:"+s
                receipt["udp_ok"]=fields.get("udp")=="direct-udp:"+s
                # Existing Java records exception classes, not errno; report safe classes only.
                enum={"SocketTimeoutException","ConnectException","SocketException","UnknownHostException","EOF"}
                receipt["tcp_error"]=fields.get("tcp") if fields.get("tcp") in enum else ("none" if receipt["tcp_ok"] else "other")
                receipt["udp_error"]=fields.get("udp") if fields.get("udp") in enum else ("none" if receipt["udp_ok"] else "other")
                receipt["probe_result"]="observed";break
            time.sleep(.5)
        if receipt["probe_result"]!="observed":receipt["probe_result"]="timeout"
    except Exception:receipt["probe_result"]="failed"
    finally:
        receipt["host"]=counts(token)
        receipt["network_after"]=safe_state(d,host)
    receipt["pass"]=receipt["tcp_ok"] and receipt["udp_ok"] and receipt["host"]=={"direct-tcp":1,"direct-udp":1,"overflow":False}
    print(json.dumps(receipt,sort_keys=True),flush=True)
    return receipt["pass"]
def started_rows(d):
    r=run([str(d.adb_bin),"-s",d.serial,"logcat","-d","-s","NexusDiag:I","*:S"],timeout=10)
    rows=[]
    for line in r.stdout.splitlines():
        if "{" not in line:continue
        try:v=json.loads(line[line.index("{"):])
        except ValueError:continue
        if v.get("kind")=="vpn.started":rows.append(v)
    # Fresh install and single start: exact event, no ambiguous/stale observation.
    return rows

def own_partial_started(d):
    rows=started_rows(d)
    return len(rows)==1 and rows[0].get("full_capture") is False and rows[0].get("strict_apps") is False and d.vpn_id() is not None
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--trusted-repo",required=True,type=pathlib.Path)
    p.add_argument("--sdk",required=True,type=pathlib.Path)
    p.add_argument("--apk",required=True,type=pathlib.Path)
    p.add_argument("--serial",required=True)
    p.add_argument("--relay-host",required=True,type=ipaddress.IPv4Address)
    p.add_argument("--wifi",default="VirtWifi")
    p.add_argument("--disposable-avd-confirmed",action="store_true")
    args=p.parse_args()
    # Confirmation is an internal guard, NOT authorization; only owner-controlled manual job may invoke.
    require(args.disposable_avd_confirmed and re.fullmatch(r"emulator-[0-9]+",args.serial),"not_disposable")
    repo=args.trusted_repo.resolve(strict=True); sdk=args.sdk.resolve(strict=True)
    E,F=load_fixture(repo);verify_apk(args.apk,sdk)
    host=str(args.relay_host)
    r=run(["ip","-4","route","get","192.0.2.1"])
    require(r.returncode==0 and re.search(r"\bsrc\s+"+re.escape(host)+r"(?:\s|$)",r.stdout) is not None and not args.relay_host.is_loopback and not args.relay_host.is_unspecified,"fixture_host")
    ok=False;installed=[];cleanup_ok=False
    with tempfile.TemporaryDirectory(prefix="nexus-aosp-route-diag-") as work,contextlib.ExitStack() as stack:
        path=pathlib.Path(work);d=E.Emulator(sdk/"platform-tools/adb",args.serial,path,args.wifi)
        try:
            d.root() # existing qemu/userdebug/eng/adb-root verification
            require(d.shell("getprop ro.build.version.sdk")=="34","wrong_api")
            require(d.vpn_id() is None and "VPN CONNECTED" not in d.connectivity(),"preexisting_vpn")
            require(not ({APP,PROBE}&installed_packages(d)),"preexisting_app")
            # Build the small existing test probe only, no Cargo/product build.
            E.build_probes(sdk,path)
            installed.append(PROBE);d.adb("install","-g",str(path/(PROBE+".apk")),timeout=90)
            d.wifi_default()
            a=echo_pair(stack,F,host);b=echo_pair(stack,F,"127.0.0.1")
            def stage(label):
                x=probe_once(d,label,"runner_src",host,*a)
                y=probe_once(d,label,"emulator_alias",ALIAS,*b)
                return x and y
            require(stage("vpn_absent"),"nonvpn_preflight_failed")
            installed.append(APP);d.adb("install","-g",str(args.apk.resolve(strict=True)),timeout=90)
            require(not started_rows(d),"stale_vpn_log")
            d.shell("appops set "+APP+" ACTIVATE_VPN allow")
            d.shell("am start -W -f 0x10008000 -n "+APP+"/.Automation --es name route-fixture --es relay disabled --ez discovery false --es rendezvous disabled")
            require(wait_fact(lambda: own_partial_started(d),45),"vpn_start_unverified")
            print(json.dumps({"stage":"vpn_partial","full_capture":False,"strict_apps":False,"protected_enrollment":"not_run"}),flush=True)
            on_ok=stage("vpn_partial")
            d.shell("am start -f 0x10008000 -n "+APP+"/.Automation --es action stop")
            require(wait_fact(lambda:d.vpn_id() is None,45),"vpn_stop_unverified")
            off_ok=stage("vpn_stopped")
            ok=on_ok and off_ok
        except Hold as e:print(json.dumps({"diagnostic_failure":str(e)}),flush=True)
        except Exception:print(json.dumps({"diagnostic_failure":"fixture_error"}),flush=True)
        finally:
            # Never touch preexisting apps, only installs this run on verified disposable AVD.
            for pkg in reversed(installed):
                try:d.shell("am force-stop "+pkg,check=False);d.adb("uninstall",pkg,check=False)
                except Exception:pass
            try:cleanup_ok=wait_fact(lambda:d.vpn_id() is None,30) and not (set(installed)&installed_packages(d))
            except Exception:cleanup_ok=False
    print(json.dumps({"diagnostic_only":True,"candidate":HEAD,"formal_gate_credit":False,"protected_enrollment":"not_run","all_direct_probes_pass":ok,"cleanup_verified":cleanup_ok}),flush=True)
    return 0 if ok and cleanup_ok else 1
if __name__=="__main__":
    try:raise SystemExit(main())
    except Hold as e:
        print(json.dumps({"diagnostic_failure":str(e),"formal_gate_credit":False}),flush=True)
        raise SystemExit(2)
    except Exception:
        print(json.dumps({"diagnostic_failure":"setup_error","formal_gate_credit":False}),flush=True)
        raise SystemExit(2)
