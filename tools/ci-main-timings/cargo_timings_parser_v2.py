"""Passive source-pinned Cargo timings projection; no invocation, no authority."""
import argparse, json, math, re, sys
from html.parser import HTMLParser

PIN = "cargo 1.100.1 (3acc79c0c 2026-11-05)"
BOXD = "3acc79c0c841844675bc53a605922dbfc441e750"
MAIN_SOURCE = "6b5fa4792519f6f5da5af5cc67d7f00ae8170532"
# This source mode is for synthetic/offline validation only, never an actual version observation.
SOURCE_ONLY = "source-fixture:6b5fa4792519f6f5da5af5cc67d7f00ae8170532"
PHASE_ROUND_S = 0.005000001
MAX_BYTES = 4 * 1024 * 1024
MAX_UNITS = 20000
MAX_EDGES = 200000
MAX_SECONDS = 86400
ROUND_S = 0.021
UNIT = set("duration features i mode name sections start target unblocked_rmeta_units unblocked_units version".split())
CONC = set("active inactive t waiting".split())
PAT = re.compile(r"(?m)^const (UNIT_DATA|CONCURRENCY_DATA|CPU_USAGE) = ")
# Mode enums are not target kinds. Target category 0 is deliberately unclassified.
MODES = {"todo": 1, "run-custom-build": 2}
SECTIONS = {"frontend": 1, "codegen": 2, "link": 3, "other": 4}

class Invalid(ValueError):
    pass

def need(ok, code):
    if not ok:
        raise Invalid(code)

def unique_obj(pairs):
    r = {}
    for k,v in pairs:
        need(k not in r, "duplicate_key")
        r[k] = v
    return r

def bad_const(_):
    raise Invalid("nonfinite")
DEC = json.JSONDecoder(object_pairs_hook=unique_obj, parse_constant=bad_const)

class Scripts(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.open = False
        self.scripts = []
        self.parts = []
    def handle_starttag(self, tag, attrs):
        if tag == "script":
            need(not self.open, "script_structure")
            self.open = True
            self.parts = []
    def handle_endtag(self, tag):
        if tag == "script":
            need(self.open, "script_structure")
            self.scripts.append("".join(self.parts))
            self.open = False
    def handle_data(self, data):
        if self.open:
            self.parts.append(data)

def extract(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, "size")
    try:
        doc = raw.decode("utf-8", "strict")
        h = Scripts()
        h.feed(doc)
        h.close()
    except (UnicodeError, RecursionError):
        raise Invalid("html")
    need(not h.open, "script_structure")
    found = {}
    candidates=[s for s in h.scripts if PAT.search(s)]
    need(len(candidates)==1,"missing_or_ambiguous_script")
    for s in candidates:
        duration=re.match(r"\A\nDURATION = (0|[1-9][0-9]*);\n",s)
        need(duration is not None,"duration_header")
        need(len(duration[1])<=6,"duration_header")
        found["DURATION"]=int(duration[1])
        offset=duration.end()
        # Exact writer emits the three declarations consecutively and in this order.
        # Using raw_decode rather than JS eval; following template is never executed.
        for k in ("UNIT_DATA","CONCURRENCY_DATA","CPU_USAGE"):
            marker="const "+k+" = "
            need(s.startswith(marker,offset),"declaration_order")
            try:
                val,end=DEC.raw_decode(s,offset+len(marker))
            except json.JSONDecodeError:
                raise Invalid("json")
            need(s.startswith(";\n",end),"array_terminator")
            found[k]=val
            offset=end+2
        need(not PAT.search(s,offset),"duplicate_array")
    return found

def n(x, cap=MAX_SECONDS):
    need(type(x) in (float,int) and -cap <= x <= cap and math.isfinite(x) and x >= 0, "number")
    return float(x)

def integer(x, cap=MAX_UNITS*10):
    need(type(x) is int and 0 <= x <= cap,"integer")
    return x

def label(x):
    need(type(x) is str and len(x) <= 16384 and not any(ord(c)<32 for c in x), "label")
def feature(x):
    need(type(x) is list and len(x)<=1000,"features")
    for v in x: label(v)
def edges(x):
    need(type(x) is list and len(x) <= MAX_UNITS, "edges")
    y=[integer(v) for v in x]
    need(len(set(y))==len(y),"duplicate_edge")
    return y
def shape(x, keys):
    need(type(x) is dict and set(x)==keys,"schema")

def project(raw, *, cargo_version, command_wall_s, original_rc, source_commit=BOXD):
    # Inputs from authoritative caller; no subprocess, no writes.
    # original_rc is merely echoed if integer, never returned as observer status.
    summary={"schema":2,"diagnostic_only":True,"reuse_authorized":False,
             "gate_credit":False,"complete":False,"link_span_available":False,
             "observed_role_available":False,"input_authenticated":False,"original_command_exit":original_rc if type(original_rc) is int else None}
    # Do not expose errors with attacker-controlled strings.
    try:
        need((source_commit==BOXD and cargo_version==PIN) or
             (source_commit==MAIN_SOURCE and cargo_version==SOURCE_ONLY),"unsupported_cargo")
        source_fixture=source_commit==MAIN_SOURCE
        need(type(original_rc) is int and -255<=original_rc<=255,"command_exit")
        wall=n(command_wall_s)
        a=extract(raw)
        units, conc = a["UNIT_DATA"],a["CONCURRENCY_DATA"]
        need(type(units) is list and len(units)<=MAX_UNITS,"units")
        need(type(conc) is list and len(conc)<=MAX_UNITS*4,"concurrency")
        need(bool(conc)==bool(units),"concurrency")
        cpu=a["CPU_USAGE"]
        need(type(cpu) is list and len(cpu)<=MAX_UNITS*4,"cpu")
        cpu_prev=-1.
        for pair in cpu:
            need(type(pair) is list and len(pair)==2,"cpu")
            ts,pct=n(pair[0]),n(pair[1],100)
            need(cpu_prev<=ts<=wall+ROUND_S,"cpu_time")
            cpu_prev=ts
        ids=set(); links=[]; maxend=0.; buckets={}; phase={}; phase_rows=0
        for u in units:
            if source_fixture and type(u) is dict and "peak_memory" in u:
                shape(u, UNIT|{"peak_memory"})
                integer(u["peak_memory"],2**64-1)
            else:
                shape(u, UNIT)
            i=integer(u["i"])
            need(i not in ids,"duplicate_unit")
            ids.add(i)
            for k in ("name","version","target"): label(u[k])
            feature(u["features"])
            need(type(u["mode"]) is str and u["mode"] in MODES,"mode")
            mode=MODES[u["mode"]]
            target=u["target"]
            cat=1 if target==" build-script" else 2 if target==" build-script (run)" else 0
            need((mode==2)==(cat==2),"mode_category")
            st,du=n(u["start"]),n(u["duration"])
            en=st+du
            need(en<=wall+ROUND_S,"wall_bound")
            maxend=max(en,maxend)
            links.extend((i,v) for k in ("unblocked_rmeta_units","unblocked_units") for v in edges(u[k]))
            need(len(links)<=MAX_EDGES,"edge_limit")
            key=(mode,cat)
            row=buckets.setdefault(key,[0,0.,0.])
            row[0]+=1; row[1]+=du; row[2]=max(row[2],du)
            secs=u["sections"]
            if secs is not None:
                need(type(secs) is list and len(secs)<=len(SECTIONS),"sections")
                last=0.; previous_start=0.; seen=set()
                if secs: phase_rows+=1
                for s in secs:
                    need(type(s) is list and len(s)==2 and type(s[0]) is str and s[0] in SECTIONS,"section_kind")
                    k=SECTIONS[s[0]]
                    need(k not in seen,"duplicate_section")
                    seen.add(k)
                    shape(s[1],{"start","end"})
                    lo,hi=n(s[1]["start"]),n(s[1]["end"])
                    need(previous_start<=lo and last-lo<=PHASE_ROUND_S and lo<=hi<=du+ROUND_S,"section_bounds")
                    previous_start=lo
                    last=hi
                    ph=phase.setdefault(k,[0,0.]); ph[0]+=1; ph[1]+=hi-lo
        need(all(src!=dst and dst in ids for src,dst in links),"edge_reference")
        need(len({dst for src,dst in links})==len(links),"duplicate_incoming_edge")
        prev=-1.; peaks=[0,0,0]
        for c in conc:
            shape(c,CONC)
            t=n(c["t"])
            need(prev<t<=wall+ROUND_S,"concurrency_time")
            prev=t
            vals=[integer(c[k],MAX_UNITS) for k in ("active","waiting","inactive")]
            need(sum(vals)<=len(units),"concurrency_count")
            peaks=[max(p,q) for p,q in zip(peaks,vals)]
        need(abs(maxend-max(prev,0.))<=1e-8,"terminal_time")
        need(not conc or all(conc[-1][k]==0 for k in ("active","waiting","inactive")),"terminal_concurrency")
        need(a["DURATION"]==math.ceil(max(prev,0.)),"duration_mismatch")
        # No timing-coverage completeness or exact phase attribution inferred.
        need(original_rc==0,"command_failed")
        summary.update({"complete":True,"input_bytes":len(raw),"schema_source_fixture_only":source_fixture,
            "no_started_units":not units,"reported_link_label_seen":3 in phase,
            "unit_count":len(units),"reported_max_end_s":round(maxend,6),
            "concurrency_count":len(conc),"peak_active":peaks[0],"peak_waiting":peaks[1],"peak_inactive":peaks[2],
            "mode_categories":[{"mode":m,"category":c,"rows":v[0],"duration_sum_s":round(v[1],6),"duration_max_s":round(v[2],6)} for (m,c),v in sorted(buckets.items())],
            "units_with_observed_sections":phase_rows,
            "observed_sections":[{"section":k,"rows":v[0],"duration_sum_s":round(v[1],6)} for k,v in sorted(phase.items())]})
    except Invalid as exc:
        summary["incomplete_reason"]=str(exc)
    except (ValueError,TypeError,OverflowError,RecursionError,MemoryError):
        summary["incomplete_reason"]="parse_failure"
    return summary

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--cargo-version",required=True)
    p.add_argument("--source-commit",default=BOXD)
    p.add_argument("--wall-s",required=True,type=float)
    p.add_argument("--original-rc",required=True,type=int)
    args=p.parse_args()
    raw=sys.stdin.buffer.read(MAX_BYTES+1)
    result=project(raw,cargo_version=args.cargo_version,command_wall_s=args.wall_s,original_rc=args.original_rc,source_commit=args.source_commit)
    print(json.dumps(result,sort_keys=True,allow_nan=False))
    # This is a standalone observer, never a command wrapper. CLI exit is observer-only.
    return 0 if result["complete"] else 2
if __name__=="__main__":
    raise SystemExit(main())
