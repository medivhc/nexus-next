#!/usr/bin/env python3
"""Diagnostic-only copy of a pinned strict directory-speed fixture; no assertion edits."""
import hashlib, pathlib, sys
src,dst=map(pathlib.Path,sys.argv[1:3])
assert not dst.exists()
raw=src.read_bytes()
assert hashlib.sha256(raw).hexdigest()==sys.argv[3], "input fixture SHA mismatch"
s=raw.decode()
def replace(old,new):
    global s
    assert s.count(old)==1,old
    s=s.replace(old,new)
replace('row={"trial":trial,"route":case+"/"+route,"submitted_bytes":0,"finished":False}',
'''row={"trial":trial,"route":case+"/"+route,"submitted_bytes":0,"finished":False,
             "request_us":time.monotonic_ns()//1000,"first_write_us":None,
             "last_write_us":None,"end_us":None,"write_outcome":"running"}''')
replace('with s.guard:row["submitted_bytes"]+=len(part)',
'''with s.guard:
                    now=time.monotonic_ns()//1000
                    if row["first_write_us"] is None: row["first_write_us"]=now
                    row["last_write_us"]=now
                    row["submitted_bytes"]+=len(part)''')
replace('        except (OSError,TimeoutError): pass\n        finally:\n            with s.guard:row["finished"]=True',
'''        except (OSError,TimeoutError) as e:
            with s.guard:row["write_outcome"]=type(e).__name__
        finally:
            with s.guard:
                row["end_us"]=time.monotonic_ns()//1000
                if row["write_outcome"]=="running":row["write_outcome"]="full_write"
                row["finished"]=True''')
compile(s,str(dst),"exec")
dst.write_text(s)
