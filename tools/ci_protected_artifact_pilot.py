"""Single-run protected pilot controller; no cross-run reuse or fallback."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import urllib.request

from ci_artifact_pilot import identity, expected_names, ROOT, sha
from ci_artifact_provenance import provenance, WORKFLOW_PATH, BRANCH
from ci_artifact_stage import prepare, DIR_FLAGS, private_root
from ci_artifact_preflight import MAX_BUNDLE
from ci_artifact_run import run_verified

REPO = "medivhc/nexus-next"
BASE = "457b9e32a01145e3d9cd9b124e79a9e912a2cd7a"
MAX_JSON = 4 * 1024 * 1024

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("API redirects are forbidden")

def api(path):
    if not re.fullmatch(r"[A-Za-z0-9_/.?=&-]+", path) or ".." in path:
        raise ValueError("unexpected API path")
    if os.environ.get("GITHUB_API_URL") != "https://api.github.com":
        raise ValueError("unexpected API origin")
    request = urllib.request.Request("https://api.github.com/repos/" + REPO + "/" + path,
        headers={"Accept":"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28",
                 "Authorization":"Bearer " + os.environ["PILOT_TOKEN"]})
    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        data = response.read(MAX_JSON + 1)
    if len(data) > MAX_JSON:
        raise ValueError("control-plane response exceeds bound")
    return json.loads(data)

def checkout():
    if (os.environ.get("GITHUB_REPOSITORY") != REPO or os.environ.get("GITHUB_EVENT_NAME") != "push"
            or os.environ.get("GITHUB_REF") != "refs/heads/" + BRANCH
            or os.environ.get("GITHUB_WORKFLOW_REF") != REPO + "/" + WORKFLOW_PATH + "@refs/heads/" + BRANCH
            or os.environ.get("GITHUB_WORKFLOW_SHA") != os.environ.get("GITHUB_SHA")):
        raise ValueError("unexpected workflow context")
    git = lambda *args: subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()
    # A depth-1 checkout hides the parent. Require depth >= 2 and exact
    # single-parent header; never accept a merge commit or synthesize ancestry.
    parents = [line[7:] for line in git("cat-file", "-p", "HEAD").split("\n\n", 1)[0].splitlines()
               if line.startswith("parent ")]
    if (git("rev-parse", "HEAD") != os.environ["GITHUB_SHA"] or parents != [BASE]
            or git("rev-parse", "HEAD^") != BASE):
        raise ValueError("unexpected checkout/base")
    if git("status", "--porcelain", "--untracked-files=all") or git("clean", "-ndx"):
        raise ValueError("fresh checkout required before build/publication")
    root_fd = os.open(ROOT, DIR_FLAGS)
    os.fchmod(root_fd, 0o700)
    private_root(root_fd)
    os.close(root_fd)

def context():
    run_id = int(os.environ["GITHUB_RUN_ID"])
    attempt = int(os.environ["GITHUB_RUN_ATTEMPT"])
    if attempt != 1:
        raise ValueError("pilot only supports first complete run attempt")
    artifact_id = int(os.environ["PILOT_ARTIFACT_ID"])
    workflow = api("actions/workflows/" + Path(WORKFLOW_PATH).name)
    if workflow.get("path") != WORKFLOW_PATH:
        raise ValueError("wrong workflow identity")
    run = api(f"actions/runs/{run_id}")
    jobs = api(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100")
    if jobs["total_count"] != len(jobs["jobs"]) or len(jobs["jobs"]) > 100:
        raise ValueError("incomplete job inventory")
    item = api(f"actions/artifacts/{artifact_id}")
    ctx = dict(repository=REPO, repository_id=int(os.environ["GITHUB_REPOSITORY_ID"]),
               run_id=run_id, attempt=attempt, head_sha=os.environ["GITHUB_SHA"],
               workflow_sha=os.environ["GITHUB_WORKFLOW_SHA"], workflow_id=workflow["id"])
    outputs = dict(result=os.environ["PILOT_PRODUCER_RESULT"],
                   bundle_sha=os.environ["PILOT_BUNDLE_SHA"], artifact_id=artifact_id)
    expected, observed = provenance(ctx, outputs, run, jobs["jobs"], item)
    return expected, observed

def open_downloaded_bundle(bundle, runner_temp):
    """Only the observed exact single-ID v4 layout; never search/fallback."""
    root = Path(runner_temp)
    if root.resolve(strict=True) != root or not root.is_dir():
        raise ValueError("noncanonical runner temp")
    download = root / "pilot-download"
    nested = download / "pilot-bundle"
    expected = nested / "pilot-bundle.tar.gz"
    if bundle != expected:
        raise ValueError("unexpected artifact path")
    for directory, only in ((download, "pilot-bundle"), (nested, "pilot-bundle.tar.gz")):
        if directory.is_symlink() or not directory.is_dir() or set(p.name for p in directory.iterdir()) != {only}:
            raise ValueError("unexpected downloaded artifact inventory")
    fd = os.open(expected, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        entry = os.fstat(fd)
        if not stat.S_ISREG(entry.st_mode) or entry.st_nlink != 1 or not 0 < entry.st_size <= MAX_BUNDLE:
            raise ValueError("unexpected downloaded bundle type or size")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

def real_cap(path):
    if path != ROOT / "target/debug/nexus":
        raise ValueError("unexpected capability path")
    subprocess.run(["sudo","-n","/usr/sbin/setcap","cap_net_admin+ep",str(path)],check=True,timeout=30)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("mode", choices=("checkout","provenance","consumer"))
    ap.add_argument("--lane", choices=("sim","real"))
    ap.add_argument("--bundle",type=Path)
    ap.add_argument("--report",type=Path)
    args=ap.parse_args()
    if args.mode=="checkout":
        checkout()
        return
    expected, observed = context()
    if args.mode=="provenance":
        print("PROTECTED_PROVENANCE_PASS")
        return
    # No API tokens or inherited secrets available to candidate executables.
    del os.environ["PILOT_TOKEN"]
    checkout()
    if args.bundle is None or args.report is None or args.lane is None:
        raise ValueError("missing consumer parameters")
    libraries = json.loads(os.environ.pop("PILOT_LIBRARIES"))
    ident = identity()
    report={"kind":"consumer","filter":args.lane,"identity":ident,"status":"FAIL","cargo":[]}
    started=time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="ci-stage-",dir=os.environ["RUNNER_TEMP"]) as tmp:
            stage_fd=os.open(tmp,DIR_FLAGS)
            root_fd=os.open(ROOT,DIR_FLAGS)
            try:
                with open_downloaded_bundle(args.bundle, os.environ["RUNNER_TEMP"]) as f:
                    prepared=prepare(stage_fd,f,expected,observed,ident,
                                     {k:expected_names(k) for k in ("sim","real")},libraries)
                report.update(run_verified(stage_fd,prepared,root_fd,ROOT,expected,observed,
                                           args.lane,libraries,installed_real_capability=real_cap))
            finally:
                os.close(root_fd)
                os.close(stage_fd)
        report["bundle_sha256"]=expected["bundle_sha256"]
        print("PROTECTED_EXECUTION_PASS",args.lane,len(report["results"]),"fresh tests")
    except Exception:
        # Do not print raw candidate logs or credentials; report failure without retry.
        report["status"]="FAIL"
        raise
    finally:
        report["wall_s"]=round(time.monotonic()-started,3)
        args.report.write_text(json.dumps(report,sort_keys=True)+"\n")
if __name__=="__main__":
    main()
