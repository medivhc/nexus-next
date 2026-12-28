"""Strict control-plane validation for the single protected pilot workflow.

Inputs must be authenticated GitHub REST responses, current runner context,
and immutable successful needs.producer.outputs. Never read them from archive.
"""
import re
from ci_artifact_preflight import hex_digest

WORKFLOW_PATH = ".github/workflows/ci-protected-artifact-pilot.yml"
BRANCH = "main"
EVENT = "workflow_dispatch"

def provenance(context, producer_outputs, run, jobs, artifact):
    # Artifact upload job output identifies exact artifact ID (not latest-by-name).
    # Run attempt comes from GitHub, not from artifact metadata.
    required = {"repository", "repository_id", "run_id", "attempt", "head_sha", "workflow_sha", "workflow_id"}
    if type(context) is not dict or set(context) != required:
        raise ValueError("missing trusted runner context")
    for k in ("repository_id", "run_id", "attempt", "workflow_id"):
        if type(context[k]) is not int or context[k] <= 0:
            raise ValueError("invalid context ID")
    if context["attempt"] != 1:
        raise ValueError("shadow requires first attempt")
    if not re.fullmatch(r"[0-9a-f]{40}",context["head_sha"]) or context["workflow_sha"] != context["head_sha"]:
        raise ValueError("unexpected workflow revision")
    if (type(producer_outputs) is not dict or set(producer_outputs) != {"result", "bundle_sha", "artifact_id"}
            or producer_outputs["result"] != "success" or type(producer_outputs["artifact_id"]) is not int
            or producer_outputs["artifact_id"] <= 0):
        raise ValueError("missing successful needs producer output")
    hex_digest(producer_outputs["bundle_sha"])
    expected_run={"id":context["run_id"],"run_attempt":context["attempt"],"head_sha":context["head_sha"],
                  "head_branch":BRANCH,"event":EVENT,"path":WORKFLOW_PATH,"workflow_id":context["workflow_id"]}
    if any(type(run.get(k)) is not type(v) or run[k] != v for k,v in expected_run.items()):
        raise ValueError("foreign workflow run")
    for role in ("repository", "head_repository"):
        row=run.get(role,{})
        if row.get("full_name") != context["repository"] or row.get("id") != context["repository_id"]:
            raise ValueError("foreign repository")
    producers=[j for j in jobs if j.get("name")=="producer"]
    if len(producers)!=1:
        raise ValueError("missing/ambiguous producer job")
    job=producers[0]
    expected_job={"run_id":context["run_id"],"run_attempt":context["attempt"],"head_sha":context["head_sha"],"status":"completed","conclusion":"success"}
    if any(type(job.get(k)) is not type(v) or job[k] != v for k,v in expected_job.items()) or type(job.get("id")) is not int or job["id"]<=0:
        raise ValueError("producer not successful in current attempt")
    for name in ("Build once and package Cargo-selected executable", "Upload pilot bundle"):
        steps=[s for s in job.get("steps",[]) if s.get("name")==name]
        if len(steps)!=1 or steps[0].get("status")!="completed" or steps[0].get("conclusion")!="success":
            raise ValueError("producer step not successful")
    # The API digest covers GitHub's ZIP, not the tar.gz inside it. Do not use
    # the ZIP digest as the expected inner hash; only needs output binds that.
    if artifact.get("id") != producer_outputs["artifact_id"] or artifact.get("name")!="pilot-bundle" or artifact.get("expired") is not False:
        raise ValueError("wrong or expired artifact")
    expected_art={"id":context["run_id"],"repository_id":context["repository_id"],
                  "head_repository_id":context["repository_id"],"head_branch":BRANCH,"head_sha":context["head_sha"]}
    observed_art=artifact.get("workflow_run",{})
    if any(type(observed_art.get(k)) is not type(v) or observed_art[k] != v for k,v in expected_art.items()):
        raise ValueError("foreign artifact")
    # Both tuple copies derive from distinct trusted inputs where available:
    # expected from current workflow context and needs producer outputs;
    # observed from REST run, producer job, artifact metadata. The inner digest
    # can only be bound via authenticated needs output, never self-attested.
    exp={"repository":context["repository"],"workflow":WORKFLOW_PATH+"@"+context["workflow_sha"],
         "run_id":context["run_id"],"attempt":context["attempt"],"producer_job_id":job["id"],
         "artifact_id":producer_outputs["artifact_id"],"bundle_sha256":producer_outputs["bundle_sha"]}
    obs={"repository":run["repository"]["full_name"],"workflow":run["path"]+"@"+run["head_sha"],
         "run_id":run["id"],"attempt":run["run_attempt"],"producer_job_id":job["id"],
         "artifact_id":artifact["id"],"bundle_sha256":producer_outputs["bundle_sha"]}
    return exp,obs
