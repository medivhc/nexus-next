"""Failure-only, fixed-schema evidence for the isolated Android capture diagnostic."""
from collections import Counter
import json
import re
from pathlib import Path

BASE = "ef0f631d1a9b88c322b8e6b514bf645c58661fdd"
PROTOCOLS = ("tcp", "udp")
DECISIONS = ("direct", "reject", "fixed_exit", "exit_policy", "adaptive", "socks5_upstream", "published_service")
REASONS = ("android_application_policy", "published_service", "device_port_group", "invalid_internal_target",
           "matched_rule", "no_matching_rule", "unified_rule", "unified_match", "app_domain_rule",
           "dns_policy", "unattributed_application")
OUTCOMES = ("established", "forwarding", "reply_observed", "responded_locally", "blocked", "failed")
ERRORS = ("rule_rejected", "authorization_denied", "dns_resolution_failed", "unreachable",
          "connection_refused", "unattributed_application")


def fixed(value, values):
    return value if isinstance(value, str) and value in values else "MISSING" if value is None else "OTHER"


def flow_counts(doc, port, proxy, bypass):
    rows = doc["state"]["flows"]["flows"]
    if not isinstance(rows, list):
        raise ValueError("expected flow list")
    counts = Counter()
    for row in rows:
        # Runtime target is a salted host/IP pseudonym, not the clear address.
        # The ephemeral fixture echo port is the only observable target contract.
        if not isinstance(row, dict) or not isinstance(row.get("target"), str) or not re.fullmatch(
                rf"(?:ip|host)#[0-9a-f]{{16}}:{port}", row["target"]):
            continue
        app = row.get("app_id")
        app = "PROXY" if app == proxy else "BYPASS" if app == bypass else "UNKNOWN" if not app else "OTHER"
        counts[(app, fixed(row.get("ingress"), ("tun",)), fixed(row.get("protocol"), PROTOCOLS),
                fixed(row.get("decision"), DECISIONS), fixed(row.get("decision_reason"), REASONS),
                fixed(row.get("outcome"), OUTCOMES), fixed(row.get("error_code"), ERRORS))] += 1
    return [dict(zip(("app", "ingress", "protocol", "decision", "reason", "outcome", "error", "count"), (*k, v)))
            for k, v in sorted(counts.items())]


def hits(events, proxy_token, bypass_token):
    result = {}
    for label, records in zip(("socks1", "socks2", "direct"), events):
        count = Counter()
        for protocol, _, data in list(records):
            if data == proxy_token:
                app = "PROXY"
            elif data == bypass_token:
                app = "BYPASS"
            else:
                continue
            count[(app, fixed(protocol, ("socks-tcp", "socks-udp", "direct-tcp", "direct-udp")))] += 1
        result[label] = [{"app": app, "protocol": protocol, "count": n}
                         for (app, protocol), n in sorted(count.items())]
    return result


def attempt(action):
    try:
        return {"available": True, "value": action()}
    except Exception:
        # Error text may include arbitrary paths, identity or command output.
        return {"available": False}


def collect(admin, device, probe, events, echo, proxy, bypass, operation_id, revision, locked_vpn):
    def policy():
        status = device.nexus("manage", "status")["policy_status"]
        source = status.get("source") or {}
        return {"remote_source": source.get("kind") == "remote",
                "expected_operation": source.get("operation_id") == operation_id,
                "pending_cleared": device.nexus("manage", "pending")["pending"] is None,
                "expected_revision": admin("manage", "policy", "phone")["policy"]["active_revision"] == revision}
    def vpn():
        current = probe.vpn_id()
        return {"present": bool(current), "changed": bool(current and current != locked_vpn)}
    return {
        "flows": attempt(lambda: flow_counts(admin("manage", "state", "phone", "--view", "flows"), echo, proxy, bypass)),
        "hits": attempt(lambda: hits(events, f"{probe.tag}-after-capture-rebuild".encode("ascii"),
                                    f"{probe.tag}-captured-and-rejected".encode("ascii"))),
        "vpn": attempt(vpn),
        "policy": attempt(policy),
        "native_control_responding": attempt(lambda: bool(device.nexus("status", check=False).get("name"))),
    }


def probe_with_failure_evidence(operation, diagnostic, destination):
    try:
        return operation()
    except Exception:
        if destination:
            try:
                write_evidence(destination, diagnostic())
            except Exception:
                # Keep the original failed probe, even if evidence cannot be written.
                pass
        raise


def write_evidence(destination, facts):
    path = Path(destination)
    path.write_text(json.dumps(facts, sort_keys=True), encoding="utf-8")


def report(exit_code, evidence_path):
    # Only this module writes evidence in a private fixture-owned directory.
    facts = None
    try:
        if evidence_path.stat().st_size <= 64 * 1024:
            facts = json.loads(evidence_path.read_text())
    except (OSError, ValueError, RecursionError):
        pass
    return {"production_base": BASE, "diagnostic_only": True,
            "case": "capture", "status": "PASS" if exit_code == 0 else "FAIL",
            "exit_code": exit_code, "failure_evidence": facts if exit_code else None}


if __name__ == "__main__":
    import sys
    print(json.dumps(report(int(sys.argv[1]), Path(sys.argv[2])), sort_keys=True))
