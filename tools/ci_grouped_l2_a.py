#!/usr/bin/env python3
"""Non-gating full L2-A grouping diagnostic, pinned to historical source."""
import json, os, re, subprocess, sys, tempfile, time
from pathlib import Path
import ci_grouped_workspace as core

ROOT=Path.cwd().resolve()
SOURCE="6f0f9f94cac18e127d494f8667cd892997908069"
GROUP="ci_grouped_l2_a"
ORIGINAL=["scenarios","agent","anchor","proxy","fullnode","drive_sync","drive_prefetch","recover","mcp","session_restart","open","vault","web_service","network_runtime","n6_http_rewrite","web_approval","exit_policy"]
FULL={"scenarios":{"node_reports_itself::sim":"ok","node_reports_itself::real":"ok","node_identity_is_stable::sim":"ok","node_identity_is_stable::real":"ok","bad_usage_is_a_clear_error::sim":"ok","bad_usage_is_a_clear_error::real":"ok","init_creates_a_network::sim":"ok","init_creates_a_network::real":"ok","approved_device_joins::sim":"ok","approved_device_joins::real":"ok","only_the_latest_join_code_works::sim":"ok","only_the_latest_join_code_works::real":"ok","only_the_admin_can_approve::sim":"ok","only_the_admin_can_approve::real":"ok","node_sees_peer_status::sim":"ok","node_sees_peer_status::real":"ok","offline_device_shows_as_offline::sim":"ok","offline_device_shows_as_offline::real":"ok","revoked_device_loses_access::sim":"ok","revoked_device_loses_access::real":"ok","missed_roster_update_catches_up::sim":"ok","missed_roster_update_catches_up::real":"ignored","time_passes_without_waiting::sim":"ok","time_passes_without_waiting::real":"ignored","exec_returns_output_and_exit_code::sim":"ok","exec_returns_output_and_exit_code::real":"ok","exec_streams_stdin::sim":"ok","exec_streams_stdin::real":"ok","exec_passes_arbitrary_bytes_and_large_output::sim":"ok","exec_passes_arbitrary_bytes_and_large_output::real":"ok","exec_honours_cwd_and_env::sim":"ok","exec_honours_cwd_and_env::real":"ok","exec_timeout_is_reported::sim":"ok","exec_timeout_is_reported::real":"ok","exec_output_limit_is_reported::sim":"ok","exec_output_limit_is_reported::real":"ok","exec_errors_are_clear::sim":"ok","exec_errors_are_clear::real":"ok","exec_on_the_local_node::sim":"ok","exec_on_the_local_node::real":"ok","exec_stops_when_the_caller_leaves::sim":"ignored","exec_stops_when_the_caller_leaves::real":"ok","concurrent_approvals_keep_both_devices::sim":"ok","concurrent_approvals_keep_both_devices::real":"ok","sim_is_deterministic_per_seed_and_varies_across_seeds":"ok"},"agent":{"agent_can_only_do_what_it_was_granted::sim":"ok","agent_can_only_do_what_it_was_granted::real":"ok","agent_sees_only_what_it_was_granted::sim":"ok","agent_sees_only_what_it_was_granted::real":"ok","requests_cannot_widen_a_grant::sim":"ok","requests_cannot_widen_a_grant::real":"ok","grant_expires::sim":"ok","grant_expires::real":"ok","revoked_agent_is_refused::sim":"ok","revoked_agent_is_refused::real":"ok","every_access_is_audited::sim":"ok","every_access_is_audited::real":"ok","mcp_exposes_the_tools::sim":"ok","mcp_exposes_the_tools::real":"ok","every_command_has_structured_output::sim":"ok","every_command_has_structured_output::real":"ok","help_is_enough::sim":"ok","help_is_enough::real":"ok","agent_can_run_under_its_own_account::sim":"ignored","agent_can_run_under_its_own_account::real":"ok","invalid_credentials_cannot_discover_devices::sim":"ok","invalid_credentials_cannot_discover_devices::real":"ok","revocation_disconnects_existing_agent_terminals::sim":"ok","revocation_disconnects_existing_agent_terminals::real":"ok","expiry_disconnects_existing_agent_terminals::sim":"ok","expiry_disconnects_existing_agent_terminals::real":"ok","approval_preserves_concurrent_agent_revocation::sim":"ok","approval_preserves_concurrent_agent_revocation::real":"ok"},"anchor":{"anchor_serves_the_page_and_relays_browsers::sim":"ignored","anchor_serves_the_page_and_relays_browsers::real":"ok","the_anchor_is_shared_through_the_roster::sim":"ok","the_anchor_is_shared_through_the_roster::real":"ok","anchor_serves_https_with_a_given_certificate::sim":"ignored","anchor_serves_https_with_a_given_certificate::real":"ok"},"proxy":{"services_are_reached_by_name_through_the_local_entry::sim":"ok","services_are_reached_by_name_through_the_local_entry::real":"ok","other_traffic_follows_the_rules::sim":"ok","other_traffic_follows_the_rules::real":"ok","the_local_entry_rejects_garbage::sim":"ok","the_local_entry_rejects_garbage::real":"ok","the_local_entry_only_listens_locally::sim":"ignored","the_local_entry_only_listens_locally::real":"ok","nexus_run_injects_service_environment::sim":"ignored","nexus_run_injects_service_environment::real":"ok"},"fullnode":{"names_resolve_to_local_addresses_that_reach_services::sim":"ignored","names_resolve_to_local_addresses_that_reach_services::real":"ok","rule_domains_are_captured_by_the_full_node::sim":"ignored","rule_domains_are_captured_by_the_full_node::real":"ok","the_full_node_needs_a_valid_address_range::sim":"ignored","the_full_node_needs_a_valid_address_range::real":"ok","half_closed_connections_still_get_their_reply::sim":"ignored","half_closed_connections_still_get_their_reply::real":"ok","udp_services_are_reachable_through_the_full_node::sim":"ignored","udp_services_are_reachable_through_the_full_node::real":"ok","device_address_reaches_group_tcp_and_udp_ports_through_the_full_node::sim":"ignored","device_address_reaches_group_tcp_and_udp_ports_through_the_full_node::real":"ok"},"drive_sync":{"commits_are_replicated_to_the_storage_device::sim":"ok","commits_are_replicated_to_the_storage_device::real":"ok","other_devices_read_on_demand::sim":"ok","other_devices_read_on_demand::real":"ok","diverged_heads_are_reported_and_merged::sim":"ok","diverged_heads_are_reported_and_merged::real":"ok","agents_need_grants_for_workspaces::sim":"ok","agents_need_grants_for_workspaces::real":"ok","merging_diverged_heads_keeps_empty_directories::sim":"ok","merging_diverged_heads_keeps_empty_directories::real":"ok","workspace_discovery_is_read_only_and_distinguishes_unknown::sim":"ok","workspace_discovery_is_read_only_and_distinguishes_unknown::real":"ok","agents_on_one_device_keep_their_changes_apart::sim":"ok","agents_on_one_device_keep_their_changes_apart::real":"ok","two_agents_changing_one_file_get_a_conflict_not_a_lost_update::sim":"ok","two_agents_changing_one_file_get_a_conflict_not_a_lost_update::real":"ok"},"drive_prefetch":{"reads_are_recorded_into_a_prefetch_list::sim":"ok","reads_are_recorded_into_a_prefetch_list::real":"ok","a_new_device_prefetches_what_was_recorded::sim":"ok","a_new_device_prefetches_what_was_recorded::real":"ok","prefetch_and_record_need_grants::sim":"ok","prefetch_and_record_need_grants::real":"ok"},"recover":{"recover_admin_on_a_member::sim":"ok","recover_admin_on_a_member::real":"ok","recover_refuses_bad_input::sim":"ok","recover_refuses_bad_input::real":"ok","recovered_admin_revokes_an_unlisted_agent::sim":"ok","recovered_admin_revokes_an_unlisted_agent::real":"ok"},"mcp":{"mcp_lists_all_full_tools::sim":"ok","mcp_lists_all_full_tools::real":"ok","mcp_drive_read_write_commit_and_binary::sim":"ok","mcp_drive_read_write_commit_and_binary::real":"ok","mcp_services_diagnostics_and_agent_least_privilege::sim":"ok","mcp_services_diagnostics_and_agent_least_privilege::real":"ok","mcp_network_diagnostics_are_read_only::sim":"ok","mcp_network_diagnostics_are_read_only::real":"ok","mcp_drive_sync_merge_history::sim":"ok","mcp_drive_sync_merge_history::real":"ok"},"session_restart":{"session_survives_daemon_restart::sim":"ignored","session_survives_daemon_restart::real":"ok","session_kill_and_exit_while_daemon_is_down::sim":"ignored","session_kill_and_exit_while_daemon_is_down::real":"ok","session_is_restored_after_device_reboot::sim":"ignored","session_is_restored_after_device_reboot::real":"ok","authority_offline_target_native_rpc_restart::sim":"ignored","authority_offline_target_native_rpc_restart::real":"ok"},"open":{"open_shows_a_web_service_in_the_browser::sim":"ignored","open_shows_a_web_service_in_the_browser::real":"ok","open_refuses_what_it_cannot_show::sim":"ignored","open_refuses_what_it_cannot_show::real":"ok"},"vault":{"vault_encrypts_and_syncs_only_to_authorized_devices::sim":"ok","vault_encrypts_and_syncs_only_to_authorized_devices::real":"ok","vault_enforces_per_entry_agent_grants_and_audits_every_read::sim":"ok","vault_enforces_per_entry_agent_grants_and_audits_every_read::real":"ok","revoking_device_lists_vault_entries_needing_rotation::sim":"ok","revoking_device_lists_vault_entries_needing_rotation::real":"ok","recovered_admin_collects_vault_entries_from_members::sim":"ok","recovered_admin_collects_vault_entries_from_members::real":"ok","member_keeps_vault_entries_the_recovered_admin_has_not_seen::sim":"ok","member_keeps_vault_entries_the_recovered_admin_has_not_seen::real":"ignored"},"web_service":{"web_reaches_a_published_web_service::sim":"ok","web_reaches_a_published_web_service::real":"ok","web_service_needs_a_grant::sim":"ok","web_service_needs_a_grant::real":"ok"},"network_runtime":{"route_import_saves_lkg_and_rollback_restores::sim":"ok","route_import_saves_lkg_and_rollback_restores::real":"ok","route_audit_reports_shadowed_rules_via_ctl::sim":"ok","route_audit_reports_shadowed_rules_via_ctl::real":"ok"},"n6_http_rewrite":{"http_proxy_map_local_redirect_and_fault_inject::sim":"ok","http_proxy_map_local_redirect_and_fault_inject::real":"ok"},"web_approval":{"web_login_with_approval_grant_approves_once::sim":"ok","web_login_with_approval_grant_approves_once::real":"ok","web_denial_carries_its_note_and_first_decision_wins::sim":"ok","web_denial_carries_its_note_and_first_decision_wins::real":"ok","web_login_without_approval_grant_cannot_decide::sim":"ok","web_login_without_approval_grant_cannot_decide::real":"ok"},"exit_policy":{"policy_picks_an_exit_in_the_region_and_never_drifts::sim":"ok","policy_picks_an_exit_in_the_region_and_never_drifts::real":"ok","fixed_exit_requires_a_stable_identity::sim":"ok","fixed_exit_requires_a_stable_identity::real":"ok","exit_policies_are_validated::sim":"ok","exit_policies_are_validated::real":"ok"}}
PINS={"scenarios":"2ffa46cef175f6dbbafe66d1cfb7460ef2818e61","agent":"fd7bd5daa34e7b8f135f3674c4b2b5c9bc2dc704","anchor":"dd1d90c14f72c366296a39bc478e247a3db679d9","proxy":"02d33d51421d7d959af8e87ac84c1f1ae1782446","fullnode":"42d9677b30fd5216f507d77c7fc74bc2f5695633","drive_sync":"4535ea6170c3e3b871c93be64b15fc93ce9ab851","drive_prefetch":"13b8ab37e3e9b0dbd9124cdc7a800b7a445ba447","recover":"940b82d1406fe19bf77c7063c58e5860b2dd5fd7","mcp":"4cb9c6281ac354062368682f8c1e0a8088801c07","session_restart":"e9b38e0c4f1eab21016ff4507155664ae9ba4b12","open":"0369dfaa7dd04a843d458af59abc4c12a91dbb11","vault":"00420e05323cf2bbe0f765654065e2b5c571396a","web_service":"ece5fc6560915fe3d8b0e3ef37381706a00d64cd","network_runtime":"1bb1a66177c01cf052523988cd8a0da694aa0b4f","n6_http_rewrite":"a71d07445879f3cb3097fbf68691df68e88062a9","web_approval":"5438447dca28106955e932b6d81520d2fdb222e3","exit_policy":"b6aeb437d744e696464bc7fe9d1b2fbf42317a67"}
OTHER_PINS={"tools/ci.sh":"6b175892c9dddfb6921e9723bad2073ccdc4bda3","tools/ci_shards.py":"aa16f8499ab180e12cbe7863f67c2606660ebff0","crates/nexus-testkit/src/lib.rs":"e2b67515606a33e7d861af745f69225415db8aeb","crates/nexus-testkit/tests/network_runtime.rs":"78273e62481fbbc48c532f48e0ec08610177b35e","crates/nexus-testkit/tests/n3_dns_runtime.rs":"c9f355b8aa1fea150fc7f822083e5edcfe0ec3c2","Cargo.toml":"125c931b46e6d5be4625cccb54767893d19b7fd5","Cargo.lock":"8b0d873b3ba74fee503f437bafde1611eea2d7aa","tools/ci_grouped_workspace.py":"87e4cf05db33cdcafc9e99bd71ef6d6cb08e42cf"}
MANIFEST_PIN="7551f756ea7ec3e8a21a43e5daae46e7b9355a72"
# Actual default-member metadata run 52387975430/162044991107.
DEFAULT_MEMBERS=["nexus-android","nexus-cli","nexus-core-proto","nexus-dataplane","nexus-drive-core","nexus-fabric","nexus-fabric-iroh","nexus-fabric-sim","nexus-mesh","nexus-mesh-core","nexus-mobile-core","nexus-net-core","nexus-proxy","nexus-proxy-core","nexus-runtime","nexus-sys","nexus-sys-real","nexus-sys-sim","nexus-term-proto","nexus-testkit","nexus-web","nexus-web-core","nexus-web-ssh","nexus-wire"]
EXTERNAL={"nexus-core-proto/anchor":{"rosters_saved_before_anchors_still_load_and_verify":"ok","the_anchor_is_covered_by_the_signature":"ok","anchors_must_be_https_except_on_this_machine":"ok"},"nexus-net-core/proxy":{"the_first_byte_tells_socks5_from_http":"ok","socks5_greeting_and_connect":"ok","http_proxy_requests":"ok","internal_names_go_to_services_and_rules_decide_the_rest":"ok","parsers_never_panic":"ok","cidr_matches_by_prefix":"ok"},"nexus-net-core/network_runtime":{"domain_exact_does_not_match_subdomains":"ok","audit_detects_shadowed_duplicate_and_invalid_rules":"ok","clash_import_parses_supported_subset_and_reports_skipped":"ok","clash_import_never_silently_downgrades_unmapped_proxy_to_direct":"ok","app_policy_always_includes_self_and_sanitizes":"ok","power_policy_defaults_to_balanced_without_cellular_keepalive":"ok","status_poll_and_busy_backoff_follow_power_mode":"ok","target_parse_rejects_invalid_hosts_and_zero_port":"ok","audit_rules_flags_overbroad_and_loopback_reject_is_protected":"ok","probe_failure_backoff_starts_at_15s_doubles_and_caps_at_5min":"ok","transit_auto_tick_follows_power_mode_and_desktop_stays_5s":"ok"},"nexus-net-core/n6_http_rewrite":{"map_local_returns_mock_without_touching_unmatched_hosts":"ok","redirect_target_and_header_modification_rewrite_correctly":"ok","fault_inject_and_body_size_budget_are_enforced":"ok"},"nexus-testkit/network_runtime":{"exit_datagram_forwards_udp_rejects_loopback_and_never_falls_back_to_direct":"ok"}}
OTHER_PINS.update({
 "crates/nexus-core-proto/tests/anchor.rs":"9635b74054480edd3c10981c3ece01df49013c49",
 "crates/nexus-net-core/tests/proxy.rs":"ac2450440c69804737c1dedb14fa49048d0edc19",
 "crates/nexus-net-core/tests/network_runtime.rs":"98e3c13f11573850daeb0646267089084aa78531",
 "crates/nexus-net-core/tests/n6_http_rewrite.rs":"7e3b698197bc6be2ed3b7e428df65d058443550c",
})
KEEP={"anchor","proxy","network_runtime","n6_http_rewrite"}
AGGREGATE=[n for n in ORIGINAL if n not in KEEP]
RESIDUAL=core.RESIDUAL
need=core.need
capture=core.capture
inventory=core.inventory

def selected(statuses):
    return {n:v for n,v in statuses.items() if "sim" in n}
def prefixed(module,statuses):
    return {module+"::"+n:v for n,v in statuses.items()}
def ignored(statuses):
    return {n for n,v in statuses.items() if v=="ignored"}
def full_group_inventory():
    rows={n:v for m in AGGREGATE for n,v in prefixed(m,FULL[m]).items()}
    need(len(rows)==sum(len(FULL[m]) for m in AGGREGATE),"grouped name collision")
    return rows
def group_filters(module):
    names=sorted(prefixed(module,selected(FULL[module])))
    need(module in AGGREGATE and names,"empty or foreign grouped filter")
    # libtest substring filters are not prefix filters. In particular
    # "agent::" matches recover::recovered_admin_revokes_an_unlisted_agent::sim.
    # Rust 1.101.0 libtest ORs multiple positional filters under --exact.
    return ["--exact",*names]
def checked_inventory(text,want,kind,context):
    try:actual=inventory(text)
    except ValueError:
        print("L2_A_LIST_PARSE_FAILURE "+json.dumps({**context,"listing":kind},sort_keys=True),file=sys.stderr,flush=True)
        raise
    if actual!=want:
        print("L2_A_LIST_DIFF "+json.dumps({**context,"listing":kind,
            "missing":sorted(want-actual),"extra":sorted(actual-want)},sort_keys=True),file=sys.stderr,flush=True)
    need(actual==want,kind+" listing drift")
def parse_results(text,expected,full_count):
    rows=re.findall(r"(?m)^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED|ignored(?:, [^\n]*)?)$",text)
    actual={n:("ignored" if v.startswith("ignored") else v) for n,v in rows}
    need(len(rows)==len(expected) and len(actual)==len(rows) and actual==expected,"test result names/status drift")
    summaries=re.findall(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",text)
    need(len(summaries)==1 and tuple(map(int,summaries[0]))==(len(expected)-len(ignored(expected)),0,len(ignored(expected)),0,full_count-len(expected)),"test counts drift")
    # No positive evidence from an empty selection other than explicit, known testkit pool.
    return actual
def checked_run(exe,filters,full,expect,env,cwd,context):
    cmd=[str(exe),*filters]
    for kind,fl,want in (("selected",[],set(expect)),("selected-ignored",["--ignored"],ignored(expect))):
        checked_inventory(capture(cmd+fl+["--list","--format","terse"],env=env,cwd=cwd),want,kind,context)
    p=subprocess.run(cmd+["--format","pretty"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env=env,cwd=cwd,timeout=900)
    if p.returncode: print(p.stdout[-12000:],file=sys.stderr)
    need(p.returncode==0,"original test invocation failed")
    return parse_results(p.stdout,expect,len(full))
def selftest():
    need(len(ORIGINAL)==17 and len(AGGREGATE)==13,"target inventory")
    full=sum(len(v) for v in FULL.values())
    sim=sum(len(selected(v)) for v in FULL.values())
    i=sum(len(ignored(selected(v))) for v in FULL.values())
    need((full,sim,i)==(183,92,18),"source inventory constants")
    group=full_group_inventory()
    for module in AGGREGATE:
        filt=group_filters(module)
        expect=prefixed(module,selected(FULL[module]))
        need(filt[0]=="--exact" and len(filt[1:])==len(set(filt[1:])) and set(filt[1:])==set(expect),"exact grouped filter mapping")
        need({n:v for n,v in group.items() if n in filt[1:]}==expect,"exact grouped result mapping")
    old_agent={n for n in group if "agent::" in n and "::real" not in n}
    want_agent=set(prefixed("agent",selected(FULL["agent"])))
    need(old_agent-want_agent=={"recover::recovered_admin_revokes_an_unlisted_agent::sim"} and not want_agent-old_agent,"negative substring collision fixture")
    need(len(EXTERNAL)==5 and sum(len(v) for v in EXTERNAL.values())==24 and all(not selected(v) for v in EXTERNAL.values()),"external zero-filter inventory")
    need(set(n.split("/")[1] for n in EXTERNAL)==KEEP,"duplicate-name retain inventory")
    want={"a::sim":"ok","b::sim":"ignored"}
    good="test a::sim ... ok\ntest b::sim ... ignored, reason\ntest result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out;"
    need(parse_results(good,want,4)==want,"parser")
    for bad in (good.replace("... ok","... FAILED"),good.replace("... ignored, reason","... ok"),good.replace("test a::sim ... ok\n",""),good+"\n"+good,good.replace("2 filtered out","1 filtered out"),good.replace("1 passed","0 passed")):
        try:parse_results(bad,want,4)
        except ValueError:continue
        raise ValueError("bad result accepted")
    need(parse_results("test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;",{},1)=={},"known empty filter")
    import copy
    one={"results":{"nexus-cli/unit":want},"residual_results":{n:{case:"ok"} for n,case in RESIDUAL.items()}}
    validate_pair_results(one,copy.deepcopy(one),one["results"])
    for edit in ("drop","ignore","residual","extra"):
        mutant=copy.deepcopy(one)
        if edit=="drop":del mutant["results"]["nexus-cli/unit"]["a::sim"]
        if edit=="ignore":mutant["results"]["nexus-cli/unit"]["a::sim"]="ignored"
        if edit=="residual":mutant["residual_results"]["network_runtime"]={}
        if edit=="extra":mutant["results"]["nexus-cli/unit"]["extra::sim"]="ok"
        try:validate_pair_results(one,mutant,one["results"])
        except ValueError:continue
        raise ValueError("bad receipt pair accepted")
    # Recreate the actual metadata schema (not success evidence) and mutate identities.
    import contextlib,io
    raw={"workspace_default_members":DEFAULT_MEMBERS[:],"packages":[]}
    for pkg in DEFAULT_MEMBERS:
        targets=(ORIGINAL+[GROUP] if pkg=="nexus-cli" else [n.split("/")[1] for n in EXTERNAL if n.startswith(pkg+"/")])
        raw["packages"].append({"id":pkg,"name":pkg,"version":"0.6.13","manifest_path":str(ROOT/"crates"/pkg/"Cargo.toml"),
          "targets":[{"kind":["test"],"name":n,"src_path":str(ROOT/"crates"/pkg/("ci/grouped_l2_a.rs" if n==GROUP else "tests/"+n+".rs"))} for n in targets]})
    with contextlib.redirect_stdout(io.StringIO()):
        need(len(metadata_inventory(raw)[-1])==23,"metadata inventory fixture")
        for edit in ("missing","extra","feature","duplicate","default"):
            bad=copy.deepcopy(raw)
            net=next(p for p in bad["packages"] if p["id"]=="nexus-net-core")
            if edit=="missing":net["targets"].pop()
            if edit=="extra":net["targets"].append({"kind":["test"],"name":"agent","src_path":str(ROOT/"crates/nexus-net-core/tests/agent.rs")})
            if edit=="feature":net["targets"][0]["required-features"]=["unexpected"]
            if edit=="duplicate":net["targets"].append(copy.deepcopy(net["targets"][0]))
            if edit=="default":bad["workspace_default_members"].remove("nexus-net-core")
            try:metadata_inventory(bad)
            except ValueError:continue
            raise ValueError("bad metadata accepted")
    zero={n+"/first":{} for n in EXTERNAL}
    pair={"results":zero,"residual_results":one["residual_results"]}
    bad=copy.deepcopy(pair);bad["results"].pop("nexus-core-proto/anchor/first")
    try:validate_pair_results(pair,bad,zero)
    except ValueError:pass
    else:raise ValueError("missing zero-selection invocation accepted")
    core.selftest()
    print("L2_A_INVENTORY_SELFTEST_PASS")

def metadata_inventory(raw):
    default=set(raw["workspace_default_members"])
    packages={p["id"]:p for p in raw["packages"] if p["id"] in default}
    byname={p["name"]:p["id"] for p in packages.values()}
    print("L2_A_DEFAULT_MEMBER_DIFF "+json.dumps({"missing":sorted(set(DEFAULT_MEMBERS)-set(byname)),"extra":sorted(set(byname)-set(DEFAULT_MEMBERS))}))
    need(len(byname)==len(packages)==len(default) and set(byname)==set(DEFAULT_MEMBERS),"default package identity")
    ids={pid:p["name"] for pid,p in packages.items()}
    cli,kit=byname["nexus-cli"],byname["nexus-testkit"]
    rows={}
    for p in packages.values():
        for t in p["targets"]:
            if t["kind"]!=["test"] or t["name"] not in ORIGINAL+[GROUP]:continue
            package=p["name"];n=t["name"];key=(p["id"],n)
            manifest=str(Path(p["manifest_path"]).resolve().relative_to(ROOT))
            src=str(Path(t["src_path"]).resolve().relative_to(ROOT))
            expected_src=f"crates/{package}/"+("ci/grouped_l2_a.rs" if n==GROUP else f"tests/{n}.rs")
            need(key not in rows and manifest==f"crates/{package}/Cargo.toml" and src==expected_src and p["version"]=="0.6.13" and not t.get("required-features",[]),"target source identity")
            rows[key]=src
    found=set(rows)
    expected={(cli,n) for n in ORIGINAL+[GROUP]}|{(byname[pkg],name) for pkg,name in (n.split("/") for n in EXTERNAL)}
    def safe(values):return sorted((ids[p],n) for p,n in values)
    print("L2_A_TARGET_IDENTITY_DIFF "+json.dumps({"missing":safe(expected-found),"extra":safe(found-expected),"found":safe(found)}))
    need(found==expected and len(found)==23,"original default-member target selection changed")
    return cli,kit,byname,sorted(found)
def metadata():
    return metadata_inventory(json.loads(capture(["cargo","metadata","--locked","--offline","--no-deps","--format-version","1"])))

def identity():
    need(core.git("status","--porcelain","--untracked-files=no")=="","tracked source dirty")
    # Workflow uses exact historical source with only diagnostic files + local manifest overlay.
    need(core.git("rev-parse","HEAD~6")==SOURCE and core.git("rev-parse","HEAD~5")=="c21ba967132374046e523394e9b8e15f7e7c120d" and core.git("rev-parse","HEAD~4")=="928e4959148209a6cfcfca471d7ca46707fa7d0a" and core.git("rev-parse","HEAD~3")=="f012a49c5aa03dacf84aa05029104c388ca53f31" and core.git("rev-parse","HEAD~2")=="4dd1e251f3bf50c745b6b9c8091dc789e94a3419","historical source identity changed")
    for n,sha in PINS.items():need(core.git("rev-parse","HEAD:crates/nexus-cli/tests/"+n+".rs")==sha,"source pin changed "+n)
    for p,sha in OTHER_PINS.items():need(core.git("rev-parse","HEAD:"+p)==sha,"source pin changed "+p)
    need(core.git("rev-parse","HEAD^:crates/nexus-cli/Cargo.toml")==MANIFEST_PIN,"base manifest changed")
    i=core.ident()
    cli,kit,byname,found=metadata()
    i.update(default_targets=found,cli_id=cli,kit_id=kit,package_ids=byname)
    return i

def compile_targets(argv,wanted,shared_omit):
    start=time.monotonic()
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=3600)
    if p.returncode: print(p.stderr[-12000:],file=sys.stderr)
    need(p.returncode==0,"Cargo build failed")
    raw=p.stdout
    wall=time.monotonic()-start
    seen={};owners={};built={};shared={};helpers=[]
    for line in raw.splitlines():
        row=json.loads(line)
        if row.get("reason")!="compiler-artifact":continue
        key,first=core.record_artifact(row,seen,owners)
        t=row["target"];ident=(row["package_id"],t["name"])
        test=t["kind"]==["test"] and row.get("executable")
        if test:
            need(ident in wanted,"unexpected executable test target "+str(ident))
            need(first and ident not in built and row["profile"]["test"] is True,"duplicate test artifact")
            exe=core.filespec(row["executable"])
            built[ident]=dict(exe,profile=row["profile"],features=row["features"],libs=core.libs(ROOT/exe["path"]),fresh=row["fresh"])
        elif first:
            if t["kind"]==["bin"] and t["name"]=="nexus" and row.get("executable"):
                helpers.append(core.filespec(row["executable"]))
            if ident not in shared_omit:
                shared[key]=[core.filespec(p) for p in sorted(row["filenames"])]
    need(set(built)==wanted,"selected executable inventory mismatch")
    return built,shared,helpers,wall

def inspect_full(exe,full,env,cwd,context):
    for kind,flags,want in (("full",[],set(full)),("full-ignored",["--ignored"],ignored(full))):
        checked_inventory(capture([str(exe),*flags,"--list","--format","terse"],env=env,cwd=cwd),want,kind,context)
def selector_selftest():
    # Compile only a tiny synthetic test executable with the EXACT pinned
    # libtest. This is selector verification, not production or L2 PASS evidence.
    need(capture(["rustc","--version"]).startswith("rustc 1.101.0 "),"selector compiler drift")
    group=full_group_inventory()
    tree={}
    for name,status in group.items():
        parts=name.split("::")
        need(all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",p) for p in parts),"unsafe synthetic name")
        branch=tree
        for p in parts[:-1]:
            branch=branch.setdefault(p,{})
            need(isinstance(branch,dict),"synthetic module collision")
        need(parts[-1] not in branch,"synthetic test collision")
        branch[parts[-1]]=status
    def emit(branch):
        lines=[]
        for name,v in sorted(branch.items()):
            if isinstance(v,dict):
                lines.extend(["mod "+name+" {",*emit(v),"}"])
            else:
                lines.extend(["#[test]"]+(["#[ignore]"] if v=="ignored" else [])+["fn "+name+"() {}"])
        return lines
    with tempfile.TemporaryDirectory(prefix="nxl2-selector-",dir="/tmp") as d:
        src=Path(d)/"selector.rs";exe=Path(d)/"selector"
        src.write_text("\n".join(emit(tree))+"\n")
        env=dict(os.environ,TMPDIR=d)
        capture(["rustc","--edition=2021","--test",str(src),"-o",str(exe)],env=env,cwd=d,timeout=60)
        inspect_full(exe,group,env,d,{"arm":"synthetic","package":"selector","module":"all","filters":[]})
        # Actual old libtest filter must demonstrate the known counterexample.
        old=["agent::","--skip","::real"]
        actual=inventory(capture([str(exe),*old,"--list","--format","terse"],env=env,cwd=d))
        expect=set(prefixed("agent",selected(FULL["agent"])))
        need(actual==expect|{"recover::recovered_admin_revokes_an_unlisted_agent::sim"},"old substring collision not reproduced")
        selected_total=0
        for module in AGGREGATE:
            filters=group_filters(module)
            expect=prefixed(module,selected(FULL[module]))
            context={"arm":"synthetic","package":"selector","module":module,"filters":filters}
            for kind,flag,want in (("selected",[],set(expect)),("selected-ignored",["--ignored"],ignored(expect))):
                checked_inventory(capture([str(exe),*filters,*flag,"--list","--format","terse"],env=env,cwd=d),want,kind,context)
            selected_total+=len(expect)
        print("L2_A_LIBTEST_EXACT_SELECTOR_SELFTEST_PASS "+json.dumps({"module_count":len(AGGREGATE),
            "selected":selected_total,"old_extra":"recover::recovered_admin_revokes_an_unlisted_agent::sim",
            "diagnostic_only":True},sort_keys=True),flush=True)

def frozen_run(spec,full,expect,filters,cwd,context):
    exe=ROOT/spec["path"]
    need(core.digest(exe)==spec["sha"],"test artifact changed before run")
    with tempfile.TemporaryDirectory(prefix="nxl2a-",dir="/tmp") as d:
        env=dict(os.environ,TMPDIR=d)
        inspect_full(exe,full,env,cwd,context)
        before=time.monotonic()
        result=checked_run(exe,filters,full,expect,env,cwd,context)
        sec=time.monotonic()-before
    need(core.digest(exe)==spec["sha"],"test artifact changed after run")
    return result,sec
def run(arm,output,warm=False):
    i=identity()
    need(not (ROOT/"target").exists(),"cold target required")
    need(i["registry_cache_hit"] in ("true","false"),"cache observation missing")
    need(all(not i["env"][k] for k in ("NEXUS_SIM_SEED","NEXUS_SIM_SEEDS","RUST_TEST_THREADS","RUSTFLAGS","RUSTC_WRAPPER","LD_PRELOAD","LD_LIBRARY_PATH")),"ambient execution override")
    start=time.monotonic()
    preamble=None
    if warm:
        argv_pre=["cargo","build","--quiet","-p","nexus-cli","--bin","nexus"]
        before=time.monotonic()
        capture(argv_pre,timeout=2700)
        h=ROOT/"target/debug/nexus"
        preamble={"argv":argv_pre,"wall_s":time.monotonic()-before,"helper":core.filespec(h),"libs":core.libs(h)}
        need(identity()==i,"formal helper preamble changed tracked identity")
    cli,kit=i["cli_id"],i["kit_id"];group=arm=="grouped"
    names=[GROUP]+[n for n in ORIGINAL if n in KEEP] if group else ORIGINAL
    byname=i["package_ids"]
    wanted={(cli,n) for n in names}|{(byname[pkg],name) for pkg,name in (n.split("/") for n in EXTERNAL)}
    need(len(wanted)==(10 if group else 22),"first compile inventory")
    argv=["cargo","test","--locked"]+[x for n in names for x in ("--test",n)]+["--no-run","--message-format=json","--timings"]
    built,shared,helpers,compile_s=compile_targets(argv,wanted,set())
    need(all(not v["fresh"] for v in built.values()),"test artifact stale")
    need(len(helpers)==1,"helper binary identity")
    helper=helpers[0]
    if preamble is not None:
        preamble["post_helper"]=helper
        preamble["post_libs"]=core.libs(ROOT/helper["path"])
        preamble["helper_changed"]=preamble["helper"]!=helper
    full_group=full_group_inventory()
    results={};runs=[]
    for n in ORIGINAL:
        need(core.digest(ROOT/helper["path"])==helper["sha"],"helper drift")
        use_group=group and n in AGGREGATE
        full=full_group if use_group else FULL[n]
        expect=prefixed(n,selected(FULL[n])) if use_group else selected(FULL[n])
        filters=group_filters(n) if use_group else ["sim"]
        context={"arm":arm,"package":"nexus-cli","module":n,"filters":filters}
        actual,sec=frozen_run(built[(cli,GROUP if use_group else n)],full,expect,filters,ROOT/"crates/nexus-cli",context)
        results["nexus-cli/"+n]={k.removeprefix(n+"::") if use_group else k:v for k,v in actual.items()}
        runs.append({"module":n,"package":"nexus-cli","filters":filters,"wall_s":sec})
    # Original first workspace command also selects five duplicate-name integrations
    # from other packages. Preserve compile and actual zero-selection invocations.
    for key,full in EXTERNAL.items():
        pkg,n=key.split("/")
        want=selected(full)
        need(want=={},"source-pinned external sim selection is not empty")
        actual,sec=frozen_run(built[(byname[pkg],n)],full,want,["sim"],ROOT/"crates"/pkg,{"arm":arm,"package":pkg,"module":n,"filters":["sim"]})
        need(actual=={},"external actual sim selection must be empty")
        results[key+"/first"]=actual
        runs.append({"module":n,"package":pkg,"filters":["sim"],"wall_s":sec})
    # Preserve exact second command; first Testkit target is now a measured fresh/cache-reused compile artifact, NOT a reused PASS.
    residual_argv=["cargo","test","--locked","-p","nexus-testkit","--test","network_runtime","--test","n3_dns_runtime","--no-run","--message-format=json","--timings"]
    residual,_,_,residual_compile=compile_targets(residual_argv,{(kit,n) for n in RESIDUAL},set())
    residual_results={}
    for n,case in RESIDUAL.items():
        want={case:"ok"};artifact=residual[(kit,n)]
        actual,sec=frozen_run(artifact,want,want,[],ROOT/"crates/nexus-testkit",{"arm":arm,"package":"nexus-testkit","module":n+"/residual","filters":[]})
        residual_results[n]=actual
    need(core.digest(ROOT/helper["path"])==helper["sha"],"helper drift after residual")
    need(identity()==i,"identity drift")
    rec={"arm":arm,"identity":i,"argv":argv,"compile_s":compile_s,"wall_s":time.monotonic()-start,
         "helper":helper,"selected":{p+"|"+n:v for (p,n),v in built.items()},"shared":shared,
         "runs":runs,"results":results,"residual_argv":residual_argv,
         "residual":{n:dict(v) for (_,n),v in residual.items()},"residual_compile_s":residual_compile,
         "residual_results":residual_results,"diagnostic_only":True,"reuse_authorized":False}
    if preamble is not None: rec["formal_helper_preamble"]=preamble
    Path(output).write_text(json.dumps(rec,sort_keys=True))
def validate_pair_results(t,g,wanted):
    need(t["results"]==g["results"]==wanted,"complete first lane results drift")
    need(t["residual_results"]==g["residual_results"]=={n:{case:"ok"} for n,case in RESIDUAL.items()},"residual results drift")
def verify(a,b,out):
    t,g=[json.loads(Path(p).read_text()) for p in (a,b)]
    need(t["arm"]=="traditional" and g["arm"]=="grouped" and t["identity"]==g["identity"],"foreign experiment")
    need(t["identity"]["head"]==core.git("rev-parse","HEAD") and t["identity"]["tree"]==core.git("rev-parse","HEAD^{tree}") and t["identity"]["run_id"]==os.environ["GITHUB_RUN_ID"],"foreign receipt")
    cli,kit=t["identity"]["cli_id"],t["identity"]["kit_id"]
    byname=t["identity"]["package_ids"]
    shared_names={cli+"|"+n for n in KEEP}|{byname[pkg]+"|"+name for pkg,name in (n.split("/") for n in EXTERNAL)}
    need(len(shared_names)==9,"untouched executable identity count")
    need(set(t["selected"])=={cli+"|"+n for n in ORIGINAL}|shared_names,"traditional executable inventory")
    need(set(g["selected"])=={cli+"|"+GROUP}|shared_names,"grouped executable inventory")
    need(t["shared"]==g["shared"] and t["helper"]==g["helper"],"shared build units changed")
    for n in shared_names:need(t["selected"][n]==g["selected"][n],"untouched executable changed")
    for n in AGGREGATE:
        for attr in ("profile","features","libs"):
            need(t["selected"][cli+"|"+n][attr]==g["selected"][cli+"|"+GROUP][attr],"aggregate profile/features/runtime drift")
    wanted={"nexus-cli/"+n:selected(FULL[n]) for n in ORIGINAL}
    wanted.update({n+"/first":selected(full) for n,full in EXTERNAL.items()})
    validate_pair_results(t,g,wanted)
    need(t["residual"]==g["residual"] and t["residual_argv"]==g["residual_argv"],"residual artifact/command drift")
    for r in(t,g):
        need(r["diagnostic_only"] is True and r["reuse_authorized"] is False,"unexpected evidence policy")
        expected_runs=[("nexus-cli",n,group_filters(n) if r["arm"]=="grouped" and n in AGGREGATE else ["sim"]) for n in ORIGINAL]+[(p,n,["sim"]) for p,n in (key.split("/") for key in EXTERNAL)]
        need([(x["package"],x["module"],x["filters"]) for x in r["runs"]]==expected_runs,"invocation inventory")
    s={"status":"PASS","diagnostic_only":True,"production_eligible":False,"reuse_authorized":False,
      "selected":92,"ignored":18,"actual_sim":74,"actual_residual":2,"actual_fresh_per_arm":76,"known_zero_sim_targets":5,
      "compile_s":{r["arm"]:r["compile_s"] for r in (t,g)},"residual_compile_s":{r["arm"]:r["residual_compile_s"] for r in(t,g)},
      "wall_s":{r["arm"]:r["wall_s"] for r in(t,g)},"test_binaries_first":{r["arm"]:len(r["selected"]) for r in(t,g)}}
    Path(out).write_text(json.dumps(s,sort_keys=True))
    print(json.dumps(s,sort_keys=True))

def verify_warm(a,b,out):
    # Use all existing complete-result and artifact equality checks first.
    verify(a,b,out)
    t,g=[json.loads(Path(p).read_text()) for p in (a,b)]
    expected=["cargo","build","--quiet","-p","nexus-cli","--bin","nexus"]
    p,q=[r["formal_helper_preamble"] for r in (t,g)]
    for r,w in ((t,p),(g,q)):
        need(w["argv"]==expected and 0<w["wall_s"]<=2700,"formal helper preamble evidence")
        need(w["post_helper"]==r["helper"] and w["helper_changed"]==(w["helper"]!=w["post_helper"]),"helper transition drift")
        need(w["helper"]["path"]=="target/debug/nexus" and w["post_helper"]["path"]=="target/debug/nexus","helper path identity")
    need({k:v for k,v in p.items() if k!="wall_s"}=={k:v for k,v in q.items() if k!="wall_s"},"warm helper transition differs")
    summary=json.loads(Path(out).read_text())
    summary.update(status="WARM_COMPATIBILITY_PASS",formal_helper_preamble=True,
        helper_transition={k:v for k,v in p.items() if k!="wall_s"},
        preamble_wall_s={r["arm"]:w["wall_s"] for r,w in ((t,p),(g,q))},
        note="one same-runner warm compatibility pair; no cold/warm speed inference, no production promotion")
    Path(out).write_text(json.dumps(summary,sort_keys=True))
    print(json.dumps(summary,sort_keys=True))

FAIL_CASE="node_reports_itself::sim"
FAIL_MARKER="NEXUS_L2A_DELIBERATE_FAILURE"
FAIL_SOURCE=ROOT/"crates/nexus-cli/tests/scenarios.rs"
def parse_deliberate_failure(text,expected,full_count,failed):
    rows=re.findall(r"(?m)^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED|ignored(?:, [^\n]*)?)$",text)
    actual={n:("ignored" if v.startswith("ignored") else v) for n,v in rows}
    wanted=dict(expected); need(wanted.get(failed)=="ok","deliberate failure target not selected")
    wanted[failed]="FAILED"
    need(len(rows)==len(expected) and len(actual)==len(rows) and actual==wanted,"deliberate failure outcome drift")
    summaries=re.findall(r"(?m)^test result: FAILED\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",text)
    ignore=len(ignored(expected))
    need(len(summaries)==1 and tuple(map(int,summaries[0]))==(len(expected)-ignore-1,1,ignore,0,full_count-len(expected)),"deliberate failure counts drift")
    need(FAIL_MARKER in text,"failure is not the deliberate assertion")
    return actual

def failure_probe(out):
    # Real existing integration scenario executed against simulated Nexus
    # World. The intentional assertion mutation is local to this job and
    # never becomes a repository commit or weakens the healthy test.
    i=identity()
    need(not (ROOT/"target").exists(),"cold failure-probe target required")
    old=FAIL_SOURCE.read_bytes()
    marker=b'assert_eq!(v["schema"], 3);'
    replacement=b'assert_eq!(v["schema"], 4, "NEXUS_L2A_DELIBERATE_FAILURE");'
    need(old.count(marker)==1 and core.git("hash-object",str(FAIL_SOURCE))==PINS["scenarios"],"mutation source drift")
    changed=old.replace(marker,replacement)
    try:
        FAIL_SOURCE.write_bytes(changed)
        need(core.git("diff","--name-only")=="crates/nexus-cli/tests/scenarios.rs","deliberate mutation scope drift")
        mutation_blob=core.git("hash-object",str(FAIL_SOURCE))
        # One bounded compile of only the two actual test executables. No
        # full-CI repetitions or fabricated success from failure artifacts.
        argv=["cargo","test","--locked","-p","nexus-cli","--test","scenarios","--test",GROUP,"--no-run","--message-format=json","--timings"]
        wanted={(i["cli_id"],n) for n in ("scenarios",GROUP)}
        built,_,helpers,compile_s=compile_targets(argv,wanted,set())
        need(len(helpers)==1 and all(not v["fresh"] for v in built.values()),"failure compile evidence")
        helper=helpers[0];results={}
        for name,target,full,expect,filters,failed in (
            ("traditional","scenarios",FULL["scenarios"],selected(FULL["scenarios"]),["sim"],FAIL_CASE),
            ("grouped",GROUP,full_group_inventory(),prefixed("scenarios",selected(FULL["scenarios"])),group_filters("scenarios"),"scenarios::"+FAIL_CASE)):
            spec=built[(i["cli_id"],target)];exe=ROOT/spec["path"]
            need(core.digest(exe)==spec["sha"] and core.digest(ROOT/helper["path"])==helper["sha"],"failure artifact drift")
            context={"arm":name,"module":"scenarios","filters":filters}
            with tempfile.TemporaryDirectory(prefix="nxl2-failure-",dir="/tmp") as d:
                env=dict(os.environ,TMPDIR=d);cwd=ROOT/"crates/nexus-cli"
                inspect_full(exe,full,env,cwd,context)
                for kind,flag,want in (("selected",[],set(expect)),("selected-ignored",["--ignored"],ignored(expect))):
                    checked_inventory(capture([str(exe),*filters,*flag,"--list","--format","terse"],env=env,cwd=cwd),want,kind,context)
                p=subprocess.run([str(exe),*filters,"--format","pretty"],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,env=env,cwd=cwd,timeout=300)
                need(p.returncode==101,"actual libtest did not report failure")
                result=parse_deliberate_failure(p.stdout,expect,len(full),failed)
            need(core.digest(exe)==spec["sha"] and core.digest(ROOT/helper["path"])==helper["sha"],"failure artifact changed")
            results[name]={"exit":p.returncode,"results":{k.removeprefix("scenarios::") if name=="grouped" else k:v for k,v in result.items()},
                "failed":FAIL_CASE,"deliberate_marker":True,"artifact":spec,"filters":filters}
        need(results["traditional"]["results"]==results["grouped"]["results"],"failure detection inequivalent")
        need(core.git("diff","--name-only")=="crates/nexus-cli/tests/scenarios.rs" and core.git("hash-object",str(FAIL_SOURCE))==mutation_blob,"mutation changed")
        report={"status":"DELIBERATE_FAILURE_DETECTED_BOTH","diagnostic_only":True,"production_eligible":False,"reuse_authorized":False,
            "identity":i,"mutation":{"path":"crates/nexus-cli/tests/scenarios.rs","original_blob":PINS["scenarios"],"modified_blob":mutation_blob,"marker":FAIL_MARKER},
            "argv":argv,"compile_s":compile_s,"helper":helper,"arms":results}
    finally:
        FAIL_SOURCE.write_bytes(old)
    need(identity()==i,"failure source restoration drift")
    Path(out).write_text(json.dumps(report,sort_keys=True))
    print(json.dumps(report,sort_keys=True))

def failure_parser_selftest():
    expect={"a::sim":"ok","b::sim":"ignored","c::sim":"ok"}
    good="test a::sim ... FAILED\ntest b::sim ... ignored, reason\ntest c::sim ... ok\n"+FAIL_MARKER+"\ntest result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 2 filtered out;"
    need(parse_deliberate_failure(good,expect,5,"a::sim")=={"a::sim":"FAILED","b::sim":"ignored","c::sim":"ok"},"deliberate parser selftest")
    for bad in (good.replace(FAIL_MARKER,"other"),good.replace("a::sim ... FAILED","a::sim ... ok"),good.replace("1 failed","0 failed"),good.replace("c::sim ... ok","c::sim ... FAILED"),good+good):
        try:parse_deliberate_failure(bad,expect,5,"a::sim")
        except ValueError:continue
        raise ValueError("bad deliberate failure evidence accepted")
    print("DELIBERATE_FAILURE_PARSER_SELFTEST_PASS")

if __name__=="__main__":
    if sys.argv[1:]==["selftest"]:selftest()
    elif sys.argv[1:]==["selector-selftest"]:selector_selftest()
    elif len(sys.argv)==3 and sys.argv[1] in ("traditional","grouped"):run(*sys.argv[1:])
    elif len(sys.argv)==5 and sys.argv[1]=="compare":verify(*sys.argv[2:])
    elif len(sys.argv)==3 and sys.argv[1] in ("warm-traditional","warm-grouped"):run(sys.argv[1].removeprefix("warm-"),sys.argv[2],warm=True)
    elif len(sys.argv)==5 and sys.argv[1]=="compare-warm":verify_warm(*sys.argv[2:])
    elif len(sys.argv)==3 and sys.argv[1]=="failure-probe":failure_probe(sys.argv[2])
    elif sys.argv[1:]==["failure-parser-selftest"]:failure_parser_selftest()
    else:raise SystemExit("invalid mode")
