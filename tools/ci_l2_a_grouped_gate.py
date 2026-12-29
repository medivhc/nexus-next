#!/usr/bin/env python3
"""Opt-in formal L2-A gate; never reuses PASS, default CI remains unchanged."""
import json,os,re,subprocess,sys,tempfile,time
from pathlib import Path
import ci_grouped_workspace as core
ROOT=Path.cwd().resolve()
FEATURE="ci-l2-a-formal"
GROUP="ci_grouped_l2_a"
ORIGINAL=["scenarios","agent","anchor","proxy","fullnode","drive_sync","drive_prefetch","recover","mcp","session_restart","open","vault","web_service","network_runtime","n6_http_rewrite","web_approval","exit_policy"]
FULL={"scenarios":{"node_reports_itself::sim":"ok","node_reports_itself::real":"ok","node_identity_is_stable::sim":"ok","node_identity_is_stable::real":"ok","bad_usage_is_a_clear_error::sim":"ok","bad_usage_is_a_clear_error::real":"ok","init_creates_a_network::sim":"ok","init_creates_a_network::real":"ok","approved_device_joins::sim":"ok","approved_device_joins::real":"ok","only_the_latest_join_code_works::sim":"ok","only_the_latest_join_code_works::real":"ok","only_the_admin_can_approve::sim":"ok","only_the_admin_can_approve::real":"ok","node_sees_peer_status::sim":"ok","node_sees_peer_status::real":"ok","offline_device_shows_as_offline::sim":"ok","offline_device_shows_as_offline::real":"ok","revoked_device_loses_access::sim":"ok","revoked_device_loses_access::real":"ok","missed_roster_update_catches_up::sim":"ok","missed_roster_update_catches_up::real":"ignored","time_passes_without_waiting::sim":"ok","time_passes_without_waiting::real":"ignored","exec_returns_output_and_exit_code::sim":"ok","exec_returns_output_and_exit_code::real":"ok","exec_streams_stdin::sim":"ok","exec_streams_stdin::real":"ok","exec_passes_arbitrary_bytes_and_large_output::sim":"ok","exec_passes_arbitrary_bytes_and_large_output::real":"ok","exec_honours_cwd_and_env::sim":"ok","exec_honours_cwd_and_env::real":"ok","exec_timeout_is_reported::sim":"ok","exec_timeout_is_reported::real":"ok","exec_output_limit_is_reported::sim":"ok","exec_output_limit_is_reported::real":"ok","exec_errors_are_clear::sim":"ok","exec_errors_are_clear::real":"ok","exec_on_the_local_node::sim":"ok","exec_on_the_local_node::real":"ok","exec_stops_when_the_caller_leaves::sim":"ignored","exec_stops_when_the_caller_leaves::real":"ok","concurrent_approvals_keep_both_devices::sim":"ok","concurrent_approvals_keep_both_devices::real":"ok","sim_is_deterministic_per_seed_and_varies_across_seeds":"ok"},"agent":{"agent_can_only_do_what_it_was_granted::sim":"ok","agent_can_only_do_what_it_was_granted::real":"ok","agent_sees_only_what_it_was_granted::sim":"ok","agent_sees_only_what_it_was_granted::real":"ok","requests_cannot_widen_a_grant::sim":"ok","requests_cannot_widen_a_grant::real":"ok","grant_expires::sim":"ok","grant_expires::real":"ok","revoked_agent_is_refused::sim":"ok","revoked_agent_is_refused::real":"ok","every_access_is_audited::sim":"ok","every_access_is_audited::real":"ok","mcp_exposes_the_tools::sim":"ok","mcp_exposes_the_tools::real":"ok","every_command_has_structured_output::sim":"ok","every_command_has_structured_output::real":"ok","help_is_enough::sim":"ok","help_is_enough::real":"ok","agent_can_run_under_its_own_account::sim":"ignored","agent_can_run_under_its_own_account::real":"ok","invalid_credentials_cannot_discover_devices::sim":"ok","invalid_credentials_cannot_discover_devices::real":"ok","revocation_disconnects_existing_agent_terminals::sim":"ok","revocation_disconnects_existing_agent_terminals::real":"ok","expiry_disconnects_existing_agent_terminals::sim":"ok","expiry_disconnects_existing_agent_terminals::real":"ok","approval_preserves_concurrent_agent_revocation::sim":"ok","approval_preserves_concurrent_agent_revocation::real":"ok"},"anchor":{"anchor_serves_the_page_and_relays_browsers::sim":"ignored","anchor_serves_the_page_and_relays_browsers::real":"ok","the_anchor_is_shared_through_the_roster::sim":"ok","the_anchor_is_shared_through_the_roster::real":"ok","anchor_serves_https_with_a_given_certificate::sim":"ignored","anchor_serves_https_with_a_given_certificate::real":"ok"},"proxy":{"services_are_reached_by_name_through_the_local_entry::sim":"ok","services_are_reached_by_name_through_the_local_entry::real":"ok","other_traffic_follows_the_rules::sim":"ok","other_traffic_follows_the_rules::real":"ok","the_local_entry_rejects_garbage::sim":"ok","the_local_entry_rejects_garbage::real":"ok","the_local_entry_only_listens_locally::sim":"ignored","the_local_entry_only_listens_locally::real":"ok","nexus_run_injects_service_environment::sim":"ignored","nexus_run_injects_service_environment::real":"ok"},"fullnode":{"names_resolve_to_local_addresses_that_reach_services::sim":"ignored","names_resolve_to_local_addresses_that_reach_services::real":"ok","rule_domains_are_captured_by_the_full_node::sim":"ignored","rule_domains_are_captured_by_the_full_node::real":"ok","the_full_node_needs_a_valid_address_range::sim":"ignored","the_full_node_needs_a_valid_address_range::real":"ok","half_closed_connections_still_get_their_reply::sim":"ignored","half_closed_connections_still_get_their_reply::real":"ok","udp_services_are_reachable_through_the_full_node::sim":"ignored","udp_services_are_reachable_through_the_full_node::real":"ok","device_address_reaches_group_tcp_and_udp_ports_through_the_full_node::sim":"ignored","device_address_reaches_group_tcp_and_udp_ports_through_the_full_node::real":"ok"},"drive_sync":{"commits_are_replicated_to_the_storage_device::sim":"ok","commits_are_replicated_to_the_storage_device::real":"ok","other_devices_read_on_demand::sim":"ok","other_devices_read_on_demand::real":"ok","diverged_heads_are_reported_and_merged::sim":"ok","diverged_heads_are_reported_and_merged::real":"ok","agents_need_grants_for_workspaces::sim":"ok","agents_need_grants_for_workspaces::real":"ok","merging_diverged_heads_keeps_empty_directories::sim":"ok","merging_diverged_heads_keeps_empty_directories::real":"ok","workspace_discovery_is_read_only_and_distinguishes_unknown::sim":"ok","workspace_discovery_is_read_only_and_distinguishes_unknown::real":"ok","agents_on_one_device_keep_their_changes_apart::sim":"ok","agents_on_one_device_keep_their_changes_apart::real":"ok","two_agents_changing_one_file_get_a_conflict_not_a_lost_update::sim":"ok","two_agents_changing_one_file_get_a_conflict_not_a_lost_update::real":"ok"},"drive_prefetch":{"reads_are_recorded_into_a_prefetch_list::sim":"ok","reads_are_recorded_into_a_prefetch_list::real":"ok","a_new_device_prefetches_what_was_recorded::sim":"ok","a_new_device_prefetches_what_was_recorded::real":"ok","prefetch_and_record_need_grants::sim":"ok","prefetch_and_record_need_grants::real":"ok"},"recover":{"recover_admin_on_a_member::sim":"ok","recover_admin_on_a_member::real":"ok","recover_refuses_bad_input::sim":"ok","recover_refuses_bad_input::real":"ok","recovered_admin_revokes_an_unlisted_agent::sim":"ok","recovered_admin_revokes_an_unlisted_agent::real":"ok"},"mcp":{"mcp_lists_all_full_tools::sim":"ok","mcp_lists_all_full_tools::real":"ok","mcp_drive_read_write_commit_and_binary::sim":"ok","mcp_drive_read_write_commit_and_binary::real":"ok","mcp_services_diagnostics_and_agent_least_privilege::sim":"ok","mcp_services_diagnostics_and_agent_least_privilege::real":"ok","mcp_network_diagnostics_are_read_only::sim":"ok","mcp_network_diagnostics_are_read_only::real":"ok","mcp_drive_sync_merge_history::sim":"ok","mcp_drive_sync_merge_history::real":"ok"},"session_restart":{"session_survives_daemon_restart::sim":"ignored","session_survives_daemon_restart::real":"ok","session_kill_and_exit_while_daemon_is_down::sim":"ignored","session_kill_and_exit_while_daemon_is_down::real":"ok","session_is_restored_after_device_reboot::sim":"ignored","session_is_restored_after_device_reboot::real":"ok","authority_offline_target_native_rpc_restart::sim":"ignored","authority_offline_target_native_rpc_restart::real":"ok"},"open":{"open_shows_a_web_service_in_the_browser::sim":"ignored","open_shows_a_web_service_in_the_browser::real":"ok","open_refuses_what_it_cannot_show::sim":"ignored","open_refuses_what_it_cannot_show::real":"ok"},"vault":{"vault_encrypts_and_syncs_only_to_authorized_devices::sim":"ok","vault_encrypts_and_syncs_only_to_authorized_devices::real":"ok","vault_enforces_per_entry_agent_grants_and_audits_every_read::sim":"ok","vault_enforces_per_entry_agent_grants_and_audits_every_read::real":"ok","revoking_device_lists_vault_entries_needing_rotation::sim":"ok","revoking_device_lists_vault_entries_needing_rotation::real":"ok","recovered_admin_collects_vault_entries_from_members::sim":"ok","recovered_admin_collects_vault_entries_from_members::real":"ok","member_keeps_vault_entries_the_recovered_admin_has_not_seen::sim":"ok","member_keeps_vault_entries_the_recovered_admin_has_not_seen::real":"ignored"},"web_service":{"web_reaches_a_published_web_service::sim":"ok","web_reaches_a_published_web_service::real":"ok","web_service_needs_a_grant::sim":"ok","web_service_needs_a_grant::real":"ok"},"network_runtime":{"route_import_saves_lkg_and_rollback_restores::sim":"ok","route_import_saves_lkg_and_rollback_restores::real":"ok","route_audit_reports_shadowed_rules_via_ctl::sim":"ok","route_audit_reports_shadowed_rules_via_ctl::real":"ok"},"n6_http_rewrite":{"http_proxy_map_local_redirect_and_fault_inject::sim":"ok","http_proxy_map_local_redirect_and_fault_inject::real":"ok"},"web_approval":{"web_login_with_approval_grant_approves_once::sim":"ok","web_login_with_approval_grant_approves_once::real":"ok","web_denial_carries_its_note_and_first_decision_wins::sim":"ok","web_denial_carries_its_note_and_first_decision_wins::real":"ok","web_login_without_approval_grant_cannot_decide::sim":"ok","web_login_without_approval_grant_cannot_decide::real":"ok"},"exit_policy":{"policy_picks_an_exit_in_the_region_and_never_drifts::sim":"ok","policy_picks_an_exit_in_the_region_and_never_drifts::real":"ok","fixed_exit_requires_a_stable_identity::sim":"ok","fixed_exit_requires_a_stable_identity::real":"ok","exit_policies_are_validated::sim":"ok","exit_policies_are_validated::real":"ok"}}
EXTERNAL={"nexus-core-proto/anchor":{"rosters_saved_before_anchors_still_load_and_verify":"ok","the_anchor_is_covered_by_the_signature":"ok","anchors_must_be_https_except_on_this_machine":"ok"},"nexus-net-core/proxy":{"the_first_byte_tells_socks5_from_http":"ok","socks5_greeting_and_connect":"ok","http_proxy_requests":"ok","internal_names_go_to_services_and_rules_decide_the_rest":"ok","parsers_never_panic":"ok","cidr_matches_by_prefix":"ok"},"nexus-net-core/network_runtime":{"domain_exact_does_not_match_subdomains":"ok","audit_detects_shadowed_duplicate_and_invalid_rules":"ok","clash_import_parses_supported_subset_and_reports_skipped":"ok","clash_import_never_silently_downgrades_unmapped_proxy_to_direct":"ok","app_policy_always_includes_self_and_sanitizes":"ok","power_policy_defaults_to_balanced_without_cellular_keepalive":"ok","status_poll_and_busy_backoff_follow_power_mode":"ok","target_parse_rejects_invalid_hosts_and_zero_port":"ok","audit_rules_flags_overbroad_and_loopback_reject_is_protected":"ok","probe_failure_backoff_starts_at_15s_doubles_and_caps_at_5min":"ok","transit_auto_tick_follows_power_mode_and_desktop_stays_5s":"ok"},"nexus-net-core/n6_http_rewrite":{"map_local_returns_mock_without_touching_unmatched_hosts":"ok","redirect_target_and_header_modification_rewrite_correctly":"ok","fault_inject_and_body_size_budget_are_enforced":"ok"},"nexus-testkit/network_runtime":{"exit_datagram_forwards_udp_rejects_loopback_and_never_falls_back_to_direct":"ok"}}
DEFAULT_MEMBERS=["nexus-android","nexus-cli","nexus-core-proto","nexus-dataplane","nexus-drive-core","nexus-fabric","nexus-fabric-iroh","nexus-fabric-sim","nexus-mesh","nexus-mesh-core","nexus-mobile-core","nexus-net-core","nexus-proxy","nexus-proxy-core","nexus-runtime","nexus-sys","nexus-sys-real","nexus-sys-sim","nexus-term-proto","nexus-testkit","nexus-web","nexus-web-core","nexus-web-ssh","nexus-wire"]
KEEP={"anchor","proxy","network_runtime","n6_http_rewrite"}
AGGREGATE=[n for n in ORIGINAL if n not in KEEP]
PINS={"crates/nexus-cli/tests/scenarios.rs":"2ffa46cef175f6dbbafe66d1cfb7460ef2818e61","crates/nexus-cli/tests/agent.rs":"fd7bd5daa34e7b8f135f3674c4b2b5c9bc2dc704","crates/nexus-cli/tests/anchor.rs":"dd1d90c14f72c366296a39bc478e247a3db679d9","crates/nexus-cli/tests/proxy.rs":"02d33d51421d7d959af8e87ac84c1f1ae1782446","crates/nexus-cli/tests/fullnode.rs":"42d9677b30fd5216f507d77c7fc74bc2f5695633","crates/nexus-cli/tests/drive_sync.rs":"4535ea6170c3e3b871c93be64b15fc93ce9ab851","crates/nexus-cli/tests/drive_prefetch.rs":"13b8ab37e3e9b0dbd9124cdc7a800b7a445ba447","crates/nexus-cli/tests/recover.rs":"940b82d1406fe19bf77c7063c58e5860b2dd5fd7","crates/nexus-cli/tests/mcp.rs":"4cb9c6281ac354062368682f8c1e0a8088801c07","crates/nexus-cli/tests/session_restart.rs":"d8818d4c1057458e5b9c47e34c18748fcb04b96f","crates/nexus-cli/tests/open.rs":"0369dfaa7dd04a843d458af59abc4c12a91dbb11","crates/nexus-cli/tests/vault.rs":"00420e05323cf2bbe0f765654065e2b5c571396a","crates/nexus-cli/tests/web_service.rs":"ece5fc6560915fe3d8b0e3ef37381706a00d64cd","crates/nexus-cli/tests/network_runtime.rs":"1bb1a66177c01cf052523988cd8a0da694aa0b4f","crates/nexus-cli/tests/n6_http_rewrite.rs":"a71d07445879f3cb3097fbf68691df68e88062a9","crates/nexus-cli/tests/web_approval.rs":"5438447dca28106955e932b6d81520d2fdb222e3","crates/nexus-cli/tests/exit_policy.rs":"b6aeb437d744e696464bc7fe9d1b2fbf42317a67","crates/nexus-core-proto/tests/anchor.rs":"9635b74054480edd3c10981c3ece01df49013c49","crates/nexus-net-core/tests/proxy.rs":"ac2450440c69804737c1dedb14fa49048d0edc19","crates/nexus-net-core/tests/network_runtime.rs":"98e3c13f11573850daeb0646267089084aa78531","crates/nexus-net-core/tests/n6_http_rewrite.rs":"7e3b698197bc6be2ed3b7e428df65d058443550c","crates/nexus-testkit/tests/network_runtime.rs":"78273e62481fbbc48c532f48e0ec08610177b35e","crates/nexus-testkit/tests/n3_dns_runtime.rs":"c9f355b8aa1fea150fc7f822083e5edcfe0ec3c2"}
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
            required=[FEATURE] if n==GROUP else []
            need(key not in rows and manifest==f"crates/{package}/Cargo.toml" and src==expected_src and p["version"]=="0.6.13" and t.get("required-features",[])==required,"target source identity")
            rows[key]=src
    found=set(rows)
    expected={(cli,n) for n in ORIGINAL+[GROUP]}|{(byname[pkg],name) for pkg,name in (n.split("/") for n in EXTERNAL)}
    def safe(values):return sorted((ids[p],n) for p,n in values)
    print("L2_A_TARGET_IDENTITY_DIFF "+json.dumps({"missing":safe(expected-found),"extra":safe(found-expected),"found":safe(found)}))
    need(found==expected and len(found)==23,"original default-member target selection changed")
    return cli,kit,byname,sorted(found)
def metadata():
    return metadata_inventory(json.loads(capture(["cargo","metadata","--locked","--no-deps","--format-version","1"])))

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

AGGREGATE_SOURCE="// Formal L2-A opt-in only. Original integration targets remain registered.\n"+"".join(f'#[path = "../tests/{n}.rs"]\nmod {n};\n' for n in AGGREGATE)

def context_identity():
    # This is intentionally restricted to an explicit same-repository pilot
    # PR on its formal required L2-A shard, not main/nightly/manual/all.
    need(os.environ.get("NEXUS_CI_L2_A_GROUPED")=="1" and os.environ.get("NEXUS_CI_GROUP")=="l2-sim-a","not formal L2-A opt-in")
    need(os.environ.get("GITHUB_EVENT_NAME")=="pull_request" and os.environ.get("GITHUB_REPOSITORY")=="medivhc/nexus-next","not authorized PR lane")
    need(os.environ.get("GITHUB_HEAD_REF")=="test/ci-l2-a-formal-optin","not explicit pilot ref")
    sha=core.git("rev-parse","HEAD")
    need(sha==os.environ.get("GITHUB_SHA") and re.fullmatch("[0-9a-f]{40}",sha),"formal checkout identity")
    raw=core.git("cat-file","-p","HEAD")
    parents=re.findall(r"(?m)^parent ([0-9a-f]{40})$",raw)
    need(len(parents)==2 and parents[1]==os.environ.get("NEXUS_CI_L2_A_PR_HEAD"),"PR merge parent identity")
    need(core.git("status","--porcelain","--untracked-files=no")=="","tracked source changed")
    for path,pin in PINS.items():
        need(core.git("rev-parse","HEAD:"+path)==pin,"pilot test source pin changed: "+path)
    need((ROOT/"crates/nexus-cli/ci/grouped_l2_a.rs").read_text()==AGGREGATE_SOURCE,"aggregate source mapping drift")
    return {"checkout_sha":sha,"tree":core.git("rev-parse","HEAD^{tree}"),"parents":parents,
        "run_id":os.environ["GITHUB_RUN_ID"],"run_attempt":os.environ["GITHUB_RUN_ATTEMPT"],
        "job":os.environ["GITHUB_JOB"],"shard":"l2-sim-a","pilot":True,
        "cargo_lock_sha256":core.digest(ROOT/"Cargo.lock"),"rustc":capture(["rustc","-Vv"]),"cargo":capture(["cargo","-Vv"]),
        "source_pins":PINS,"env":{k:os.environ.get(k) for k in ("CARGO_PROFILE_DEV_DEBUG","CARGO_INCREMENTAL","RUSTC_WRAPPER","RUSTFLAGS","NEXUS_SIM_SEED","NEXUS_SIM_SEEDS","RUST_TEST_THREADS")}}

def write_receipt(path,obj,replace=False):
    path=Path(path);need(path.resolve().is_relative_to(ROOT/"target/ci"),"receipt outside CI evidence")
    need(not path.is_symlink(),"receipt symlink")
    if not replace:need(not path.exists(),"receipt already exists")
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(".tmp")
    with tmp.open("x") as f:json.dump(obj,f,sort_keys=True)
    os.replace(tmp,path)

def run_formal(output):
    ident=context_identity()
    cli,kit,byname,found=metadata()
    need(len(ORIGINAL)==17 and len(AGGREGATE)==13,"original target inventory")
    names=[GROUP]+[n for n in ORIGINAL if n in KEEP]
    wanted={(cli,n) for n in names}|{(byname[pkg],name) for pkg,name in (n.split("/") for n in EXTERNAL)}
    need(len(wanted)==10,"grouped compile target inventory")
    before_helper=ROOT/"target/debug/nexus"
    pre=core.filespec(before_helper) if before_helper.exists() else None
    # Cargo may reuse valid compiled artifacts; no execution result is read
    # from a previous attempt. All 22 original invocation pools run below.
    argv=["cargo","test","--locked","--features","nexus-cli/"+FEATURE]+[x for n in names for x in ("--test",n)]+["--no-run","--message-format=json"]
    start=time.monotonic()
    built,shared,helpers,compile_s=compile_targets(argv,wanted,set())
    need(len(helpers)==1,"helper artifact identity")
    helper=helpers[0];full_group=full_group_inventory();results={};runs=[]
    for n in ORIGINAL:
        need(core.digest(ROOT/helper["path"])==helper["sha"],"helper changed")
        use_group=n in AGGREGATE
        full=full_group if use_group else FULL[n]
        expect=prefixed(n,selected(FULL[n])) if use_group else selected(FULL[n])
        filters=group_filters(n) if use_group else ["sim"]
        actual,sec=frozen_run(built[(cli,GROUP if use_group else n)],full,expect,filters,ROOT/"crates/nexus-cli",{"arm":"formal","package":"nexus-cli","module":n,"filters":filters})
        results["nexus-cli/"+n]={k.removeprefix(n+"::") if use_group else k:v for k,v in actual.items()}
        runs.append({"module":n,"package":"nexus-cli","filters":filters,"wall_s":sec})
    for key,full in EXTERNAL.items():
        pkg,n=key.split("/");want=selected(full)
        need(not want,"known zero pool changed")
        actual,sec=frozen_run(built[(byname[pkg],n)],full,want,["sim"],ROOT/"crates"/pkg,{"arm":"formal","package":pkg,"module":n,"filters":["sim"]})
        results[key+"/first"]=actual
        runs.append({"module":n,"package":pkg,"filters":["sim"],"wall_s":sec})
    wanted_results={"nexus-cli/"+n:selected(FULL[n]) for n in ORIGINAL}
    wanted_results.update({n+"/first":selected(full) for n,full in EXTERNAL.items()})
    need(results==wanted_results,"formal result coverage drift")
    need(sum(v=="ok" for r in results.values() for v in r.values())==74 and sum(v=="ignored" for r in results.values() for v in r.values())==18,"formal result count drift")
    need(core.digest(ROOT/helper["path"])==helper["sha"] and context_identity()==ident,"formal identity changed")
    rec={"schema":1,"status":"FIRST_PASS","pilot":True,"default_enabled":False,"reuse_authorized":False,
        "identity":ident,"argv":argv,"compile_s":compile_s,"wall_s":time.monotonic()-start,
        "helper_before":pre,"helper":helper,"selected":{p+"|"+n:v for (p,n),v in built.items()},"shared":shared,
        "default_targets":found,"runs":runs,"results":results,"known_zero_sim_targets":5,"ignored":18,"actual_sim":74}
    write_receipt(output,rec)
    print("FORMAL_L2_A_FIRST_PASS actual=74 ignored=18 zero=5 targets=10",flush=True)

def parse_residual(text):
    rows=re.findall(r"(?m)^test ([A-Za-z0-9_:]+) \.\.\. (ok|FAILED|ignored(?:, [^\n]*)?)$",text)
    wanted={case:"ok" for case in RESIDUAL.values()}
    need(len(rows)==2 and dict(rows)==wanted,"residual actual named outcomes drift")
    summaries=re.findall(r"(?m)^test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;",text)
    need(len(summaries)==2 and all(tuple(map(int,r))==(1,0,0,0,0) for r in summaries),"residual actual counts drift")
    return wanted

def finalize_residual(path,log):
    rec=json.loads(Path(path).read_text())
    need(rec["status"]=="FIRST_PASS" and rec["identity"]==context_identity() and rec["reuse_authorized"] is False,"foreign first-lane receipt")
    need(core.digest(ROOT/rec["helper"]["path"])==rec["helper"]["sha"],"helper changed during residual")
    rec["residual_results"]=parse_residual(Path(log).read_text(errors="replace"))
    rec.update(status="FORMAL_L2_A_PASS",actual_residual=2,actual_fresh_total=76)
    write_receipt(path,rec,replace=True)
    print("FORMAL_L2_A_PASS actual=76 ignored=18 zero=5",flush=True)

if __name__=="__main__":
    if len(sys.argv)==3 and sys.argv[1]=="run":run_formal(sys.argv[2])
    elif len(sys.argv)==4 and sys.argv[1]=="finalize-residual":finalize_residual(sys.argv[2],sys.argv[3])
    else:raise SystemExit("invalid formal L2-A gate mode")
