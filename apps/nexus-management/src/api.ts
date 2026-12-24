import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  EventLevel, ManagedCapabilities, ManagedEvents, ManagedServiceHealth, ManagedState, ManagementGrant,
  ManagementScope, PendingPolicyConfirmation, PolicyStatus, PolicyOperation, PolicyPreview, PolicySnapshot, StateView,
} from "./managed-types";

export interface Device {
  id: string;
  name: string;
  online: boolean;
  isSelf: boolean;
  kind: string | null;
  rttMs: number | null;
  observedAt: number | null;
  /** 信任角色（名册里的），与运行时能力标签分开（R148）。 */
  role?: "admin" | "member" | null;
  /** 同机归属：节点自己的说法，不进名册（R148）。 */
  host?: { source: "manual" | "machine" | "unknown"; id: string | null; reason: string | null };
  sameHostAs?: string[];
  /** 运行时能力标签；null 为未知（对方版本较旧或离线）。 */
  capabilities?: string[] | null;
}

/** 远端设备上的常驻终端会话（R156）。 */
export interface TerminalSession {
  name: string;
  clients: number;
  createdAt: number | null;
  cols: number;
  rows: number;
}

export interface TerminalEnd {
  reason: "exited" | "session_ended" | "unreachable" | "overflow" | "closed" | "error";
  code: number | null;
  message: string;
}

export interface Path {
  kind: string | null;
  local: string;
  remote: string;
  rttMs: number | null;
  txBytes: number;
  rxBytes: number;
  metered: boolean;
  observedAt: number | null;
}

export interface Service {
  name: string;
  protocol: string;
}

export interface ServiceHealth {
  probe_type: string | null;
  reachable: boolean | null;
  connect_ms: number | null;
  ttfb_ms: number | null;
  total_ms: number | null;
  observed_at: number | null;
  state: string;
  error: string | null;
  source?: string | null;
}

export type DnsAction = "Allow" | "BlockNxdomain" | "BlockNodata" | { Override: { ips: string[]; ttl: number } };
export type DnsDecision = "PrivateInternal" | "Default" | { Allowed: { rule_id: string } }
  | { BlockedNxdomain: { rule_id: string } } | { BlockedNodata: { rule_id: string } }
  | { Overridden: { rule_id: string; ips: string[]; ttl: number } };

export interface Flow {
  flow_id: number | string;
  observed_at: number | null;
  ingress: string;
  target: string | null;
  protocol: string;
  app_id: string | null;
  matched_rule_id: number | string | null;
  matched_rule_kind: string | null;
  policy_version: number | string;
  decision: string;
  decision_reason: string | null;
  decision_detail: string | null;
  fallback_reason: string | null;
  exit_identity: string | null;
  exit_device: string | null;
  path_kind: string | null;
  path_id: string | null;
  path_scope: string | null;
  path_observed_at: number | null;
  outcome: string;
  error_code: string | null;
}

export interface RouteRule {
  index: number;
  match: string;
  outbound: string;
  hitCount?: number;
  lastHitAt?: number | null;
}

export interface RuleDraft {
  match_kind: "domain" | "domain_exact" | "cidr";
  value: string;
  action: { kind: "reject" | "direct" } | { kind: "exit" | "policy"; destination: string };
}

export interface RuleIssue {
  rule_index: number;
  kind?: "duplicate" | "shadowed" | "invalid_upstream" | "overbroad";
  shadowed_by?: number | null;
  message: string;
}

/** 应用内按域名/地址段的规则（R150）。 */
export interface AppRouteRule {
  index: number;
  app: string;
  label: string;
  match: string;
  outbound: string;
  captured: boolean;
  hitCount?: number;
  lastHitAt?: number | null;
}

export interface AppRulePreview {
  preview: string;
  index: number;
  app: string;
  match: string;
  outbound: string;
  canApply: boolean;
  issues: RuleIssue[];
}

export interface RulePreview extends RouteRule {
  preview: string;
  canApply: boolean;
  issues: RuleIssue[];
}

export interface RuleRemovePreview extends RouteRule {
  preview: string;
  remainingCount: number;
  remainingIssues: RuleIssue[];
  resolvedIssueCount: number;
}

/** 编辑规则的只读预览（R157）：修改前后与冲突变化。 */
export interface RuleReplacePreview {
  preview: string;
  index: number;
  before: { match: string; outbound: string };
  match: string;
  outbound: string;
  canApply: boolean;
  issues: RuleIssue[];
  introducedIssues: RuleIssue[];
  resolvedIssueCount: number;
}

/** Vault 页（R157）：只有元数据，永远没有秘密值。 */
export interface VaultEntryMeta {
  name: string;
  version: number;
  updatedAt: number;
  devices: string[];
  /** R138：需本人签名释放；旧版本常驻程序没有该字段时按 false 显示。 */
  signedRelease?: boolean;
  /** R138：签名限时放行的上限（毫秒），0 为只能单次放行。 */
  maxTtlMs?: number;
}

/** R137：本机登记的签名审批设备。 */
export interface SignerStatus {
  signers: { device: string; kind: "strongbox" | "tee" | "software" | "passkey"; kindText: string; label: string; enrolledAt: number }[];
  allowSoftware: boolean;
}

/** R137：一张待审批单，标出是否需本人签名。 */
export interface SignedApprovalRow {
  id: string;
  node: string;
  agent: string;
  via: string;
  capability: string;
  resource: string;
  detail: string;
  reason: string | null;
  deadline: number;
  signatureRequired: boolean;
  maxTtlMs: number | null;
}

export interface VaultOverview {
  isAdmin: boolean;
  devices: { name: string; isSelf: boolean }[];
  entries: VaultEntryMeta[];
  /** null：本机不是管理设备或读不到 agent 列表。 */
  agents: { label: string; notAfter: number; grants: { device: string; entry: string }[] }[] | null;
  rotateNeeded: { device: string; entries: string[] }[] | null;
  readAt: number | null;
}

export interface VaultAuditRecord {
  at: number;
  via: string;
  principal: { kind: "device" | "agent" | "web"; label: string };
  /** 取用（read）或授权变更（grant 新增、revoke 撤销，R157）；旧版本常驻程序没有该字段时按取用显示。 */
  action?: "read" | "grant" | "revoke";
  entry: string;
  /** 授权变更涉及的设备。 */
  device?: string | null;
  outcome: "allow" | "deny" | "ask";
  reason: string | null;
}

export type Readout<T> = T | { error: string };

/** 网络参数页（R157）。 */
export interface NetworkSettings {
  isAdmin: boolean;
  anchor: Readout<{ url: string | null; rosterVersion: number }>;
  exit: Readout<{ enabled: boolean }>;
  runtime: Readout<{
    observedAt: number;
    unavailable: string | null;
    launch: {
      startedAt: number;
      version: string;
      supervisor: string;
      params: { key: string; value: string }[];
      pendingRestart: { kind: string; detail: string; nextStep: string | null }[];
    } | null;
  }>;
  readAt: number | null;
}

export type EnrollmentStatus = "pending" | "approved" | "rejected" | "expired" | "revoked";

export interface EnrollmentRecord {
  request_id: string;
  network_id: string;
  device_id: string;
  fingerprint: string;
  device_name: string;
  platform: string;
  provider_url: string;
  challenge_sas: string;
  created_at_ms: number;
  expires_at_ms: number;
  status: EnrollmentStatus;
  decided_at_ms: number | null;
  decided_by: string | null;
  reason: string | null;
  grant_id: string | null;
}

export interface EnrollmentAuditEntry {
  timestamp_ms: number;
  action: "requested" | "approved" | "rejected" | "expired" | "revoked" | "provider_migrated";
  actor: string;
  target_device: string | null;
  target_name: string | null;
  request_id: string | null;
  detail: string;
}

export interface EnrollmentInviteResult {
  invite: string;
  network_id: string;
  discovery_url: string | null;
  expires_at_ms: number;
}

/** R277 入网分阶段诊断阶段（与 nexus-wire `EnrollmentStage` 同一份稳定英文标识）。 */
export type EnrollmentStage =
  | "discovery_unreachable"
  | "tls_invalid"
  | "bad_short_code"
  | "expired"
  | "pending_approval"
  | "rejected"
  | "revoked"
  | "roster_not_synced"
  | "relay_unreachable"
  | "idle"
  | "unavailable"
  | "ok";

/** R277 入网分阶段诊断摘要（与 nexus-wire `EnrollmentDiagnosis` 同结构，旧 daemon 缺字段时为 null）。 */
export interface EnrollmentDiagnosis {
  stage: EnrollmentStage;
  status: "ok" | "info" | "warn" | "fail";
  label: string;
  detail: string;
  suggestion: string | null;
  reason: string | null;
}

export interface EnrollmentRequestResult {
  record: EnrollmentRecord;
  joined: boolean;
  roster_version: number | null;
  note: string | null;
  diagnosis?: EnrollmentDiagnosis | null;
}

export interface EnrollmentListResult {
  discovery_url: string | null;
  sync_error: string | null;
  records: EnrollmentRecord[];
  audit: EnrollmentAuditEntry[];
  readAt: number | null;
}

export interface EnrollmentDecisionResult {
  record: EnrollmentRecord;
  roster_version: number | null;
  delivered: boolean;
  delivery_error: string | null;
}

export interface EnrollmentApproveStatus {
  operation_id: string;
  phase: string;
  message: string;
  history: string[];
  done: boolean;
  result: EnrollmentDecisionResult | null;
  error: { code: string; message: string } | null;
}

export interface EnrollmentRevokeResult {
  name: string;
  node_id: string;
  roster_version: number;
  pushed: number;
  unreachable: string[];
}

export interface DiscoveryConfig {
  discovery_url: string | null;
  pinned_ca_sha256: string | null;
  official_default_deployed: boolean;
  revision: number;
  published: boolean;
  publish_error: string | null;
  peers_notified: number;
  peers_unreachable: string[];
}

export interface ProxyEngineStatus {
  enabled: boolean;
  state: string;
  running: boolean;
  pid: number | null;
  socks_addr: string | null;
  has_subscription: boolean;
  has_subscription_url: boolean;
  subscription_name: string | null;
  subscription_url_redacted: string | null;
  has_custom_subscription_user_agent?: boolean;
  updated_at_ms: number | null;
  started_at_ms: number | null;
  restart_count: number;
  binary_found: boolean;
  binary_path: string | null;
  stripped_keys: string[];
  last_error: string | null;
  fail_closed: boolean;
  has_rules?: boolean;
  mode?: string | null;
  rule_count?: number;
}

export interface ProxyEngineImportResult {
  subscription_name: string | null;
  subscription_url_redacted: string | null;
  stripped_keys: string[];
  has_proxies: boolean;
  has_proxy_providers: boolean;
  has_proxy_groups: boolean;
  has_rules: boolean;
  mode?: string | null;
  rule_count?: number;
  updated_at_ms: number;
  status: ProxyEngineStatus;
}

export interface ProxyMember {
  name: string;
  kind: string | null;
  delay_ms: number | null;
  alive: boolean | null;
}

export interface ProxyGroup {
  name: string;
  kind: string;
  now: string | null;
  selectable: boolean;
  members: ProxyMember[];
}

// 订阅命中可观测性（R190，采样采集）
export interface FlowDecision {
  at_ms: number;
  host: string;
  port: number;
  network: string;
  rule_type: string;
  rule_payload: string;
  chain: string[];
  upload: number;
  download: number;
  closed: boolean;
}

export interface ProxyEngineHits {
  engine_enabled: boolean;
  engine_running: boolean;
  recording: boolean;
  total: number;
  recent: FlowDecision[];
}

export interface RuleHitAgg {
  rule_type: string;
  payload: string;
  count: number;
  upload: number;
  download: number;
  last_at_ms: number;
  recent_hosts: string[];
}

export interface NameHitAgg {
  name: string;
  count: number;
  upload: number;
  download: number;
  last_at_ms: number;
}

export interface AllRuleStat {
  rule_type: string;
  payload: string;
  target: string;
  count: number;
  upload: number;
  download: number;
  last_at_ms: number;
  recent_hosts: string[];
  never_hit: boolean;
}

export interface ProxyEngineStats {
  engine_enabled: boolean;
  engine_running: boolean;
  recording: boolean;
  total: number;
  direct: number;
  proxy: number;
  reject: number;
  direct_ratio: number;
  proxy_ratio: number;
  reject_ratio: number;
  upload: number;
  download: number;
  rules: RuleHitAgg[];
  hosts: NameHitAgg[];
  groups: NameHitAgg[];
  nodes: NameHitAgg[];
  never_hit: { rule_type: string; payload: string; target: string }[] | null;
  all_rules: AllRuleStat[] | null;
}

export interface DomainTestResult {
  target: string;
  host: string;
  port: number | null;
  matched: { rule_type: string; payload: string; target: string; raw: string } | null;
  approximate: boolean;
  skipped: string[];
  engine_running: boolean;
  chain: string[];
  current_node: string | null;
}

export interface ProbeStep {
  name: string;
  ok: boolean;
  elapsed_ms: number | null;
  detail: string;
}

export interface ProbeReport {
  kind: string;
  target: string;
  url: string;
  ok: boolean;
  steps: ProbeStep[];
  rtt_ms: number | null;
  at: number;
}

export interface RelayStatusInfo {
  id: string;
  url: string;
  region: string | null;
  scope: "Wan" | "Lan" | string;
  insecure: boolean;
  priority: number;
  source: string;
  served_by: string | null;
  dialable: boolean;
  excluded: string | null;
  home: boolean;
  connected: boolean;
  last_error: string | null;
  last_probe: ProbeReport | null;
}

export interface RendezvousStatusInfo {
  id: string;
  url: string;
  region: string | null;
  priority: number;
  insecure: boolean;
  source: string;
  last_ok: number | null;
  last_error: string | null;
  last_error_at: number | null;
}

export interface TransitLimits {
  max_connections: number;
  max_bandwidth: number;
  max_bytes: number;
  max_duration_ms: number;
}

export interface TransitSessionInfo {
  requester: string;
  target: string;
  started_at: number;
  expires_at: number;
  bytes: number;
}

export interface TransitReport {
  local_enabled: boolean;
  limits: TransitLimits;
  admin_authorized: boolean;
  requests_allowed: boolean;
  active: TransitSessionInfo[];
  denied: number;
  last_denial: string | null;
}

export interface PeerConnectivity {
  name: string;
  online: boolean;
  active_path: string | null;
  path_count: number;
  rtt_ms: number | null;
  verdict: string;
  evidence: string;
}

export interface ConnectivityEvent {
  at: number;
  kind: string;
  node: string | null;
  path: string | null;
  candidate: string | null;
  result: string;
  detail: string | null;
}

export interface ConnectivityDiagnostics {
  node: string;
  at: number;
  interfaces: string[];
  relays: RelayStatusInfo[];
  rendezvous: RendezvousStatusInfo[];
  transit: TransitReport;
  peers: PeerConnectivity[];
  events: ConnectivityEvent[];
  config_revision: number | null;
  readAt?: number | null;
}

export interface ConnectivityChangedResult {
  revision: number;
  pushed: number;
  unreachable: string[];
  probe: ProbeReport | null;
}

export interface GatewayTicketInfo {
  ticket: string;
  enabled: boolean;
  name: string;
}

export interface ReachabilityView {
  publisher: string;
  target: string;
  path: string;
  rtt_ms: number | null;
  transit_available: boolean;
  observed_at: number;
  expires_at: number;
}

export interface LocalShare {
  id: string;
  kind: "drive" | "service" | "terminal" | "tcp";
  target: string;
  /** R160、R161：服务分享的协议（网页服务是 http）；文件与终端分享没有。 */
  proto?: string | null;
  view_only?: boolean;
  state: "active" | "expired" | "exhausted" | "revoked";
  expires_at: number;
  remaining_uses: number | null;
}

export interface CreatedShare {
  id: string; url: string; kind: "service" | "tcp"; target: string; proto: string; view_only: boolean;
  expires_at: number; max_uses: number | null;
  /** SSH 服务分享（R164）：创建时读到的主机密钥指纹；读不到时为 null。 */
  host_key_fingerprint?: string | null;
}

export interface LocalDnsAnswer {
  rcode: "ok" | "nxdomain" | "servfail" | "timeout" | "other";
  addrs: string[];
  fake_ip: boolean;
}

export type DnsEdit =
  | { kind: "add"; id: string; domain: string; action: "allow" | "nxdomain" | "nodata" }
  | { kind: "add"; id: string; domain: string; action: "override"; address: string; ttl: number }
  | { kind: "remove"; id: string };

export interface DnsEditPreview {
  preview: string; id: string; matcher: string; action: DnsAction;
}

export type HttpDebugRule = { id: string; host: string; enabled: boolean;
  kind: "map_local" | "fault" | "redirect" | "headers"; status: number | null; editable?: boolean };

export type HttpFaultEdit = { kind: "add"; id: string; host: string; path: string; status: number } | { kind: "remove"; id: string };

type Commands = {
  unified_route_status: { args: {}; result: { active: boolean; rule_count: number } };
  unified_route_preview: { args: { plan: string }; result: { dry_run: true; rule_count: number; outlet_count: number; preview?: string } };
  unified_route_apply: { args: { plan: string; preview: string; confirmed: true }; result: { active: boolean; rule_count: number } };
  local_recovery_readiness: { args: {}; result: { readiness: {
    state: "unknown" | "unconfirmed" | "skipped" | "confirmed";
    generated_at: number | null;
    checked_at: number | null;
  } | null } };
  http_debug_rules: { args: {}; result: { rules: HttpDebugRule[] } };
  http_fault_preview: { args: { draft: HttpFaultEdit }; result: { preview: string; rule: HttpDebugRule; path: string } };
  http_fault_apply: { args: { draft: HttpFaultEdit; preview: string }; result: { applied: true } };
  http_debug_preview: { args: { host: string; path: string }; result: { source: "predicted"; match: HttpDebugRule | null } };
  devices: { args: {}; result: { devices: Device[]; readAt: number | null } };
  local_shares: { args: {}; result: { shares: LocalShare[] } };
  local_service_publish: {
    args: { name: string; port: number; protocol: "http" | "tcp"; host?: string; confirmed: true };
    result: { path: string };
  };
  local_share_services: { args: {}; result: { services: Service[] } };
  local_share_create: {
    args: { service: string; ttl_minutes: number; max_uses: number | null; allow_input: boolean; confirmed: true };
    result: CreatedShare;
  };
  local_share_revoke: { args: { id: string; confirmed: boolean }; result: { id: string; revoked: true } };
  local_service_registrations: { args: {}; result: { services: { name: string; host?: string; port: number; protocol: string; revision: string }[] } };
  local_service_remove: { args: { name: string; revision: string; confirmed: true }; result: { name: string; removed: true } };
  paths: { args: { device: string }; result: { paths: Path[]; readAt: number | null } };
  services: { args: { device: string }; result: { services: Service[]; readAt: number | null } };
  service_health: {
    args: { device: string; service: string; probe: boolean };
    result: { health: ServiceHealth };
  };
  flows: { args: {}; result: { source: "observed"; flows: Flow[] } };
  dns_change_preview: { args: { change: DnsEdit }; result: DnsEditPreview };
  dns_change_apply: { args: { change: DnsEdit; preview: string }; result: { applied: true } };
  local_dns_probe: {
    args: { domain: string };
    result: { probe: { name: string; tun_enabled: boolean; dns_rule: string; route: string; a: LocalDnsAnswer; aaaa: LocalDnsAnswer } };
  };
  dns_rules: { args: {}; result: { rules: { id: string; matcher: string; action: DnsAction }[] } };
  dns_explain: { args: { domain: string }; result: { source: "predicted"; result: DnsDecision } };
  route_preview: { args: { target: string; app?: string }; result: { source: "predicted"; explanation: unknown; layer?: "hard" | "app_domain" | "app_default" | "global" } };
  route_audit: { args: {}; result: { source: "predicted"; audit: { issues: RuleIssue[] } } };
  routes: { args: {}; result: { rules: RouteRule[] } };
  route_default: { args: {}; result: { outbound: string; raw: unknown } };
  rule_preview: { args: { rule: RuleDraft }; result: RulePreview };
  rule_apply: { args: { rule: RuleDraft; preview: string }; result: { total: number; audit?: { issues: RuleIssue[] } } };
  rule_remove_preview: { args: { index: number }; result: RuleRemovePreview };
  rule_remove: { args: { index: number; preview: string }; result: { total: number; audit?: { issues: RuleIssue[] } } };
  rule_rollback: { args: {}; result: { ok: true } };
  app_routes: { args: {}; result: { rules: AppRouteRule[] } };
  app_rule_preview: { args: { app: string; rule: RuleDraft }; result: AppRulePreview };
  app_rule_apply: { args: { app: string; rule: RuleDraft; preview: string }; result: { index: number; warnings: string[] } };
  app_rule_remove: { args: { index: number; expected: string }; result: { ok: true } };
  managed_capabilities: { args: { device: string }; result: { capabilities: ManagedCapabilities } };
  managed_state: { args: { device: string; view: StateView; limit: number; cursor?: string }; result: { state: ManagedState } };
  managed_events: {
    args: { device: string; cursor?: string; limit: number; level?: EventLevel; module?: string; since?: number; until?: number };
    result: { events: ManagedEvents };
  };
  managed_probe: { args: { device: string; service: string }; result: { probe: ManagedServiceHealth } };
  managed_policy: { args: { device: string; previous: boolean }; result: { policy: PolicySnapshot } };
  managed_preview: {
    args: { device: string; expected_revision: number; candidate: string };
    result: { preview: PolicyPreview };
  };
  managed_apply: {
    args: { device: string; candidate: string; preview: PolicyPreview; operation_id?: string; queue: boolean };
    result: { operation: PolicyOperation };
  };
  managed_operation: { args: { device: string; operation_id: string }; result: { operation: PolicyOperation } };
  managed_policy_pending: { args: {}; result: { pending: PendingPolicyConfirmation | null } };
  managed_policy_status: { args: {}; result: { policy_status: PolicyStatus } };
  android_vpn_capture_protection: { args: {}; result: { always_on: boolean | null; lockdown: boolean | null } };
  managed_policy_confirm: {
    args: { publisher: string; operation_id: string; approve: boolean };
    result: { operation: PolicyOperation };
  };
  managed_grants: { args: {}; result: { grants: ManagementGrant[] } };
  managed_grant_set: { args: { device: string; scopes: ManagementScope[] }; result: { grants?: ManagementGrant[]; ok?: true } };
  rule_replace_preview: { args: { index: number; rule: RuleDraft }; result: RuleReplacePreview };
  rule_replace: { args: { index: number; rule: RuleDraft; preview: string }; result: { total: number; audit: { issues: RuleIssue[] } } };
  vault_overview: { args: {}; result: VaultOverview };
  vault_audit: { args: {}; result: { records: VaultAuditRecord[]; readAt: number | null } };
  vault_remove: { args: { name: string; expected: string }; result: { ok: true; name: string } };
  vault_grant_set: {
    args: { name: string; devices: string[]; version: number; expected: string };
    result: VaultEntryMeta;
  };
  signer_status: { args: {}; result: SignerStatus };
  signer_remove: { args: { device: string; expected: string }; result: SignerStatus };
  signed_approvals: { args: {}; result: { approvals: SignedApprovalRow[]; unreachable: string[] } };
  vault_policy_set: {
    args: { name: string; signed: boolean; max_ttl_ms: number; version: number; expected: string };
    result: { name: string; version: number; updatedAt: number; devices: string[]; signedRelease: boolean; maxTtlMs: number };
  };
  network_settings: { args: {}; result: NetworkSettings };
  network_anchor_set: {
    args: { url: string | null; confirmed: boolean };
    result: { url: string | null; rosterVersion: number; pushed: number; unreachable: string[] };
  };
  network_exit_set: { args: { enabled: boolean; confirmed: boolean }; result: { enabled: boolean } };
  enrollment_invite: {
    args: { ttl_secs?: number | null; discovery_url?: string | null };
    result: EnrollmentInviteResult;
  };
  enrollment_request: {
    args: { invite: string; name?: string | null; platform?: string | null; discovery_url?: string | null };
    result: EnrollmentRequestResult;
  };
  enrollment_status: { args: { request_id?: string | null }; result: EnrollmentRequestResult };
  enrollment_grants: {
    args: {};
    result: { grants: { device_id: string; device: string; expires_at: number }[] };
  };
  enrollment_grant_set: {
    args: { device_id: string; days: number | null; confirmed: boolean };
    result: { grants: { device_id: string; device: string; expires_at: number }[] };
  };
  android_enrollment_notice_enable: { args: { signer: string }; result: { enabled: boolean } };
  android_enrollment_notice_disable: { args: {}; result: { enabled: boolean } };
  android_enrollment_notice_status: { args: {}; result: { enabled: boolean } };
  android_local_forward_state: { args: {}; result: { forwards: LocalForward[] } };
  android_local_forward_stop: {
    args: { device?: string; service?: string };
    result: { stopped: number; forwards: LocalForward[] };
  };
  enrollment_approver_inbox: {
    args: { signer: string };
    result: { grant_expires_at: number; pending: { request_id: string; device: string; platform: string; fingerprint: string; expires_at: number }[] };
  };
  enrollment_approver_submit: {
    args: { signer: string; request_id: string; approve: boolean; sas: string | null };
    result: { request_id: string; approved: boolean; delivered: boolean };
  };
  enrollment_list: { args: {}; result: EnrollmentListResult };
  enrollment_approve: { args: { request_id: string; name?: string | null }; result: EnrollmentDecisionResult };
  enrollment_approve_start: { args: { request_id: string; name?: string | null }; result: { operation_id: string } };
  enrollment_approve_progress: { args: { operation_id: string }; result: EnrollmentApproveStatus };
  enrollment_reject: { args: { request_id: string; reason?: string | null }; result: EnrollmentDecisionResult };
  enrollment_revoke: { args: { device: string; reason?: string | null }; result: EnrollmentRevokeResult };
  discovery_status: { args: {}; result: DiscoveryConfig };
  discovery_migrate: { args: { url: string; pinned_ca_sha256?: string | null }; result: DiscoveryConfig };
  proxy_engine_status: { args: {}; result: ProxyEngineStatus };
  socks5_upstreams: { args: {}; result: Socks5UpstreamList };
  socks5_upstream_test: {
    args: { address: string; add: boolean };
    result: Socks5UpstreamList & { address: string; ok: boolean; error: string | null };
  };
  socks5_upstream_remove: { args: { address: string }; result: Socks5UpstreamList };
  proxy_engine_import: {
    args: { url?: string | null; yaml?: string | null; name?: string | null; user_agent?: string | null };
    result: ProxyEngineImportResult;
  };
  proxy_engine_toggle: {
    args: { enabled: boolean; binary_path?: string | null };
    result: ProxyEngineStatus;
  };
  proxy_engine_groups: { args: {}; result: { groups: ProxyGroup[] } };
  proxy_engine_select: { args: { group: string; proxy: string }; result: { ok: true; group: string; proxy: string } };
  session_list: { args: { device: string }; result: { sessions: TerminalSession[]; readAt: number | null } };
  session_kill: { args: { device: string; session: string }; result: { ok: true } };
  terminal_open: {
    args: { device: string; session: string; cols: number; rows: number; create: boolean };
    result: { handle: string; device: string; session: string };
  };
  terminal_read: { args: { handle: string; wait_ms: number }; result: { data: string; end: TerminalEnd | null } };
  terminal_input: { args: { handle: string; data: string }; result: { ok: true } };
  terminal_resize: { args: { handle: string; cols: number; rows: number }; result: { ok: true } };
  terminal_close: { args: { handle: string }; result: { ok: true } };
  proxy_engine_delay: {
    args: { target: string; is_group: boolean; url?: string | null; timeout_ms?: number | null };
    result: { target: string; is_group: boolean; result: unknown };
  };
  proxy_engine_hits: { args: { limit?: number }; result: ProxyEngineHits };
  proxy_engine_stats: { args: {}; result: ProxyEngineStats };
  proxy_engine_test: { args: { target: string }; result: DomainTestResult };
  proxy_engine_hits_clear: { args: {}; result: { ok: true } };
  proxy_engine_hits_record: { args: { recording: boolean }; result: { recording: boolean } };
  connectivity_doctor: { args: { node?: string | null }; result: ConnectivityDiagnostics };
  connectivity_gateway_status: { args: {}; result: GatewayTicketInfo };
  connectivity_gateway_set: { args: { on: boolean }; result: GatewayTicketInfo };
  connectivity_relay_probe: { args: { target: string }; result: { probe: ProbeReport } };
  connectivity_relay_add: {
    args: {
      url: string;
      id?: string | null;
      region?: string | null;
      lan_prefix?: string | null;
      insecure?: boolean;
      priority?: number | null;
      served_by?: string | null;
    };
    result: ConnectivityChangedResult;
  };
  connectivity_relay_rm: { args: { id: string }; result: ConnectivityChangedResult };
  connectivity_rendezvous_probe: { args: { target: string }; result: { probe: ProbeReport } };
  connectivity_rendezvous_add: {
    args: {
      url: string;
      id?: string | null;
      region?: string | null;
      insecure?: boolean;
      priority?: number | null;
    };
    result: ConnectivityChangedResult;
  };
  connectivity_rendezvous_rm: { args: { id: string }; result: ConnectivityChangedResult };
  connectivity_transit_enable: {
    args: {
      max_connections: number;
      max_bandwidth?: string | null;
      max_bytes?: string | null;
      max_duration?: string | null;
    };
    result: { transit: TransitReport; readAt?: number | null };
  };
  connectivity_transit_disable: { args: {}; result: { transit: TransitReport; readAt?: number | null } };
  connectivity_transit_policy: {
    args: {
      requests_allowed?: boolean | null;
      servers_mode?: "disabled" | "any" | "listed" | null;
      servers_list?: string[] | null;
      deny?: string[] | null;
      undeny?: string[] | null;
    };
    result: ConnectivityChangedResult;
  };
  connectivity_reachability: { args: {}; result: { entries: ReachabilityView[]; readAt?: number | null } };
  question_list: { args: {}; result: { questions: HumanQuestion[]; unreachable: string[]; readAt: number | null } };
  question_answer: {
    args: { node: string; id: string; reply: QuestionReply };
    result: { node: string; id: string; outcome: "answered" | "declined"; declined: boolean };
  };
  recovery_shares_overview: { args: {}; result: RecoverySharesOverview };
  recovery_shares_create: {
    args: { threshold: number; to: string[]; replaces: string | null; confirmed: boolean };
    result: RecoverySharesCreated;
  };
  recovery_shares_decide: {
    args: { id: string; requester: string; release: boolean; confirmed: boolean };
    result: { id: string; released: boolean; requests: ShareRequest[] };
  };
  inbox_list: { args: {}; result: InboxView };
  sensor_status: { args: {}; result: SensorStatus };
  sensor_set: { args: { kind: SensorKindName; enabled: boolean; agents: string[] }; result: SensorStatus };
  inbox_decide: {
    args: { node: string; id: string; decision: InboxDecision };
    result: { node: string; id: string; outcome: string; until: number | null };
  };
  terminal_watch: {
    args: { device: string; session: string };
    result: { handle: string; device: string; session: string; readOnly: true };
  };
};

/** agent 收件箱（R140）：各设备上本机有权看到的内容。 */
export interface InboxView {
  approvals: InboxApproval[];
  questions: HumanQuestion[];
  sessions: InboxSession[];
  recent: InboxOutcome[];
  /** 本机不是这些设备的审批设备：看不到它们的单子、问题和结局。 */
  notApprover: string[];
  unreachable: string[];
  /** 协议较旧的设备：只取到了单子与问题。 */
  outdated: string[];
  readAt: number | null;
}

export interface InboxApproval {
  id: string;
  node: string;
  agent: string;
  via: string;
  capability: string;
  resource: string;
  detail: string;
  reason: string | null;
  createdAt: number;
  deadline: number;
  /** R141：手机传感器的审批单，只能单次放行或拒绝。 */
  perCall?: boolean;
}

export interface InboxSession {
  node: string;
  name: string;
  agent: string;
  clients: number;
  cols: number;
  rows: number;
  createdAt: number;
}

export interface InboxOutcome {
  kind: "approval" | "question";
  id: string;
  node: string;
  agent: string;
  summary: string;
  outcome: string;
  at: number;
}

export type InboxDecision = { kind: "once" } | { kind: "ttl" } | { kind: "deny"; note: string };


/** 持片设备上的一条放片请求（R162/R165）。 */
export interface ShareRequest {
  id: string;
  requester: string;
  requestedAt: number;
  state: "pending" | "released" | "denied";
}

/** 管理界面的恢复分片页（R165）：不含分片本身。 */
export interface RecoverySharesOverview {
  admin: boolean;
  distribution: {
    setId: string;
    threshold: number;
    total: number;
    placed: number;
    createdAt: number;
    stale: boolean;
    /** online 为 null：名册里没读到这台设备的在线情况（未知）。 */
    holders: { name: string; placed: boolean; online: boolean | null }[];
    nextStep: string | null;
  } | null;
  held: { setId: string; index: number; threshold: number; total: number; receivedAt: number; stale: boolean } | null;
  pendingRequests: number;
  requests: ShareRequest[];
  candidates: { name: string; online: boolean }[];
  readAt: number | null;
}

export interface RecoverySharesCreated {
  setId: string;
  threshold: number;
  total: number;
  placed: number;
  failed: { device: string; reason: string }[];
  oldNotDropped: string[];
  nextStep: string | null;
}

/** agent 提给本人的问题（R139）。 */
export interface HumanQuestion {
  id: string;
  node: string;
  agent: string;
  type: "confirm" | "single" | "multi" | "text";
  prompt: string;
  options: string[];
  reason: string | null;
  createdAt: number;
  deadline: number;
}

export type QuestionReply =
  | { kind: "confirm"; value: boolean }
  | { kind: "single"; index: number }
  | { kind: "multi"; indices: number[] }
  | { kind: "text"; text: string }
  | { kind: "decline"; note: string };

type Message = { kind: "query" | "open"; request: object; id?: number };
type OpenResult = {
  address: string;
  launched: boolean;
  note?: string;
  /** R209：Android 上 http 服务映射到本机回环端口时的端口号与到期时间。 */
  port?: number;
  expires_at_ms?: number;
};

/** R209：Android 应用把已发布的 HTTP 服务映射到本机回环端口的一条记录。 */
export interface LocalForward {
  device: string;
  service: string;
  port: number;
  address: string;
  expires_at_ms: number;
  remaining_secs: number;
  last_error: string | null;
}

/** 打包在 Android 应用里的管理页：Android 专属操作只在这里可用。 */
export function isAndroidApp() {
  return location.origin === "https://appassets.androidplatform.net";
}

let androidPort: MessagePort | undefined;
let nextId = 0;
const pending = new Map<number, { resolve: (data: unknown) => void; reject: (error: unknown) => void }>();
const androidReady = new Promise<MessagePort>((resolve) => {
  // The embedded Activity delivers a message port directly to the packaged page's origin.
  window.addEventListener("message", function attach(event: MessageEvent) {
    if (event.data !== "nexus-management-port" || event.ports.length !== 1 || androidPort) return;
    androidPort = event.ports[0];
    androidPort.onmessage = ({ data }) => {
      const reply = JSON.parse(data);
      const waiter = pending.get(reply.id);
      if (!waiter) return;
      pending.delete(reply.id);
      if (reply.ok) waiter.resolve(reply.data);
      else waiter.reject(reply.error);
    };
    window.removeEventListener("message", attach);
    resolve(androidPort);
  });
});

function androidRequest<T>(message: Message): Promise<T> {
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    const timeout = window.setTimeout(() => {
      pending.delete(id);
      reject(new Error("本机控制接口未回应"));
    }, 22_000);
    pending.set(id, {
      resolve: (data) => {
        clearTimeout(timeout);
        resolve(data as T);
      },
      reject: (error) => {
        clearTimeout(timeout);
        reject(error);
      },
    });
    void androidReady.then((port) => {
      if (pending.has(id)) port.postMessage(JSON.stringify({ ...message, id }));
    });
  });
}

/**
 * R158：由 `nexus ui` 提供页面时，服务端在 index.html 里注入这个标记，页面改走同源 HTTP 接口。
 * 会话凭据是 HttpOnly Cookie，页面脚本读不到，也不在任何地方保存令牌。
 */
export function isHeadlessUi() {
  return document.querySelector('meta[name="nexus-transport"]')?.getAttribute("content") === "http";
}

async function httpQuery<T>(request: object): Promise<T> {
  let response: Response;
  try {
    response = await fetch("/api/query", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(request),
    });
  } catch {
    throw { code: "ui_unreachable", message: "连不上 nexus ui：它可能已经在主机终端被结束" };
  }
  if (response.status === 401) {
    throw { code: "ui_session", message: "会话已失效：请在主机终端重新运行 nexus ui，用新打印的登录链接打开" };
  }
  const reply = await response.json().catch(() => null) as { ok: boolean; data?: T; error?: unknown } | null;
  if (!reply) throw { code: "ui_bad_reply", message: `管理接口回应无法识别（HTTP ${response.status}）` };
  if (reply.ok) return reply.data as T;
  throw reply.error;
}

export function query<K extends keyof Commands>(
  operation: K,
  args: Commands[K]["args"],
): Promise<Commands[K]["result"]> {
  const request = { operation, ...args };
  if (isTauri()) return invoke("management_query", { request });
  if (isHeadlessUi()) return httpQuery(request);
  return androidRequest({ kind: "query", request });
}

export function openService(device: string, service: string): Promise<OpenResult> {
  const request = { device, service };
  if (isHeadlessUi()) {
    // 无头主机上打开服务会在主机上开端口，浏览器那边用不上；提示改用命令行。
    return Promise.reject({ code: "unsupported", message: `无头网页入口不能直接打开服务：请在你的电脑上运行 nexus open ${device}/${service}` });
  }
  return isTauri()
    ? invoke("management_open_service", request)
    : androidRequest({ kind: "open", request });
}

export function errorText(error: unknown) {
  if (error instanceof Error) return error.message;
  if (typeof error === "object" && error !== null && "message" in error && typeof error.message === "string") {
    return error.message;
  }
  return typeof error === "string" ? error : "操作未完成";
}

/** 手机传感器（R141）。 */
export type SensorKindName = "photo" | "audio" | "location";

export interface SensorKindStatus {
  kind: SensorKindName;
  enabled: boolean;
  agents: string[];
  /** 手机 App 最近报告这一项能采集。 */
  available: boolean;
}

export interface SensorStatus {
  kinds: SensorKindStatus[];
  hostOnline: boolean;
  active: { id: string; kind: SensorKindName; maxMs: number; agent: string; via: string; taken: boolean } | null;
}

/** R175：本机的 SOCKS5 上游名单（先测试通过才加入）。 */
export interface Socks5Upstream {
  address: string;
  ok: boolean;
  /** 最近一次测试时间（毫秒）；0 表示还没测过。 */
  checkedAt: number;
  error: string;
}

export interface Socks5UpstreamList {
  upstreams: Socks5Upstream[];
  probeTarget: string;
}
