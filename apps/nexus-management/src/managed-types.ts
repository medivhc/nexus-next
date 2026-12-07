import type { Flow, ServiceHealth } from "./api";

export type ManagementScope = "read_state" | "read_diagnostics" | "probe" | "read_policy" | "write_policy";
export type StateView = "summary" | "network" | "applications" | "flows" | "peers" | "traffic" | "services" | "exits" | "runtime";
export type EventLevel = "info" | "warning" | "error";
type Platform = "android" | "linux" | "other";
export type AppSelector = { android_package: string } | { linux_service: string };
type AppSelectorKind = "android_package" | "linux_service";
export type PolicyField = "domain_route" | "cidr_route" | "dns_rules" | "exit_policies" | "application_routes" | "app_domain_routes";
export type RouteAction = "direct" | "reject" | "exit" | "socks5" | "policy" | "adaptive";

export interface ManagedCapabilities {
  schema_version: number;
  platform: Platform;
  node: number[];
  scopes: ManagementScope[];
  app_routing: {
    readiness: "ready" | "unsupported" | "prerequisite_missing" | "permission_required";
    selectors: AppSelectorKind[];
    capture_scope: string;
    tcp: boolean;
    udp: boolean;
    activation: Activation[];
  };
  active_revision: number;
  policy_fields: PolicyField[];
  route_actions: RouteAction[];
}

export type ManagedServiceHealth = ServiceHealth & { service: string; protocol: string | null };

export interface FlowPage {
  observed_at: number;
  flows: Flow[];
  next_cursor: string;
  gap: boolean;
}

export type ManagedState =
  | { summary: {
    info: { name: string; version: string; now: number; started_at: number };
    platform: Platform; active_revision: number; vpn_active: boolean | null;
  } }
  | { network: {
    observed_at: number;
    links: {
      name: string; transport: string | null; metered: boolean | null;
      validated: boolean | null; active: boolean | null;
    }[];
  } }
  | { applications: {
    observed_at: number;
    apps: { selector: AppSelector; last_flow_at: number | null; visible_or_managed: boolean }[];
  } }
  | { flows: FlowPage }
  | { peers: {
    observed_at: number;
    peers: {
      name: string; transport_rtt_ms: number | null; path: string | null;
      paths: { path: string; transport_rtt_ms: number | null; selected: boolean | null; lost_packets: number }[];
    }[];
  } }
  | { traffic: {
    observed_at: number;
    counters: {
      scope: string; started_at: number; sent_bytes: number | null; received_bytes: number | null;
      sample_interval_ms: number | null; sent_bytes_per_sec: number | null; received_bytes_per_sec: number | null;
    }[];
  } }
  | { services: { observed_at: number; services: ManagedServiceHealth[] } }
  | { exits: {
    observed_at: number; local_enabled: boolean;
    tags: { device: string; region: string | null; stable: boolean }[];
    policies: { name: string; decision: { device: string | null; reason: string } | null }[];
  } };

export interface ManagedEvent {
  sequence: number;
  observed_at: number;
  level: EventLevel;
  module: string;
  kind: string;
  operation_id: string | null;
  active_revision: number | null;
}

export interface ManagedEvents {
  next_cursor: string;
  gap: boolean;
  items: ManagedEvent[];
}

export interface PolicySnapshot {
  active_revision: number;
  config: {
    routes: unknown[];
    dns_rules: unknown[];
    exit_policies: Record<string, unknown>;
    app_routes: { selector: AppSelector; action: unknown }[] | null;
    /** R150：应用 × 域名/地址段交叉规则；较旧的目标没有这个字段。 */
    app_domain_routes?: { selector: AppSelector; matcher: unknown; outbound: unknown }[];
  };
}

type Activation = "hot_update" | "vpn_rebuild";
export interface PolicyPreview {
  target: number[];
  expected_revision: number;
  config_digest: number[];
  grant_revision: number;
  expires_at: number;
  activation: Activation;
  closes_disallowed_flows: boolean;
  warnings: string[];
}

export interface PolicyOperation {
  operation_id: string;
  active_revision: number;
  status: "queued" | "awaiting_local_confirmation" | "applied" | "rejected";
  error: { code: string; message: string } | null;
}

export interface PendingPolicyConfirmation {
  publisher: string;
  operation_id: string;
  preview: PolicyPreview;
  candidate: PolicySnapshot["config"];
  confirmed: boolean;
}

/** R153：本机当前生效的策略版本与管理来源。 */
export interface PolicyStatus {
  active_revision: number;
  source: { kind: "default" } | { kind: "local" } | { kind: "remote"; publisher: string; name: string | null; operation_id: string };
  pending: {
    publisher: string; publisher_name: string | null; operation_id: string;
    expected_revision: number; warnings: string[]; confirmed: boolean;
  } | null;
}

export interface ManagementGrant {
  node: string;
  revision: number;
  scopes: ManagementScope[];
}
