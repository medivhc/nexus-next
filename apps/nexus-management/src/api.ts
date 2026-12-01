import { invoke, isTauri } from "@tauri-apps/api/core";

export interface Device {
  id: string;
  name: string;
  online: boolean;
  isSelf: boolean;
  kind: string | null;
  rttMs: number | null;
  observedAt: number | null;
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
}

export interface RuleDraft {
  match_kind: "domain" | "domain_exact" | "cidr";
  value: string;
  action: { kind: "reject" | "direct" } | { kind: "exit" | "policy"; destination: string };
}

export interface RuleIssue {
  rule_index: number;
  message: string;
}

export interface RulePreview extends RouteRule {
  preview: string;
  canApply: boolean;
  issues: RuleIssue[];
}

export interface EnrollmentProvider {
  url: string | null;
  source: "official" | "custom" | "unconfigured";
}

export interface EnrollmentInvitation {
  invitation: string;
  provider: string;
  expires_at: number;
}

export interface EnrollmentRequest {
  id: string;
  name: string;
  platform: string;
  fingerprint: string;
  verification: string;
  provider: string;
  created_at: number;
  expires_at: number;
  state: "pending" | "approved" | "rejected" | "expired" | "revoked";
}

export interface EnrollmentStatus {
  joined: boolean;
  can_manage: boolean;
  request: EnrollmentRequest | null;
}

type Commands = {
  devices: { args: {}; result: { devices: Device[]; readAt: number | null } };
  paths: { args: { device: string }; result: { paths: Path[]; readAt: number | null } };
  services: { args: { device: string }; result: { services: Service[]; readAt: number | null } };
  service_health: {
    args: { device: string; service: string; probe: boolean };
    result: { health: ServiceHealth };
  };
  flows: { args: {}; result: { source: "observed"; flows: Flow[] } };
  route_preview: { args: { target: string }; result: { source: "predicted"; explanation: unknown } };
  route_audit: { args: {}; result: { source: "predicted"; audit: { issues: RuleIssue[] } } };
  routes: { args: {}; result: { rules: RouteRule[] } };
  rule_preview: { args: { rule: RuleDraft }; result: RulePreview };
  rule_apply: { args: { rule: RuleDraft; preview: string }; result: { total: number } };
  rule_rollback: { args: {}; result: { ok: true } };
  enroll_provider: { args: {}; result: EnrollmentProvider };
  enroll_configure: { args: { provider: string | null }; result: EnrollmentProvider };
  enroll_invite: { args: { provider: string | null; ttl_ms: number }; result: EnrollmentInvitation };
  enroll_request: { args: { invitation: string; name: string | null }; result: { request: EnrollmentRequest } };
  enroll_status: { args: {}; result: EnrollmentStatus };
  enroll_list: { args: {}; result: { requests: EnrollmentRequest[] } };
  enroll_decide: { args: { id: string; approve: boolean }; result: { request: EnrollmentRequest } };
  enroll_revoke: { args: { name: string }; result: { name: string } };
};

type Message = { kind: "query" | "open"; request: object; id?: number };
type OpenResult = { address: string; launched: boolean; note?: string };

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

export function query<K extends keyof Commands>(
  operation: K,
  args: Commands[K]["args"],
): Promise<Commands[K]["result"]> {
  const request = { operation, ...args };
  return isTauri() ? invoke("management_query", { request }) : androidRequest({ kind: "query", request });
}

export function openService(device: string, service: string): Promise<OpenResult> {
  const request = { device, service };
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
