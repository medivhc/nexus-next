import { useState } from "react";
import { query } from "./api";
import type { ConnectivityDiagnostics, Flow } from "./api";
import { observationTime, pathKind } from "./shared/ServiceDiagnostics";

const WINDOW_MS = 60_000;

/**
 * The daemon's connectivity events are node-level and have no flow ID.
 * Never join on the QUIC path ID (it is scoped to a transport connection),
 * show unrelated relays, or promote an adjacent event to a flow root cause.
 */
export function FlowEvidence({ flow }: { flow: Flow }) {
  const [state, setState] = useState<
    { kind: "idle" } | { kind: "loading" } | { kind: "failed" } |
    { kind: "loaded"; report: ConnectivityDiagnostics }
  >({ kind: "idle" });
  const outlet = flow.exit_device;
  const sample = flow.path_observed_at ?? flow.observed_at;
  if (flow.path_scope !== "overlay" || !outlet || sample == null || !Number.isFinite(sample) || sample <= 0) {
    return <p className="muted">无可关联的 Nexus 出口或采样时间，不能把其他链路事件归因到这条连接。</p>;
  }
  async function load() {
    setState({ kind: "loading" });
    try {
      setState({ kind: "loaded", report: await query("connectivity_doctor", {}) });
    } catch {
      setState({ kind: "failed" });
    }
  }
  const events = state.kind === "loaded"
    ? state.report.events.filter((event) => event.node === outlet &&
        Number.isFinite(event.at) && Math.abs(event.at - sample) <= WINDOW_MS &&
        event.kind === "path.changed")
      .sort((a, b) => b.at - a.at).slice(0, 5)
    : [];
  return (
    <section aria-label="出口链路事件">
      <h3>出口链路事件</h3>
      <p className="muted">只查已记录的本机事件，不发探测。按同一出口和采样前后 60 秒筛选，仅供对照，不证明本次连接的原因。</p>
      <button type="button" disabled={state.kind === "loading"} onClick={() => void load()}>
        {state.kind === "loading" ? "正在读取事件…" : state.kind === "loaded" ? "重新读取出口事件" : "读取出口事件"}
      </button>
      {state.kind === "failed" && <p role="status">链路事件读取失败，连接归因仍可查看。</p>}
      {state.kind === "loaded" && (events.length === 0
        ? <p role="status">此出口在采样前后没有可对照的路径变化；这不表示链路正常。</p>
        : <ol aria-label="同一出口的路径变化">
            {events.map((event, index) => <li key={`${event.at}-${index}`}>
              {observationTime(event.at)} · 路径变更至 {pathKind(event.path)}
            </li>)}
          </ol>)}
    </section>
  );
}
