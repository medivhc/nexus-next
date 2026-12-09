import { useState } from "react";
import { errorText, query } from "./api";
import type { SensorKindName, SensorKindStatus, SensorStatus } from "./api";
import { Response, useRequest } from "./shared/request";
import { Badge } from "./shared/ui";

const LABEL: Record<SensorKindName, string> = {
  photo: "拍照（一张，后置摄像头）",
  audio: "短录音（最长 30 秒）",
  location: "单次定位（一次）",
};

const AGENT = /^[A-Za-z0-9_-]{1,64}$/;

/**
 * R141 ·「安全与凭据 → 手机传感器」：这台手机逐项向指定 agent 开放拍照、短录音、单次定位，默认全部关闭。
 * 每次调用仍要本人在手机上单次放行（收件箱或通知），不能记住或限时放行。页面不能发起采集，也不能扮演采集方。
 */
export function SensorsPanel({ refresh }: { refresh: number }) {
  const [revision, setRevision] = useState(0);
  const status = useRequest(() => query("sensor_status", {}), [refresh, revision]);
  return (
    <div className="route-stack">
      <p className="notice" role="note">
        默认全部关闭。每次调用都要你在这台手机上逐次放行，不能记住或限时放行；采集时状态栏显示前台通知；结果只交给发起的 agent 一次，手机不留副本。
        不提供视频流、后台持续定位、短信/通讯录/通话记录。agent 还要有 <code>sensor.项@本机</code> 授权（例如签发时 <code>--grant 'sensor.*@手机'</code>）。
      </p>
      <Response state={status}>
        {(data) => <Kinds data={data} onChanged={() => setRevision((n) => n + 1)} />}
      </Response>
    </div>
  );
}

function Kinds({ data, onChanged }: { data: SensorStatus; onChanged: () => void }) {
  return (
    <>
      {!data.hostOnline && (
        <p className="notice" role="status">手机上的 Nexus App 现在不在可采集状态（只有 Android 手机在运行 Nexus 时才能采集）：调用会立即失败，不会排队。</p>
      )}
      {data.active && (
        <p className="notice" role="status">正在处理 agent {data.active.agent} 的一次{LABEL[data.active.kind]}（{data.active.taken ? "采集中" : "等你放行"}）。</p>
      )}
      {data.kinds.map((k) => <KindCard key={k.kind} item={k} hostOnline={data.hostOnline} onChanged={onChanged} />)}
    </>
  );
}

function KindCard({ item, hostOnline, onChanged }: { item: SensorKindStatus; hostOnline: boolean; onChanged: () => void }) {
  const [busy, setBusy] = useState(false);
  const [typed, setTyped] = useState("");
  const [failure, setFailure] = useState("");

  async function save(enabled: boolean, agents: string[]) {
    setBusy(true);
    setFailure("");
    try {
      await query("sensor_set", { kind: item.kind, enabled, agents });
      onChanged();
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  }

  const name = typed.trim();
  const canAdd = AGENT.test(name) && !item.agents.includes(name);
  return (
    <section className="panel" aria-label={`手机传感器：${LABEL[item.kind]}`}>
      <header className="question-head">
        <h2>{LABEL[item.kind]}</h2>
        {item.available ? <Badge tone="teal">可采集</Badge> : <Badge tone="neutral">{hostOnline ? "这台手机没有这项硬件" : "未测"}</Badge>}
      </header>
      <div className="actions">
        <span>{item.enabled ? "已打开" : "已关闭"}</span>
        <button
          type="button"
          className={item.enabled ? "btn-danger-ghost" : "primary"}
          disabled={busy}
          aria-label={`${item.enabled ? "关闭" : "打开"}${LABEL[item.kind]}`}
          onClick={() => void save(!item.enabled, item.agents)}
        >
          {item.enabled ? "关闭" : "打开"}
        </button>
      </div>
      <p className="muted">对这些 agent 开放：{item.agents.length === 0 ? "（无）" : ""}</p>
      <div className="actions">
        {item.agents.map((a) => (
          <button key={a} type="button" disabled={busy} aria-label={`不再对 ${a} 开放`} onClick={() => void save(item.enabled, item.agents.filter((x) => x !== a))}>
            {a} ✕
          </button>
        ))}
      </div>
      <div className="actions">
        <label className="field">
          添加 agent 名
          <input value={typed} maxLength={64} disabled={busy} onChange={(event) => setTyped(event.target.value)} />
        </label>
        <button
          type="button"
          disabled={busy || !canAdd}
          onClick={() => {
            void save(item.enabled, [...item.agents, name]);
            setTyped("");
          }}
        >
          开放给它
        </button>
      </div>
      {failure && <p className="notice" role="alert">{failure}</p>}
    </section>
  );
}
