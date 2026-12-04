import { useState } from "react";
import type { FormEvent } from "react";
import { errorText, query } from "./api";

type Draft = { name: string; port: number; protocol: "tcp" | "http" };

export function LocalServicePublish({ onPublished }: { onPublished: () => void }) {
  const [draft, setDraft] = useState<Draft>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");

  function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || draft) return;
    const data = new FormData(event.currentTarget);
    const name = String(data.get("name") ?? "");
    const port = Number(data.get("port"));
    const protocol = data.get("protocol");
    setNotice("");
    if (!/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/.test(name)
        || !Number.isInteger(port) || port < 1 || port > 65535 || (protocol !== "http" && protocol !== "tcp")) {
      setError("请输入有效服务名和 1–65535 的本机端口。");
      return;
    }
    setError("");
    setDraft({ name, port, protocol });
  }

  async function publish() {
    if (!draft || busy) return;
    setBusy(true);
    setError("");
    try {
      const result = await query("local_service_publish", { ...draft, confirmed: true });
      setNotice(`已登记 ${result.path}，未验证应用是否正在监听。`);
      setDraft(undefined);
      onPublished();
    } catch (e) {
      setError(errorText(e));
      setDraft(undefined);
    } finally {
      setBusy(false);
    }
  }

  return <section className="panel" aria-label="发布本机服务">
    <h2>发布本机服务</h2>
    <p className="muted">只登记 127.0.0.1 上的应用。获现有网络规则授权的设备可访问；不会创建公网分享。仅发布你确认要提供给这些设备的端口。</p>
    <form className="actions rule-form" onSubmit={prepare}>
      <label className="field">服务名<input name="name" required maxLength={63} disabled={!!draft || busy} /></label>
      <label className="field">本机端口<input name="port" type="number" min={1} max={65535} required disabled={!!draft || busy} /></label>
      <label className="field">协议<select name="protocol" disabled={!!draft || busy}>
        <option value="http">HTTP</option><option value="tcp">TCP</option>
      </select></label>
      <button type="submit" disabled={!!draft || busy}>预览发布</button>
    </form>
    {draft && <div className="notice" role="group" aria-label="确认发布本机服务">
      <p>{draft.name} → 127.0.0.1:{draft.port}（{draft.protocol.toUpperCase()}）</p>
      <button type="button" disabled={busy} onClick={() => void publish()}>确认发布</button>{" "}
      <button type="button" disabled={busy} onClick={() => setDraft(undefined)}>取消发布</button>
    </div>}
    {error && <p className="notice" role="alert">{error}</p>}
    {notice && <p role="status">{notice}</p>}
  </section>;
}
