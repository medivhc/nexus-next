// R178：在「文件」里往当前目录上传。提交在网页节点核心里生成（Session.upload_file），推到工作区的存储设备，
// 与 `nexus drive commit` + 推送的结果相同；这里只负责：本地检查（1 GB 上限、文件名）、按段读文件、
// 同名时问“覆盖 / 取消”、每个文件一行进度与结果、拖拽与手机拍照入口、没有写授权时说明。
// 一次只传一个文件：同一页面的几次上传不会互相冲突。只用 textContent 写入文件名和错误说明，不拼 HTML。
//
// 有没有写授权：页面打开目录时调用一次 Session.can_upload(ws)，它向存储设备发一个空的 DriveHave
// （与推送要同一项 drive.write 授权，不传内容）；被拒就不显示上传入口。存储设备每次都记审计。

// R242：文件按段读（File.slice），浏览器不把整个文件读进内存，所以上限从 100 MB 提到 1 GB
// （与网页节点核心的 MAX_STREAM_UPLOAD 相同；真正的限制是文件清单要装进一帧）。
export const MAX_UPLOAD = 1024 * 1024 * 1024;

/** 读文件的一段：[offset, offset + len)。 */
export const readSlice = async (file, offset, len) => new Uint8Array(await file.slice(offset, offset + len).arrayBuffer());

export function humanSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1 << 30) return `${(n / (1 << 20)).toFixed(1)} MB`;
  return `${(n / (1 << 30)).toFixed(1)} GB`;
}

/** 工作区路径里的一段：非空，不是 . 或 ..，不含 / 和 NUL，UTF-8 至多 255 字节（与 nexus-drive-core 相同）。 */
export function validName(name) {
  return typeof name === "string" && name !== "" && name !== "." && name !== ".." && !/[/\0]/.test(name)
    && new TextEncoder().encode(name).length <= 255;
}

/** 本地检查：不合格时返回说明（不发任何请求），合格时返回 null。 */
export function checkFile(file, limit = MAX_UPLOAD) {
  if (!validName(file.name)) return `文件名不能用作工作区里的名字：${file.name}`;
  if (file.size > limit) return `${humanSize(file.size)}，超过单个文件 ${humanSize(limit)} 的上限，没有上传`;
  return null;
}

export const committedText = (commit) => `已提交 · 版本 ${String(commit).slice(0, 8)}`;

export function percent(sent, total) {
  if (!total) return 100;
  return Math.min(100, Math.floor((sent / total) * 100));
}

/** 没有写授权时的说明：上传入口不显示。 */
export function noGrantText(ws, device) {
  return `这把通行密钥没有写入工作区 ${ws} 的授权，所以不显示上传。需要上传时，在管理设备上撤销后重新登记，`
    + `并加上 --grant drive.write@${device || "<存储设备>"}/drive/${ws}（另外保留读取和其他需要的授权）。`;
}

export const OVERWRITE_PROMPT = (name) => `已有同名文件 ${name}。覆盖会产生新版本，旧版本留在历史里。`;
export const NOT_APPLIED = "这次提交没有生效，工作区里不会留下半个文件";
export const INTERRUPTED = `上传还没完成：离开页面会中断，${NOT_APPLIED}`;

/**
 * 上传一个文件。`confirmOverwrite(name)` 在同名时返回 Promise<boolean>。
 * 结果：{ status: "committed", commit, retried } | { status: "cancelled" } | { status: "failed", message }。
 */
export async function uploadOne(session, { ws, dir, file, confirmOverwrite, onProgress = () => {}, onPhase = () => {},
  onRead = () => {}, read = readSlice, limit = MAX_UPLOAD }) {
  const bad = checkFile(file, limit);
  if (bad) return { status: "failed", message: bad, local: true };
  // 内容分两遍读：先切块（onRead 报进度），再只读存储设备缺的块（onProgress 报进度）。读失败或文件
  // 在两遍之间被改动时，网页节点核心拒绝，提交不生效。
  let phase = "";
  const enter = (p) => { if (phase !== p) { phase = p; onPhase(p); } };
  const reading = (done, total) => { enter("reading"); onRead(done, total); };
  const sending = (sent, total) => { enter("uploading"); onProgress(sent, total); };
  const slice = (offset, len) => read(file, offset, len);
  const send = async (overwrite) => JSON.parse(await session.upload_file(ws, dir, file.name, file.size, slice, overwrite, reading, sending));
  try {
    enter("reading");
    let r = await send(false);
    if (r.status === "exists") {
      enter("confirm");
      if (!(await confirmOverwrite(file.name))) return { status: "cancelled" };
      r = await send(true);
      if (r.status === "exists") return { status: "failed", message: "同名文件仍然存在，没有覆盖" };
    }
    return { status: "committed", commit: r.commit, retried: !!r.retried };
  } catch (e) {
    // 被拒、冲突、断线或离开页面：存储设备都不会移动头，这次提交不生效。
    return { status: "failed", message: `${e?.message ?? e}（${NOT_APPLIED}）` };
  }
}

function maker(doc) {
  return (tag, cls, text) => {
    const e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
}

/** 一个文件的一行：名字、大小、进度条、状态。 */
export function uploadRow(doc, file) {
  const el = maker(doc);
  const li = el("li", "upload-row");
  li.dataset.state = "queued";
  const name = el("span", "upload-name", file.name);
  const size = el("span", "muted upload-size", humanSize(file.size));
  const bar = el("progress", "upload-progress");
  bar.max = 100;
  bar.value = 0;
  const state = el("span", "upload-state", "等待中");
  const actions = el("span", "upload-actions");
  li.append(name, size, bar, state, actions);
  const set = (s, text) => { li.dataset.state = s; state.textContent = text; };
  return {
    li,
    phase(p) {
      if (p === "reading") set("reading", "读取文件…");
      else if (p === "uploading") set("uploading", "上传中 0%");
      else if (p === "confirm") set("confirm", "等你决定");
    },
    reading(done, total) {
      bar.value = percent(done, total);
      set("reading", `读取文件 ${percent(done, total)}%`);
    },
    progress(sent, total) {
      bar.value = percent(sent, total);
      set("uploading", `上传中 ${percent(sent, total)}%`);
    },
    /** 同名：在这一行里问“覆盖 / 取消”。 */
    ask(question) {
      set("confirm", question);
      return new Promise((resolve) => {
        const yes = el("button", "upload-overwrite", "覆盖");
        const no = el("button", "upload-cancel", "取消");
        yes.type = no.type = "button";
        const done = (v) => { actions.textContent = ""; resolve(v); };
        yes.onclick = () => done(true);
        no.onclick = () => done(false);
        actions.append(yes, no);
      });
    },
    finish(r) {
      if (r.status === "committed") { bar.value = 100; set("done", committedText(r.commit)); }
      else if (r.status === "cancelled") set("cancelled", "已取消，没有上传");
      else set("failed", `失败：${r.message}`);
    },
  };
}

/**
 * 在 `root` 里挂上上传入口。`opts`：ws、dir（当前目录，空为根）、device（存储设备，用于说明）、
 * onCommitted()（刷新列表）、dropTarget（桌面拖拽区，可选）、touch（是否触屏，决定是否给“拍照”）、win（window，可选）。
 * 返回 { dispose, uploadFiles(files) }。
 */
export function mountUpload(doc, root, session, opts) {
  const { ws, dir = "", device = "", onCommitted = () => {}, dropTarget = null, touch = false, win = null } = opts;
  const el = maker(doc);
  root.textContent = "";
  root.hidden = false;
  const note = el("p", "muted upload-note", "正在确认能否上传…");
  const bar = el("div", "upload-bar");
  bar.hidden = true;
  const rows = el("ul", "upload-rows");
  root.append(note, bar, rows);

  let live = true;
  let allowed = false;
  let busy = 0;
  let chain = Promise.resolve();

  const pick = (label, cls, attrs) => {
    const wrap = el("label", `upload-pick ${cls}`);
    const span = el("span", null, label);
    const input = el("input");
    input.type = "file";
    for (const [k, v] of Object.entries(attrs)) input.setAttribute(k, v);
    input.className = "upload-input";
    input.onchange = () => { const files = [...(input.files ?? [])]; input.value = ""; uploadFiles(files); };
    wrap.append(span, input);
    return wrap;
  };
  // 手机上普通的文件选择就会给出“拍照 / 相册 / 文件”；触屏另给一个直接打开相机的入口。
  bar.append(pick("上传", "upload-button", { multiple: "" }));
  if (touch) bar.append(pick("拍照", "upload-camera", { accept: "image/*", capture: "environment" }));
  if (!touch) bar.append(el("span", "muted upload-drop-hint", "或把文件拖到这里"));

  const beforeUnload = (e) => { if (busy > 0) { e.preventDefault(); e.returnValue = INTERRUPTED; } };
  win?.addEventListener?.("beforeunload", beforeUnload);

  function uploadFiles(files) {
    if (!allowed) return [];
    const jobs = [];
    for (const file of files) {
      const row = uploadRow(doc, file);
      rows.append(row.li);
      busy += 1;
      const job = chain.then(async () => {
        const r = await uploadOne(session, {
          ws, dir, file,
          confirmOverwrite: (name) => row.ask(OVERWRITE_PROMPT(name)),
          onProgress: (sent, total) => row.progress(sent, total),
          onRead: (done, total) => row.reading(done, total),
          onPhase: (p) => row.phase(p),
        });
        busy -= 1;
        row.finish(r);
        if (r.status === "committed" && live) onCommitted(r);
        return r;
      });
      chain = job.catch(() => {});
      jobs.push(job);
    }
    return jobs;
  }

  const onDragOver = (e) => { if (!allowed) return; e.preventDefault(); dropTarget.classList?.add("drag-over"); };
  const onDragLeave = () => dropTarget.classList?.remove("drag-over");
  const onDrop = (e) => {
    if (!allowed) return;
    e.preventDefault();
    dropTarget.classList?.remove("drag-over");
    uploadFiles([...(e.dataTransfer?.files ?? [])]);
  };
  if (dropTarget) {
    dropTarget.addEventListener("dragover", onDragOver);
    dropTarget.addEventListener("dragleave", onDragLeave);
    dropTarget.addEventListener("drop", onDrop);
  }

  const ready = (async () => {
    try {
      allowed = await session.can_upload(ws);
    } catch (e) {
      allowed = false;
      if (live) note.textContent = `无法确认写入授权，暂不提供上传：${e?.message ?? e}`;
      return false;
    }
    if (!live) return allowed;
    if (allowed) {
      note.textContent = `上传到 ${ws}:/${dir}；单个文件不超过 ${humanSize(MAX_UPLOAD)}，提交后其他设备同步可见。`;
      bar.hidden = false;
    } else {
      note.textContent = noGrantText(ws, device);
      note.className = "muted upload-note upload-denied";
    }
    return allowed;
  })();

  return {
    ready,
    uploadFiles,
    dispose() {
      live = false;
      win?.removeEventListener?.("beforeunload", beforeUnload);
      if (dropTarget) {
        dropTarget.removeEventListener("dragover", onDragOver);
        dropTarget.removeEventListener("dragleave", onDragLeave);
        dropTarget.removeEventListener("drop", onDrop);
        dropTarget.classList?.remove("drag-over");
      }
    },
  };
}
