import { test } from "node:test";
import assert from "node:assert/strict";
import {
  checkFile, committedText, MAX_UPLOAD, mountUpload, noGrantText, NOT_APPLIED, percent, uploadOne, validName,
} from "./upload.mjs";

// 最小的假 DOM：只实现上传区用到的部分。
class FakeEl {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.attrs = {};
    this.className = "";
    this.hidden = false;
    this.listeners = {};
    this._text = "";
    const self = this;
    this.classList = {
      add: (c) => { if (!self.className.split(" ").includes(c)) self.className = `${self.className} ${c}`.trim(); },
      remove: (c) => { self.className = self.className.split(" ").filter((x) => x !== c).join(" "); },
    };
  }
  set textContent(t) { this.children = []; this._text = String(t); }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  append(...kids) { for (const k of kids) { k.parent = this; this.children.push(k); } }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(t, f) { (this.listeners[t] ??= []).push(f); }
  removeEventListener(t, f) { this.listeners[t] = (this.listeners[t] ?? []).filter((x) => x !== f); }
  fire(t, ev) { for (const f of this.listeners[t] ?? []) f(ev); }
  all() { return [this, ...this.children.flatMap((c) => c.all())]; }
  find(cls) { return this.all().find((e) => e.className.split(" ").includes(cls)); }
  findAll(cls) { return this.all().filter((e) => e.className.split(" ").includes(cls)); }
  button(text) { return this.all().find((e) => e.tag === "button" && e.textContent === text); }
}
const doc = { createElement: (t) => new FakeEl(t) };
const flush = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0)); };
const file = (name, size = 5, body = "hello") => {
  const bytes = new TextEncoder().encode(body);
  return { name, size, slice: (a, b) => ({ arrayBuffer: async () => bytes.slice(a, b).buffer }) };
};

/** 假的网页节点：记下调用；`replies` 依次给出 upload 的结果（字符串 JSON 或 Error）。 */
function fakeSession({ canUpload = true, replies = [] } = {}) {
  const calls = [];
  return {
    calls,
    can_upload: async (ws) => { calls.push(["can_upload", ws]); if (canUpload instanceof Error) throw canUpload; return canUpload; },
    // 与 Session.upload_file 一样分段读：先读完整个文件（onRead），再推送（onProgress）。
    upload_file: async (ws, dir, name, size, read, overwrite, onRead, onProgress) => {
      const bytes = await read(0, size);
      onRead(size, size);
      calls.push(["upload", ws, dir, name, bytes.length, overwrite]);
      onProgress(0, 10);
      onProgress(10, 10);
      const r = replies.shift();
      if (r instanceof Error) throw r;
      return JSON.stringify(r);
    },
  };
}

// covers: R178
test("names and the 1 GB limit are checked locally", () => {
  assert.equal(MAX_UPLOAD, 1024 * 1024 * 1024, "R242：按段读，上限 1 GB");
  assert.ok(validName("照片 1.jpg"));
  for (const bad of ["", ".", "..", "a/b", "a\0b", "x".repeat(256)]) assert.ok(!validName(bad), bad);
  assert.equal(checkFile({ name: "a.txt", size: MAX_UPLOAD }), null);
  assert.match(checkFile({ name: "big.iso", size: MAX_UPLOAD + 1 }), /超过单个文件 1\.0 GB 的上限/);
  assert.equal(checkFile({ name: "video.mp4", size: 500 * 1024 * 1024 }), null, "500 MB 不再被拒");
  assert.equal(committedText("0123456789abcdef"), "已提交 · 版本 01234567");
  assert.equal(percent(5, 10), 50);
  assert.equal(percent(0, 0), 100, "没有要发的内容（存储设备已有）算完成");
  assert.match(noGrantText("notes", "anchor"), /--grant drive\.write@anchor\/drive\/notes/);
});

// covers: R178
test("too big: rejected without reading the file or sending anything", async () => {
  const s = fakeSession();
  let read = false;
  const r = await uploadOne(s, { ws: "notes", dir: "", file: { name: "big", size: MAX_UPLOAD + 1 }, read: async () => { read = true; } });
  assert.equal(r.status, "failed");
  assert.ok(r.local && !read && s.calls.length === 0, JSON.stringify(s.calls));
});

// covers: R178
test("same name asks; cancel sends nothing more, overwrite resends with overwrite=true", async () => {
  const s = fakeSession({ replies: [{ status: "exists" }] });
  const asked = [];
  const r = await uploadOne(s, { ws: "notes", dir: "d", file: file("a.txt"), confirmOverwrite: async (n) => { asked.push(n); return false; } });
  assert.deepEqual(r, { status: "cancelled" });
  assert.deepEqual(asked, ["a.txt"]);
  assert.deepEqual(s.calls, [["upload", "notes", "d", "a.txt", 5, false]]);

  const s2 = fakeSession({ replies: [{ status: "exists" }, { status: "committed", commit: "abcdef0123456789", retried: false }] });
  const r2 = await uploadOne(s2, { ws: "notes", dir: "d", file: file("a.txt"), confirmOverwrite: async () => true });
  assert.deepEqual(r2, { status: "committed", commit: "abcdef0123456789", retried: false });
  assert.deepEqual(s2.calls.map((c) => c[5]), [false, true]);
});

// covers: R242
test("the file is read in slices, and reading progress is shown before sending", async () => {
  const s = fakeSession({ replies: [{ status: "committed", commit: "abcdef0123456789", retried: false }] });
  const slices = [];
  const phases = [];
  const reads = [];
  const body = "x".repeat(10);
  const f = { name: "v.bin", size: 10, slice: (a, b) => { slices.push([a, b]); return { arrayBuffer: async () => new TextEncoder().encode(body).slice(a, b).buffer }; } };
  const r = await uploadOne(s, { ws: "notes", dir: "", file: f, onPhase: (p) => phases.push(p), onRead: (d, t) => reads.push([d, t]) });
  assert.equal(r.status, "committed");
  assert.deepEqual(slices, [[0, 10]], "只按网页节点要的范围读，不调用 arrayBuffer() 读整个文件");
  assert.deepEqual(phases, ["reading", "uploading"]);
  assert.deepEqual(reads, [[10, 10]]);

  const broken = { name: "gone.bin", size: 4, slice: () => ({ arrayBuffer: async () => { throw new Error("NotReadableError"); } }) };
  const r2 = await uploadOne(fakeSession(), { ws: "notes", dir: "", file: broken });
  assert.equal(r2.status, "failed");
  assert.ok(r2.message.includes("NotReadableError") && r2.message.includes(NOT_APPLIED), r2.message);
});

// covers: R178
test("a failed push says the commit did not take effect", async () => {
  const s = fakeSession({ replies: [new Error("工作区 notes 刚被别处修改")] });
  const r = await uploadOne(s, { ws: "notes", dir: "", file: file("a.txt") });
  assert.equal(r.status, "failed");
  assert.ok(r.message.includes("别处") && r.message.includes(NOT_APPLIED), r.message);
});

// covers: R178
test("no write grant: the entry is hidden and the page explains how to get one", async () => {
  const root = new FakeEl("div");
  const s = fakeSession({ canUpload: false });
  const m = mountUpload(doc, root, s, { ws: "notes", dir: "", device: "anchor" });
  assert.equal(await m.ready, false);
  assert.ok(root.find("upload-bar").hidden, "不显示上传入口");
  assert.match(root.find("upload-note").textContent, /没有写入工作区 notes 的授权.*drive\.write@anchor\/drive\/notes/);
  assert.deepEqual(m.uploadFiles([file("a.txt")]), [], "没有授权时不上传");
  assert.ok(!s.calls.some((c) => c[0] === "upload"));

  const root2 = new FakeEl("div");
  const m2 = mountUpload(doc, root2, fakeSession({ canUpload: new Error("连不上 anchor") }), { ws: "notes" });
  assert.equal(await m2.ready, false);
  assert.ok(root2.find("upload-bar").hidden);
  assert.match(root2.find("upload-note").textContent, /无法确认写入授权.*连不上 anchor/);
});

// covers: R178
test("rows show progress and the committed version; uploads run one at a time; refresh after each commit", async () => {
  const root = new FakeEl("div");
  const drop = new FakeEl("section");
  const s = fakeSession({ replies: [
    { status: "committed", commit: "1111111122222222", retried: false },
    { status: "exists" },
  ] });
  let refreshed = 0;
  const m = mountUpload(doc, root, s, { ws: "notes", dir: "photos", device: "anchor", dropTarget: drop, onCommitted: () => refreshed++ });
  assert.equal(await m.ready, true);
  assert.ok(!root.find("upload-bar").hidden);
  const input = root.find("upload-input");
  assert.equal(input.type, "file");
  assert.ok("multiple" in input.attrs);
  assert.ok(!root.find("upload-camera"), "桌面不给拍照入口");
  assert.ok(root.find("upload-drop-hint"));

  // 桌面拖拽：dragover 阻止默认行为并高亮，drop 开始上传。
  let prevented = 0;
  drop.fire("dragover", { preventDefault: () => prevented++ });
  assert.ok(drop.className.includes("drag-over"));
  drop.fire("drop", { preventDefault: () => prevented++, dataTransfer: { files: [file("a.txt"), file("b.txt")] } });
  assert.equal(prevented, 2);
  assert.ok(!drop.className.includes("drag-over"));
  await flush();
  const rows = root.findAll("upload-row");
  assert.equal(rows.length, 2);
  assert.equal(rows[0].dataset.state, "done");
  assert.equal(rows[0].find("upload-state").textContent, "已提交 · 版本 11111111");
  assert.equal(rows[0].find("upload-progress").value, 100);
  // 第二个同名：行内问覆盖 / 取消。
  assert.equal(rows[1].dataset.state, "confirm");
  assert.match(rows[1].find("upload-state").textContent, /已有同名文件 b\.txt/);
  rows[1].button("取消").onclick();
  await flush();
  assert.equal(rows[1].dataset.state, "cancelled");
  assert.equal(refreshed, 1);
  assert.deepEqual(s.calls.filter((c) => c[0] === "upload").map((c) => [c[2], c[3]]), [["photos", "a.txt"], ["photos", "b.txt"]]);

  m.dispose();
  assert.equal((drop.listeners.drop ?? []).length, 0, "离开目录后不再接收拖拽");
});

// covers: R178
test("touch devices also get a direct camera entry", async () => {
  const root = new FakeEl("div");
  const m = mountUpload(doc, root, fakeSession(), { ws: "notes", touch: true });
  await m.ready;
  const cam = root.findAll("upload-input")[1];
  assert.deepEqual(cam.attrs, { accept: "image/*", capture: "environment" });
  assert.ok(!root.find("upload-drop-hint"));
});
