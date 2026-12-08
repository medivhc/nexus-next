// 网页 SSH 终端（R164）的页面逻辑单元测试：主机密钥核对三态、登录、凭据不留、撤销后的结束态。
// 运行方式：node --test web/ssh.test.mjs
// covers: R164
import test from "node:test";
import assert from "node:assert/strict";
import { hostKeyVerdict, linkHostKey, mountSshTerminal } from "./ssh.mjs";

function createFakeDoc() {
  class FakeElement {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.className = "";
      this.dataset = {};
      this.children = [];
      this.hidden = false;
      this.disabled = false;
      this.textContent = "";
      this.value = "";
    }
    set innerHTML(v) {
      if (v === "") this.children = [];
    }
    append(...nodes) {
      for (const n of nodes) this.children.push(n);
    }
    find(predicate) {
      if (predicate(this)) return this;
      for (const c of this.children) {
        const hit = c.find(predicate);
        if (hit) return hit;
      }
      return null;
    }
  }
  return { createElement: (tag) => new FakeElement(tag) };
}

const FP = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";
const tick = async () => { for (let i = 0; i < 5; i++) await new Promise((r) => setTimeout(r, 0)); };
const byClass = (root, c) => root.find((n) => typeof n.className === "string" && n.className.split(" ").includes(c));

function fakes({ checkError = "这项分享已被撤销", password = "pa55" } = {}) {
  const log = { sent: [], decided: [], logins: [], writes: [], resizes: [], closed: false, streamClosed: false };
  let shellEnd = null;
  class FakeSsh {
    constructor(send) { this.send = send; send(new Uint8Array([1])); }
    feed() {}
    feed_end() {}
    async start() { return { algorithm: "ssh-ed25519", fingerprint: FP }; }
    async decide(accept) { log.decided.push(accept); if (!accept) throw new Error("访客没有确认主机密钥，连接已取消"); }
    async login_password(user, pw) { log.logins.push([user, pw]); return pw === password; }
    async login_key(user, pem, pass) { log.logins.push([user, pem, pass]); return true; }
    async open_shell(cols, rows, onOut, onEnd) { shellEnd = onEnd; onOut(new TextEncoder().encode("$ ")); }
    write(b) { log.writes.push(b); }
    resize(c, r) { log.resizes.push([c, r]); }
    close() { log.closed = true; }
  }
  const guest = {
    async tcp_stream() { return { write: (b) => log.sent.push(b), close: () => { log.streamClosed = true; } }; },
    async check_service() { if (checkError) throw new Error(checkError); },
  };
  const term = { cols: 100, rows: 30, written: [], write(d) { this.written.push(d); }, onData(fn) { this.input = fn; }, fit() {}, focus() {}, dispose() { this.disposed = true; } };
  const helpers = {
    loadSsh: async () => FakeSsh,
    createTerminal: () => term,
    addResizeListener: (fn) => { log.resize = fn; },
    removeResizeListener: () => { log.resize = null; },
  };
  return { log, guest, term, helpers, endShell: (k, c) => shellEnd(k, c) };
}

test("linkHostKey reads the fingerprint the sharer saw from the link", () => {
  assert.equal(linkHostKey(`https://a/#share=ab&node=cd&hint=ef&hk=${FP}`), FP);
  assert.equal(linkHostKey("https://a/#share=ab&node=cd"), null);
  assert.equal(linkHostKey("https://a/#share=ab&hk=MD5:aa"), null);
});

test("hostKeyVerdict: match, unknown and mismatch", () => {
  assert.equal(hostKeyVerdict(FP, FP).kind, "match");
  assert.equal(hostKeyVerdict(FP, null).kind, "unknown");
  const bad = hostKeyVerdict(FP, "SHA256:other");
  assert.equal(bad.kind, "mismatch");
  assert.match(bad.text, /已阻止连接/);
});

test("login, terminal and revoked end state", async () => {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const f = fakes();
  const ends = [];
  mountSshTerminal({ guest: f.guest, target: { name: "ssh", device: "home" }, host, expectedFingerprint: FP, helpers: f.helpers, doc, onEnd: (k, d) => ends.push([k, d]) });
  await tick();
  // 握手前就要发的字节先缓存，流建立后照发。
  assert.equal(f.log.sent.length, 1);
  const card = byClass(host, "share-ssh-hostkey");
  assert.equal(card.dataset.verdict, "match");
  assert.equal(byClass(host, "share-ssh-fingerprint").textContent, FP);
  await byClass(host, "share-ssh-accept").onclick();
  assert.deepEqual(f.log.decided, [true]);

  // 密码不对：提示重试，输入框清空。
  let form = byClass(host, "share-ssh-login");
  byClass(form, "share-ssh-user").value = "guest";
  byClass(form, "share-ssh-password").value = "wrong";
  await form.onsubmit({ preventDefault() {} });
  assert.equal(byClass(form, "share-ssh-password").value, "", "密码提交后应当清空");
  assert.match(byClass(form, "share-ssh-error").textContent, /不对/);
  byClass(form, "share-ssh-password").value = "pa55";
  await form.onsubmit({ preventDefault() {} });
  await tick();
  assert.deepEqual(f.log.logins, [["guest", "wrong"], ["guest", "pa55"]]);
  assert.equal(f.term.written.length, 1);
  assert.match(byClass(host, "share-ssh-state").textContent, /已连接 · guest@home/);
  f.term.input(new Uint8Array([108, 115]));
  assert.equal(f.log.writes.length, 1);
  f.log.resize();
  assert.deepEqual(f.log.resizes, [[100, 30]]);

  // 分享被撤销：连接断了，问设备得到原因，显示失效态。
  f.endShell("lost", null);
  await tick();
  assert.ok(host.find((n) => n.dataset && n.dataset.state === "expired"), "撤销后应当显示失效状态");
  assert.equal(ends[0][0], "lost");
  assert.match(ends[0][1], /撤销/);
  assert.ok(f.log.closed && f.log.streamClosed);
});

test("mismatched host key never offers to continue and sends no credentials", async () => {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const f = fakes();
  mountSshTerminal({ guest: f.guest, target: { name: "ssh" }, host, expectedFingerprint: "SHA256:someoneelse", helpers: f.helpers, doc });
  await tick();
  assert.equal(byClass(host, "share-ssh-hostkey").dataset.verdict, "mismatch");
  assert.equal(byClass(host, "share-ssh-accept"), null);
  assert.deepEqual(f.log.decided, [false]);
  assert.equal(byClass(host, "share-ssh-login"), null);
  assert.deepEqual(f.log.logins, []);
});

test("no fingerprint in the link asks the guest to check with the sharer; exit shows the code", async () => {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const f = fakes({ checkError: null });
  const ends = [];
  mountSshTerminal({ guest: f.guest, target: { name: "ssh" }, host, expectedFingerprint: null, helpers: f.helpers, doc, onEnd: (k) => ends.push(k) });
  await tick();
  assert.equal(byClass(host, "share-ssh-hostkey").dataset.verdict, "unknown");
  assert.equal(byClass(host, "share-ssh-accept").textContent, "指纹一致，继续");
  await byClass(host, "share-ssh-accept").onclick();
  const form = byClass(host, "share-ssh-login");
  byClass(form, "share-ssh-password").value = "pa55";
  await form.onsubmit({ preventDefault() {} });
  await tick();
  f.endShell("exited", 0);
  await tick();
  assert.deepEqual(ends, ["exited"]);
  assert.ok(host.find((n) => n.textContent === "会话已结束（退出码 0）"));
});

test("a share that is already revoked shows the reason before any SSH", async () => {
  const doc = createFakeDoc();
  const host = doc.createElement("div");
  const f = fakes();
  f.guest.tcp_stream = async () => { throw new Error("这项分享已过期"); };
  mountSshTerminal({ guest: f.guest, target: { name: "ssh" }, host, expectedFingerprint: FP, helpers: f.helpers, doc });
  await tick();
  assert.ok(host.find((n) => n.dataset && n.dataset.state === "expired"));
  assert.equal(byClass(host, "share-ssh-hostkey"), null);
});
