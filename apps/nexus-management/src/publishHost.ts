// R300 本机服务发布目标主机校验（纯逻辑）：与 Rust nexus-net-core::publish_host
// 共用 crates/nexus-net-core/tests/fixtures/publish_host_vectors.json 的输入/结果/文案。

export type PublishHostResult =
  | { ok: true; host: string; loopback: boolean }
  | { ok: false; message: string };

export const PUBLISH_HOST_MESSAGES = {
  Syntax: "目标主机须为 IPv4 或 IPv6 字面地址（不支持主机名、协议、端口、方括号或网卡名）",
  Unspecified: "不能发布未指定地址（0.0.0.0 或 ::）",
  BroadcastOrMulticast: "不能发布广播或组播地址",
  LinkLocalOrMetadata: "不能发布链路本地或云元数据地址（如 169.254.169.254）",
  NotPrivate: "只能发布本机回环或局域网私有地址（127.0.0.0/8、10.0.0.0/8、172.16.0.0/12、192.168.0.0/16、::1）",
} as const;

type HostError = keyof typeof PUBLISH_HOST_MESSAGES;

function fail(error: HostError): PublishHostResult {
  return { ok: false, message: PUBLISH_HOST_MESSAGES[error] };
}

function parseV4(text: string): number[] | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const part of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const value = Number(part);
    if (!Number.isInteger(value) || value < 0 || value > 255) return null;
    out.push(value);
  }
  return out;
}

function parseV6(text: string): number[] | null {
  if (!/^[0-9a-fA-F:.]+$/.test(text)) return null;
  const firstDouble = text.indexOf("::");
  if (firstDouble >= 0 && text.indexOf("::", firstDouble + 2) >= 0) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const parts = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < parts.length; i += 1) {
      const part = parts[i];
      if (part === "") return null;
      if (part.includes(".")) {
        if (i !== parts.length - 1) return null;
        const v4 = parseV4(part);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(part)) return null;
        out.push(parseInt(part, 16));
      }
    }
    return out;
  };
  if (firstDouble < 0) {
    const groups = parseSide(text);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseSide(text.slice(0, firstDouble));
  const right = parseSide(text.slice(firstDouble + 2));
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

function formatV6(groups: number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < groups.length; i += 1) {
    if (groups[i] !== 0) continue;
    let j = i;
    while (j < groups.length && groups[j] === 0) j += 1;
    const len = j - i;
    if (len >= 2 && len > bestLen) {
      bestStart = i;
      bestLen = len;
    }
    i = j - 1;
  }
  const parts = groups.map((g) => g.toString(16));
  if (bestStart < 0) return parts.join(":");
  const left = parts.slice(0, bestStart).join(":");
  const right = parts.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

const METADATA_V4 = ["169.254.169.254", "169.254.170.2", "100.100.100.200", "168.63.129.16"];
const METADATA_V6 = [[0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254]];

function sameGroups(a: number[], b: number[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export function parsePublishHost(raw: string): PublishHostResult {
  const s = String(raw ?? "").replace(/^[\t\n\f\r ]+|[\t\n\f\r ]+$/g, "");
  if (s.length === 0 || s.length > 45) return fail("Syntax");
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f || code > 0x7e) return fail("Syntax");
  }
  if (!s.includes(":")) {
    const v4 = parseV4(s);
    if (!v4) return fail("Syntax");
    const canonical = v4.join(".");
    if (v4.every((v) => v === 0)) return fail("Unspecified");
    if (canonical === "255.255.255.255" || (v4[0] >= 224 && v4[0] <= 239)) return fail("BroadcastOrMulticast");
    if (METADATA_V4.includes(canonical) || (v4[0] === 169 && v4[1] === 254)) return fail("LinkLocalOrMetadata");
    const loopback = v4[0] === 127;
    const rfc1918 = v4[0] === 10
      || (v4[0] === 172 && v4[1] >= 16 && v4[1] <= 31)
      || (v4[0] === 192 && v4[1] === 168);
    if (!loopback && !rfc1918) return fail("NotPrivate");
    return { ok: true, host: canonical, loopback };
  }
  const groups = parseV6(s);
  if (!groups) return fail("Syntax");
  const canonical = formatV6(groups);
  if (groups.every((v) => v === 0)) return fail("Unspecified");
  if ((groups[0] & 0xff00) === 0xff00) return fail("BroadcastOrMulticast");
  if (METADATA_V6.some((row) => sameGroups(row, groups)) || (groups[0] & 0xffc0) === 0xfe80) {
    return fail("LinkLocalOrMetadata");
  }
  const loopback = sameGroups(groups, [0, 0, 0, 0, 0, 0, 0, 1]);
  if (!loopback) return fail("NotPrivate");
  return { ok: true, host: canonical, loopback };
}
