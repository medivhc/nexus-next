# DESIGN.md — Nexus Next Unified Cross-Platform Design System

## 1. Visual Direction & Philosophy

**Style**: **Apple Light Frosted Glass Minimalism（浅色苹果毛玻璃极简风）** — blending macOS / iOS frosted translucent surfaces with the technical clarity of Tailscale and Surge.

Core principles tailored to Nexus Next (zero-trust personal overlay, unified routing, cross-node management, and capability authorization):
1. **Calm Transparency over Visual Noise**: Airy cool-alabaster canvas with softly frosted white glass cards, crisp `1px` hairline borders, generous breathing room, and restrained micro-elevation.
2. **Honest Telemetry First (R119–R125)**: UI never fabricates precision. Unmeasured latency, packet loss, or bandwidth MUST render as dashed neutral `未测` / `未知` pills with explicit observation timestamps (`observed_at`), never `0 ms` or `0%`.
3. **Clear Security & Authority Boundaries**: Hard constraints (`.internal`, `Reject`, R107 fixed exit/region), Browser WebNode paths (`经锚点 WebNode`), metered cellular exits, and high-risk confirmations (VPN rebuild, JIT approval, recovery code backup, C8 hardware access) use distinct semantic surfaces and never blend into casual controls.
4. **One Visual Language Across Three Platforms**: Desktop Tauri/Headless Web (`228px` frosted sidebar, 7 sections), Android Unified App (`64px` floating frosted bottom tab bar, 5 tabs), and Browser WebNode / Guest Share Portal share identical tokens, typography, badges, and state patterns.

---

## 2. Color System

### 2.1 Light Theme (Primary Default)

| Token | Hex / Value | Usage |
| --- | --- | --- |
| `--bg-canvas` | `#F4F6FA` | Base app canvas with subtle radial mist (`#EEF3FB` → `#F4F6FA` → `#EDF7F6`) |
| `--surface-glass` | `rgba(255, 255, 255, 0.78)` | Primary cards, panels, modals (`backdrop-filter: blur(20px) saturate(160%)`) |
| `--surface-glass-strong` | `rgba(255, 255, 255, 0.90)` | Sticky headers, sidebar, floating bottom nav, confirmation drawers |
| `--surface-subtle` | `#EEF2F7` | Inset telemetry strips, segmented controls, code wells |
| `--border-hairline` | `rgba(15, 23, 42, 0.08)` | Default `1px` card/panel border |
| `--border-glass-highlight` | `rgba(255, 255, 255, 0.85)` | Top inner specular bevel on frosted cards |
| `--text-primary` | `#0F172A` | Primary headings, active labels, key metrics |
| `--text-secondary` | `#475569` | Descriptions, table headers, secondary metadata |
| `--text-tertiary` | `#64748B` | Timestamps (`observed_at`), empty hints, `未测/未知` labels |
| `--accent-primary` | `#0071E3` | Primary CTA buttons, active tabs, selected items, focus ring |
| `--accent-primary-soft` | `rgba(0, 113, 227, 0.10)` | Active nav tint, subtle info chip background |
| `--accent-teal` | `#0D9488` | Healthy P2P Direct links, VPN active, approved grants, synced status |
| `--accent-teal-soft` | `rgba(13, 148, 136, 0.11)` | Direct path badge, healthy service status background |
| `--status-relay` / `--status-warn` | `#D97706` | Relay paths, pending approvals, stale samples, metered cellular, L2 pending restart |
| `--status-warn-soft` | `rgba(217, 119, 6, 0.11)` | Warning banners, relay pills, metered indicators |
| `--status-transit` | `#4F46E5` | Peer Transit (≤2-hop encrypted relay) paths, MCP tool exposure badges |
| `--status-transit-soft` | `rgba(79, 70, 229, 0.10)` | Transit path chip, MCP capability pill |
| `--status-danger` | `#DC2626` | `Reject` rules, fail-closed blocks, revoked credentials, expired/failed probes, anti-Vault recovery warning |
| `--status-danger-soft` | `rgba(220, 38, 38, 0.10)` | High-risk alert cards, destructive actions |
| `--status-unknown` | `#64748B` | Unmeasured / unknown / offline states (paired with `1px dashed` border) |

### 2.2 Dark Theme Token Mapping (First-Class Companion)

| Token | Dark Value |
| --- | --- |
| `--bg-canvas` | `#0B0F17` |
| `--surface-glass` | `rgba(22, 29, 41, 0.76)` (`blur(22px)`) |
| `--surface-glass-strong` | `rgba(28, 36, 51, 0.88)` |
| `--surface-subtle` | `#161E2C` |
| `--border-hairline` | `rgba(255, 255, 255, 0.10)` |
| `--text-primary` | `#F1F5F9` |
| `--text-secondary` | `#94A3B8` |
| `--accent-primary` | `#3B9EFF` |
| `--accent-teal` | `#2DD4BF` |
| `--status-warn` | `#FBBF24` |
| `--status-transit` | `#818CF8` |
| `--status-danger` | `#F87171` |

---

## 3. Typography & Data Density

- **UI Sans**: `"Inter", "SF Pro Display", "PingFang SC", "Noto Sans SC", -apple-system, sans-serif`
- **Technical Monospace**: `"JetBrains Mono", "SF Mono", ui-monospace, monospace` with `font-variant-numeric: tabular-nums`
  - **Mandatory Monospace Fields**: IP addresses, FakeIP (`198.18.0.x`), CIDRs, `.internal` domains, NodeId / short fingerprints, 8-char SAS codes, `active_revision`, latency ms, byte rates, CLI commands, audit operation IDs.

| Role | Size / Line-Height | Weight | Usage |
| --- | --- | --- | --- |
| `page-title` | `24px / 32px` (Desktop), `20px / 28px` (Mobile) | `650` | Screen title, tight tracking `-0.02em` |
| `section-title` | `16px / 22px` | `600` | Glass card headers |
| `card-kpi` | `26px / 32px` (Mono tabular) | `650` | Primary RTT, active devices, revision number |
| `body-md` | `14px / 20px` | `450` | Descriptions, rule summaries, confirmation copy |
| `label-sm` | `12px / 16px` | `550` | Table headers, status pills, capability tags |
| `mono-sm` | `12.5px / 18px` | `500` | Domains, CIDRs, paths, timestamps, JSON/CLI snippets |

---

## 4. Layout, Geometry & Elevation

- **Corner Radius**:
  - Desktop Glass Panel: `16px`
  - Mobile Glass Card / Sheet: `16px` (bottom modal sheet top corners: `24px`)
  - Inset Well / Sub-card: `12px`
  - Input / Button / Segmented Tab: `10px`
  - Status Pill / Capability Badge: `9999px` (full capsule)
- **Spacing Scale**: `4px` base grid (`4 / 8 / 12 / 16 / 20 / 24 / 32px`). Desktop workspace padding `24px`, card internal padding `20px`, grid gap `16px`. Mobile screen edge padding `16px`, card padding `16px`, stack gap `12px`.
- **Shadows (Ultra-Subtle)**:
  - Glass card: `0 4px 24px -4px rgba(15, 23, 42, 0.06), 0 1px 2px rgba(15, 23, 42, 0.04)`
  - Floating modal / confirmation drawer: `0 20px 48px -12px rgba(15, 23, 42, 0.16)`

---

## 5. Signature Components & Interaction Patterns

1. **Navigation Shells**:
   - **Desktop (`≥1024px`)**: Fixed `228px` left frosted glass sidebar with Nexus emblem, local daemon badge (version + daemon keep-alive mode + admin/member role), and 7 top-level sections: `总览与拓扑` · `设备与服务` · `路由与分流` · `连接与诊断` · `跨节点管理` · `安全与凭据` · `网络设置`.
   - **Android Mobile (`390px`)**: Compact frosted top status bar (VPN live state + node name + pending alert dot) + floating frosted bottom tab bar with 5 tabs: `总览` · `设备终端` · `分流规则` · `诊断` · `安全设置`.
   - **Browser WebNode & Guest Portal**: Top frosted banner permanently displaying `经锚点 WebNode 路径` (or `访客临时分享 · 只读 · 端到端加密`) with session TTL countdown and one-click leave/wipe action.
2. **Four-Metric Honest Latency Strip (R119 / R124)**:
   - Four side-by-side inset cells: `节点 RPC` · `传输 RTT` · `服务建连` · `HTTP 首字节 (TTFB)`, plus small muted `采样时间 10:21:08` footer. Unmeasured values render `未测` in dashed neutral style.
3. **Path & Topology Badges (B3 / B5 / B6)**:
   - `● 直连 P2P` (Teal), `◐ 中继 Relay` (Amber), `⇄ 同伴转接 ≤2跳` (Indigo), `○ 离线 / 未测` (Dashed Slate).
   - Host grouping pill (`同机 · 3 节点`) and capability micro-badges (`管理` / `锚点` / `中继` / `网关` / `存储` / `出口`).
4. **Locked 4-Layer Routing Stack (A4 / R107)**:
   - Top locked container with shield icon (`全局硬约束与 .internal · 不可被应用规则覆盖`), followed by `应用 × 域名交叉规则`, `整应用默认动作`, and `全局兜底规则`.
5. **High-Risk Security Confirmation Sheet (R125 / R95–R99 / C8 / A3)**:
   - Elevated frosted drawer with clear impact summary, prerequisite checklist (e.g., Android `始终开启 VPN` ✓ + `无 VPN 阻断` ✓), countdown timer (for JIT approvals), explicit `拒绝` + `确认` split footer, and audit trail reference.
6. **Copy & Localization Rules**:
   - Primary UI text in concise **Simplified Chinese (简体中文)**; preserve exact technical identifiers in English (`RTT`, `TTFB`, `QUIC`, `P2P`, `Relay`, `Transit`, `CIDR`, `FakeIP`, `DoT`, `DoH`, `SOCKS5`, `MCP`, `SAS`, `LKG`, `VNC`, `SSH`, `WebAuthn`).
   - All hostnames/IPs in mockups use realistic sanitized placeholders (`home-linux`, `sg-vps`, `jp-exit`, `pixel-9`, `work-win`, `198.18.0.2`, `web.home-linux.internal`) — never private personal IPs or real user domains.
