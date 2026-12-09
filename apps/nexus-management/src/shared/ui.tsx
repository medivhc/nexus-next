import type { ReactNode } from "react";
import type { ThemePreference } from "../theme";

export type BadgeTone = "neutral" | "primary" | "teal" | "warn" | "transit" | "danger" | "unknown";

export function Badge({
  tone = "neutral",
  dot = false,
  mono = false,
  children,
}: {
  tone?: BadgeTone;
  dot?: boolean;
  mono?: boolean;
  children: ReactNode;
}) {
  const classes = ["pill", `pill-${tone}`, dot ? "pill-dot" : "", mono ? "mono" : ""].filter(Boolean).join(" ");
  return <span className={classes}>{children}</span>;
}

export function ConfirmSurface({
  tone = "warn",
  title,
  children,
}: {
  tone?: "warn" | "danger";
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className={`confirm-surface confirm-${tone}`} role="group" aria-label={title}>
      {title && <p className="confirm-title">{title}</p>}
      {children}
    </div>
  );
}

const THEME_OPTIONS: { id: ThemePreference; label: string }[] = [
  { id: "light", label: "浅色" },
  { id: "dark", label: "暗夜" },
  { id: "system", label: "跟随系统" },
];

export function ThemeToggle({
  preference,
  onChange,
}: {
  preference: ThemePreference;
  onChange: (next: ThemePreference) => void;
}) {
  return (
    <div className="theme-toggle" role="group" aria-label="界面主题">
      {THEME_OPTIONS.map((option) => (
        <button
          key={option.id}
          type="button"
          className="theme-option"
          aria-pressed={preference === option.id}
          onClick={() => onChange(option.id)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function BrandMark() {
  return (
    <span className="brand-mark" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <circle cx="6" cy="6" r="2.5" />
        <circle cx="18" cy="6" r="2.5" />
        <circle cx="12" cy="18" r="2.5" />
        <path d="M8.3 7.2 15.7 7.2M7.2 8.2 10.9 15.8M16.8 8.2 13.1 15.8" />
      </svg>
    </span>
  );
}

export function NavIcon({ id }: { id: "overview" | "devices" | "terminal" | "managed" | "enrollment" | "connectivity" | "proxy" | "flows" | "rules" | "dns" | "vault" | "questions" | "recovery" | "inbox" | "signed" | "network" | "sensors" | "apps" }) {
  const paths: Record<typeof id, ReactNode> = {
    overview: (
      <>
        <rect x="3" y="3" width="8" height="8" rx="1.8" />
        <rect x="13" y="3" width="8" height="5" rx="1.8" />
        <rect x="13" y="10" width="8" height="11" rx="1.8" />
        <rect x="3" y="13" width="8" height="8" rx="1.8" />
      </>
    ),
    apps: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1.8" />
        <rect x="3" y="14" width="7" height="7" rx="1.8" />
        <path d="M14 6.5h7M14 17.5h7M17.5 3v7M17.5 14v7" />
      </>
    ),
    sensors: (
      <>
        <rect x="6.5" y="2.8" width="11" height="18.4" rx="2.2" />
        <circle cx="12" cy="8.5" r="2.4" />
        <path d="M10 17.5h4" />
      </>
    ),
    inbox: (
      <>
        <path d="M3.5 13.5 6 5.5A2 2 0 0 1 7.9 4h8.2A2 2 0 0 1 18 5.5l2.5 8V19a1.8 1.8 0 0 1-1.8 1.8H5.3A1.8 1.8 0 0 1 3.5 19v-5.5Z" />
        <path d="M3.5 13.5H8l1.5 2.5h5l1.5-2.5h4.5" />
      </>
    ),
    devices: (
      <>
        <rect x="3" y="4" width="18" height="12" rx="2.2" />
        <path d="M8 20h8M12 16v4" />
      </>
    ),
    terminal: (
      <>
        <rect x="3" y="4" width="18" height="16" rx="2.2" />
        <path d="m7 9 3 3-3 3M12.5 15H17" />
      </>
    ),
    managed: (
      <>
        <rect x="3" y="3" width="7" height="7" rx="1.6" />
        <rect x="14" y="3" width="7" height="7" rx="1.6" />
        <rect x="8.5" y="14" width="7" height="7" rx="1.6" />
        <path d="M10 6.5h4M12 10v4" />
      </>
    ),
    enrollment: (
      <>
        <path d="M12 3 4.5 6.5V12c0 4.5 3.2 7.8 7.5 9 4.3-1.2 7.5-4.5 7.5-9V6.5L12 3Z" />
        <path d="m9 12 2 2 4-4" />
      </>
    ),
    signed: (
      <>
        <path d="M7 19c-1.2-1.9-2-4.2-2-7a7 7 0 0 1 14 0" />
        <path d="M9.5 20.5C8.6 18.6 8.5 16 8.5 12a3.5 3.5 0 0 1 7 0c0 2.5-.2 4.6-.8 6.6" />
        <path d="M12 12c0 3.3.3 6-1 8.8" />
      </>
    ),
    connectivity: (
      <>
        <circle cx="5.5" cy="12" r="2.2" />
        <circle cx="18.5" cy="6.5" r="2.2" />
        <circle cx="18.5" cy="17.5" r="2.2" />
        <path d="M7.6 11.1 16.4 7.4M7.6 12.9l8.8 3.7M18.5 8.7v6.6" />
      </>
    ),
    // R165 恢复分片：一把钥匙分成三份。
    recovery: (
      <>
        <circle cx="7" cy="12" r="3" />
        <path d="M10 12h4M14 12l2-2M14 12l2 2M18 8.5h3M18 15.5h3" />
      </>
    ),
    proxy: (
      <>
        <circle cx="12" cy="12" r="8.5" />
        <path d="M3.8 12h16.4M12 3.5c2.6 2.3 4 5.3 4 8.5s-1.4 6.2-4 8.5c-2.6-2.3-4-5.3-4-8.5s1.4-6.2 4-8.5Z" />
      </>
    ),
    flows: (
      <>
        <path d="M4 12h3.5l2.2-5 3.6 10 2.2-5H20" />
      </>
    ),
    dns: (
      <>
        <circle cx="12" cy="12" r="8" />
        <path d="M4 12h16m-8-8a13 13 0 0 1 0 16m0-16a13 13 0 0 0 0 16" />
      </>
    ),
    rules: (
      <>
        <path d="M4 6h16M4 12h10M4 18h14" />
        <circle cx="17.5" cy="12" r="2.2" />
      </>
    ),
    questions: (
      <>
        <path d="M4 5.5A2.5 2.5 0 0 1 6.5 3h11A2.5 2.5 0 0 1 20 5.5v8a2.5 2.5 0 0 1-2.5 2.5H10l-4.5 4v-4A2.5 2.5 0 0 1 4 13.5v-8Z" />
        <path d="M10 8a2 2 0 1 1 2.6 1.9c-.4.2-.6.5-.6.9v.4M12 13h.01" />
      </>
    ),
    vault: (
      <>
        <rect x="4" y="10" width="16" height="11" rx="2.2" />
        <path d="M8 10V7a4 4 0 0 1 8 0v3M12 14.5v2.5" />
      </>
    ),
    network: (
      <>
        <circle cx="12" cy="12" r="3" />
        <path d="M12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.1 2.1M16.3 16.3l2.1 2.1M5.6 18.4l2.1-2.1M16.3 7.7l2.1-2.1" />
      </>
    ),
  };
  return (
    <span className="nav-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round">
        {paths[id]}
      </svg>
    </span>
  );
}

export function LockIcon() {
  return (
    <span className="inline-icon" aria-hidden="true">
      <svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
        <rect x="5" y="11" width="14" height="10" rx="2.2" />
        <path d="M8 11V7a4 4 0 0 1 8 0v4" />
      </svg>
    </span>
  );
}
