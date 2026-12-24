import { useEffect, useState } from "react";

export type ThemePreference = "system" | "light" | "dark";
export type ResolvedTheme = "light" | "dark";

const STORAGE_KEY = "nexus-management-theme";

function readStoredPreference(): ThemePreference {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") return raw;
  } catch {
    // Restricted WebView contexts may disallow localStorage.
  }
  return "system";
}

function detectSystemTheme(): ResolvedTheme {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") return "light";
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function useTheme() {
  const [preference, setPreferenceState] = useState<ThemePreference>(readStoredPreference);
  const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(detectSystemTheme);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const sync = () => setSystemTheme(media.matches ? "dark" : "light");
    sync();
    media.addEventListener("change", sync);
    return () => media.removeEventListener("change", sync);
  }, []);

  const resolved: ResolvedTheme = preference === "system" ? systemTheme : preference;

  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = resolved;
    root.style.colorScheme = resolved;
  }, [resolved]);

  // 原生 Activity 主题变化时经 ManagementPane 派发此事件，让 Android 内 WebView 跟随原生主题。
  useEffect(() => {
    const onNativeTheme = (event: Event) => {
      const detail = (event as CustomEvent<{ resolved?: string }>).detail;
      if (detail?.resolved === "dark" || detail?.resolved === "light") {
        setPreferenceState(detail.resolved);
        try {
          window.localStorage.setItem(STORAGE_KEY, detail.resolved);
        } catch {
          // Ignore storage failures in ephemeral WebView sessions.
        }
      }
    };
    window.addEventListener("nexus-native-theme", onNativeTheme);
    return () => window.removeEventListener("nexus-native-theme", onNativeTheme);
  }, []);

  function setPreference(next: ThemePreference) {
    setPreferenceState(next);
    try {
      window.localStorage.setItem(STORAGE_KEY, next);
    } catch {
      // Ignore storage failures in ephemeral WebView sessions.
    }
  }

  return { preference, resolved, setPreference };
}
