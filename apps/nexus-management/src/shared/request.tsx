import { useEffect, useState } from "react";
import type { DependencyList, ReactNode } from "react";
import { errorText } from "../api";

export type Load<T> = { value?: T; error?: string; errorCode?: string; refreshing?: boolean };

export function useRequest<T>(load: () => Promise<T>, dependencies: DependencyList): Load<T> {
  const [state, setState] = useState<Load<T>>({});
  useEffect(() => {
    let active = true;
    // F-2：刷新时保留已有值，仅标记 refreshing，避免整页闪回「正在读取…」。
    setState((prev) => (prev.value !== undefined ? { ...prev, error: undefined, errorCode: undefined, refreshing: true } : { refreshing: true }));
    load().then(
      (value) => { if (active) setState({ value, refreshing: false }); },
      (error: unknown) => {
        if (!active) return;
        const errorCode = typeof error === "object" && error !== null && "code" in error && typeof error.code === "string"
          ? error.code : undefined;
        setState((prev) => ({ value: prev.value, error: errorText(error), errorCode, refreshing: false }));
      },
    );
    return () => { active = false; };
  }, dependencies);
  return state;
}

export function Response<T>({ state, children }: { state: Load<T>; children: (value: T) => ReactNode }) {
  if (state.value === undefined) {
    if (state.error) return <p className="notice" role="alert">{state.error}</p>;
    return <p className="muted" role="status">正在读取…</p>;
  }
  return (
    <>
      {state.refreshing && <p className="muted refresh-bar" role="status">正在后台刷新…</p>}
      {state.error && <p className="notice" role="alert">{state.error}</p>}
      {children(state.value)}
    </>
  );
}
