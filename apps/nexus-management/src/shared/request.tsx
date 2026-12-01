import { useEffect, useState } from "react";
import type { DependencyList, ReactNode } from "react";
import { errorText } from "../api";

export type Load<T> = { value?: T; error?: string };
export function useRequest<T>(load: () => Promise<T>, dependencies: DependencyList): Load<T> {
  const [state, setState] = useState<Load<T>>({});
  useEffect(() => {
    let active = true;
    setState({});
    load().then(
      (value) => { if (active) setState({ value }); },
      (error: unknown) => { if (active) setState({ error: errorText(error) }); },
    );
    return () => { active = false; };
  }, dependencies);
  return state;
}

export function Response<T>({ state, children }: { state: Load<T>; children: (value: T) => ReactNode }) {
  if (state.error) return <p className="notice" role="alert">{state.error}</p>;
  if (state.value === undefined) return <p className="muted" role="status">正在读取…</p>;
  return children(state.value);
}
