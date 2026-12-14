import { ReactNode, useEffect, useState } from "react";
import { ApiError } from "../lib/api";

export function StatusBadge({ status }: { status: string }) {
  const map: Record<string, string> = {
    active: "badge-ok",
    valid: "badge-ok",
    ready: "badge-ok",
    success: "badge-ok",
    pending: "badge-warn",
    processing: "badge-info",
    expired: "badge-danger",
    revoked: "badge-danger",
    invalid: "badge-danger",
    failure: "badge-danger",
    denied: "badge-warn",
    disabled: "badge-muted",
    locked: "badge-danger",
  };
  return <span className={`badge ${map[status] ?? "badge-muted"}`}>{status}</span>;
}

export function Card({
  title,
  value,
  hint,
  tone,
  children,
}: {
  title: string;
  value?: ReactNode;
  hint?: ReactNode;
  tone?: "ok" | "warn" | "danger" | "accent";
  children?: ReactNode;
}) {
  return (
    <div className={`card ${tone ? `stat-${tone}` : ""}`}>
      <div className="card-title">{title}</div>
      {value !== undefined && <div className="card-value">{value}</div>}
      {hint && <div className="card-hint">{hint}</div>}
      {children}
    </div>
  );
}

export function Alert({ kind, children }: { kind: "error" | "ok" | "info"; children: ReactNode }) {
  // The role tells the screen reader that the message appeared, so a failure
  // is announced instead of being silently shown.
  return (
    <div className={`alert alert-${kind}`} role={kind === "error" ? "alert" : "status"}>
      {children}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    fn()
      .then((d) => !cancelled && setData(d))
      .catch((e) => {
        if (!cancelled) setError(e instanceof ApiError ? e.message : String(e));
      })
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, nonce]);

  return { data, error, loading, reload: () => setNonce((n) => n + 1) };
}

export function fmtDate(v?: string | null) {
  if (!v) return " - ";
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return v;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="btn btn-sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
        } catch {
          /* clipboard may be unavailable */
        }
        setDone(true);
        setTimeout(() => setDone(false), 1500);
      }}
    >
      {done ? "Copied" : label}
    </button>
  );
}
