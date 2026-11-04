import type { ReactNode } from "react";
import type { RepoStatus, Severity } from "../api/types";

const SEVERITY_VAR: Record<Severity, string> = {
  CRITICAL: "var(--sev-critical)",
  HIGH: "var(--sev-high)",
  MEDIUM: "var(--sev-medium)",
  LOW: "var(--sev-low)",
  INFO: "var(--sev-info)",
};

export function severityColor(sev: Severity): string {
  return SEVERITY_VAR[sev];
}

/** Severity is conveyed by the text label as well as color. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className="inline-block rounded px-2 py-0.5 text-xs font-semibold text-white"
      style={{ background: SEVERITY_VAR[severity] }}
    >
      {severity}
    </span>
  );
}

const STATUS_LABEL: Record<RepoStatus, string> = { unscanned: "Not scanned", passing: "Passing", failing: "Failing" };

export function StatusPill({ status }: { status: RepoStatus }) {
  const color = status === "passing" ? "var(--ok)" : status === "failing" ? "var(--bad)" : "var(--muted)";
  return (
    <span className="inline-flex items-center gap-1.5 text-sm" style={{ color }}>
      <span aria-hidden="true" className="inline-block h-2 w-2 rounded-full" style={{ background: color }} />
      {STATUS_LABEL[status]}
    </span>
  );
}

export function StatCard({ label, value, tone }: { label: string; value: number | string; tone?: Severity }) {
  return (
    <div className="surface p-4">
      <div className="muted text-sm">{label}</div>
      <div className="mt-1 text-3xl font-semibold" style={tone ? { color: SEVERITY_VAR[tone] } : undefined}>
        {value}
      </div>
    </div>
  );
}

export function PageTitle({ children, actions }: { children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
      <h1 className="text-xl font-semibold">{children}</h1>
      {actions}
    </div>
  );
}

export function Loading() {
  return (
    <p role="status" className="muted">
      Loading…
    </p>
  );
}

export function ErrorNote({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div role="alert" className="surface p-3" style={{ borderColor: "var(--bad)", color: "var(--bad)" }}>
      {message}{" "}
      {onRetry && (
        <button type="button" className="link" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function formatDate(iso: string | null): string {
  if (!iso) return "never";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "unknown" : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}
