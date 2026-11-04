import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { CATEGORIES, SEVERITIES } from "../api/types";
import { FindingCard } from "../components/FindingCard";
import { ErrorNote, formatDate, Loading, PageTitle, StatCard } from "../components/ui";
import { useFetch } from "../hooks/useFetch";

export function ScanDetail() {
  const id = Number(useParams().scanId);
  const [severity, setSeverity] = useState("");
  const [category, setCategory] = useState("");
  const [kind, setKind] = useState<"" | "confirmed" | "potential">("");
  const confirmed = kind === "" ? undefined : kind === "confirmed";

  const scan = useFetch(() => api.scan(id, { severity, category, confirmed }), [id, severity, category, kind]);
  const diff = useFetch(() => api.diff(id), [id]);

  if (!Number.isInteger(id)) return <ErrorNote message="Invalid scan" />;
  if (scan.error && !scan.data) return <ErrorNote message={scan.error} onRetry={scan.reload} />;
  if (!scan.data) return <Loading />;
  const s = scan.data;
  const failed = Object.entries(s.scanners_failed);

  return (
    <>
      <p className="mb-2 text-sm">
        <Link to={`/repositories/${s.repo_id}`}>← Scan history</Link>
      </p>
      <PageTitle>Scan from {formatDate(s.created_at)}</PageTitle>
      <p className="muted mono mb-4">
        {s.branch ?? "—"} {s.commit_hash ? `@ ${s.commit_hash.slice(0, 8)}` : ""} · scanners: {s.scanners_run.join(", ") || "none"} ·{" "}
        {s.files_scanned} files · {s.duration_seconds.toFixed(1)}s
      </p>

      {failed.map(([name, reason]) => (
        <div key={name} role="alert" className="surface mb-3 p-3" style={{ borderColor: "var(--sev-medium)" }}>
          <strong>{name} did not run:</strong> {reason}. Results do not cover this scanner.
        </div>
      ))}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
        <StatCard label="Policy" value={s.policy_passed ? "Passed" : "Failed"} />
        <StatCard label="Critical" value={s.critical_count} tone="CRITICAL" />
        <StatCard label="High" value={s.high_count} tone="HIGH" />
        <StatCard label="Medium" value={s.medium_count} tone="MEDIUM" />
        <StatCard label="New" value={s.new_findings ?? "—"} />
        <StatCard label="Resolved" value={s.resolved_findings ?? "—"} />
      </div>

      {diff.data && (
        <p className="muted mt-3 text-sm">
          {diff.data.status_change === "first_scan"
            ? "First scan of this repository."
            : `Compared with scan #${diff.data.previous_scan_id}: ${diff.data.new.length} new, ${diff.data.resolved.length} resolved, ${diff.data.unchanged_count} unchanged.`}
          {diff.data.status_change === "improved" && " Security status improved."}
          {diff.data.status_change === "degraded" && " Security status degraded."}
        </p>
      )}

      <form className="surface mt-6 flex flex-wrap items-end gap-3 p-3" aria-label="Filter findings" onSubmit={(e) => e.preventDefault()}>
        <label className="grid gap-1 text-sm">
          Severity
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All</option>
            {SEVERITIES.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-sm">
          Category
          <select value={category} onChange={(e) => setCategory(e.target.value)}>
            <option value="">All</option>
            {CATEGORIES.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="grid gap-1 text-sm">
          Confidence
          <select value={kind} onChange={(e) => setKind(e.target.value as "" | "confirmed" | "potential")}>
            <option value="">Confirmed and potential</option>
            <option value="confirmed">Confirmed only</option>
            <option value="potential">Potential only</option>
          </select>
        </label>
        <span className="muted text-sm" aria-live="polite">
          {s.findings_total} finding{s.findings_total === 1 ? "" : "s"}
        </span>
      </form>

      <div className="mt-4 grid gap-3">
        {s.findings.length === 0 ? <p className="muted">No findings match.</p> : s.findings.map((f) => <FindingCard key={f.id} finding={f} />)}
      </div>
    </>
  );
}
