import type { Finding } from "../api/types";
import { SeverityBadge, severityColor } from "./ui";

/** All values are rendered as text (React escapes them); only https links become anchors. */
export function FindingCard({ finding: f }: { finding: Finding }) {
  const loc = f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path;
  return (
    <article className="surface p-4" style={{ borderLeft: `4px solid ${severityColor(f.severity)}` }}>
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={f.severity} />
        <span className="muted text-xs">{f.confirmed ? "Confirmed" : "Potential"}</span>
        <span className="muted mono">
          {f.category} · {f.scanner} · {f.rule_id}
        </span>
      </div>
      <h3 className="mt-2 font-medium">{f.description}</h3>
      <dl className="mt-2 grid gap-x-3 gap-y-1 text-sm sm:grid-cols-[100px_1fr]">
        <dt className="muted">Location</dt>
        <dd className="mono break-all">{loc}</dd>
        {f.evidence && (
          <>
            <dt className="muted">Evidence</dt>
            <dd>
              <pre className="mono whitespace-pre-wrap break-all">{f.evidence}</pre>
            </dd>
          </>
        )}
        {f.remediation && (
          <>
            <dt className="muted">Remediation</dt>
            <dd>{f.remediation}</dd>
          </>
        )}
        {f.reference_links.length > 0 && (
          <>
            <dt className="muted">References</dt>
            <dd className="break-all">
              {f.reference_links.map((link) =>
                link.startsWith("https://") ? (
                  <div key={link}>
                    <a href={link} rel="noopener noreferrer nofollow" target="_blank">
                      {link}
                    </a>
                  </div>
                ) : (
                  <div key={link}>{link}</div>
                ),
              )}
            </dd>
          </>
        )}
      </dl>
      <div className="muted mono mt-2">{f.fingerprint}</div>
    </article>
  );
}
