import { Link, useParams } from "react-router-dom";
import { api } from "../api/client";
import { ErrorNote, formatDate, Loading, PageTitle, StatusPill } from "../components/ui";
import { useFetch } from "../hooks/useFetch";

export function RepoDetail() {
  const id = Number(useParams().repoId);
  const repo = useFetch(() => api.repo(id), [id]);
  const scans = useFetch(() => api.scans(id), [id]);

  if (!Number.isInteger(id)) return <ErrorNote message="Invalid repository" />;
  if (repo.error) return <ErrorNote message={repo.error} onRetry={repo.reload} />;
  if (!repo.data) return <Loading />;

  const list = scans.data ?? [];
  return (
    <>
      <p className="mb-2 text-sm">
        <Link to="/repositories">← Repositories</Link>
      </p>
      <PageTitle actions={<StatusPill status={repo.data.status} />}>{repo.data.name}</PageTitle>
      {repo.data.url && <p className="muted mono mb-4 break-all">{repo.data.url}</p>}

      <h2 className="mb-2 font-semibold">Scan history</h2>
      {scans.loading && !scans.data && <Loading />}
      {scans.error && <ErrorNote message={scans.error} onRetry={scans.reload} />}
      {scans.data && list.length === 0 && (
        <p className="muted">
          No scans yet. Run <code className="mono">repobouncer scan</code> then{" "}
          <code className="mono">repobouncer upload --repo-id {id}</code>.
        </p>
      )}
      {list.length > 0 && (
        <div className="surface overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th>Scan</th>
                <th>Result</th>
                <th>Findings</th>
                <th>New</th>
                <th>Resolved</th>
                <th>Scanners</th>
              </tr>
            </thead>
            <tbody>
              {list.map((s, i) => {
                const prev = list[i + 1];
                const wasOk = prev ? prev.policy_passed && !prev.critical_count && !prev.high_count : null;
                const nowOk = s.policy_passed && !s.critical_count && !s.high_count;
                const change = wasOk === null ? "" : wasOk && !nowOk ? "Degraded" : !wasOk && nowOk ? "Improved" : "";
                const incomplete = Object.keys(s.scanners_failed).length > 0;
                return (
                  <tr key={s.id}>
                    <td>
                      <Link to={`/scans/${s.id}`}>{formatDate(s.created_at)}</Link>
                      <div className="muted mono">
                        {s.branch ?? "—"} {s.commit_hash ? `@ ${s.commit_hash.slice(0, 8)}` : ""}
                      </div>
                    </td>
                    <td>
                      <span style={{ color: s.policy_passed ? "var(--ok)" : "var(--bad)" }}>{s.policy_passed ? "Passed" : "Failed"}</span>
                      {change && <span className="muted text-sm"> · {change}</span>}
                      {incomplete && <div className="text-sm" style={{ color: "var(--sev-medium)" }}>Incomplete scan</div>}
                    </td>
                    <td>
                      {s.total_findings}
                      <span className="muted text-sm">
                        {" "}
                        ({s.critical_count}C {s.high_count}H {s.medium_count}M {s.low_count}L)
                      </span>
                    </td>
                    <td>{s.new_findings ?? "—"}</td>
                    <td>{s.resolved_findings ?? "—"}</td>
                    <td className="mono">{s.scanners_run.join(", ") || "none"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
