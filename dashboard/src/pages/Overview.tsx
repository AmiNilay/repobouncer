import { Link } from "react-router-dom";
import { api } from "../api/client";
import { TrendChart } from "../components/TrendChart";
import { ErrorNote, Loading, PageTitle, SeverityBadge, StatCard } from "../components/ui";
import { useFetch } from "../hooks/useFetch";

export function Overview() {
  const { data, error, loading, reload } = useFetch(() => api.overview(), []);
  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorNote message={error} onRetry={reload} />;
  if (!data) return null;

  return (
    <>
      <PageTitle>Overview</PageTitle>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <StatCard label="Repositories" value={data.total_repositories} />
        <StatCard label="Scans" value={data.total_scans} />
        <StatCard label="Critical vulnerabilities" value={data.critical_vulnerabilities} tone="CRITICAL" />
        <StatCard label="High-risk vulnerabilities" value={data.high_risk_vulnerabilities} tone="HIGH" />
        <StatCard label="Failing repositories" value={data.failing_repositories} />
      </div>

      <section className="surface mt-6 p-4" aria-labelledby="trends">
        <h2 id="trends" className="mb-2 font-semibold">
          Security trends (30 days)
        </h2>
        <TrendChart points={data.trends} />
      </section>

      <section className="surface mt-6 overflow-x-auto" aria-labelledby="recent">
        <h2 id="recent" className="p-4 pb-2 font-semibold">
          Recently detected issues
        </h2>
        {data.recent_issues.length === 0 ? (
          <p className="muted px-4 pb-4">No medium-or-higher issues in the latest scans.</p>
        ) : (
          <table className="w-full">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Issue</th>
                <th>Repository</th>
                <th>Location</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_issues.map((i) => (
                <tr key={i.id}>
                  <td>
                    <SeverityBadge severity={i.severity} />
                  </td>
                  <td>{i.description}</td>
                  <td>{i.repo ?? "—"}</td>
                  <td className="mono break-all">
                    {i.file_path}
                    {i.line_number ? `:${i.line_number}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      {data.total_repositories === 0 && (
        <p className="muted mt-4">
          Nothing here yet. <Link to="/repositories">Add a repository</Link>, then run{" "}
          <code className="mono">repobouncer scan</code> and <code className="mono">repobouncer upload</code>.
        </p>
      )}
    </>
  );
}
