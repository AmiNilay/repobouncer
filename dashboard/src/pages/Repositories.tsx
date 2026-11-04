import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import { ErrorNote, formatDate, Loading, PageTitle, StatusPill } from "../components/ui";
import { useFetch } from "../hooks/useFetch";

function AddRepoForm({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [provider, setProvider] = useState("local");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.createRepo({ name, provider, ...(url ? { url } : {}) });
      setName("");
      setUrl("");
      onAdded();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add repository");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="surface mb-6 grid gap-3 p-4 md:grid-cols-[1fr_1fr_140px_auto] md:items-end" aria-label="Add repository">
      <label className="grid gap-1 text-sm">
        Name
        <input required maxLength={200} placeholder="org/project" value={name} onChange={(e) => setName(e.target.value)} />
      </label>
      <label className="grid gap-1 text-sm">
        URL (optional, https)
        <input type="url" placeholder="https://github.com/org/project" value={url} onChange={(e) => setUrl(e.target.value)} />
      </label>
      <label className="grid gap-1 text-sm">
        Provider
        <select value={provider} onChange={(e) => setProvider(e.target.value)}>
          <option value="local">Local</option>
          <option value="github">GitHub</option>
          <option value="gitlab">GitLab</option>
          <option value="bitbucket">Bitbucket</option>
        </select>
      </label>
      <button type="submit" className="primary" disabled={busy}>
        Add repository
      </button>
      {error && (
        <p role="alert" className="md:col-span-4" style={{ color: "var(--bad)" }}>
          {error}
        </p>
      )}
    </form>
  );
}

export function Repositories() {
  const { data, error, loading, reload } = useFetch(() => api.repos(), []);
  const [actionError, setActionError] = useState<string | null>(null);

  async function remove(id: number, name: string) {
    if (!window.confirm(`Delete "${name}" and all of its scan history?`)) return;
    setActionError(null);
    try {
      await api.deleteRepo(id);
      reload();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Could not delete repository");
    }
  }

  return (
    <>
      <PageTitle>Repositories</PageTitle>
      <AddRepoForm onAdded={reload} />
      {actionError && <ErrorNote message={actionError} />}
      {loading && !data && <Loading />}
      {error && !data && <ErrorNote message={error} onRetry={reload} />}
      {data && data.length === 0 && <p className="muted">No repositories yet.</p>}
      {data && data.length > 0 && (
        <div className="surface overflow-x-auto">
          <table className="w-full">
            <thead>
              <tr>
                <th>Repository</th>
                <th>Status</th>
                <th>Findings</th>
                <th>Last scanned</th>
                <th>
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {data.map((r) => (
                <tr key={r.id}>
                  <td>
                    <Link to={`/repositories/${r.id}`} className="font-medium">
                      {r.name}
                    </Link>
                    <div className="muted mono break-all">{r.url ?? r.provider}</div>
                  </td>
                  <td>
                    <StatusPill status={r.status} />
                  </td>
                  <td>
                    {r.total_findings}
                    {(r.critical_count > 0 || r.high_count > 0) && (
                      <span className="muted text-sm">
                        {" "}
                        ({r.critical_count} critical, {r.high_count} high)
                      </span>
                    )}
                  </td>
                  <td>{formatDate(r.last_scanned_at)}</td>
                  <td>
                    <button type="button" className="link" onClick={() => void remove(r.id, r.name)}>
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
