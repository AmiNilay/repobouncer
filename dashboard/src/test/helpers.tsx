import { render } from "@testing-library/react";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { vi } from "vitest";
import { AuthProvider } from "../auth/AuthContext";
import type { Finding, Overview, Repo, ScanDetail, ScanSummary } from "../api/types";

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

type Handler = (url: string, init?: RequestInit) => Response | Promise<Response>;

/** Route fake fetch calls by "METHOD path" prefix. */
export function mockApi(routes: Record<string, Handler | unknown>) {
  const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
    const method = (init?.method ?? "GET").toUpperCase();
    const key = Object.keys(routes).find((k) => `${method} ${url}`.startsWith(k));
    if (!key) return jsonResponse({ error: `unmocked ${method} ${url}` }, 404);
    const route = routes[key];
    return typeof route === "function" ? (route as Handler)(url, init) : jsonResponse(route);
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

export function renderApp(ui: ReactElement, path = "/") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider>{ui}</AuthProvider>
    </MemoryRouter>,
  );
}

export const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 1,
  fingerprint: "RS-ABC123",
  scanner: "semgrep",
  category: "SAST",
  severity: "HIGH",
  file_path: "app/cmd.py",
  line_number: 5,
  rule_id: "python.shell-true",
  description: "Found shell=True",
  evidence: "subprocess.call(c, shell=True)",
  remediation: "Use shell=False",
  reference_links: ["https://example.com/ref"],
  confirmed: true,
  detected_at: "2026-11-01T10:00:00Z",
  ...over,
});

export const repo = (over: Partial<Repo> = {}): Repo => ({
  id: 1,
  name: "acme/app",
  url: "https://github.com/acme/app",
  provider: "github",
  default_branch: "main",
  created_at: "2026-11-01T10:00:00Z",
  last_scanned_at: "2026-11-02T10:00:00Z",
  status: "failing",
  total_findings: 4,
  critical_count: 1,
  high_count: 2,
  ...over,
});

export const scanSummary = (over: Partial<ScanSummary> = {}): ScanSummary => ({
  id: 10,
  repo_id: 1,
  created_at: "2026-11-02T10:00:00Z",
  commit_hash: "abcdef1234567890",
  branch: "main",
  staged_only: false,
  policy_passed: false,
  scanners_run: ["gitleaks", "semgrep"],
  scanners_failed: {},
  duration_seconds: 3.2,
  files_scanned: 12,
  total_findings: 2,
  critical_count: 1,
  high_count: 1,
  medium_count: 0,
  low_count: 0,
  info_count: 0,
  new_findings: 2,
  resolved_findings: 0,
  ...over,
});

export const scanDetail = (over: Partial<ScanDetail> = {}): ScanDetail => ({
  ...scanSummary(),
  findings: [finding(), finding({ id: 2, severity: "CRITICAL", category: "SECRET", description: "Hardcoded token", confirmed: false })],
  findings_total: 2,
  ...over,
});

export const overview = (over: Partial<Overview> = {}): Overview => ({
  total_repositories: 2,
  total_scans: 5,
  critical_vulnerabilities: 3,
  high_risk_vulnerabilities: 7,
  failing_repositories: 1,
  recent_issues: [{ ...finding(), repo: "acme/app" }],
  trends: [
    { date: "2026-11-01", critical: 1, high: 2, medium: 0, low: 0, total: 3 },
    { date: "2026-11-02", critical: 3, high: 7, medium: 1, low: 0, total: 11 },
  ],
  ...over,
});
