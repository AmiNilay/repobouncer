import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { App } from "./App";
import { tokenStore } from "./api/client";
import { FindingCard } from "./components/FindingCard";
import { TrendChart } from "./components/TrendChart";
import { finding, jsonResponse, mockApi, overview, renderApp, repo, scanDetail, scanSummary } from "./test/helpers";

describe("sign in", () => {
  it("shows the login form when there is no session, then the overview after signing in", async () => {
    mockApi({
      "POST /api/v1/auth/login": { access_token: "rss_tok", expires_at: null },
      "GET /api/v1/dashboard/overview": overview(),
    });
    renderApp(<App />);
    expect(screen.getByRole("heading", { name: /sign in/i })).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "correct-horse-battery-9");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: "Overview" })).toBeInTheDocument();
    expect(tokenStore.get()).toBe("rss_tok");
  });

  it("shows a server error without leaving the form", async () => {
    mockApi({ "POST /api/v1/auth/login": () => jsonResponse({ error: "Invalid email or password" }, 401) });
    renderApp(<App />);
    await userEvent.type(screen.getByLabelText("Email"), "a@example.com");
    await userEvent.type(screen.getByLabelText("Password"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
    expect(tokenStore.get()).toBeNull();
  });

  it("returns to the login form when the session expires", async () => {
    tokenStore.set("rs_old");
    mockApi({ "GET /api/v1/dashboard/overview": () => jsonResponse({ error: "Invalid or expired token" }, 401) });
    renderApp(<App />);
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
  });

  it("signs out", async () => {
    tokenStore.set("rs_ok");
    mockApi({ "GET /api/v1/dashboard/overview": overview(), "POST /api/v1/auth/logout": () => jsonResponse(null, 204) });
    renderApp(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: /sign in/i })).toBeInTheDocument();
    expect(tokenStore.get()).toBeNull();
  });
});

describe("overview", () => {
  it("shows totals, recent issues and the trend chart", async () => {
    tokenStore.set("rs_ok");
    mockApi({ "GET /api/v1/dashboard/overview": overview() });
    renderApp(<App />);
    expect(await screen.findByText("Critical vulnerabilities")).toBeInTheDocument();
    const stats = screen.getByText("Critical vulnerabilities").parentElement!;
    expect(within(stats).getByText("3")).toBeInTheDocument();
    expect(screen.getByText("High-risk vulnerabilities").parentElement).toHaveTextContent("7");
    expect(screen.getByRole("img", { name: /latest: 3 critical, 7 high, 11 total/ })).toBeInTheDocument();
    expect(screen.getByText("Found shell=True")).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Main" })).toBeInTheDocument();
  });

  it("shows an error with retry when loading fails", async () => {
    tokenStore.set("rs_ok");
    mockApi({ "GET /api/v1/dashboard/overview": () => jsonResponse({ error: "boom" }, 500) });
    renderApp(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });
});

describe("repositories", () => {
  it("lists repositories with status, counts and last scan", async () => {
    tokenStore.set("rs_ok");
    mockApi({ "GET /api/v1/repos": [repo(), repo({ id: 2, name: "acme/new", status: "unscanned", last_scanned_at: null, total_findings: 0, critical_count: 0, high_count: 0 })] });
    renderApp(<App />, "/repositories");
    expect(await screen.findByRole("link", { name: "acme/app" })).toHaveAttribute("href", "/repositories/1");
    expect(screen.getByText("Failing")).toBeInTheDocument();
    expect(screen.getByText("Not scanned")).toBeInTheDocument();
    expect(screen.getByText(/1 critical, 2 high/)).toBeInTheDocument();
    expect(screen.getByText("never")).toBeInTheDocument();
  });

  it("adds a repository and reloads the list", async () => {
    tokenStore.set("rs_ok");
    let created = false;
    const fetchMock = mockApi({
      "GET /api/v1/repos": () => jsonResponse(created ? [repo({ name: "org/project" })] : []),
      "POST /api/v1/repos": () => {
        created = true;
        return jsonResponse(repo({ name: "org/project" }), 201);
      },
    });
    renderApp(<App />, "/repositories");
    await screen.findByText("No repositories yet.");
    await userEvent.type(screen.getByLabelText("Name"), "org/project");
    await userEvent.click(screen.getByRole("button", { name: "Add repository" }));
    expect(await screen.findByRole("link", { name: "org/project" })).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === "POST")!;
    expect(JSON.parse((post[1] as RequestInit).body as string)).toEqual({ name: "org/project", provider: "local" });
  });

  it("surfaces server-side validation errors from the add form", async () => {
    tokenStore.set("rs_ok");
    mockApi({
      "GET /api/v1/repos": [],
      "POST /api/v1/repos": () => jsonResponse({ error: "A repository with this name already exists" }, 409),
    });
    renderApp(<App />, "/repositories");
    await userEvent.type(await screen.findByLabelText("Name"), "dup");
    await userEvent.click(screen.getByRole("button", { name: "Add repository" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("already exists");
  });
});

describe("scan history and detail", () => {
  it("shows history with new/resolved counts and flags incomplete scans", async () => {
    tokenStore.set("rs_ok");
    mockApi({
      "GET /api/v1/repos/1/scans": [
        scanSummary({ id: 11, policy_passed: true, critical_count: 0, high_count: 0, total_findings: 0, new_findings: 0, resolved_findings: 2, scanners_failed: { osv: "offline" } }),
        scanSummary({ id: 10 }),
      ],
      "GET /api/v1/repos/1": repo(),
    });
    renderApp(<App />, "/repositories/1");
    expect(await screen.findByText("Scan history")).toBeInTheDocument();
    expect(await screen.findByText("Incomplete scan")).toBeInTheDocument();
    expect(screen.getByText(/Improved/)).toBeInTheDocument();
    expect(screen.getAllByRole("row")).toHaveLength(3);
  });

  it("filters findings via the API and separates confirmed from potential", async () => {
    tokenStore.set("rs_ok");
    const fetchMock = mockApi({
      "GET /api/v1/scans/10/diff": { scan_id: 10, previous_scan_id: null, new: [], resolved: [], unchanged_count: 0, status_change: "first_scan" },
      "GET /api/v1/scans/10": scanDetail(),
    });
    renderApp(<App />, "/scans/10");
    expect(await screen.findByText("Hardcoded token")).toBeInTheDocument();
    expect(screen.getByText("Potential")).toBeInTheDocument();
    expect(screen.getByText("First scan of this repository.")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "CRITICAL");
    await userEvent.selectOptions(screen.getByLabelText("Confidence"), "potential");
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u]) => u === "/api/v1/scans/10?severity=CRITICAL&confirmed=false")).toBe(true),
    );
  });

  it("warns when a scanner did not run", async () => {
    tokenStore.set("rs_ok");
    mockApi({
      "GET /api/v1/scans/10/diff": { scan_id: 10, previous_scan_id: null, new: [], resolved: [], unchanged_count: 0, status_change: "first_scan" },
      "GET /api/v1/scans/10": scanDetail({ scanners_failed: { semgrep: "binary not found" } }),
    });
    renderApp(<App />, "/scans/10");
    expect(await screen.findByText(/semgrep did not run/)).toBeInTheDocument();
  });
});

describe("finding rendering safety", () => {
  it("renders scanner-provided text as text, never as HTML", () => {
    const evil = "<img src=x onerror=alert(1)>";
    const { container } = renderApp(
      <FindingCard
        finding={finding({ description: evil, evidence: evil, file_path: evil, reference_links: ["javascript:alert(1)", "https://ok.example/a"] })}
      />,
    );
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getAllByText(evil).length).toBeGreaterThan(0);
    const anchors = container.querySelectorAll("a");
    expect(anchors).toHaveLength(1);
    expect(anchors[0]).toHaveAttribute("href", "https://ok.example/a");
    expect(anchors[0]).toHaveAttribute("rel", expect.stringContaining("noopener"));
    expect(screen.getByText("javascript:alert(1)").closest("a")).toBeNull();
  });
});

describe("trend chart", () => {
  it("handles empty and single-point data", () => {
    const { rerender } = renderApp(<TrendChart points={[]} />);
    expect(screen.getByText(/No scan history yet/)).toBeInTheDocument();
    rerender(<TrendChart points={[{ date: "2026-11-01", critical: 0, high: 0, medium: 0, low: 0, total: 0 }]} />);
    expect(screen.getByRole("img", { name: /1 day/ })).toBeInTheDocument();
  });
});
