import { describe, expect, it, vi } from "vitest";
import { ApiError, api, tokenStore, UNAUTHORIZED_EVENT } from "./client";
import { jsonResponse, mockApi } from "../test/helpers";

describe("api client", () => {
  it("sends the bearer token and JSON bodies", async () => {
    tokenStore.set("rs_abc");
    const fetchMock = mockApi({ "POST /api/v1/repos": { id: 1 } });
    await api.createRepo({ name: "a/b", provider: "local" });
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = new Headers(init.headers);
    expect(headers.get("Authorization")).toBe("Bearer rs_abc");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ name: "a/b", provider: "local" });
  });

  it("stores the session token in sessionStorage, not localStorage", () => {
    tokenStore.set("rss_x");
    expect(sessionStorage.getItem("repobouncer.token")).toBe("rss_x");
    expect(localStorage.getItem("repobouncer.token")).toBeNull();
    tokenStore.clear();
    expect(tokenStore.get()).toBeNull();
  });

  it("maps API errors to readable messages", async () => {
    mockApi({
      "GET /api/v1/repos/1": () => jsonResponse({ error: "Repository not found" }, 404),
      "GET /api/v1/repos/2": () => jsonResponse({ error: "validation_error", details: [{ loc: ["x"], msg: "bad value" }] }, 422),
      "GET /api/v1/repos/3": () => new Response("<html>boom</html>", { status: 502 }),
    });
    await expect(api.repo(1)).rejects.toMatchObject({ status: 404, message: "Repository not found" });
    await expect(api.repo(2)).rejects.toMatchObject({ status: 422 });
    await expect(api.repo(3)).rejects.toMatchObject({ status: 502, message: "Request failed (502)" });
  });

  it("reports an unreachable server", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("network")));
    const err = await api.repos().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(0);
  });

  it("clears the token and signals on 401", async () => {
    tokenStore.set("rs_expired");
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);
    mockApi({ "GET /api/v1/repos": () => jsonResponse({ error: "Invalid or expired token" }, 401) });
    await expect(api.repos()).rejects.toMatchObject({ status: 401 });
    expect(tokenStore.get()).toBeNull();
    expect(listener).toHaveBeenCalledTimes(1);
    window.removeEventListener(UNAUTHORIZED_EVENT, listener);
  });

  it("builds scan filter query strings", async () => {
    const fetchMock = mockApi({ "GET /api/v1/scans/5": { id: 5 } });
    await api.scan(5, { severity: "HIGH", category: "SECRET", confirmed: false });
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/scans/5?severity=HIGH&category=SECRET&confirmed=false");
    await api.scan(5);
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/scans/5");
  });
});
