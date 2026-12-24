import type { LoginResponse, Overview, Repo, ScanDetail, ScanDiff, ScanSummary } from "./types";

const TOKEN_KEY = "repobouncer.token";

/** Session tokens live in sessionStorage (cleared when the tab closes), never localStorage. */
export const tokenStore = {
  get(): string | null {
    try {
      return sessionStorage.getItem(TOKEN_KEY);
    } catch {
      return null;
    }
  },
  set(token: string): void {
    try {
      sessionStorage.setItem(TOKEN_KEY, token);
    } catch {
      /* storage unavailable: the session just won't survive a reload */
    }
  },
  clear(): void {
    try {
      sessionStorage.removeItem(TOKEN_KEY);
    } catch {
      /* ignore */
    }
  },
};

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

export const UNAUTHORIZED_EVENT = "repobouncer:unauthorized";

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const token = tokenStore.get();
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (init.body) headers.set("Content-Type", "application/json");
  let res: Response;
  try {
    res = await fetch(path, { ...init, headers });
  } catch {
    throw new ApiError(0, "Cannot reach the RepoBouncer server");
  }
  if (res.status === 401 && token) {
    tokenStore.clear();
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (typeof body?.error === "string") message = body.error;
      else if (Array.isArray(body?.details) && body.details[0]?.msg) message = String(body.details[0].msg);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, message);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

const json = (body: unknown): RequestInit => ({ method: "POST", body: JSON.stringify(body) });

export interface ScanFilters {
  severity?: string;
  category?: string;
  confirmed?: boolean;
}

export const api = {
  login: (email: string, password: string) => request<LoginResponse>("/api/v1/auth/login", json({ email, password })),
  logout: () => request<void>("/api/v1/auth/logout", { method: "POST" }),
  me: () => request<{ id: number; email: string; is_admin: boolean }>("/api/v1/me"),
  overview: () => request<Overview>("/api/v1/dashboard/overview"),
  repos: () => request<Repo[]>("/api/v1/repos"),
  repo: (id: number) => request<Repo>(`/api/v1/repos/${id}`),
  createRepo: (body: { name: string; url?: string; provider: string }) => request<Repo>("/api/v1/repos", json(body)),
  deleteRepo: (id: number) => request<void>(`/api/v1/repos/${id}`, { method: "DELETE" }),
  scans: (repoId: number) => request<ScanSummary[]>(`/api/v1/repos/${repoId}/scans`),
  scan: (id: number, f: ScanFilters = {}) => {
    const q = new URLSearchParams();
    if (f.severity) q.set("severity", f.severity);
    if (f.category) q.set("category", f.category);
    if (f.confirmed !== undefined) q.set("confirmed", String(f.confirmed));
    const qs = q.toString();
    return request<ScanDetail>(`/api/v1/scans/${id}${qs ? `?${qs}` : ""}`);
  },
  diff: (id: number) => request<ScanDiff>(`/api/v1/scans/${id}/diff`),
};
