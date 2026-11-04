export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
export type Category = "SECRET" | "SAST" | "DEPENDENCY" | "CONFIGURATION";
export type RepoStatus = "unscanned" | "passing" | "failing";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
export const CATEGORIES: Category[] = ["SECRET", "SAST", "DEPENDENCY", "CONFIGURATION"];

export interface Finding {
  id: number;
  fingerprint: string;
  scanner: string;
  category: Category;
  severity: Severity;
  file_path: string;
  line_number: number | null;
  rule_id: string;
  description: string;
  evidence: string;
  remediation: string;
  reference_links: string[];
  confirmed: boolean;
  detected_at: string;
}

export interface Repo {
  id: number;
  name: string;
  url: string | null;
  provider: string;
  default_branch: string | null;
  created_at: string;
  last_scanned_at: string | null;
  status: RepoStatus;
  total_findings: number;
  critical_count: number;
  high_count: number;
}

export interface ScanSummary {
  id: number;
  repo_id: number;
  created_at: string;
  commit_hash: string | null;
  branch: string | null;
  staged_only: boolean;
  policy_passed: boolean;
  scanners_run: string[];
  scanners_failed: Record<string, string>;
  duration_seconds: number;
  files_scanned: number;
  total_findings: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  info_count: number;
  new_findings: number | null;
  resolved_findings: number | null;
}

export interface ScanDetail extends ScanSummary {
  findings: Finding[];
  findings_total: number;
}

export interface ScanDiff {
  scan_id: number;
  previous_scan_id: number | null;
  new: Finding[];
  resolved: Finding[];
  unchanged_count: number;
  status_change: "none" | "improved" | "degraded" | "first_scan";
}

export interface TrendPoint {
  date: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
}

export interface RecentIssue extends Finding {
  repo: string | null;
}

export interface Overview {
  total_repositories: number;
  total_scans: number;
  critical_vulnerabilities: number;
  high_risk_vulnerabilities: number;
  failing_repositories: number;
  recent_issues: RecentIssue[];
  trends: TrendPoint[];
}

export interface LoginResponse {
  access_token: string;
  expires_at: string | null;
}
