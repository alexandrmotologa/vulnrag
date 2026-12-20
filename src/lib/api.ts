import type {
  AdvisorySearchResult,
  AuditEntry,
  FindingRecord,
  HealthResponse,
  ScanDetail,
  ScanSummary,
  ScenarioMeta,
} from "./types";

const WS_KEY = "vulnrag_workspace_id";

export function getWorkspaceId(): string {
  if (typeof window === "undefined") {
    return "default-secops";
  }
  const existing = window.localStorage.getItem(WS_KEY);
  if (existing && /^[a-z0-9][a-z0-9_-]{3,63}$/.test(existing)) {
    return existing;
  }
  const rand =
    typeof crypto !== "undefined" && "randomUUID" in crypto
      ? crypto.randomUUID().replace(/-/g, "").slice(0, 12)
      : Math.random().toString(36).slice(2, 14);
  const created = `ws-${rand}`;
  window.localStorage.setItem(WS_KEY, created);
  return created;
}

async function apiFetch<T>(path: string, init?: RequestInit): Promise<T> {
  const ws = getWorkspaceId();
  const headers = new Headers(init?.headers || {});
  headers.set("X-VulnRAG-Workspace-Id", ws);
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, { ...init, headers, cache: "no-store" });
  if (!resp.ok) {
    let message = `Request failed (${resp.status})`;
    try {
      const errBody = (await resp.json()) as { detail?: string };
      if (typeof errBody.detail === "string" && errBody.detail.trim()) {
        message = errBody.detail;
      }
    } catch {
      const txt = await resp.text().catch(() => "");
      if (txt) message = txt.slice(0, 240);
    }
    throw new Error(message);
  }
  return (await resp.json()) as T;
}

export const api = {
  health: () => apiFetch<HealthResponse>("/api/health"),
  scenarios: () => apiFetch<ScenarioMeta[]>("/api/scenarios"),
  listScans: () => apiFetch<ScanSummary[]>("/api/scans"),
  getScan: (scanId: string) => apiFetch<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}`),
  deleteScan: (scanId: string) =>
    apiFetch<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(scanId)}`, { method: "DELETE" }),
  loadScenario: (scenarioKey: ScenarioMeta["key"]) =>
    apiFetch<ScanDetail>("/api/scans/load-scenario", {
      method: "POST",
      body: JSON.stringify({ scenario_key: scenarioKey }),
    }),
  ingestScan: (payload: {
    project_name: string;
    scanner_format: "auto" | "trivy" | "sarif" | "cyclonedx";
    scanner_payload: string;
    files: Record<string, string>;
  }) =>
    apiFetch<ScanDetail>("/api/scans/ingest", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  reviewFinding: (
    findingId: string,
    payload: {
      decision: "approved" | "deferred";
      reviewer_name: string;
      confirm_patch_review: boolean;
      note: string;
    },
  ) =>
    apiFetch<FindingRecord>(`/api/findings/${encodeURIComponent(findingId)}/review`, {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  dispatchWebhook: (
    findingId: string,
    payload: {
      webhook_url?: string;
      reviewer_name: string;
      confirm_patch_review: boolean;
    },
  ) =>
    apiFetch<{ ok: boolean; status_code: number; signed: boolean; dispatched_at: string }>(
      `/api/findings/${encodeURIComponent(findingId)}/webhook`,
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
    ),
  searchAdvisories: (q: string, ecosystem: string) => {
    const params = new URLSearchParams();
    if (q.trim()) params.set("q", q.trim());
    if (ecosystem.trim()) params.set("ecosystem", ecosystem.trim());
    return apiFetch<AdvisorySearchResult[]>(`/api/advisories?${params.toString()}`);
  },
  createAdvisory: (payload: {
    cve_id: string;
    ecosystem: string;
    package_name: string;
    affected_range: string;
    fixed_version: string;
    cvss_score: number;
    epss_score: number;
    severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
    title: string;
    summary: string;
    breaking_notes: string;
    migration_steps: string;
    references: string[];
  }) =>
    apiFetch<AdvisorySearchResult>("/api/advisories", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteAdvisory: (advisoryId: string) =>
    apiFetch<{ deleted: boolean }>(`/api/advisories/${encodeURIComponent(advisoryId)}`, {
      method: "DELETE",
    }),
  listAudit: (limit = 60) => apiFetch<AuditEntry[]>(`/api/audit?limit=${limit}`),
};

export async function downloadScanExport(
  scanId: string,
  format: "json" | "csv" | "sarif" | "patches",
): Promise<void> {
  const ws = getWorkspaceId();
  const resp = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/export?format=${format}`,
    {
      headers: { "X-VulnRAG-Workspace-Id": ws },
    },
  );
  if (!resp.ok) {
    let msg = `Export failed (${resp.status})`;
    try {
      const err = (await resp.json()) as { detail?: string };
      if (err.detail) msg = err.detail;
    } catch {
      // keep fallback message
    }
    throw new Error(msg);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const ext = format === "sarif" ? "sarif.json" : format === "patches" ? "patch" : format;
  const link = document.createElement("a");
  link.href = url;
  link.download = `vulnrag-${scanId}.${ext}`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
