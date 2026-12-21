export type TriageBucket = "immediate_patch" | "scheduled_upgrade" | "suppressed_noise";
export type ApprovalStatus = "pending" | "approved" | "deferred";
export type SeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";
export type AdvisoryMatchType = "exact" | "related" | "none";

export interface EvidenceLocation {
  file: string;
  line: number;
  kind: string;
  snippet: string;
}

export interface TraceStep {
  node: string;
  status: "ok" | "warn" | "skipped";
  summary: string;
  duration_ms: number;
}

export interface FindingRecord {
  id: string;
  scan_id: string;
  cve_id: string;
  package_name: string;
  ecosystem: string;
  installed_version: string;
  fixed_version: string;
  cvss_score: number;
  epss_score: number;
  epss_estimated: boolean;
  severity: SeverityLevel;
  scope: string;
  exposure_weight: number;
  reachability_status: string;
  reachability_reason: string;
  priority_score: number;
  triage_bucket: TriageBucket;
  evidence_locations: EvidenceLocation[];
  advisory_id: string | null;
  matched_advisory_cve: string;
  advisory_match_type: AdvisoryMatchType;
  advisory_vector_score: number;
  advisory_lexical_score: number;
  advisory_rrf_score: number;
  advisory_references: string[];
  advisory_title: string;
  advisory_summary: string;
  breaking_notes: string;
  migration_notes: string;
  llm_rationale: string;
  rationale_source: "deterministic" | "gemini";
  patch_diff: string;
  patch_target_file: string;
  patch_verified: boolean;
  approval_status: ApprovalStatus;
  approved_by: string | null;
  approval_note: string | null;
  reviewed_at: string | null;
  webhook_dispatched_at: string | null;
  trace: TraceStep[];
  created_at: string;
}

export interface ScanSummary {
  scan_id: string;
  project_name: string;
  scenario_key: string | null;
  scanner_format: string;
  total_raw: number;
  critical_reachable: number;
  immediate_count: number;
  scheduled_count: number;
  suppressed_noise: number;
  approved_count: number;
  deferred_count: number;
  created_at: string;
}

export interface ScanDetail extends ScanSummary {
  files: Record<string, string>;
  findings: FindingRecord[];
}

export interface ScenarioMeta {
  key: "fintech-gateway" | "banking-auth" | "terraform-cloud";
  name: string;
  description: string;
  scanner_format: string;
  file_count: number;
  finding_count: number;
}

export interface AdvisorySearchResult {
  id: string;
  cve_id: string;
  ecosystem: string;
  package_name: string;
  affected_range: string;
  fixed_version: string;
  cvss_score: number;
  epss_score: number;
  severity: SeverityLevel;
  title: string;
  summary: string;
  breaking_notes: string;
  migration_steps: string;
  references: string[];
  is_seeded: boolean;
  is_custom: boolean;
  created_at: string;
  vector_score: number;
  lexical_score: number;
  rrf_score: number;
}

export interface AuditEntry {
  id: number;
  scan_id: string | null;
  finding_id: string | null;
  event_type: string;
  actor: string;
  summary: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface HealthResponse {
  status: string;
  version: string;
  storage_backend: string;
  llm_mode: string;
  webhook_configured: boolean;
  workspace_id: string;
}
