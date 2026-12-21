"""Strict Pydantic v2 schemas for vulnrag domain records and HTTP endpoints."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

ScannerFormat = Literal["auto", "trivy", "sarif", "cyclonedx"]
TriageBucket = Literal["immediate_patch", "scheduled_upgrade", "suppressed_noise"]
ApprovalStatus = Literal["pending", "approved", "deferred"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
ScopeLevel = Literal["direct_runtime", "transitive_runtime", "dev_only", "iac_public", "iac_restricted", "container_base", "unknown"]
ReachabilityStatus = Literal[
    "reachable_imported",
    "reachable_exposed",
    "possibly_reachable",
    "unreachable_dev",
    "unreachable_unreferenced",
    "already_fixed",
]
AdvisoryMatchType = Literal["exact", "related", "none"]


class EvidenceLocation(BaseModel):
    file: str
    line: int = Field(ge=1)
    kind: str
    snippet: str = ""


class TraceStep(BaseModel):
    node: str
    status: Literal["ok", "warn", "skipped"] = "ok"
    summary: str
    duration_ms: float = Field(default=0.0, ge=0.0)


class AdvisoryRecord(BaseModel):
    id: str
    cve_id: str
    ecosystem: str
    package_name: str
    affected_range: str = ""
    fixed_version: str = ""
    cvss_score: float = Field(ge=0.0, le=10.0)
    epss_score: float = Field(ge=0.0, le=1.0)
    severity: SeverityLevel = "MEDIUM"
    title: str
    summary: str
    breaking_notes: str = ""
    migration_steps: str = ""
    references: list[str] = Field(default_factory=list)
    is_seeded: bool = False
    is_custom: bool = False
    created_at: str = ""


class AdvisorySearchResult(AdvisoryRecord):
    vector_score: float = 0.0
    lexical_score: float = 0.0
    rrf_score: float = 0.0


class CreateAdvisoryRequest(BaseModel):
    cve_id: str = Field(min_length=4, max_length=64)
    ecosystem: str = Field(min_length=2, max_length=32)
    package_name: str = Field(min_length=1, max_length=160)
    affected_range: str = Field(default="", max_length=160)
    fixed_version: str = Field(default="", max_length=80)
    cvss_score: float = Field(ge=0.0, le=10.0)
    epss_score: float = Field(default=0.05, ge=0.0, le=1.0)
    severity: SeverityLevel = "HIGH"
    title: str = Field(min_length=4, max_length=240)
    summary: str = Field(min_length=10, max_length=4000)
    breaking_notes: str = Field(default="", max_length=2000)
    migration_steps: str = Field(default="", max_length=2000)
    references: list[str] = Field(default_factory=list, max_length=10)

    @field_validator("cve_id")
    @classmethod
    def _upper_cve(cls, value: str) -> str:
        clean = value.strip().upper()
        if not clean:
            raise ValueError("CVE identifier is required.")
        return clean

    @field_validator("ecosystem")
    @classmethod
    def _lower_eco(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("references")
    @classmethod
    def _safe_refs(cls, refs: list[str]) -> list[str]:
        cleaned: list[str] = []
        for ref in refs:
            item = ref.strip()
            if item.startswith(("https://", "http://")):
                cleaned.append(item[:500])
        return cleaned


class RawFinding(BaseModel):
    cve_id: str
    package_name: str
    ecosystem: str
    installed_version: str
    fixed_version: str = ""
    cvss_score: float = Field(default=0.0, ge=0.0, le=10.0)
    epss_score: float | None = Field(default=None, ge=0.0, le=1.0)
    severity: SeverityLevel = "UNKNOWN"
    title: str = ""
    description: str = ""
    target_file: str = ""
    line: int = Field(default=1, ge=1)
    is_misconfig: bool = False
    rule_id: str = ""
    references: list[str] = Field(default_factory=list)


class FindingRecord(BaseModel):
    id: str
    scan_id: str
    cve_id: str
    package_name: str
    ecosystem: str
    installed_version: str
    fixed_version: str = ""
    cvss_score: float
    epss_score: float
    epss_estimated: bool = False
    severity: SeverityLevel
    scope: ScopeLevel
    exposure_weight: float
    reachability_status: ReachabilityStatus
    reachability_reason: str
    priority_score: float
    triage_bucket: TriageBucket
    evidence_locations: list[EvidenceLocation] = Field(default_factory=list)
    advisory_id: str | None = None
    matched_advisory_cve: str = ""
    advisory_match_type: AdvisoryMatchType = "none"
    advisory_vector_score: float = 0.0
    advisory_lexical_score: float = 0.0
    advisory_rrf_score: float = 0.0
    advisory_references: list[str] = Field(default_factory=list)
    advisory_title: str = ""
    advisory_summary: str = ""
    breaking_notes: str = ""
    migration_notes: str = ""
    llm_rationale: str = ""
    rationale_source: Literal["deterministic", "gemini"] = "deterministic"
    patch_diff: str = ""
    patch_target_file: str = ""
    patch_verified: bool = False
    approval_status: ApprovalStatus = "pending"
    approved_by: str | None = None
    approval_note: str | None = None
    reviewed_at: str | None = None
    webhook_dispatched_at: str | None = None
    trace: list[TraceStep] = Field(default_factory=list)
    created_at: str = ""


class ScanSummary(BaseModel):
    scan_id: str
    project_name: str
    scenario_key: str | None = None
    scanner_format: str
    total_raw: int
    critical_reachable: int
    immediate_count: int
    scheduled_count: int
    suppressed_noise: int
    approved_count: int
    deferred_count: int
    created_at: str


class ScanDetail(ScanSummary):
    files: dict[str, str] = Field(default_factory=dict)
    findings: list[FindingRecord] = Field(default_factory=list)


class IngestRequest(BaseModel):
    project_name: str = Field(min_length=2, max_length=120)
    scanner_format: ScannerFormat = "auto"
    scanner_payload: str = Field(min_length=2)
    files: dict[str, str] = Field(default_factory=dict)

    @field_validator("project_name")
    @classmethod
    def _clean_project(cls, value: str) -> str:
        clean = " ".join(value.strip().split())
        if len(clean) < 2:
            raise ValueError("Project name must be at least 2 characters.")
        return clean


class LoadScenarioRequest(BaseModel):
    scenario_key: Literal["fintech-gateway", "banking-auth", "terraform-cloud"]


class ReviewFindingRequest(BaseModel):
    decision: Literal["approved", "deferred"]
    reviewer_name: str = Field(min_length=2, max_length=100)
    confirm_patch_review: bool
    note: str = Field(default="", max_length=1000)

    @field_validator("reviewer_name")
    @classmethod
    def _clean_reviewer(cls, value: str) -> str:
        clean = " ".join(value.strip().split())
        if len(clean) < 2:
            raise ValueError("Reviewer name must be at least 2 characters.")
        return clean


class WebhookDispatchRequest(BaseModel):
    webhook_url: str | None = Field(default=None, max_length=500)
    reviewer_name: str = Field(min_length=2, max_length=100)
    confirm_patch_review: bool


class AuditEntry(BaseModel):
    id: int
    scan_id: str | None = None
    finding_id: str | None = None
    event_type: str
    actor: str
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    created_at: str


class ScenarioMeta(BaseModel):
    key: str
    name: str
    description: str
    scanner_format: str
    file_count: int
    finding_count: int


class HealthResponse(BaseModel):
    status: str
    version: str
    storage_backend: str
    llm_mode: str
    webhook_configured: bool
    workspace_id: str


class LLMRationalePayload(BaseModel):
    """Strict schema validated when Gemini generates an upgrade rationale."""

    rationale: str = Field(min_length=20, max_length=800)
    blast_radius: str = Field(min_length=5, max_length=300)
    verification_step: str = Field(min_length=5, max_length=300)
