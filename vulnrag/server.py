"""FastAPI server exposing the vulnrag SecOps triage, RAG, and remediation API."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import uuid
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

from vulnrag import __version__
from vulnrag.config import (
    DEFAULT_WORKSPACE_ID,
    MAX_FILE_CONTENT_CHARS,
    MAX_FILES_PER_BUNDLE,
    MAX_PAYLOAD_BYTES,
    Settings,
    load_settings,
    normalize_workspace_id,
)
from vulnrag.embeddings import embed_text, extract_boost_terms
from vulnrag.graph import build_triage_graph
from vulnrag.models import (
    AdvisoryRecord,
    AdvisorySearchResult,
    AuditEntry,
    CreateAdvisoryRequest,
    FindingRecord,
    HealthResponse,
    IngestRequest,
    LoadScenarioRequest,
    ReviewFindingRequest,
    ScanDetail,
    ScanSummary,
    ScenarioMeta,
    WebhookDispatchRequest,
)
from vulnrag.parsers import build_code_context, parse_scanner_payload
from vulnrag.seed import SCENARIOS
from vulnrag.storage import VulnragStore, create_store
from vulnrag.webhook import dispatch_webhook

settings: Settings = load_settings()
store: VulnragStore = create_store(settings)

app = FastAPI(
    title="vulnrag API",
    version=__version__,
    docs_url="/api/docs",
    openapi_url="/api/openapi.json",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.allowed_origins),
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "X-VulnRAG-Workspace-Id"],
)


def configure_runtime(custom_settings: Settings, custom_store: VulnragStore) -> None:
    """Allow tests to swap runtime settings and store cleanly."""
    global settings, store
    settings = custom_settings
    store = custom_store


def _safe_csv_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _client_rl_bucket(request: Request, action: str) -> str:
    # Prefer trusted single-value proxy headers; fall back to rightmost forwarded IP.
    real_ip = request.headers.get("x-real-ip", "").strip()
    vercel_fwd = request.headers.get("x-vercel-forwarded-for", "").strip()
    fwd = request.headers.get("x-forwarded-for", "").strip()
    if real_ip:
        ip = real_ip
    elif vercel_fwd:
        ip = vercel_fwd.split(",")[0].strip()
    elif fwd:
        ip = fwd.split(",")[-1].strip()
    else:
        ip = request.client.host if request.client else "unknown"
    digest = hashlib.sha256(f"{settings.ip_salt}:{ip}:{action}".encode()).hexdigest()[:24]
    return f"rl:{action}:{digest}"


def _enforce_rate_limit(request: Request, action: str, *, limit: int = 45, window_seconds: int = 60) -> None:
    bucket = _client_rl_bucket(request, action)
    allowed, _remaining, retry_after = store.consume_rate_limit(bucket, limit=limit, window_seconds=window_seconds)
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded for {action}. Retry after {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def resolve_workspace(request: Request) -> str:
    raw = request.headers.get("x-vulnrag-workspace-id") or request.cookies.get("vulnrag_ws") or DEFAULT_WORKSPACE_ID
    try:
        return normalize_workspace_id(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _run_pipeline(
    workspace_id: str,
    *,
    project_name: str,
    scanner_format: str,
    scanner_payload: str,
    files: dict[str, str],
    scenario_key: str | None = None,
) -> ScanDetail:
    if len(scanner_payload.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Scanner payload exceeds the 2 MB limit.")
    if len(files) > MAX_FILES_PER_BUNDLE:
        raise HTTPException(status_code=422, detail=f"Too many manifest files (max {MAX_FILES_PER_BUNDLE}).")

    total_chars = sum(len(v) for v in files.values() if isinstance(v, str))
    if total_chars > MAX_PAYLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Combined manifest bundle exceeds the 2 MB limit.")

    safe_files: dict[str, str] = {}
    for raw_path, content in files.items():
        clean_path = raw_path.strip().replace("\\", "/").lstrip("/")
        if not clean_path or ".." in clean_path.split("/"):
            raise HTTPException(status_code=422, detail=f"Invalid manifest path: {raw_path}")
        safe_files[clean_path[:180]] = content[:MAX_FILE_CONTENT_CHARS]

    try:
        detected_fmt, raw_findings = parse_scanner_payload(scanner_payload, scanner_format)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    code_ctx = build_code_context(safe_files)
    compiled_graph = build_triage_graph(store, settings)
    scan_id = f"scan_{uuid.uuid4().hex[:12]}"

    triaged: list[FindingRecord] = []
    for raw in raw_findings:
        finding_id = f"fnd_{uuid.uuid4().hex[:12]}"
        out_state = compiled_graph.invoke(
            {
                "workspace_id": workspace_id,
                "scan_id": scan_id,
                "finding_id": finding_id,
                "raw": raw,
                "files": safe_files,
                "code_ctx": code_ctx,
                "trace": [],
            }
        )
        triaged.append(out_state["record"])

    detail = store.save_scan(
        workspace_id,
        project_name=project_name,
        scenario_key=scenario_key,
        scanner_format=detected_fmt,
        files=safe_files,
        findings=triaged,
        scan_id=scan_id,
    )
    store.log_audit(
        workspace_id,
        event_type="scan.ingested",
        actor="system",
        scan_id=detail.scan_id,
        summary=(
            f"Ingested {detail.project_name} ({detail.scanner_format}): "
            f"{detail.total_raw} findings ({detail.immediate_count} immediate, {detail.suppressed_noise} suppressed)."
        ),
        details={"scenario_key": scenario_key, "scanner_format": detail.scanner_format},
    )
    return detail


def _ensure_seeded_workspace(workspace_id: str) -> None:
    created = store.ensure_workspace(workspace_id)
    if created or not store.list_scans(workspace_id, limit=1):
        sc = SCENARIOS["fintech-gateway"]
        _run_pipeline(
            workspace_id,
            project_name=sc["name"],
            scanner_format=sc["scanner_format"],
            scanner_payload=sc["scanner_payload"],
            files=sc["files"],
            scenario_key=sc["key"],
        )


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > MAX_PAYLOAD_BYTES + 256_000:
        return PlainTextResponse("Payload exceeds 2 MB limit.", status_code=413)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    return response


@app.get("/api/health", response_model=HealthResponse)
def health(workspace_id: str = Depends(resolve_workspace)) -> HealthResponse:
    return HealthResponse(
        status="ok",
        version=__version__,
        storage_backend=store.backend_name,
        llm_mode="gemini" if settings.gemini_api_key else "deterministic",
        webhook_configured=bool(settings.webhook_url),
        workspace_id=workspace_id,
    )


@app.get("/api/scenarios", response_model=list[ScenarioMeta])
def list_scenarios() -> list[ScenarioMeta]:
    items: list[ScenarioMeta] = []
    for sc in SCENARIOS.values():
        _fmt, parsed = parse_scanner_payload(sc["scanner_payload"], sc["scanner_format"])
        items.append(
            ScenarioMeta(
                key=sc["key"],
                name=sc["name"],
                description=sc["description"],
                scanner_format=sc["scanner_format"],
                file_count=len(sc["files"]),
                finding_count=len(parsed),
            )
        )
    return items


@app.get("/api/scans", response_model=list[ScanSummary])
def get_scans(workspace_id: str = Depends(resolve_workspace)) -> list[ScanSummary]:
    _ensure_seeded_workspace(workspace_id)
    return store.list_scans(workspace_id)


@app.get("/api/scans/{scan_id}", response_model=ScanDetail)
def get_scan(scan_id: str, workspace_id: str = Depends(resolve_workspace)) -> ScanDetail:
    _ensure_seeded_workspace(workspace_id)
    detail = store.get_scan(workspace_id, scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return detail


@app.post("/api/scans/ingest", response_model=ScanDetail, status_code=201)
def ingest_scan(
    req: IngestRequest,
    request: Request,
    workspace_id: str = Depends(resolve_workspace),
) -> ScanDetail:
    _enforce_rate_limit(request, "ingest", limit=20, window_seconds=60)
    store.ensure_workspace(workspace_id)
    return _run_pipeline(
        workspace_id,
        project_name=req.project_name,
        scanner_format=req.scanner_format,
        scanner_payload=req.scanner_payload,
        files=req.files,
    )


@app.post("/api/scans/load-scenario", response_model=ScanDetail, status_code=201)
def load_scenario(
    req: LoadScenarioRequest,
    request: Request,
    workspace_id: str = Depends(resolve_workspace),
) -> ScanDetail:
    _enforce_rate_limit(request, "scenario", limit=30, window_seconds=60)
    store.ensure_workspace(workspace_id)
    sc = SCENARIOS.get(req.scenario_key)
    if not sc:
        raise HTTPException(status_code=404, detail="Scenario not found.")
    return _run_pipeline(
        workspace_id,
        project_name=sc["name"],
        scanner_format=sc["scanner_format"],
        scanner_payload=sc["scanner_payload"],
        files=sc["files"],
        scenario_key=sc["key"],
    )


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: str, workspace_id: str = Depends(resolve_workspace)) -> dict[str, Any]:
    deleted = store.delete_scan(workspace_id, scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan not found.")
    store.log_audit(
        workspace_id,
        event_type="scan.deleted",
        actor="reviewer",
        scan_id=scan_id,
        summary=f"Deleted scan {scan_id}.",
    )
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/findings/{finding_id}", response_model=FindingRecord)
def get_finding(finding_id: str, workspace_id: str = Depends(resolve_workspace)) -> FindingRecord:
    item = store.get_finding(workspace_id, finding_id)
    if not item:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return item


@app.post("/api/findings/{finding_id}/review", response_model=FindingRecord)
def review_finding(
    finding_id: str,
    req: ReviewFindingRequest,
    request: Request,
    workspace_id: str = Depends(resolve_workspace),
) -> FindingRecord:
    _enforce_rate_limit(request, "review", limit=60, window_seconds=60)
    if not req.confirm_patch_review:
        raise HTTPException(
            status_code=422,
            detail="Human review confirmation is required before approving or deferring a finding.",
        )
    updated = store.update_finding_review(
        workspace_id,
        finding_id,
        decision=req.decision,
        reviewer_name=req.reviewer_name,
        note=req.note,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Finding not found.")
    manual_acceptance = req.decision == "approved" and not updated.patch_verified
    store.log_audit(
        workspace_id,
        event_type=f"finding.{req.decision}",
        actor=req.reviewer_name,
        scan_id=updated.scan_id,
        finding_id=updated.id,
        summary=(
            f"{req.reviewer_name} marked {updated.cve_id} ({updated.package_name}) as {req.decision}"
            + (" (manual review; unverified automated diff)." if manual_acceptance else ".")
        ),
        details={
            "note": req.note,
            "patch_verified": updated.patch_verified,
            "manual_risk_acceptance": manual_acceptance,
        },
    )
    return updated


@app.post("/api/findings/{finding_id}/webhook")
def trigger_webhook(
    finding_id: str,
    req: WebhookDispatchRequest,
    request: Request,
    workspace_id: str = Depends(resolve_workspace),
) -> dict[str, Any]:
    _enforce_rate_limit(request, "webhook", limit=10, window_seconds=60)
    if not req.confirm_patch_review:
        raise HTTPException(status_code=422, detail="Confirm patch review before dispatching a webhook.")
    finding = store.get_finding(workspace_id, finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found.")
    if finding.approval_status != "approved":
        raise HTTPException(
            status_code=409,
            detail="Only human-approved findings can trigger outbound SecOps webhooks.",
        )
    target_url = (req.webhook_url or settings.webhook_url or "").strip()
    if not target_url:
        raise HTTPException(
            status_code=422,
            detail="No webhook URL provided and VULNRAG_WEBHOOK_URL is not configured.",
        )
    payload = {
        "scan_id": finding.scan_id,
        "finding_id": finding.id,
        "cve_id": finding.cve_id,
        "package_name": finding.package_name,
        "ecosystem": finding.ecosystem,
        "installed_version": finding.installed_version,
        "fixed_version": finding.fixed_version,
        "priority_score": finding.priority_score,
        "triage_bucket": finding.triage_bucket,
        "approved_by": finding.approved_by,
        "patch_target_file": finding.patch_target_file,
        "patch_diff": finding.patch_diff,
    }
    try:
        delivery = dispatch_webhook(target_url, payload, hmac_secret=settings.webhook_hmac_secret)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    store.mark_finding_webhook(workspace_id, finding.id, delivery["dispatched_at"])
    store.log_audit(
        workspace_id,
        event_type="webhook.dispatched",
        actor=req.reviewer_name,
        scan_id=finding.scan_id,
        finding_id=finding.id,
        summary=f"Dispatched signed webhook for {finding.cve_id} ({delivery['status_code']}).",
        details={"signed": delivery["signed"], "status_code": delivery["status_code"]},
    )
    return {"ok": True, **delivery}


@app.get("/api/scans/{scan_id}/export")
def export_scan(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|csv|sarif|patches)$"),
    include_unverified: bool = Query(default=False),
    workspace_id: str = Depends(resolve_workspace),
) -> Response:
    detail = store.get_scan(workspace_id, scan_id)
    if not detail:
        raise HTTPException(status_code=404, detail="Scan not found.")

    store.log_audit(
        workspace_id,
        event_type="scan.exported",
        actor="reviewer",
        scan_id=scan_id,
        summary=f"Exported {detail.project_name} report as {format.upper()}.",
    )

    if format == "json":
        return Response(
            content=json.dumps(detail.model_dump(), indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="vulnrag-{scan_id}.json"'},
        )

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "cve_id",
                "package_name",
                "ecosystem",
                "installed_version",
                "fixed_version",
                "cvss_score",
                "epss_score",
                "exposure_weight",
                "priority_score",
                "triage_bucket",
                "reachability_status",
                "approval_status",
                "approved_by",
                "patch_target_file",
            ]
        )
        for f in detail.findings:
            writer.writerow(
                [
                    _safe_csv_cell(f.cve_id),
                    _safe_csv_cell(f.package_name),
                    _safe_csv_cell(f.ecosystem),
                    _safe_csv_cell(f.installed_version),
                    _safe_csv_cell(f.fixed_version),
                    f.cvss_score,
                    f.epss_score,
                    f.exposure_weight,
                    f.priority_score,
                    _safe_csv_cell(f.triage_bucket),
                    _safe_csv_cell(f.reachability_status),
                    _safe_csv_cell(f.approval_status),
                    _safe_csv_cell(f.approved_by or ""),
                    _safe_csv_cell(f.patch_target_file),
                ]
            )
        return Response(
            content=buf.getvalue(),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="vulnrag-{scan_id}.csv"'},
        )

    if format == "patches":
        verified_diffs = [
            f"# {f.cve_id} | {f.package_name} ({f.installed_version} -> {f.fixed_version}) | Verified | Approved by: {f.approved_by}\n{f.patch_diff}"
            for f in detail.findings
            if f.approval_status == "approved" and f.patch_diff and f.patch_verified
        ]
        unverified_diffs = [
            "# MANUAL REVIEW REQUIRED (unverified automated diff / placeholder)\n"
            f"# {f.cve_id} | {f.package_name} ({f.installed_version} -> {f.fixed_version}) | Approved by: {f.approved_by}\n"
            + "\n".join(f"# {line}" if line else "#" for line in f.patch_diff.splitlines())
            for f in detail.findings
            if f.approval_status == "approved" and f.patch_diff and not f.patch_verified
        ]
        bundle = list(verified_diffs)
        if include_unverified:
            bundle.extend(unverified_diffs)
        if not bundle:
            if unverified_diffs:
                raise HTTPException(
                    status_code=409,
                    detail="Only unverified manual-review patches are approved. Pass include_unverified=true to export them as commented reference blocks.",
                )
            raise HTTPException(
                status_code=409,
                detail="No human-approved patch diffs are available to export for this scan.",
            )
        return Response(
            content="\n\n".join(bundle) + "\n",
            media_type="text/x-diff; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="vulnrag-{scan_id}-approved.patch"'},
        )

    # SARIF-enriched export
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "vulnrag", "version": __version__}},
                "results": [
                    {
                        "ruleId": f.cve_id,
                        "level": "error" if f.triage_bucket == "immediate_patch" else "warning" if f.triage_bucket == "scheduled_upgrade" else "note",
                        "message": {"text": f"{f.cve_id} ({f.package_name}@{f.installed_version}): {f.reachability_reason}"},
                        "properties": {
                            "priority_score": f.priority_score,
                            "triage_bucket": f.triage_bucket,
                            "exposure_weight": f.exposure_weight,
                            "epss_score": f.epss_score,
                            "approval_status": f.approval_status,
                            "approved_by": f.approved_by,
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": (f.evidence_locations[0].file if f.evidence_locations else f.patch_target_file or "manifest")},
                                    "region": {"startLine": (f.evidence_locations[0].line if f.evidence_locations else 1)},
                                }
                            }
                        ],
                    }
                    for f in detail.findings
                ],
            }
        ],
    }
    return Response(
        content=json.dumps(sarif_doc, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="vulnrag-{scan_id}.sarif.json"'},
    )


@app.get("/api/advisories", response_model=list[AdvisorySearchResult])
def search_advisories(
    q: str = Query(default="", max_length=240),
    ecosystem: str = Query(default="", max_length=32),
    limit: int = Query(default=24, ge=1, le=50),
    workspace_id: str = Depends(resolve_workspace),
) -> list[AdvisorySearchResult]:
    _ensure_seeded_workspace(workspace_id)
    clean_q = q.strip()
    eco = ecosystem.strip().lower() or None
    if not clean_q:
        rows = store.list_advisories(workspace_id, ecosystem=eco, limit=limit)
        return [AdvisorySearchResult(**r.model_dump()) for r in rows]
    boost_terms = extract_boost_terms(clean_q)
    vec = embed_text(clean_q, boost_terms=boost_terms)
    return store.search_advisories(workspace_id, clean_q, vec, ecosystem=eco, limit=limit)


@app.post("/api/advisories", response_model=AdvisoryRecord, status_code=201)
def create_advisory(
    req: CreateAdvisoryRequest,
    request: Request,
    workspace_id: str = Depends(resolve_workspace),
) -> AdvisoryRecord:
    _enforce_rate_limit(request, "advisory", limit=20, window_seconds=60)
    store.ensure_workspace(workspace_id)
    created = store.create_advisory(workspace_id, req)
    store.log_audit(
        workspace_id,
        event_type="advisory.created",
        actor="reviewer",
        summary=f"Added custom advisory {created.cve_id} for {created.package_name} ({created.ecosystem}).",
    )
    return created


@app.delete("/api/advisories/{advisory_id}")
def delete_advisory(advisory_id: str, workspace_id: str = Depends(resolve_workspace)) -> dict[str, Any]:
    deleted = store.delete_custom_advisory(workspace_id, advisory_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Custom advisory not found or cannot delete seeded advisory.")
    store.log_audit(
        workspace_id,
        event_type="advisory.deleted",
        actor="reviewer",
        summary=f"Deleted custom advisory {advisory_id}.",
    )
    return {"deleted": True, "id": advisory_id}


@app.get("/api/audit", response_model=list[AuditEntry])
def get_audit(
    limit: int = Query(default=60, ge=1, le=200),
    workspace_id: str = Depends(resolve_workspace),
) -> list[AuditEntry]:
    _ensure_seeded_workspace(workspace_id)
    return store.list_audit(workspace_id, limit=limit)
