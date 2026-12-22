"""Integration tests for the FastAPI endpoints, LangGraph pipeline, RAG, and HITL gate."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from vulnrag.config import Settings
from vulnrag.seed import SCENARIOS
from vulnrag.server import app, configure_runtime
from vulnrag.storage import SQLiteStore


def _make_client() -> TestClient:
    cfg = Settings(
        env="test",
        storage_mode="sqlite",
        sqlite_path=":memory:",
        supabase_url="",
        supabase_anon_key="",
        server_secret="",
        gemini_api_key="",
        gemini_model="gemini-2.5-flash",
        webhook_url="",
        webhook_hmac_secret="unit-test-hmac",
        ip_salt="test-salt",
        allowed_origins=("http://localhost:3000",),
    )
    configure_runtime(cfg, SQLiteStore(":memory:"))
    return TestClient(app)


def test_health_and_seeded_workspace() -> None:
    client = _make_client()
    h = client.get("/api/health")
    assert h.status_code == 200
    assert h.json()["storage_backend"] == "sqlite"
    assert h.json()["llm_mode"] == "deterministic"

    scans = client.get("/api/scans", headers={"X-VulnRAG-Workspace-Id": "team-alpha"})
    assert scans.status_code == 200
    assert len(scans.json()) == 1
    scan_id = scans.json()[0]["scan_id"]

    detail = client.get(f"/api/scans/{scan_id}", headers={"X-VulnRAG-Workspace-Id": "team-alpha"})
    assert detail.status_code == 200
    findings = detail.json()["findings"]
    assert len(findings) == 8
    assert all(len(f["trace"]) == 5 for f in findings)
    # Starlette is directly imported and high EPSS -> immediate_patch
    starlette = next(f for f in findings if f["package_name"] == "starlette")
    assert starlette["triage_bucket"] == "immediate_patch"
    assert starlette["patch_verified"] is True
    # Pillow is already_fixed -> suppressed_noise
    pillow = next(f for f in findings if f["package_name"] == "pillow")
    assert pillow["reachability_status"] == "already_fixed"
    assert pillow["triage_bucket"] == "suppressed_noise"


def test_hitl_approval_gate_and_exports() -> None:
    client = _make_client()
    headers = {"X-VulnRAG-Workspace-Id": "secops-gate"}
    res = client.post("/api/scans/load-scenario", json={"scenario_key": "banking-auth"}, headers=headers)
    assert res.status_code == 201
    scan = res.json()
    scan_id = scan["scan_id"]
    jwt_finding = next(f for f in scan["findings"] if f["package_name"] == "jsonwebtoken")
    braces_finding = next(f for f in scan["findings"] if f["package_name"] == "braces")
    assert braces_finding["scope"] == "dev_only"

    # Unconfirmed review must fail with 422
    bad_review = client.post(
        f"/api/findings/{jwt_finding['id']}/review",
        json={"decision": "approved", "reviewer_name": "Alex", "confirm_patch_review": False},
        headers=headers,
    )
    assert bad_review.status_code == 422

    # Unapproved patch export must fail with 409
    no_patches = client.get(f"/api/scans/{scan_id}/export?format=patches", headers=headers)
    assert no_patches.status_code == 409

    # Unapproved webhook must fail with 409
    bad_wh = client.post(
        f"/api/findings/{jwt_finding['id']}/webhook",
        json={"webhook_url": "https://example.com/hook", "reviewer_name": "Alex", "confirm_patch_review": True},
        headers=headers,
    )
    assert bad_wh.status_code == 409

    # Approve with explicit human review confirmation
    ok_review = client.post(
        f"/api/findings/{jwt_finding['id']}/review",
        json={
            "decision": "approved",
            "reviewer_name": "Elena AppSec",
            "confirm_patch_review": True,
            "note": "Checked RS256 key size compatibility.",
        },
        headers=headers,
    )
    assert ok_review.status_code == 200
    assert ok_review.json()["approval_status"] == "approved"

    # Patch bundle export now succeeds
    patches = client.get(f"/api/scans/{scan_id}/export?format=patches", headers=headers)
    assert patches.status_code == 200
    assert "CVE-2022-23529" in patches.text
    assert '"jsonwebtoken": "9.0.0"' in patches.text

    # SARIF and CSV exports succeed
    sarif_exp = client.get(f"/api/scans/{scan_id}/export?format=sarif", headers=headers)
    assert sarif_exp.status_code == 200
    assert sarif_exp.json()["version"] == "2.1.0"

    csv_exp = client.get(f"/api/scans/{scan_id}/export?format=csv", headers=headers)
    assert csv_exp.status_code == 200
    assert "CVE-2022-23529" in csv_exp.text

    # SSRF block on approved webhook
    ssrf_wh = client.post(
        f"/api/findings/{jwt_finding['id']}/webhook",
        json={"webhook_url": "https://127.0.0.1/hook", "reviewer_name": "Elena AppSec", "confirm_patch_review": True},
        headers=headers,
    )
    assert ssrf_wh.status_code == 422


def test_advisory_hybrid_search_and_custom_crud() -> None:
    client = _make_client()
    headers = {"X-VulnRAG-Workspace-Id": "kb-workspace"}

    exact = client.get("/api/advisories?q=CVE-2024-45337", headers=headers)
    assert exact.status_code == 200
    assert exact.json()[0]["cve_id"] == "CVE-2024-45337"

    symptom = client.get("/api/advisories?q=HTTP%2F2%20rapid%20reset%20DoS", headers=headers)
    assert symptom.status_code == 200
    assert symptom.json()[0]["cve_id"] == "CVE-2023-44487"

    created = client.post(
        "/api/advisories",
        json={
            "cve_id": "CVE-2025-42001",
            "ecosystem": "pypi",
            "package_name": "internal-proxy",
            "affected_range": "<1.5.0",
            "fixed_version": "1.5.0",
            "cvss_score": 8.4,
            "epss_score": 0.45,
            "severity": "HIGH",
            "title": "Internal proxy header smuggling",
            "summary": "Transfer-Encoding normalization mismatch enables request smuggling.",
            "breaking_notes": "Rejects duplicate Content-Length headers.",
            "migration_steps": "Upgrade to 1.5.0.",
        },
        headers=headers,
    )
    assert created.status_code == 201
    adv_id = created.json()["id"]

    deleted = client.delete(f"/api/advisories/{adv_id}", headers=headers)
    assert deleted.status_code == 200
    assert deleted.json()["deleted"] is True


def test_ingest_rejects_bad_payload_and_csv_neutralizes_formulas() -> None:
    client = _make_client()
    headers = {"X-VulnRAG-Workspace-Id": "csv-guard"}

    bad = client.post(
        "/api/scans/ingest",
        json={"project_name": "Broken", "scanner_format": "auto", "scanner_payload": "{bad"},
        headers=headers,
    )
    assert bad.status_code == 422

    formula_trivy = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-11111",
                            "PkgName": "=CMD('calc')",
                            "InstalledVersion": "1.0.0",
                            "FixedVersion": "1.0.1",
                            "Severity": "LOW",
                        }
                    ],
                }
            ],
        }
    )
    ing = client.post(
        "/api/scans/ingest",
        json={"project_name": "Formula Check", "scanner_format": "trivy", "scanner_payload": formula_trivy},
        headers=headers,
    )
    assert ing.status_code == 201
    sid = ing.json()["scan_id"]
    csv_resp = client.get(f"/api/scans/{sid}/export?format=csv", headers=headers)
    assert "'=CMD('calc')" in csv_resp.text


def test_terraform_scenario_and_audit_log() -> None:
    client = _make_client()
    headers = {"X-VulnRAG-Workspace-Id": "tf-workspace"}
    sc = SCENARIOS["terraform-cloud"]
    res = client.post(
        "/api/scans/ingest",
        json={
            "project_name": sc["name"],
            "scanner_format": sc["scanner_format"],
            "scanner_payload": sc["scanner_payload"],
            "files": sc["files"],
        },
        headers=headers,
    )
    assert res.status_code == 201
    findings = res.json()["findings"]
    sg = next(f for f in findings if f["cve_id"] == "AVD-AWS-0107")
    assert sg["scope"] == "iac_public"
    assert sg["patch_verified"] is False
    assert "# TODO:" in sg["patch_diff"]

    # Approving an unverified patch records manual_risk_acceptance in the audit log
    rev = client.post(
        f"/api/findings/{sg['id']}/review",
        json={
            "decision": "approved",
            "reviewer_name": "Elena AppSec",
            "confirm_patch_review": True,
            "note": "Will replace placeholder CIDR with corporate VPN range.",
        },
        headers=headers,
    )
    assert rev.status_code == 200

    # Default patch export must NOT emit unverified TODO diffs as applicable hunks
    scan_id = res.json()["scan_id"]
    blocked_export = client.get(f"/api/scans/{scan_id}/export?format=patches", headers=headers)
    assert blocked_export.status_code == 409
    assert "include_unverified=true" in blocked_export.json()["detail"]

    # Explicit opt-in exports them commented for manual review only
    commented_export = client.get(
        f"/api/scans/{scan_id}/export?format=patches&include_unverified=true",
        headers=headers,
    )
    assert commented_export.status_code == 200
    assert "# MANUAL REVIEW REQUIRED" in commented_export.text
    assert "\n--- a/" not in commented_export.text

    audit = client.get("/api/audit", headers=headers)
    assert audit.status_code == 200
    assert any(e["event_type"] == "scan.ingested" for e in audit.json())
    approved_event = next(e for e in audit.json() if e["event_type"] == "finding.approved")
    assert approved_event["details"]["manual_risk_acceptance"] is True


def test_unknown_cve_never_inherits_fix_or_epss_from_related_advisory() -> None:
    client = _make_client()
    headers = {"X-VulnRAG-Workspace-Id": "rag-safety-ws"}
    trivy = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2025-99999",
                            "PkgName": "starlette",
                            "InstalledVersion": "0.41.0",
                            "FixedVersion": "",
                            "Severity": "HIGH",
                            "Title": "Hypothetical Starlette edge bug",
                        }
                    ],
                }
            ],
        }
    )
    res = client.post(
        "/api/scans/ingest",
        json={
            "project_name": "RAG Isolation Check",
            "scanner_format": "trivy",
            "scanner_payload": trivy,
            "files": {"requirements.txt": "starlette==0.41.0\n"},
        },
        headers=headers,
    )
    assert res.status_code == 201
    fnd = res.json()["findings"][0]
    assert fnd["advisory_match_type"] == "related"
    assert fnd["matched_advisory_cve"] == "CVE-2024-47874"
    # Must NOT inherit 0.40.0 or EPSS 0.68 from CVE-2024-47874
    assert fnd["fixed_version"] == ""
    assert fnd["reachability_status"] != "already_fixed"
    assert fnd["epss_estimated"] is True
    assert fnd["epss_score"] == 0.05
