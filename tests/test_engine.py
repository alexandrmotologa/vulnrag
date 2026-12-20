"""Unit tests for parsers, version math, reachability, embeddings, patcher, and SSRF guard."""

from __future__ import annotations

import json

import pytest

from vulnrag.embeddings import cosine_similarity, embed_text, format_pgvector
from vulnrag.models import RawFinding
from vulnrag.parsers import (
    build_code_context,
    compare_versions,
    normalize_package_name,
    parse_scanner_payload,
)
from vulnrag.patcher import synthesize_patch
from vulnrag.reachability import compute_priority_score, evaluate_reachability
from vulnrag.seed import SCENARIOS
from vulnrag.webhook import sign_payload, validate_webhook_url


def test_version_comparison_avoids_string_bug() -> None:
    assert compare_versions("2.9.0", "2.10.0") == -1
    assert compare_versions("2.10.0", "2.9.0") == 1
    assert compare_versions("1.2.3", "v1.2.3") == 0
    assert compare_versions("10.3.0", "10.3.0") == 0
    assert compare_versions("3.1.6-r0", "3.1.7-r0") == -1
    assert compare_versions("", "1.0.0") is None


def test_normalize_package_name_pep503() -> None:
    assert normalize_package_name("Requests_Toolbelt", "pypi") == "requests-toolbelt"
    assert normalize_package_name("PyYAML", "pypi") == "pyyaml"
    assert normalize_package_name("@Babel/Core", "npm") == "@babel/core"


def test_parse_all_three_scenarios() -> None:
    for key, expected_fmt in (
        ("fintech-gateway", "trivy"),
        ("banking-auth", "cyclonedx"),
        ("terraform-cloud", "sarif"),
    ):
        sc = SCENARIOS[key]
        fmt, findings = parse_scanner_payload(sc["scanner_payload"], "auto")
        assert fmt == expected_fmt
        assert len(findings) >= 3


def test_parse_malformed_json_raises() -> None:
    with pytest.raises(ValueError, match="Malformed scanner JSON"):
        parse_scanner_payload("{not valid json", "auto")


def test_parse_deduplicates_duplicate_trivy_entries() -> None:
    payload = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Type": "pip",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-35195",
                            "PkgName": "requests",
                            "InstalledVersion": "2.31.0",
                            "FixedVersion": "2.32.2",
                            "Severity": "MEDIUM",
                        },
                        {
                            "VulnerabilityID": "CVE-2024-35195",
                            "PkgName": "Requests",
                            "InstalledVersion": "2.31.0",
                            "Severity": "HIGH",
                        },
                    ],
                }
            ],
        }
    )
    fmt, findings = parse_scanner_payload(payload, "auto")
    assert fmt == "trivy"
    assert len(findings) == 1
    assert findings[0].severity == "HIGH"
    assert findings[0].fixed_version == "2.32.2"


def test_reachability_import_vs_dev_vs_already_fixed() -> None:
    files = {
        "requirements.txt": "PyYAML==6.0\npytest==8.3.2\npillow==10.3.0\n",
        "app.py": "import yaml\ndef load(s): return yaml.safe_load(s)\n",
    }
    ctx = build_code_context(files)

    imported = evaluate_reachability(
        RawFinding(
            cve_id="CVE-2020-14343",
            package_name="PyYAML",
            ecosystem="pypi",
            installed_version="5.3.1",
            fixed_version="5.4",
            cvss_score=9.8,
            epss_score=0.81,
            severity="CRITICAL",
            target_file="requirements.txt",
        ),
        ctx,
    )
    assert imported.exposure_weight == 1.0
    assert imported.reachability_status == "reachable_imported"
    assert imported.triage_bucket == "immediate_patch"

    dev_only = evaluate_reachability(
        RawFinding(
            cve_id="CVE-2024-99999",
            package_name="pytest",
            ecosystem="pypi",
            installed_version="8.3.2",
            fixed_version="8.4.0",
            cvss_score=9.1,
            epss_score=0.05,
            severity="CRITICAL",
            target_file="requirements.txt",
        ),
        ctx,
    )
    assert dev_only.exposure_weight == 0.25
    assert dev_only.scope == "dev_only"
    assert dev_only.triage_bucket == "suppressed_noise"

    already_fixed = evaluate_reachability(
        RawFinding(
            cve_id="CVE-2024-28219",
            package_name="pillow",
            ecosystem="pypi",
            installed_version="10.3.0",
            fixed_version="10.3.0",
            cvss_score=6.7,
            epss_score=0.19,
            severity="MEDIUM",
            target_file="requirements.txt",
        ),
        ctx,
    )
    assert already_fixed.exposure_weight == 0.0
    assert already_fixed.reachability_status == "already_fixed"
    assert already_fixed.priority_score == 0.0


def test_priority_score_bounds() -> None:
    assert compute_priority_score(10.0, 1.0, 1.0) == 100.0
    assert compute_priority_score(0.0, 0.0, 1.0) == 0.0
    assert compute_priority_score(9.0, 0.64, 0.25) < 40.0


def test_patcher_generates_grounded_diffs_and_refuses_unknown_fix() -> None:
    py_patch = synthesize_patch(
        RawFinding(
            cve_id="CVE-2024-47874",
            package_name="starlette",
            ecosystem="pypi",
            installed_version="0.38.6",
            fixed_version="0.40.0",
            target_file="requirements.txt",
        ),
        {"requirements.txt": "fastapi==0.115.0\nstarlette==0.38.6\n"},
    )
    assert py_patch.patch_verified is True
    assert "-starlette==0.38.6" in py_patch.patch_diff
    assert "+starlette==0.40.0" in py_patch.patch_diff

    npm_patch = synthesize_patch(
        RawFinding(
            cve_id="CVE-2022-23529",
            package_name="jsonwebtoken",
            ecosystem="npm",
            installed_version="8.5.1",
            fixed_version="9.0.0",
            target_file="package.json",
        ),
        {"package.json": json.dumps({"dependencies": {"jsonwebtoken": "8.5.1"}}, indent=2) + "\n"},
    )
    assert npm_patch.patch_verified is True
    assert '"jsonwebtoken": "9.0.0"' in npm_patch.patch_diff

    tf_patch = synthesize_patch(
        RawFinding(
            cve_id="AVD-AWS-0107",
            package_name="aws_security_group.admin_sg",
            ecosystem="terraform",
            installed_version="misconfigured",
            fixed_version="hardened",
            is_misconfig=True,
            title="Open ingress 0.0.0.0/0",
            target_file="main.tf",
        ),
        SCENARIOS["terraform-cloud"]["files"],
    )
    assert tf_patch.patch_verified is True
    assert 'cidr_blocks = ["10.0.0.0/8"]' in tf_patch.patch_diff

    unfixed = synthesize_patch(
        RawFinding(
            cve_id="CVE-2025-0001",
            package_name="mysterylib",
            ecosystem="pypi",
            installed_version="1.0.0",
            fixed_version="",
            target_file="requirements.txt",
        ),
        {"requirements.txt": "mysterylib==1.0.0\n"},
    )
    assert unfixed.patch_verified is False
    assert unfixed.patch_diff == ""


def test_embeddings_deterministic_and_semantic() -> None:
    a = embed_text("HTTP/2 rapid reset DoS mitigation in reverse proxy")
    b = embed_text("HTTP/2 rapid reset DoS mitigation in net/http")
    c = embed_text("S3 bucket public read ACL Terraform policy")
    assert len(a) == 384
    assert a == embed_text("HTTP/2 rapid reset DoS mitigation in reverse proxy")
    assert cosine_similarity(a, b) > cosine_similarity(a, c)
    assert format_pgvector(a).startswith("[")


def test_ssrf_webhook_guard_and_hmac() -> None:
    for bad in (
        "http://example.com/hook",
        "https://localhost/hook",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/hook",
        "https://user:pass@example.com/hook",
    ):
        with pytest.raises(ValueError):
            validate_webhook_url(bad)

    sig = sign_payload(b'{"ok":true}', "test-secret")
    assert sig.startswith("sha256=")
    assert len(sig) == 7 + 64
