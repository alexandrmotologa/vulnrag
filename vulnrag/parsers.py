"""Static parsers for Trivy JSON, SARIF 2.1.0, CycloneDX SBOM, manifests, and code imports."""

from __future__ import annotations

import ast
import json
import re
import tomllib
from dataclasses import dataclass, field
from typing import Any

from packaging.version import InvalidVersion, Version

from vulnrag.config import CVE_ID_RE, MAX_FINDINGS_PER_SCAN
from vulnrag.models import RawFinding, SeverityLevel

SEVERITY_RANK: dict[str, int] = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
SEVERITY_DEFAULT_CVSS: dict[str, float] = {
    "CRITICAL": 9.3,
    "HIGH": 7.8,
    "MEDIUM": 5.5,
    "LOW": 3.1,
    "UNKNOWN": 4.0,
}

PYTHON_DEV_PACKAGES = frozenset(
    {
        "pytest",
        "pytest-asyncio",
        "pytest-cov",
        "ruff",
        "black",
        "flake8",
        "mypy",
        "isort",
        "pre-commit",
        "coverage",
        "tox",
        "ipython",
        "httpx-mock",
        "factory-boy",
    }
)

JS_DEV_PACKAGES = frozenset(
    {
        "eslint",
        "prettier",
        "vitest",
        "jest",
        "playwright",
        "typescript",
        "ts-node",
        "tsx",
        "storybook",
        "@types/node",
        "@types/react",
        "@testing-library/react",
    }
)

REQ_LINE_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?\s*(===|==|~=|>=|<=|>|<)?\s*([^;\s#]+)?(.*)$"
)
JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[\s\S]*?\s+from\s+)?|require\s*\(\s*|export\s+[\s\S]*?\s+from\s+)['"]([^'"]+)['"]"""
)
GO_IMPORT_SINGLE_RE = re.compile(r'^\s*import\s+(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"', re.MULTILINE)
GO_IMPORT_BLOCK_RE = re.compile(r"import\s*\(([\s\S]*?)\)", re.MULTILINE)
GO_QUOTED_RE = re.compile(r'"([^"]+)"')
DOCKER_FROM_RE = re.compile(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
DOCKER_EXPOSE_RE = re.compile(r"^\s*EXPOSE\s+(.+)$", re.IGNORECASE)
TF_RESOURCE_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.IGNORECASE)


def normalize_package_name(name: str, ecosystem: str = "") -> str:
    """Normalize package identifiers across ecosystems (PEP 503 for Python)."""
    raw = (name or "").strip().lower()
    if ecosystem in {"pypi", "python", "pip"}:
        return re.sub(r"[-_.]+", "-", raw)
    return raw


def normalize_ecosystem(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    mapping = {
        "pip": "pypi",
        "python": "pypi",
        "poetry": "pypi",
        "uv": "pypi",
        "pypi": "pypi",
        "npm": "npm",
        "yarn": "npm",
        "pnpm": "npm",
        "node": "npm",
        "node-pkg": "npm",
        "gomod": "go",
        "golang": "go",
        "go": "go",
        "terraform": "terraform",
        "hcl": "terraform",
        "iac": "terraform",
        "docker": "container",
        "container": "container",
        "alpine": "container",
        "debian": "container",
        "ubuntu": "container",
        "apk": "container",
        "deb": "container",
    }
    return mapping.get(val, val or "unknown")


def normalize_severity(raw: str | None, cvss: float = 0.0) -> SeverityLevel:
    val = (raw or "").strip().upper()
    if val in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return val  # type: ignore[return-value]
    if val in {"MODERATE"}:
        return "MEDIUM"
    if val in {"ERROR"}:
        return "HIGH" if cvss < 9.0 else "CRITICAL"
    if val in {"WARNING", "WARN"}:
        return "MEDIUM"
    if val in {"NOTE", "INFO"}:
        return "LOW"
    if cvss >= 9.0:
        return "CRITICAL"
    if cvss >= 7.0:
        return "HIGH"
    if cvss >= 4.0:
        return "MEDIUM"
    if cvss > 0.0:
        return "LOW"
    return "UNKNOWN"


def _parse_numeric_tuple(version_str: str) -> tuple[int, ...] | None:
    cleaned = version_str.strip().lstrip("vV")
    cleaned = cleaned.split("+")[0].split("~")[0]
    parts = re.findall(r"\d+", cleaned)
    if not parts:
        return None
    return tuple(int(p) for p in parts[:5])


def _version_branch_tuple(version_str: str) -> tuple[int, int] | None:
    tup = _parse_numeric_tuple(version_str)
    if not tup:
        return None
    return (tup[0], tup[1] if len(tup) > 1 else 0)


def select_target_fixed_version(installed: str, fixed_spec: str) -> str:
    """Select the matching branch candidate from comma-separated fixed versions."""
    raw = (fixed_spec or "").strip()
    if not raw:
        return ""
    candidates = [part.strip() for part in raw.split(",") if part.strip()]
    if not candidates:
        return ""
    if len(candidates) == 1:
        return candidates[0]

    inst_branch = _version_branch_tuple(installed)
    if inst_branch is not None:
        same_minor = [c for c in candidates if _version_branch_tuple(c) == inst_branch]
        if same_minor:
            return same_minor[0]
        same_major = [
            c
            for c in candidates
            if (_version_branch_tuple(c) or (-1, -1))[0] == inst_branch[0]
        ]
        if same_major:
            return same_major[0]
    return candidates[0]


def compare_versions(installed: str, fixed: str) -> int | None:
    """Compare two versions accurately, handling multi-branch fixed version lists.

    Returns:
      -1 if installed < fixed
       0 if installed == fixed
       1 if installed > fixed
      None if either version cannot be compared reliably
    """
    inst = (installed or "").strip()
    fix = select_target_fixed_version(inst, fixed)
    if not inst or not fix:
        return None

    inst_clean = re.sub(r"^[\^~>=<\s]+", "", inst).lstrip("vV")
    fix_clean = re.sub(r"^[\^~>=<\s]+", "", fix).lstrip("vV")
    if not inst_clean or not fix_clean:
        return None

    try:
        v_inst = Version(inst_clean)
        v_fix = Version(fix_clean)
        if v_inst < v_fix:
            return -1
        if v_inst > v_fix:
            return 1
        return 0
    except InvalidVersion:
        t_inst = _parse_numeric_tuple(inst_clean)
        t_fix = _parse_numeric_tuple(fix_clean)
        if t_inst is None or t_fix is None:
            return None
        max_len = max(len(t_inst), len(t_fix))
        p_inst = t_inst + (0,) * (max_len - len(t_inst))
        p_fix = t_fix + (0,) * (max_len - len(t_fix))
        if p_inst < p_fix:
            return -1
        if p_inst > p_fix:
            return 1
        return 0


def _extract_trivy_cvss(vuln: dict[str, Any], severity: SeverityLevel) -> float:
    cvss_map = vuln.get("CVSS")
    if isinstance(cvss_map, dict):
        scores: list[float] = []
        for source_data in cvss_map.values():
            if isinstance(source_data, dict):
                for key in ("V3Score", "V4Score", "V2Score"):
                    raw_score = source_data.get(key)
                    if isinstance(raw_score, (int, float)) and 0.0 <= float(raw_score) <= 10.0:
                        scores.append(float(raw_score))
        if scores:
            return round(max(scores), 1)
    return SEVERITY_DEFAULT_CVSS.get(severity, 4.0)


def detect_scanner_format(data: dict[str, Any]) -> str:
    """Detect Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM format."""
    if data.get("bomFormat") == "CycloneDX" or (
        isinstance(data.get("vulnerabilities"), list) and "components" in data
    ):
        return "cyclonedx"
    if isinstance(data.get("runs"), list) and (
        "$schema" in data or str(data.get("version", "")).startswith("2.")
    ):
        return "sarif"
    if isinstance(data.get("Results"), list) or "SchemaVersion" in data:
        return "trivy"
    raise ValueError(
        "Unrecognized scanner JSON format. Provide Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM JSON."
    )


def parse_trivy_json(data: dict[str, Any]) -> list[RawFinding]:
    """Parse Trivy vulnerability and misconfiguration results."""
    results = data.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy JSON must contain a 'Results' array.")

    findings: list[RawFinding] = []
    for result in results:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or "")
        result_type = str(result.get("Type") or "")
        eco_from_target = _infer_ecosystem_from_target(target, result_type)

        for vuln in result.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve_id = str(vuln.get("VulnerabilityID") or "").strip().upper()
            pkg = str(vuln.get("PkgName") or "").strip()
            if not cve_id or not pkg:
                continue
            sev_raw = str(vuln.get("Severity") or "UNKNOWN")
            severity = normalize_severity(sev_raw)
            cvss = _extract_trivy_cvss(vuln, severity)
            epss_val = _extract_optional_epss(vuln)
            refs = [str(r) for r in (vuln.get("References") or []) if isinstance(r, str)][:8]
            findings.append(
                RawFinding(
                    cve_id=cve_id,
                    package_name=pkg,
                    ecosystem=eco_from_target,
                    installed_version=str(vuln.get("InstalledVersion") or "unknown").strip(),
                    fixed_version=str(vuln.get("FixedVersion") or "").strip(),
                    cvss_score=cvss,
                    epss_score=epss_val,
                    severity=severity,
                    title=str(vuln.get("Title") or f"{cve_id} in {pkg}")[:240],
                    description=str(vuln.get("Description") or "")[:2000],
                    target_file=target,
                    line=1,
                    references=refs,
                )
            )

        for mis in result.get("Misconfigurations") or []:
            if not isinstance(mis, dict):
                continue
            if str(mis.get("Status") or "FAIL").upper() == "PASS":
                continue
            avd_id = str(mis.get("AVDID") or mis.get("ID") or "").strip().upper()
            if not avd_id:
                continue
            sev = normalize_severity(str(mis.get("Severity") or "MEDIUM"))
            cause = mis.get("CauseMetadata") if isinstance(mis.get("CauseMetadata"), dict) else {}
            start_line = int(cause.get("StartLine") or 1) if str(cause.get("StartLine", "")).isdigit() else 1
            resource = str(cause.get("Resource") or mis.get("Title") or avd_id)
            findings.append(
                RawFinding(
                    cve_id=avd_id,
                    package_name=resource[:160],
                    ecosystem="terraform" if target.endswith(".tf") else "container",
                    installed_version="misconfigured",
                    fixed_version="hardened",
                    cvss_score=SEVERITY_DEFAULT_CVSS.get(sev, 6.0),
                    epss_score=None,
                    severity=sev,
                    title=str(mis.get("Title") or avd_id)[:240],
                    description=str(mis.get("Description") or mis.get("Message") or "")[:2000],
                    target_file=target,
                    line=max(1, start_line),
                    is_misconfig=True,
                    rule_id=str(mis.get("ID") or avd_id),
                    references=[str(r) for r in (mis.get("References") or []) if isinstance(r, str)][:8],
                )
            )

    return _deduplicate_findings(findings)[:MAX_FINDINGS_PER_SCAN]


def parse_sarif_json(data: dict[str, Any]) -> list[RawFinding]:
    """Parse SARIF 2.1.0 security reports."""
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF JSON must contain a 'runs' array.")

    findings: list[RawFinding] = []
    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run.get("tool"), dict) else {}
        rules_by_id: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules") or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_by_id[str(rule["id"])] = rule

        for res in run.get("results") or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "").strip()
            rule = rules_by_id.get(rule_id, {})
            props = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            res_props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            msg_text = str((res.get("message") or {}).get("text") or "").strip()
            rule_desc = str((rule.get("fullDescription") or rule.get("shortDescription") or {}).get("text") or "").strip()

            combined_text = f"{rule_id} {msg_text} {rule_desc}"
            cve_match = CVE_ID_RE.search(combined_text)
            cve_id = cve_match.group(0).upper() if cve_match else (rule_id.upper() or "SARIF-FINDING")

            # Try extracting security-severity (CVSS 0-10)
            cvss = 0.0
            for raw_s in (res_props.get("security-severity"), props.get("security-severity")):
                try:
                    if raw_s is not None:
                        val = float(str(raw_s))
                        if 0.0 <= val <= 10.0:
                            cvss = round(val, 1)
                            break
                except ValueError:
                    continue

            level = str(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning")
            severity = normalize_severity(str(res_props.get("severity") or level), cvss)
            if cvss == 0.0:
                cvss = SEVERITY_DEFAULT_CVSS.get(severity, 5.5)

            target_file = ""
            start_line = 1
            locations = res.get("locations") or []
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation") or {}
                if isinstance(phys, dict):
                    artifact = phys.get("artifactLocation") or {}
                    region = phys.get("region") or {}
                    target_file = str(artifact.get("uri") or "").strip()
                    if isinstance(region.get("startLine"), int) and region["startLine"] >= 1:
                        start_line = region["startLine"]

            pkg = str(res_props.get("package") or _extract_sarif_package(msg_text, rule_id, target_file))
            installed = str(res_props.get("installed_version") or _extract_version_from_text(msg_text, "installed") or "unknown")
            fixed = str(res_props.get("fixed_version") or _extract_version_from_text(msg_text, "fixed") or "")
            eco = _infer_ecosystem_from_target(target_file, str(res_props.get("ecosystem") or ""))
            is_misconfig = target_file.endswith(".tf") or cve_id.startswith("AVD-")

            findings.append(
                RawFinding(
                    cve_id=cve_id,
                    package_name=pkg[:160],
                    ecosystem=eco,
                    installed_version=installed[:80],
                    fixed_version=fixed[:80],
                    cvss_score=cvss,
                    epss_score=_extract_optional_epss(res_props),
                    severity=severity,
                    title=str((rule.get("shortDescription") or {}).get("text") or f"{cve_id} in {pkg}")[:240],
                    description=(msg_text or rule_desc)[:2000],
                    target_file=target_file,
                    line=start_line,
                    is_misconfig=is_misconfig,
                    rule_id=rule_id,
                )
            )

    return _deduplicate_findings(findings)[:MAX_FINDINGS_PER_SCAN]


def parse_cyclonedx_json(data: dict[str, Any]) -> list[RawFinding]:
    """Parse CycloneDX 1.4/1.5/1.6 SBOM JSON vulnerabilities."""
    if data.get("bomFormat") not in {"CycloneDX", None}:
        raise ValueError("Invalid CycloneDX bomFormat.")

    components_by_ref: dict[str, dict[str, str]] = {}
    for comp in data.get("components") or []:
        if not isinstance(comp, dict):
            continue
        ref = str(comp.get("bom-ref") or comp.get("purl") or comp.get("name") or "")
        purl = str(comp.get("purl") or "")
        eco = _infer_ecosystem_from_purl(purl)
        name = str(comp.get("name") or "").strip()
        group = str(comp.get("group") or "").strip()
        full_name = f"{group}/{name}" if group and eco == "npm" and not name.startswith("@") else name
        version = str(comp.get("version") or "unknown").strip()
        if ref:
            components_by_ref[ref] = {"name": full_name, "version": version, "ecosystem": eco, "purl": purl}
        if name:
            components_by_ref[name] = {"name": full_name, "version": version, "ecosystem": eco, "purl": purl}

    findings: list[RawFinding] = []
    for vuln in data.get("vulnerabilities") or []:
        if not isinstance(vuln, dict):
            continue
        cve_id = str(vuln.get("id") or "").strip().upper()
        if not cve_id:
            continue

        cvss = 0.0
        sev_raw = "UNKNOWN"
        for rating in vuln.get("ratings") or []:
            if not isinstance(rating, dict):
                continue
            raw_score = rating.get("score")
            if isinstance(raw_score, (int, float)) and 0.0 <= float(raw_score) <= 10.0:
                cvss = max(cvss, round(float(raw_score), 1))
            if rating.get("severity"):
                cand = str(rating["severity"]).upper()
                if SEVERITY_RANK.get(cand, 0) > SEVERITY_RANK.get(sev_raw, 0):
                    sev_raw = cand
        severity = normalize_severity(sev_raw, cvss)
        if cvss == 0.0:
            cvss = SEVERITY_DEFAULT_CVSS.get(severity, 5.0)

        fixed_version = _extract_cyclonedx_fixed(vuln)
        affects = vuln.get("affects") or []
        if not affects:
            continue

        for aff in affects:
            if not isinstance(aff, dict):
                continue
            ref = str(aff.get("ref") or "")
            comp = components_by_ref.get(ref)
            if not comp:
                # Try matching purl prefix or name
                comp = next(
                    (c for k, c in components_by_ref.items() if k and (k in ref or ref in k)),
                    {"name": ref.split("@")[0].split("/")[-1] or "unknown", "version": "unknown", "ecosystem": _infer_ecosystem_from_purl(ref), "purl": ref},
                )
            eco = comp["ecosystem"]
            target_file = _default_manifest_for_ecosystem(eco)
            findings.append(
                RawFinding(
                    cve_id=cve_id,
                    package_name=comp["name"][:160],
                    ecosystem=eco,
                    installed_version=comp["version"][:80],
                    fixed_version=fixed_version[:80],
                    cvss_score=cvss,
                    epss_score=_extract_optional_epss(vuln),
                    severity=severity,
                    title=str(vuln.get("description") or f"{cve_id} affecting {comp['name']}")[:240],
                    description=str(vuln.get("detail") or vuln.get("description") or "")[:2000],
                    target_file=target_file,
                    line=1,
                    references=[
                        str(r.get("url"))
                        for r in (vuln.get("advisories") or [])
                        if isinstance(r, dict) and isinstance(r.get("url"), str)
                    ][:8],
                )
            )

    return _deduplicate_findings(findings)[:MAX_FINDINGS_PER_SCAN]


def parse_scanner_payload(payload_text: str, requested_format: str = "auto") -> tuple[str, list[RawFinding]]:
    """Parse JSON scanner input and return (detected_format, findings)."""
    try:
        parsed = json.loads(payload_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed scanner JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Scanner payload root must be a JSON object.")

    fmt = requested_format.lower().strip()
    if fmt == "auto":
        fmt = detect_scanner_format(parsed)
    if fmt == "trivy":
        return "trivy", parse_trivy_json(parsed)
    if fmt == "sarif":
        return "sarif", parse_sarif_json(parsed)
    if fmt == "cyclonedx":
        return "cyclonedx", parse_cyclonedx_json(parsed)
    raise ValueError(f"Unsupported scanner format: {fmt}")


def _extract_optional_epss(obj: dict[str, Any]) -> float | None:
    for key in ("epss_score", "epss", "EPSS"):
        val = obj.get(key)
        if isinstance(val, (int, float)) and 0.0 <= float(val) <= 1.0:
            return round(float(val), 4)
    return None


def _extract_cyclonedx_fixed(vuln: dict[str, Any]) -> str:
    rec = str(vuln.get("recommendation") or "")
    m = re.search(r"(?:upgrade|update|fix(?:ed)?)\s+(?:to\s+)?(?:version\s+)?v?(\d+\.\d+[A-Za-z0-9.\-+]*)", rec, re.IGNORECASE)
    if m:
        return m.group(1)
    for aff in vuln.get("affects") or []:
        if isinstance(aff, dict):
            for ver in aff.get("versions") or []:
                if isinstance(ver, dict) and ver.get("status") == "unaffected" and ver.get("version"):
                    return str(ver["version"])
    return ""


def _extract_sarif_package(msg_text: str, rule_id: str, target_file: str) -> str:
    m = re.search(r"(?:Package|Dependency|Module):\s*([@A-Za-z0-9._/\-]+)", msg_text, re.IGNORECASE)
    if m:
        return m.group(1)
    m2 = re.search(r"\bin\s+([@A-Za-z0-9._/\-]{2,80})\s+(?:before|version|@|<)", msg_text, re.IGNORECASE)
    if m2:
        return m2.group(1)
    return target_file or rule_id or "unknown"


def _extract_version_from_text(msg_text: str, kind: str) -> str:
    if kind == "installed":
        m = re.search(r"(?:Installed|Current)\s*(?:Version)?:\s*v?(\d+\.\d+[A-Za-z0-9.\-+]*)", msg_text, re.IGNORECASE)
        return m.group(1) if m else ""
    m = re.search(r"(?:Fixed|Patched|Upgrade\s+to)\s*(?:Version)?:\s*v?(\d+\.\d+[A-Za-z0-9.\-+]*)", msg_text, re.IGNORECASE)
    return m.group(1) if m else ""


def _infer_ecosystem_from_purl(purl: str) -> str:
    low = purl.lower()
    if low.startswith("pkg:pypi/"):
        return "pypi"
    if low.startswith("pkg:npm/"):
        return "npm"
    if low.startswith("pkg:golang/"):
        return "go"
    if low.startswith(("pkg:apk/", "pkg:deb/", "pkg:oci/", "pkg:docker/")):
        return "container"
    return "unknown"


def _infer_ecosystem_from_target(target: str, hint: str = "") -> str:
    low = target.lower()
    if low.endswith(".tf"):
        return "terraform"
    if "dockerfile" in low or hint.lower() in {"alpine", "debian", "ubuntu", "os-pkgs"}:
        return "container"
    if "package.json" in low or "package-lock" in low or "yarn.lock" in low or "pnpm-lock" in low:
        return "npm"
    if "requirements" in low or "pyproject.toml" in low or "poetry.lock" in low or low.endswith(".py"):
        return "pypi"
    if "go.mod" in low or "go.sum" in low or low.endswith(".go"):
        return "go"
    return normalize_ecosystem(hint)


def _default_manifest_for_ecosystem(eco: str) -> str:
    return {
        "pypi": "requirements.txt",
        "npm": "package.json",
        "go": "go.mod",
        "terraform": "main.tf",
        "container": "Dockerfile",
    }.get(eco, "manifest")


def _deduplicate_findings(findings: list[RawFinding]) -> list[RawFinding]:
    dedup: dict[tuple[str, str, str, str], RawFinding] = {}
    for item in findings:
        key = (
            item.cve_id.upper(),
            normalize_package_name(item.package_name, item.ecosystem),
            item.installed_version.lower(),
            item.target_file.lower(),
        )
        existing = dedup.get(key)
        if not existing:
            dedup[key] = item
            continue
        if item.cvss_score > existing.cvss_score:
            existing.cvss_score = item.cvss_score
        if SEVERITY_RANK.get(item.severity, 0) > SEVERITY_RANK.get(existing.severity, 0):
            existing.severity = item.severity
        if not existing.fixed_version and item.fixed_version:
            existing.fixed_version = item.fixed_version
        if existing.epss_score is None and item.epss_score is not None:
            existing.epss_score = item.epss_score
        if not existing.description and item.description:
            existing.description = item.description
    return list(dedup.values())


# --- Static Manifest and Source Import Context ---


GO_REQUIRE_SINGLE_RE = re.compile(
    r"^\s*require\s+([A-Za-z0-9._/\-]+)\s+(v?[^\s/]+)(.*)$", re.MULTILINE
)
GO_REQUIRE_BLOCK_RE = re.compile(r"require\s*\(([\s\S]*?)\)", re.MULTILINE)
GO_REQUIRE_LINE_RE = re.compile(r"^\s*([A-Za-z0-9._/\-]+)\s+(v?[^\s/]+)(.*)$")


@dataclass
class ManifestEntry:
    file: str
    line: int
    package_name: str
    normalized_name: str
    ecosystem: str
    version_spec: str
    is_dev: bool = False
    is_transitive: bool = False
    raw_line: str = ""


@dataclass
class DockerContext:
    file: str
    base_images: list[tuple[int, str, str]] = field(default_factory=list)  # (line, image, raw)
    exposed_ports: list[tuple[int, str]] = field(default_factory=list)


@dataclass
class TerraformContext:
    file: str
    open_ingress_lines: list[tuple[int, str, str]] = field(default_factory=list)  # (line, resource, snippet)
    restricted_ingress_lines: list[tuple[int, str, str]] = field(default_factory=list)
    unencrypted_lines: list[tuple[int, str, str]] = field(default_factory=list)
    public_s3_lines: list[tuple[int, str, str]] = field(default_factory=list)


@dataclass
class WorkspaceCodeContext:
    manifests: dict[tuple[str, str], list[ManifestEntry]] = field(default_factory=dict)  # (eco, norm_pkg)
    python_imports: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)
    js_imports: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)
    go_imports: dict[str, list[tuple[str, int, str]]] = field(default_factory=dict)
    dockerfiles: list[DockerContext] = field(default_factory=list)
    terraform_files: list[TerraformContext] = field(default_factory=list)
    has_source_files: bool = False


def build_code_context(files: dict[str, str]) -> WorkspaceCodeContext:
    """Statically parse all supplied manifests, Dockerfiles, Terraform HCL, and source snippets."""
    ctx = WorkspaceCodeContext()

    for path, content in files.items():
        if not isinstance(content, str):
            continue
        low = path.lower().replace("\\", "/")
        basename = low.rsplit("/", 1)[-1]

        if "requirements" in basename and basename.endswith(".txt"):
            is_dev_file = "dev" in basename or "test" in basename
            _parse_requirements_file(path, content, is_dev_file, ctx)
        elif basename == "pyproject.toml":
            _parse_pyproject_toml_file(path, content, ctx)
        elif basename == "package.json":
            _parse_package_json_file(path, content, ctx)
        elif basename == "go.mod":
            _parse_gomod_file(path, content, ctx)
        elif basename == "dockerfile" or basename.startswith("dockerfile.") or basename.endswith(".dockerfile"):
            ctx.dockerfiles.append(_parse_dockerfile_file(path, content))
        elif low.endswith(".tf"):
            ctx.terraform_files.append(_parse_terraform_file(path, content))
        elif low.endswith(".py"):
            ctx.has_source_files = True
            _parse_python_imports(path, content, ctx)
        elif low.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
            ctx.has_source_files = True
            _parse_js_imports(path, content, ctx)
        elif low.endswith(".go"):
            ctx.has_source_files = True
            _parse_go_imports(path, content, ctx)

    return ctx


def _parse_requirements_file(path: str, content: str, is_dev_file: bool, ctx: WorkspaceCodeContext) -> None:
    for idx, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "-", "git+")):
            continue
        m = REQ_LINE_RE.match(line)
        if not m:
            continue
        pkg = m.group(1)
        norm = normalize_package_name(pkg, "pypi")
        spec = (m.group(4) or "").strip()
        is_dev = is_dev_file or norm in PYTHON_DEV_PACKAGES
        entry = ManifestEntry(
            file=path,
            line=idx,
            package_name=pkg,
            normalized_name=norm,
            ecosystem="pypi",
            version_spec=spec,
            is_dev=is_dev,
            raw_line=stripped,
        )
        ctx.manifests.setdefault(("pypi", norm), []).append(entry)


def _parse_pyproject_toml_file(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    try:
        data = tomllib.loads(content)
    except tomllib.TOMLDecodeError:
        return
    if not isinstance(data, dict):
        return
    lines = content.splitlines()

    def _find_line(pkg_name: str) -> int:
        needle = pkg_name.lower()
        for idx, line in enumerate(lines, start=1):
            if needle in line.lower():
                return idx
        return 1

    def _record_dep(dep_str: str, is_dev_group: bool) -> None:
        m = REQ_LINE_RE.match(dep_str.strip())
        if not m:
            return
        pkg = m.group(1)
        norm = normalize_package_name(pkg, "pypi")
        spec = (m.group(4) or "").strip()
        is_dev = is_dev_group or norm in PYTHON_DEV_PACKAGES
        ctx.manifests.setdefault(("pypi", norm), []).append(
            ManifestEntry(
                file=path,
                line=_find_line(pkg),
                package_name=pkg,
                normalized_name=norm,
                ecosystem="pypi",
                version_spec=spec,
                is_dev=is_dev,
                raw_line=dep_str.strip(),
            )
        )

    project = data.get("project")
    if isinstance(project, dict):
        for dep in project.get("dependencies") or []:
            if isinstance(dep, str):
                _record_dep(dep, False)
        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_name, deps in opt_deps.items():
                is_dev_grp = any(k in str(group_name).lower() for k in ("dev", "test", "lint", "doc", "type"))
                if isinstance(deps, list):
                    for dep in deps:
                        if isinstance(dep, str):
                            _record_dep(dep, is_dev_grp)

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_name, deps in dep_groups.items():
            is_dev_grp = any(k in str(group_name).lower() for k in ("dev", "test", "lint", "doc", "type"))
            if isinstance(deps, list):
                for dep in deps:
                    if isinstance(dep, str):
                        _record_dep(dep, is_dev_grp)


def _parse_gomod_file(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    lines = content.splitlines()
    for m in GO_REQUIRE_SINGLE_RE.finditer(content):
        mod = m.group(1).strip()
        ver = m.group(2).strip()
        tail = m.group(3) or ""
        lineno = content[: m.start()].count("\n") + 1
        norm = normalize_package_name(mod, "go")
        ctx.manifests.setdefault(("go", norm), []).append(
            ManifestEntry(
                file=path,
                line=lineno,
                package_name=mod,
                normalized_name=norm,
                ecosystem="go",
                version_spec=ver,
                is_dev=False,
                is_transitive=("// indirect" in tail.lower()),
                raw_line=lines[lineno - 1].strip(),
            )
        )
    for block in GO_REQUIRE_BLOCK_RE.finditer(content):
        base_line = content[: block.start()].count("\n") + 1
        for offset, raw_line in enumerate(block.group(1).splitlines()):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("//"):
                continue
            lm = GO_REQUIRE_LINE_RE.match(raw_line)
            if not lm:
                continue
            mod = lm.group(1).strip()
            ver = lm.group(2).strip()
            tail = lm.group(3) or ""
            norm = normalize_package_name(mod, "go")
            ctx.manifests.setdefault(("go", norm), []).append(
                ManifestEntry(
                    file=path,
                    line=base_line + offset,
                    package_name=mod,
                    normalized_name=norm,
                    ecosystem="go",
                    version_spec=ver,
                    is_dev=False,
                    is_transitive=("// indirect" in tail.lower()),
                    raw_line=stripped,
                )
            )


def _parse_package_json_file(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    lines = content.splitlines()

    def _find_line(pkg_name: str) -> int:
        needle = f'"{pkg_name}"'
        for idx, line in enumerate(lines, start=1):
            if needle in line:
                return idx
        return 1

    for section, is_dev in (("dependencies", False), ("devDependencies", True), ("optionalDependencies", False)):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for pkg, spec in deps.items():
            norm = normalize_package_name(str(pkg), "npm")
            entry = ManifestEntry(
                file=path,
                line=_find_line(str(pkg)),
                package_name=str(pkg),
                normalized_name=norm,
                ecosystem="npm",
                version_spec=str(spec),
                is_dev=is_dev or norm in JS_DEV_PACKAGES,
                raw_line=f'"{pkg}": "{spec}"',
            )
            ctx.manifests.setdefault(("npm", norm), []).append(entry)


def _parse_dockerfile_file(path: str, content: str) -> DockerContext:
    dctx = DockerContext(file=path)
    for idx, line in enumerate(content.splitlines(), start=1):
        m_from = DOCKER_FROM_RE.match(line)
        if m_from:
            dctx.base_images.append((idx, m_from.group(1), line.strip()))
        m_exp = DOCKER_EXPOSE_RE.match(line)
        if m_exp:
            dctx.exposed_ports.append((idx, m_exp.group(1).strip()))
    return dctx


def _parse_terraform_file(path: str, content: str) -> TerraformContext:
    tctx = TerraformContext(file=path)
    lines = content.splitlines()
    current_resource = ""
    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        m_res = TF_RESOURCE_RE.match(line)
        if m_res:
            current_resource = f"{m_res.group(1)}.{m_res.group(2)}"
        if "0.0.0.0/0" in stripped or "::/0" in stripped:
            tctx.open_ingress_lines.append((idx, current_resource or "terraform", stripped))
        elif "cidr_blocks" in stripped and not stripped.startswith("#"):
            tctx.restricted_ingress_lines.append((idx, current_resource or "terraform", stripped))
        if re.search(r"storage_encrypted\s*=\s*false|encrypted\s*=\s*false|enable_key_rotation\s*=\s*false", stripped, re.IGNORECASE):
            tctx.unencrypted_lines.append((idx, current_resource or "terraform", stripped))
        if re.search(r'acl\s*=\s*"public-read|block_public_acls\s*=\s*false', stripped, re.IGNORECASE):
            tctx.public_s3_lines.append((idx, current_resource or "terraform", stripped))
    return tctx


def _parse_python_imports(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    lines = content.splitlines()
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0].lower()
                    lineno = getattr(node, "lineno", 1)
                    snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else f"import {alias.name}"
                    ctx.python_imports.setdefault(top, []).append((path, lineno, snippet))
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0].lower()
                lineno = getattr(node, "lineno", 1)
                snippet = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else f"from {node.module} import ..."
                ctx.python_imports.setdefault(top, []).append((path, lineno, snippet))
    except SyntaxError:
        for idx, line in enumerate(lines, start=1):
            m = re.match(r"^\s*(?:from|import)\s+([A-Za-z0-9_]+)", line)
            if m:
                ctx.python_imports.setdefault(m.group(1).lower(), []).append((path, idx, line.strip()))


def _parse_js_imports(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    for m in JS_IMPORT_RE.finditer(content):
        spec = m.group(1).strip()
        if spec.startswith(".") or spec.startswith("node:"):
            continue
        pkg = "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]
        lineno = content[: m.start()].count("\n") + 1
        snippet = content.splitlines()[lineno - 1].strip()
        ctx.js_imports.setdefault(pkg.lower(), []).append((path, lineno, snippet))


def _parse_go_imports(path: str, content: str, ctx: WorkspaceCodeContext) -> None:
    lines = content.splitlines()
    for m in GO_IMPORT_SINGLE_RE.finditer(content):
        mod = m.group(1).strip().lower()
        lineno = content[: m.start()].count("\n") + 1
        ctx.go_imports.setdefault(mod, []).append((path, lineno, lines[lineno - 1].strip()))
    for block in GO_IMPORT_BLOCK_RE.finditer(content):
        base_line = content[: block.start()].count("\n") + 1
        for offset, raw_line in enumerate(block.group(1).splitlines()):
            qm = GO_QUOTED_RE.search(raw_line)
            if qm:
                mod = qm.group(1).strip().lower()
                ctx.go_imports.setdefault(mod, []).append((path, base_line + offset, raw_line.strip()))
