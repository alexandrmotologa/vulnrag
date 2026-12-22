"""Static reachability evaluator and composite CVSS + EPSS exploitability scorer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass

from vulnrag.config import (
    DEFAULT_EPSS_FALLBACK,
    IMMEDIATE_SCORE_THRESHOLD,
    SCHEDULED_SCORE_THRESHOLD,
)
from vulnrag.models import (
    EvidenceLocation,
    RawFinding,
    ReachabilityStatus,
    ScopeLevel,
    TriageBucket,
)
from vulnrag.parsers import (
    JS_DEV_PACKAGES,
    PYTHON_DEV_PACKAGES,
    WorkspaceCodeContext,
    compare_versions,
    normalize_package_name,
    select_target_fixed_version,
)

TF_INGRESS_RE = re.compile(
    r"\b(?:ingress|0\.0\.0\.0(?:/0)?|::/0|security[\s_]+group|ssh|port|sg|avd-aws-0107)\b",
    re.IGNORECASE,
)
TF_S3_RE = re.compile(
    r"\b(?:s3|bucket|public|acl|avd-aws-0086|avd-aws-0087)\b",
    re.IGNORECASE,
)
TF_ENC_RE = re.compile(
    r"\b(?:encrypt(?:ed|ion)?|kms|rds|storage|avd-aws-0065|avd-aws-0080)\b",
    re.IGNORECASE,
)

# Common PyPI package -> import module aliases
PYTHON_IMPORT_ALIASES: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("pil",),
    "python-jose": ("jose",),
    "python-dotenv": ("dotenv",),
    "python-multipart": ("multipart",),
    "scikit-learn": ("sklearn",),
    "beautifulsoup4": ("bs4",),
    "cryptography": ("cryptography",),
    "requests": ("requests",),
    "urllib3": ("urllib3",),
    "fastapi": ("fastapi",),
    "starlette": ("starlette",),
    "jinja2": ("jinja2",),
    "werkzeug": ("werkzeug",),
    "flask": ("flask",),
    "django": ("django",),
    "sqlalchemy": ("sqlalchemy",),
    "aiohttp": ("aiohttp",),
    "httpx": ("httpx",),
    "pyjwt": ("jwt",),
    "orjson": ("orjson",),
    "pydantic": ("pydantic",),
    "certifi": ("certifi",),
}


@dataclass
class ReachabilityResult:
    scope: ScopeLevel
    exposure_weight: float
    reachability_status: ReachabilityStatus
    reachability_reason: str
    evidence_locations: list[EvidenceLocation]
    epss_score: float
    epss_estimated: bool
    priority_score: float
    triage_bucket: TriageBucket


def compute_priority_score(cvss_score: float, epss_score: float, exposure_weight: float) -> float:
    """Compute composite exploitability score in [0.0, 100.0]."""
    cvss_norm = max(0.0, min(1.0, cvss_score / 10.0))
    epss_norm = max(0.0, min(1.0, math.sqrt(max(0.0, epss_score))))
    score = (0.45 * cvss_norm + 0.55 * epss_norm) * max(0.0, min(1.0, exposure_weight)) * 100.0
    return round(min(100.0, max(0.0, score)), 1)


def route_triage_bucket(
    priority_score: float,
    cvss_score: float,
    epss_score: float,
    exposure_weight: float,
) -> TriageBucket:
    if exposure_weight <= 0.0:
        return "suppressed_noise"
    if priority_score >= IMMEDIATE_SCORE_THRESHOLD or (
        cvss_score >= 9.0 and exposure_weight >= 1.0 and epss_score >= 0.25
    ):
        return "immediate_patch"
    if priority_score >= SCHEDULED_SCORE_THRESHOLD:
        return "scheduled_upgrade"
    return "suppressed_noise"


def evaluate_reachability(
    finding: RawFinding,
    ctx: WorkspaceCodeContext,
    *,
    effective_fixed_version: str = "",
    advisory_epss: float | None = None,
) -> ReachabilityResult:
    """Determine static reachability, exposure weight, and priority bucket for a finding."""
    epss_estimated = False
    if finding.epss_score is not None:
        epss = finding.epss_score
    elif advisory_epss is not None:
        epss = advisory_epss
    else:
        epss = DEFAULT_EPSS_FALLBACK
        epss_estimated = True

    fixed = (
        select_target_fixed_version(finding.installed_version, effective_fixed_version or finding.fixed_version)
        if not finding.is_misconfig
        else (effective_fixed_version or finding.fixed_version or "").strip()
    )
    evidence: list[EvidenceLocation] = []
    eco = finding.ecosystem
    norm_pkg = normalize_package_name(finding.package_name, eco)
    manifest_hits = ctx.manifests.get((eco, norm_pkg), [])
    is_known_dev = (eco == "pypi" and norm_pkg in PYTHON_DEV_PACKAGES) or (
        eco == "npm" and norm_pkg in JS_DEV_PACKAGES
    )

    def _infer_scope() -> ScopeLevel:
        if eco == "terraform" or finding.target_file.lower().endswith(".tf"):
            return "iac_restricted"
        if eco == "container" or "dockerfile" in finding.target_file.lower():
            return "container_base"
        if is_known_dev or (manifest_hits and all(h.is_dev for h in manifest_hits)):
            return "dev_only"
        if manifest_hits:
            return "direct_runtime"
        return "transitive_runtime"

    # 1. Version check: already patched findings drop to exposure 0.0 while preserving scope
    if not finding.is_misconfig and fixed:
        cmp_val = compare_versions(finding.installed_version, fixed)
        if cmp_val is not None and cmp_val >= 0:
            evidence.append(
                EvidenceLocation(
                    file=finding.target_file or "manifest",
                    line=finding.line,
                    kind="version_check",
                    snippet=f"Installed {finding.installed_version} >= fixed {fixed}",
                )
            )
            return ReachabilityResult(
                scope=_infer_scope(),
                exposure_weight=0.0,
                reachability_status="already_fixed",
                reachability_reason=(
                    f"Installed version {finding.installed_version} already satisfies fixed version {fixed}."
                ),
                evidence_locations=evidence,
                epss_score=epss,
                epss_estimated=epss_estimated,
                priority_score=0.0,
                triage_bucket="suppressed_noise",
            )

    # 2. Terraform / IaC findings
    if eco == "terraform" or finding.target_file.lower().endswith(".tf"):
        return _evaluate_terraform(finding, ctx, epss, epss_estimated, evidence)

    # 3. Container / Dockerfile base layer findings
    if eco == "container" or "dockerfile" in finding.target_file.lower():
        return _evaluate_container(finding, ctx, epss, epss_estimated, evidence)

    # 4. Collect manifest evidence (PyPI / npm / Go)
    for hit in manifest_hits:
        evidence.append(
            EvidenceLocation(
                file=hit.file,
                line=hit.line,
                kind="dev_manifest" if hit.is_dev else "direct_manifest",
                snippet=hit.raw_line,
            )
        )

    # 5. Source import check runs BEFORE dev-only suppression so accidentally imported dev tools are caught.
    import_hits = _find_import_hits(eco, norm_pkg, ctx)
    for fpath, lineno, snippet in import_hits[:5]:
        evidence.append(EvidenceLocation(file=fpath, line=lineno, kind="import_site", snippet=snippet))

    if import_hits:
        score = compute_priority_score(finding.cvss_score, epss, 1.00)
        dev_warning = (
            " (warning: package is declared as dev tooling but imported in runtime source)"
            if (is_known_dev or (manifest_hits and all(h.is_dev for h in manifest_hits)))
            else ""
        )
        return ReachabilityResult(
            scope="direct_runtime",
            exposure_weight=1.00,
            reachability_status="reachable_imported",
            reachability_reason=(
                f"Direct import found in {import_hits[0][0]}:{import_hits[0][1]}; runtime code path can invoke {finding.package_name}{dev_warning}."
            ),
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 1.00),
        )

    if is_known_dev or (manifest_hits and all(h.is_dev for h in manifest_hits)):
        score = compute_priority_score(finding.cvss_score, epss, 0.25)
        return ReachabilityResult(
            scope="dev_only",
            exposure_weight=0.25,
            reachability_status="unreachable_dev",
            reachability_reason=(
                f"{finding.package_name} is scoped to development/testing tooling and excluded from runtime exposure."
            ),
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 0.25),
        )

    # 6. Direct or indirect manifest dependency without import evidence
    if manifest_hits:
        all_indirect = all(h.is_transitive for h in manifest_hits)
        if all_indirect:
            weight = 0.65
            status: ReachabilityStatus = "possibly_reachable"
            scope_val: ScopeLevel = "transitive_runtime"
            reason = (
                f"Declared as an indirect dependency in {manifest_hits[0].file}:{manifest_hits[0].line} with no direct import in supplied source files."
            )
        elif ctx.has_source_files:
            weight = 0.65
            status = "possibly_reachable"
            scope_val = "direct_runtime"
            reason = (
                f"Declared in {manifest_hits[0].file}:{manifest_hits[0].line}, but no direct import was found in supplied source files."
            )
        else:
            weight = 1.00
            status = "reachable_exposed"
            scope_val = "direct_runtime"
            reason = (
                f"Declared as a direct runtime dependency in {manifest_hits[0].file}:{manifest_hits[0].line} (no source files provided to rule out imports)."
            )
        score = compute_priority_score(finding.cvss_score, epss, weight)
        return ReachabilityResult(
            scope=scope_val,
            exposure_weight=weight,
            reachability_status=status,
            reachability_reason=reason,
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, weight),
        )

    # 7. Transitive runtime package (not listed in direct manifests)
    weight = 0.65
    evidence.append(
        EvidenceLocation(
            file=finding.target_file or "lockfile",
            line=finding.line,
            kind="transitive_package",
            snippet=f"{finding.package_name}=={finding.installed_version}",
        )
    )
    score = compute_priority_score(finding.cvss_score, epss, weight)
    return ReachabilityResult(
        scope="transitive_runtime",
        exposure_weight=weight,
        reachability_status="possibly_reachable",
        reachability_reason=(
            f"{finding.package_name} is not listed as a direct dependency; treated as transitive runtime exposure."
        ),
        evidence_locations=evidence,
        epss_score=epss,
        epss_estimated=epss_estimated,
        priority_score=score,
        triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, weight),
    )


def _find_import_hits(eco: str, norm_pkg: str, ctx: WorkspaceCodeContext) -> list[tuple[str, int, str]]:
    if eco == "pypi":
        candidates = {norm_pkg, norm_pkg.replace("-", "_")}
        candidates.update(PYTHON_IMPORT_ALIASES.get(norm_pkg, ()))
        hits: list[tuple[str, int, str]] = []
        for cand in candidates:
            hits.extend(ctx.python_imports.get(cand, ()))
        return hits

    if eco == "npm":
        return list(ctx.js_imports.get(norm_pkg, ()))

    if eco == "go":
        hits = []
        for imported_mod, locs in ctx.go_imports.items():
            if imported_mod == norm_pkg or imported_mod.startswith(norm_pkg + "/"):
                hits.extend(locs)
        return hits

    return []


def _resource_matches(finding_pkg: str, resource_name: str) -> bool:
    """Check whether a Terraform line belongs to the finding's target resource."""
    target = (finding_pkg or "").strip().lower()
    res = (resource_name or "").strip().lower()
    if not target or not res:
        return True
    if target == res:
        return True
    if "." in target and res.startswith(target.split(".")[0]):
        return target == res or res == target + "_block" or res.startswith(target + "_")
    if "." in target:
        return False
    return target in res


def _evaluate_terraform(
    finding: RawFinding,
    ctx: WorkspaceCodeContext,
    epss: float,
    epss_estimated: bool,
    evidence: list[EvidenceLocation],
) -> ReachabilityResult:
    open_hits = []
    public_s3_hits = []
    unenc_hits = []
    restricted_hits = []
    target_res = finding.package_name.strip().lower()
    has_explicit_resource = bool(re.match(r"^[a-z0-9_]+\.[a-z0-9_-]+$", target_res))
    for tctx in ctx.terraform_files:
        for line, res, snip in tctx.open_ingress_lines:
            if not has_explicit_resource or _resource_matches(target_res, res):
                open_hits.append(EvidenceLocation(file=tctx.file, line=line, kind="public_ingress", snippet=f"{res}: {snip}"))
        for line, res, snip in tctx.public_s3_lines:
            if not has_explicit_resource or _resource_matches(target_res, res):
                public_s3_hits.append(EvidenceLocation(file=tctx.file, line=line, kind="public_storage", snippet=f"{res}: {snip}"))
        for line, res, snip in tctx.unencrypted_lines:
            if not has_explicit_resource or _resource_matches(target_res, res):
                unenc_hits.append(EvidenceLocation(file=tctx.file, line=line, kind="unencrypted_resource", snippet=f"{res}: {snip}"))
        for line, res, snip in tctx.restricted_ingress_lines:
            if not has_explicit_resource or _resource_matches(target_res, res):
                restricted_hits.append(EvidenceLocation(file=tctx.file, line=line, kind="restricted_ingress", snippet=f"{res}: {snip}"))

    desc_low = f"{finding.title} {finding.description} {finding.cve_id} {finding.package_name}".lower()
    if open_hits and TF_INGRESS_RE.search(desc_low):
        evidence.extend(open_hits[:3])
        score = compute_priority_score(finding.cvss_score, epss, 1.00)
        return ReachabilityResult(
            scope="iac_public",
            exposure_weight=1.00,
            reachability_status="reachable_exposed",
            reachability_reason="Open CIDR ingress (0.0.0.0/0 or ::/0) exposes this Terraform resource publicly.",
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 1.00),
        )
    if public_s3_hits and TF_S3_RE.search(desc_low):
        evidence.extend(public_s3_hits[:3])
        score = compute_priority_score(finding.cvss_score, epss, 1.00)
        return ReachabilityResult(
            scope="iac_public",
            exposure_weight=1.00,
            reachability_status="reachable_exposed",
            reachability_reason="Public S3 bucket access setting exposes stored data to unauthenticated callers.",
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 1.00),
        )
    if unenc_hits and TF_ENC_RE.search(desc_low):
        evidence.extend(unenc_hits[:3])
        score = compute_priority_score(finding.cvss_score, epss, 0.65)
        return ReachabilityResult(
            scope="iac_restricted",
            exposure_weight=0.65,
            reachability_status="possibly_reachable",
            reachability_reason="Encryption or KMS key rotation is disabled in Terraform configuration.",
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 0.65),
        )
    if restricted_hits:
        evidence.extend(restricted_hits[:2])
    else:
        evidence.append(
            EvidenceLocation(
                file=finding.target_file or "main.tf",
                line=finding.line,
                kind="terraform_rule",
                snippet=finding.title,
            )
        )
    score = compute_priority_score(finding.cvss_score, epss, 0.65)
    return ReachabilityResult(
        scope="iac_restricted",
        exposure_weight=0.65,
        reachability_status="possibly_reachable",
        reachability_reason="Terraform finding detected with restricted or unspecified network exposure.",
        evidence_locations=evidence,
        epss_score=epss,
        epss_estimated=epss_estimated,
        priority_score=score,
        triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 0.65),
    )


def _evaluate_container(
    finding: RawFinding,
    ctx: WorkspaceCodeContext,
    epss: float,
    epss_estimated: bool,
    evidence: list[EvidenceLocation],
) -> ReachabilityResult:
    exposed = False
    for dctx in ctx.dockerfiles:
        for line, _img, raw in dctx.base_images:
            evidence.append(EvidenceLocation(file=dctx.file, line=line, kind="base_image", snippet=raw))
        for line, ports in dctx.exposed_ports:
            exposed = True
            evidence.append(EvidenceLocation(file=dctx.file, line=line, kind="exposed_port", snippet=f"EXPOSE {ports}"))

    pkg_low = finding.package_name.lower()
    network_critical = any(
        k in pkg_low for k in ("openssl", "libssl", "curl", "nginx", "busybox", "openssh", "glibc", "zlib", "gnutls")
    )
    if exposed and network_critical:
        score = compute_priority_score(finding.cvss_score, epss, 1.00)
        return ReachabilityResult(
            scope="container_base",
            exposure_weight=1.00,
            reachability_status="reachable_exposed",
            reachability_reason=(
                f"Container exposes runtime network ports and bundles vulnerable system package {finding.package_name}."
            ),
            evidence_locations=evidence,
            epss_score=epss,
            epss_estimated=epss_estimated,
            priority_score=score,
            triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, 1.00),
        )

    weight = 0.25 if any(u in pkg_low for u in ("man-", "doc", "perl", "ncurses", "tzdata")) else 0.65
    status: ReachabilityStatus = "unreachable_unreferenced" if weight == 0.25 else "possibly_reachable"
    reason = (
        f"Base-layer package {finding.package_name} is unreferenced utility tooling."
        if weight == 0.25
        else f"Base-layer package {finding.package_name} is present in the container image; verify runtime usage."
    )
    score = compute_priority_score(finding.cvss_score, epss, weight)
    return ReachabilityResult(
        scope="container_base",
        exposure_weight=weight,
        reachability_status=status,
        reachability_reason=reason,
        evidence_locations=evidence or [
            EvidenceLocation(
                file=finding.target_file or "Dockerfile",
                line=finding.line,
                kind="container_package",
                snippet=f"{finding.package_name}@{finding.installed_version}",
            )
        ],
        epss_score=epss,
        epss_estimated=epss_estimated,
        priority_score=score,
        triage_bucket=route_triage_bucket(score, finding.cvss_score, epss, weight),
    )
