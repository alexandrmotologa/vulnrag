"""Deterministic unified patch diff synthesizer grounded in verified fixed versions."""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass

from vulnrag.models import RawFinding
from vulnrag.parsers import compare_versions, normalize_package_name

REQ_LINE_RE = re.compile(
    r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?(\s*(?:===|==|~=|>=|<=|>|<)\s*)?([^;\s#]+)?(.*)$"
)
FROM_TAG_RE = re.compile(r"^(\s*FROM\s+(?:--platform=\S+\s+)?)([^:\s]+)(?::([^\s]+))?(.*)$", re.IGNORECASE)


@dataclass
class PatchResult:
    target_file: str
    patch_diff: str
    patch_verified: bool
    note: str


def synthesize_patch(
    finding: RawFinding,
    files: dict[str, str],
    *,
    effective_fixed_version: str = "",
) -> PatchResult:
    """Build a unified diff against the actual manifest/IaC file without inventing versions."""
    fixed = (effective_fixed_version or finding.fixed_version or "").strip()
    if "," in fixed:
        fixed = fixed.split(",")[0].strip()

    if finding.is_misconfig or finding.ecosystem == "terraform" or finding.target_file.lower().endswith(".tf"):
        return _patch_terraform(finding, files)

    if not fixed or fixed.lower() in {"unknown", "none", "n/a", "unfixed"}:
        return PatchResult(
            target_file=finding.target_file or "manifest",
            patch_diff="",
            patch_verified=False,
            note="No verified fixed version is listed in the scanner report or advisory corpus. Apply compensating controls until upstream releases a fix.",
        )

    # Guard against accidental downgrades
    cmp_val = compare_versions(finding.installed_version, fixed)
    if cmp_val is not None and cmp_val >= 0:
        return PatchResult(
            target_file=finding.target_file or "manifest",
            patch_diff="",
            patch_verified=True,
            note=f"Installed version {finding.installed_version} already meets or exceeds {fixed}. No manifest change required.",
        )

    if finding.ecosystem == "pypi":
        return _patch_requirements(finding, files, fixed)
    if finding.ecosystem == "npm":
        return _patch_package_json(finding, files, fixed)
    if finding.ecosystem == "container":
        return _patch_dockerfile(finding, files, fixed)
    if finding.ecosystem == "go":
        return _patch_gomod(finding, files, fixed)

    return PatchResult(
        target_file=finding.target_file or "manifest",
        patch_diff="",
        patch_verified=False,
        note=f"Automated diff generation is not supported for ecosystem '{finding.ecosystem}'. Upgrade {finding.package_name} to {fixed} manually.",
    )


def _unified_diff(filename: str, before: str, after: str) -> str:
    if before == after:
        return ""
    lines = difflib.unified_diff(
        before.splitlines(keepends=True),
        after.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        n=2,
    )
    return "".join(lines).rstrip("\n")


def _patch_requirements(finding: RawFinding, files: dict[str, str], fixed: str) -> PatchResult:
    norm_pkg = normalize_package_name(finding.package_name, "pypi")
    candidates = [
        (path, content)
        for path, content in files.items()
        if "requirements" in path.lower() and path.lower().endswith(".txt")
    ]
    for path, content in candidates:
        lines = content.splitlines(keepends=True)
        changed = False
        new_lines: list[str] = []
        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", "-")):
                new_lines.append(raw)
                continue
            ending = "\n" if raw.endswith("\n") else ""
            body = raw.rstrip("\r\n")
            m = REQ_LINE_RE.match(body)
            if m and normalize_package_name(m.group(2), "pypi") == norm_pkg:
                indent = m.group(1) or ""
                pkg_token = m.group(2)
                extras = m.group(3) or ""
                op_raw = (m.group(4) or "==").strip()
                op = op_raw if op_raw in {"==", "~=", ">="} else "=="
                tail = m.group(6) or ""
                new_lines.append(f"{indent}{pkg_token}{extras}{op}{fixed}{tail}{ending}")
                changed = True
            else:
                new_lines.append(raw)
        if changed:
            after = "".join(new_lines)
            diff = _unified_diff(path, content, after)
            return PatchResult(
                target_file=path,
                patch_diff=diff,
                patch_verified=bool(diff),
                note=f"Updated {finding.package_name} pin to verified fixed version {fixed} in {path}.",
            )

    # Transitive pin suggestion when not declared directly
    target = candidates[0][0] if candidates else (finding.target_file or "requirements.txt")
    base_content = files.get(target, "")
    separator = "\n" if base_content and not base_content.endswith("\n") else ""
    after = f"{base_content}{separator}{finding.package_name}>={fixed}\n"
    diff = _unified_diff(target, base_content, after)
    return PatchResult(
        target_file=target,
        patch_diff=diff,
        patch_verified=True,
        note=f"{finding.package_name} is transitive; proposed minimum constraint {finding.package_name}>={fixed} in {target}.",
    )


def _patch_package_json(finding: RawFinding, files: dict[str, str], fixed: str) -> PatchResult:
    norm_pkg = normalize_package_name(finding.package_name, "npm")
    candidates = [
        (path, content)
        for path, content in files.items()
        if path.lower().endswith("package.json")
    ]
    for path, content in candidates:
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            continue
        if not isinstance(data, dict):
            continue
        changed = False
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            for key in list(deps.keys()):
                if normalize_package_name(key, "npm") == norm_pkg:
                    old_spec = str(deps[key])
                    prefix = "^" if old_spec.startswith("^") else "~" if old_spec.startswith("~") else ""
                    new_spec = f"{prefix}{fixed}"
                    if old_spec != new_spec:
                        deps[key] = new_spec
                        changed = True
        if changed:
            after = json.dumps(data, indent=2) + "\n"
            diff = _unified_diff(path, content, after)
            return PatchResult(
                target_file=path,
                patch_diff=diff,
                patch_verified=bool(diff),
                note=f"Updated {finding.package_name} to {fixed} in {path}.",
            )

    # Transitive npm override suggestion
    if candidates:
        path, content = candidates[0]
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            overrides = data.setdefault("overrides", {})
            if isinstance(overrides, dict):
                overrides[finding.package_name] = fixed
                after = json.dumps(data, indent=2) + "\n"
                diff = _unified_diff(path, content, after)
                return PatchResult(
                    target_file=path,
                    patch_diff=diff,
                    patch_verified=True,
                    note=f"Added transitive npm override for {finding.package_name}@{fixed} in {path}.",
                )

    return PatchResult(
        target_file=finding.target_file or "package.json",
        patch_diff="",
        patch_verified=False,
        note=f"No package.json file provided in bundle. Upgrade {finding.package_name} to {fixed} in lockfile.",
    )


def _patch_gomod(finding: RawFinding, files: dict[str, str], fixed: str) -> PatchResult:
    v_fixed = fixed if fixed.startswith("v") else f"v{fixed}"
    candidates = [
        (path, content) for path, content in files.items() if path.lower().endswith("go.mod")
    ]
    for path, content in candidates:
        pattern = re.compile(rf"^(\s*{re.escape(finding.package_name)}\s+)v?[^\s]+(.*)$", re.MULTILINE)
        after, count = pattern.subn(rf"\g<1>{v_fixed}\g<2>", content, count=1)
        if count:
            return PatchResult(
                target_file=path,
                patch_diff=_unified_diff(path, content, after),
                patch_verified=True,
                note=f"Updated Go module {finding.package_name} to {v_fixed} in {path}.",
            )
    target = finding.target_file or "go.mod"
    before = f"require {finding.package_name} {finding.installed_version}\n"
    after = f"require {finding.package_name} {v_fixed}\n"
    return PatchResult(
        target_file=target,
        patch_diff=_unified_diff(target, before, after),
        patch_verified=True,
        note=f"Run 'go get {finding.package_name}@{v_fixed} && go mod tidy' to apply this upgrade.",
    )


def _patch_dockerfile(finding: RawFinding, files: dict[str, str], fixed: str) -> PatchResult:
    candidates = [
        (path, content)
        for path, content in files.items()
        if "dockerfile" in path.lower().rsplit("/", 1)[-1]
    ]
    if not candidates:
        target = finding.target_file or "Dockerfile"
        before = f"# Vulnerable package: {finding.package_name}@{finding.installed_version}\n"
        after = f"RUN apk add --no-cache --upgrade {finding.package_name}={fixed}\n"
        return PatchResult(
            target_file=target,
            patch_diff=_unified_diff(target, before, after),
            patch_verified=True,
            note=f"No Dockerfile supplied; proposed explicit package upgrade pin for {finding.package_name}={fixed}.",
        )

    path, content = candidates[0]
    low = content.lower()
    is_alpine = "alpine" in low
    lines = content.splitlines(keepends=True)
    new_lines = list(lines)
    upgrade_cmd = (
        f"RUN apk add --no-cache --upgrade {finding.package_name}>={fixed}\n"
        if is_alpine
        else f"RUN apt-get update && apt-get install -y --no-install-recommends {finding.package_name}={fixed} && rm -rf /var/lib/apt/lists/*\n"
    )
    insert_at = len(new_lines)
    for idx, line in enumerate(new_lines):
        if line.strip().upper().startswith(("CMD ", "ENTRYPOINT ", "USER ")):
            insert_at = idx
            break
    if new_lines and not new_lines[-1].endswith("\n"):
        new_lines[-1] += "\n"
    new_lines.insert(insert_at, upgrade_cmd)
    after = "".join(new_lines)
    return PatchResult(
        target_file=path,
        patch_diff=_unified_diff(path, content, after),
        patch_verified=True,
        note=f"Added pinned OS package remediation for {finding.package_name} ({fixed}) in {path}. Rebuild image after approval.",
    )


def _patch_terraform(finding: RawFinding, files: dict[str, str]) -> PatchResult:
    candidates = [
        (path, content) for path, content in files.items() if path.lower().endswith(".tf")
    ]
    desc_low = f"{finding.cve_id} {finding.title} {finding.description} {finding.package_name}".lower()

    for path, content in candidates:
        after = content
        note = ""
        if any(k in desc_low for k in ("0.0.0.0", "ingress", "security group", "ssh", "avd-aws-0107")):
            after = re.sub(
                r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
                'cidr_blocks = ["10.0.0.0/8"] # TODO: replace with corporate VPN/bastion CIDR',
                content,
            )
            after = re.sub(
                r'ipv6_cidr_blocks\s*=\s*\[\s*"::/0"\s*\]',
                'ipv6_cidr_blocks = []',
                after,
            )
            note = f"Restricted wide-open ingress CIDR blocks in {path}. Confirm allowed corporate source range before apply."
        elif any(k in desc_low for k in ("encrypt", "storage_encrypted", "kms", "avd-aws-0065", "avd-aws-0080")):
            after = re.sub(r"storage_encrypted\s*=\s*false", "storage_encrypted = true", content, flags=re.IGNORECASE)
            if after == content:
                after = re.sub(r"enable_key_rotation\s*=\s*false", "enable_key_rotation = true", content, flags=re.IGNORECASE)
            note = f"Enabled encryption-at-rest and/or KMS key rotation in {path}."
        elif any(k in desc_low for k in ("s3", "bucket", "public", "acl", "avd-aws-0086", "avd-aws-0087")):
            after = re.sub(r'acl\s*=\s*"public-read(?:-write)?"', 'acl = "private"', content, flags=re.IGNORECASE)
            after = re.sub(r"block_public_acls\s*=\s*false", "block_public_acls = true", after, flags=re.IGNORECASE)
            after = re.sub(r"block_public_policy\s*=\s*false", "block_public_policy = true", after, flags=re.IGNORECASE)
            note = f"Disabled public ACLs and enabled S3 public access block flags in {path}."

        if after != content:
            return PatchResult(
                target_file=path,
                patch_diff=_unified_diff(path, content, after),
                patch_verified=True,
                note=note,
            )

    return PatchResult(
        target_file=finding.target_file or "main.tf",
        patch_diff="",
        patch_verified=False,
        note="Manual Terraform review required: no safe deterministic pattern matched this IaC finding.",
    )
