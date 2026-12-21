"""Deterministic unified patch diff synthesizer grounded in verified fixed versions."""

from __future__ import annotations

import difflib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass

from vulnrag.models import RawFinding
from vulnrag.parsers import compare_versions, normalize_package_name, select_target_fixed_version

REQ_LINE_RE = re.compile(
    r"^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]+\])?(\s*(?:===|==|~=|>=|<=|>|<)\s*)?([^;\s#]+)?(.*)$"
)
TF_RESOURCE_HEADER_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.IGNORECASE)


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
    raw_fixed = (effective_fixed_version or finding.fixed_version or "").strip()
    if finding.is_misconfig or finding.ecosystem == "terraform" or finding.target_file.lower().endswith(".tf"):
        return _patch_terraform(finding, files)

    fixed = select_target_fixed_version(finding.installed_version, raw_fixed)

    if not fixed or fixed.lower() in {"unknown", "none", "n/a", "unfixed"}:
        return PatchResult(
            target_file=finding.target_file or "manifest",
            patch_diff="",
            patch_verified=False,
            note="No verified fixed version is listed in the scanner report or advisory corpus. Apply compensating controls until upstream releases a fix.",
        )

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


def _detect_json_indent(content: str) -> int | str:
    for line in content.splitlines():
        if line.startswith("\t"):
            return "\t"
        stripped = line.lstrip(" ")
        spaces = len(line) - len(stripped)
        if spaces >= 2 and stripped.startswith('"'):
            return min(spaces, 8)
    return 2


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

    if not candidates:
        target = finding.target_file or "requirements.txt"
        return PatchResult(
            target_file=target,
            patch_diff=f"--- a/{target}\n+++ b/{target}\n@@ -0,0 +1 @@\n+{finding.package_name}>={fixed}\n",
            patch_verified=False,
            note=f"No requirements.txt supplied in bundle; suggested constraint {finding.package_name}>={fixed} requires manual verification.",
        )

    target, base_content = candidates[0]
    separator = "\n" if base_content and not base_content.endswith("\n") else ""
    after = f"{base_content}{separator}{finding.package_name}>={fixed}\n"
    diff = _unified_diff(target, base_content, after)
    return PatchResult(
        target_file=target,
        patch_diff=diff,
        patch_verified=bool(diff),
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
        indent = _detect_json_indent(content)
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
            trailing = "\n" if content.endswith("\n") else ""
            after = json.dumps(data, indent=indent) + trailing
            diff = _unified_diff(path, content, after)
            return PatchResult(
                target_file=path,
                patch_diff=diff,
                patch_verified=bool(diff),
                note=f"Updated {finding.package_name} to {fixed} in {path}.",
            )

    if candidates:
        path, content = candidates[0]
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            indent = _detect_json_indent(content)
            overrides = data.setdefault("overrides", {})
            if isinstance(overrides, dict):
                overrides[finding.package_name] = fixed
                trailing = "\n" if content.endswith("\n") else ""
                after = json.dumps(data, indent=indent) + trailing
                diff = _unified_diff(path, content, after)
                return PatchResult(
                    target_file=path,
                    patch_diff=diff,
                    patch_verified=bool(diff),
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
        patch_verified=False,
        note=f"No matching go.mod supplied; run 'go get {finding.package_name}@{v_fixed} && go mod tidy' to apply.",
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
        after = f"# Upgrade {finding.package_name} to {fixed} using your base image package manager (apk/apt)\n"
        return PatchResult(
            target_file=target,
            patch_diff=_unified_diff(target, before, after),
            patch_verified=False,
            note=f"No Dockerfile supplied in bundle; cannot confirm Alpine vs Debian package manager for {finding.package_name} ({fixed}).",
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


def _rewrite_terraform_blocks(
    content: str,
    target_resource: str,
    transform: Callable[[str], str],
    *,
    allow_related_block: bool = False,
) -> str:
    """Apply transform only inside matching HCL resource blocks to avoid collateral edits."""
    lines = content.splitlines(keepends=True)
    target = target_resource.strip().lower()
    has_explicit = bool(re.match(r"^[a-z0-9_]+\.[a-z0-9_-]+$", target))
    if not has_explicit:
        return transform(content)

    out: list[str] = []
    idx = 0
    while idx < len(lines):
        m = TF_RESOURCE_HEADER_RE.match(lines[idx])
        if not m:
            out.append(lines[idx])
            idx += 1
            continue

        res_id = f"{m.group(1)}.{m.group(2)}".lower()
        res_name = m.group(2).lower()
        target_name = target.split(".", 1)[1]
        matches = res_id == target or (
            allow_related_block and res_name.startswith(target_name) and m.group(1).lower().startswith("aws_s3_bucket")
        )
        # Collect brace-balanced resource block
        block_lines = [lines[idx]]
        depth = lines[idx].count("{") - lines[idx].count("}")
        idx += 1
        while idx < len(lines) and depth > 0:
            block_lines.append(lines[idx])
            depth += lines[idx].count("{") - lines[idx].count("}")
            idx += 1
        block_text = "".join(block_lines)
        out.append(transform(block_text) if matches else block_text)

    return "".join(out)


def _patch_terraform(finding: RawFinding, files: dict[str, str]) -> PatchResult:
    candidates = [
        (path, content) for path, content in files.items() if path.lower().endswith(".tf")
    ]
    desc_low = f"{finding.cve_id} {finding.title} {finding.description} {finding.package_name}".lower()

    for path, content in candidates:
        after = content
        note = ""
        verified = True

        if re.search(r"\b(?:0\.0\.0\.0|ingress|security[\s_]+group|ssh|avd-aws-0107)\b", desc_low):
            def _harden_ingress(block: str) -> str:
                updated = re.sub(
                    r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]',
                    'cidr_blocks = ["10.0.0.0/8"] # TODO: replace with approved VPN/bastion CIDR',
                    block,
                )
                return re.sub(
                    r'ipv6_cidr_blocks\s*=\s*\[\s*"::/0"\s*\]',
                    "ipv6_cidr_blocks = []",
                    updated,
                )

            after = _rewrite_terraform_blocks(content, finding.package_name, _harden_ingress)
            verified = "# TODO:" not in after
            note = (
                f"Scoped ingress CIDR hardening to {finding.package_name} in {path}. "
                "Replace placeholder 10.0.0.0/8 CIDR with your approved source range before apply."
            )
        elif re.search(r"\b(?:encrypt(?:ed|ion)?|storage_encrypted|kms|avd-aws-0065|avd-aws-0080)\b", desc_low):
            def _harden_enc(block: str) -> str:
                updated = re.sub(r"storage_encrypted\s*=\s*false", "storage_encrypted = true", block, flags=re.IGNORECASE)
                return re.sub(r"enable_key_rotation\s*=\s*false", "enable_key_rotation = true", updated, flags=re.IGNORECASE)

            after = _rewrite_terraform_blocks(content, finding.package_name, _harden_enc)
            note = f"Enabled encryption-at-rest and/or KMS key rotation for {finding.package_name} in {path}."
        elif re.search(r"\b(?:s3|bucket|public|acl|avd-aws-0086|avd-aws-0087)\b", desc_low):
            def _harden_s3(block: str) -> str:
                updated = re.sub(r'acl\s*=\s*"public-read(?:-write)?"', 'acl = "private"', block, flags=re.IGNORECASE)
                updated = re.sub(r"block_public_acls\s*=\s*false", "block_public_acls = true", updated, flags=re.IGNORECASE)
                return re.sub(r"block_public_policy\s*=\s*false", "block_public_policy = true", updated, flags=re.IGNORECASE)

            after = _rewrite_terraform_blocks(
                content,
                finding.package_name,
                _harden_s3,
                allow_related_block=True,
            )
            note = f"Disabled public ACLs and enabled S3 public access block flags for {finding.package_name} in {path}."

        if after != content:
            return PatchResult(
                target_file=path,
                patch_diff=_unified_diff(path, content, after),
                patch_verified=verified,
                note=note,
            )

    return PatchResult(
        target_file=finding.target_file or "main.tf",
        patch_diff="",
        patch_verified=False,
        note="Manual Terraform review required: no safe deterministic pattern matched this IaC finding.",
    )
