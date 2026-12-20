"""Realistic CVE/GHSA/AVD advisory seed corpus and enterprise scan scenarios."""

from __future__ import annotations

import json
from typing import Any

SEED_ADVISORIES: list[dict[str, Any]] = [
    {
        "cve_id": "CVE-2024-47874",
        "ecosystem": "pypi",
        "package_name": "starlette",
        "affected_range": "<0.40.0",
        "fixed_version": "0.40.0",
        "cvss_score": 8.7,
        "epss_score": 0.68,
        "severity": "HIGH",
        "title": "Starlette multipart form memory exhaustion DoS",
        "summary": "Unbounded multipart/form-data fields processed by Starlette allow remote attackers to exhaust memory and stall FastAPI workers.",
        "breaking_notes": "Adds max_part_size and max_fields defaults (1 MB / 1000 fields). Verify large file upload endpoints.",
        "migration_steps": "Upgrade starlette to >=0.40.0 and configure explicit max_part_size on multipart endpoints if uploads exceed 1 MB.",
        "references": ["https://github.com/encode/starlette/security/advisories/GHSA-f96h-pmfr-66vw"],
    },
    {
        "cve_id": "CVE-2024-35195",
        "ecosystem": "pypi",
        "package_name": "requests",
        "affected_range": "<2.32.0",
        "fixed_version": "2.32.2",
        "cvss_score": 5.6,
        "epss_score": 0.31,
        "severity": "MEDIUM",
        "title": "Requests Session TLS verification bypass across reused connections",
        "summary": "When a Session first sends a request with verify=False, subsequent requests to the same host can skip TLS certificate verification.",
        "breaking_notes": "Requires urllib3>=1.21.1,<3. Pin 2.32.2+ to avoid the 2.32.0 Docker socket regression.",
        "migration_steps": "Bump requests to 2.32.2 and run integration tests against HTTPS endpoints with custom CA bundles.",
        "references": ["https://github.com/psf/requests/security/advisories/GHSA-9wx4-h78v-vm56"],
    },
    {
        "cve_id": "CVE-2024-37891",
        "ecosystem": "pypi",
        "package_name": "urllib3",
        "affected_range": "<2.2.2",
        "fixed_version": "2.2.2",
        "cvss_score": 4.4,
        "epss_score": 0.14,
        "severity": "MEDIUM",
        "title": "urllib3 Proxy-Authorization header leak across cross-origin redirects",
        "summary": "Redirect handling in urllib3 does not strip the Proxy-Authorization header when following redirects to a different origin.",
        "breaking_notes": "Compatible minor upgrade within 2.x. Check custom retry hooks that inspect Proxy-Authorization.",
        "migration_steps": "Upgrade urllib3 to >=2.2.2 and verify outbound proxy redirect tests.",
        "references": ["https://github.com/urllib3/urllib3/security/advisories/GHSA-34jh-p97f-mpxf"],
    },
    {
        "cve_id": "CVE-2024-26130",
        "ecosystem": "pypi",
        "package_name": "cryptography",
        "affected_range": "<42.0.4",
        "fixed_version": "42.0.4",
        "cvss_score": 7.5,
        "epss_score": 0.42,
        "severity": "HIGH",
        "title": "cryptography PKCS12 serialization NULL pointer dereference",
        "summary": "Calling pkcs12.serialize_key_and_certificates with mismatched certificate and key parameters triggers a NULL pointer crash.",
        "breaking_notes": "Drops OpenSSL 1.1.0 compatibility in manylinux wheels; verify runtime OpenSSL version.",
        "migration_steps": "Upgrade cryptography to 42.0.4 or later and re-run mTLS certificate export tests.",
        "references": ["https://github.com/pyca/cryptography/security/advisories/GHSA-6vqw-3v5j-54x4"],
    },
    {
        "cve_id": "CVE-2024-34064",
        "ecosystem": "pypi",
        "package_name": "jinja2",
        "affected_range": "<3.1.4",
        "fixed_version": "3.1.4",
        "cvss_score": 6.1,
        "epss_score": 0.29,
        "severity": "MEDIUM",
        "title": "Jinja2 xmlattr filter attribute injection XSS",
        "summary": "The xmlattr filter accepts keys containing whitespace or slashes, letting untrusted keys inject HTML attributes.",
        "breaking_notes": "Keys with whitespace or control characters now raise ValueError instead of rendering.",
        "migration_steps": "Upgrade jinja2 to 3.1.4 and sanitize any dynamic attribute dictionaries passed to xmlattr.",
        "references": ["https://github.com/pallets/jinja/security/advisories/GHSA-h75v-3vvj-5mfj"],
    },
    {
        "cve_id": "CVE-2024-28180",
        "ecosystem": "pypi",
        "package_name": "python-jose",
        "affected_range": "<3.4.0",
        "fixed_version": "3.4.0",
        "cvss_score": 7.5,
        "epss_score": 0.56,
        "severity": "HIGH",
        "title": "python-jose JWE decompression bomb DoS",
        "summary": "Unbounded decompression of attacker-supplied JWE tokens allows memory exhaustion in JWT authentication middleware.",
        "breaking_notes": "Tightens accepted JWE header compression limits.",
        "migration_steps": "Upgrade python-jose to 3.4.0 and confirm token size ceilings at the API gateway.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-28180"],
    },
    {
        "cve_id": "CVE-2024-45337",
        "ecosystem": "go",
        "package_name": "golang.org/x/crypto",
        "affected_range": "<0.31.0",
        "fixed_version": "0.31.0",
        "cvss_score": 9.1,
        "epss_score": 0.84,
        "severity": "CRITICAL",
        "title": "golang.org/x/crypto SSH PublicKeyCallback authorization bypass",
        "summary": "SSH servers relying on PublicKeyCallback order can misapply permissions when clients offer multiple keys.",
        "breaking_notes": "Use Permissions.Extensions to bind key identity explicitly during handshake.",
        "migration_steps": "Upgrade golang.org/x/crypto to v0.31.0 and store verified key fingerprints inside ServerConfig permissions.",
        "references": ["https://pkg.go.dev/vuln/GO-2024-3321"],
    },
    {
        "cve_id": "CVE-2023-44487",
        "ecosystem": "go",
        "package_name": "golang.org/x/net",
        "affected_range": "<0.17.0",
        "fixed_version": "0.23.0",
        "cvss_score": 7.5,
        "epss_score": 0.94,
        "severity": "HIGH",
        "title": "HTTP/2 rapid reset DoS mitigation in reverse proxy and net/http",
        "summary": "Rapid stream creation followed by RST_STREAM frames exhausts worker CPU and goroutines in HTTP/2 servers.",
        "breaking_notes": "Go 1.21+ enforces stricter concurrent reset rate bounds.",
        "migration_steps": "Upgrade golang.org/x/net to v0.23.0 or newer and configure MaxConcurrentStreams on public listeners.",
        "references": ["https://nvd.nist.gov/vuln/detail/CVE-2023-44487"],
    },
    {
        "cve_id": "CVE-2024-4068",
        "ecosystem": "npm",
        "package_name": "braces",
        "affected_range": "<3.0.3",
        "fixed_version": "3.0.3",
        "cvss_score": 7.5,
        "epss_score": 0.12,
        "severity": "HIGH",
        "title": "braces uncontrolled resource consumption via deeply nested patterns",
        "summary": "Unbalanced brace patterns trigger excessive memory allocation during glob expansion in build tooling.",
        "breaking_notes": "Adds maxLength limit enforcement.",
        "migration_steps": "Upgrade braces to 3.0.3 or override transitive dev tooling dependencies.",
        "references": ["https://github.com/advisories/GHSA-grv7-fg5c-xmjg"],
    },
    {
        "cve_id": "CVE-2024-39338",
        "ecosystem": "npm",
        "package_name": "axios",
        "affected_range": "<1.7.4",
        "fixed_version": "1.7.4",
        "cvss_score": 7.5,
        "epss_score": 0.61,
        "severity": "HIGH",
        "title": "axios server-side request forgery via protocol-relative URLs",
        "summary": "Protocol-relative paths combined with baseURL bypass host allowlists and trigger SSRF requests.",
        "breaking_notes": "Minor patch within axios 1.7.x; no public API changes.",
        "migration_steps": "Upgrade axios to 1.7.4 and explicitly validate resolved outbound URL hosts.",
        "references": ["https://github.com/axios/axios/security/advisories/GHSA-jr5f-v2jv-69x6"],
    },
    {
        "cve_id": "CVE-2024-29041",
        "ecosystem": "npm",
        "package_name": "express",
        "affected_range": "<4.19.2",
        "fixed_version": "4.19.2",
        "cvss_score": 6.1,
        "epss_score": 0.36,
        "severity": "MEDIUM",
        "title": "Express open redirect via malformed Location header URL",
        "summary": "res.location and res.redirect pass unencoded URLs that allow open redirects on certain browsers.",
        "breaking_notes": "Strict URL encoding now applies to Location headers.",
        "migration_steps": "Upgrade express to 4.19.2 and verify OAuth callback redirect tests.",
        "references": ["https://github.com/expressjs/express/security/advisories/GHSA-rv95-896h-c2vc"],
    },
    {
        "cve_id": "CVE-2022-23529",
        "ecosystem": "npm",
        "package_name": "jsonwebtoken",
        "affected_range": "<9.0.0",
        "fixed_version": "9.0.0",
        "cvss_score": 7.6,
        "epss_score": 0.72,
        "severity": "HIGH",
        "title": "jsonwebtoken insecure secretOrPublicKey handling leads to RCE risk",
        "summary": "Passing attacker-controlled objects as the verification key invokes arbitrary toString methods.",
        "breaking_notes": "Major version 9.0.0 enforces minimum RSA key size (2048 bits) and restricts algorithm mixing.",
        "migration_steps": "Upgrade jsonwebtoken to 9.0.0 and pin explicit algorithms in jwt.verify options.",
        "references": ["https://github.com/auth0/node-jsonwebtoken/security/advisories/GHSA-27h2-hvpr-p74q"],
    },
    {
        "cve_id": "CVE-2024-6119",
        "ecosystem": "container",
        "package_name": "openssl",
        "affected_range": "<3.1.7-r0",
        "fixed_version": "3.1.7-r0",
        "cvss_score": 7.5,
        "epss_score": 0.48,
        "severity": "HIGH",
        "title": "OpenSSL X.509 certificate name check denial of service",
        "summary": "Malformed X.509 certificates trigger invalid memory reads during TLS handshake validation.",
        "breaking_notes": "Requires container image rebuild to refresh shared libssl libraries.",
        "migration_steps": "Upgrade openssl to 3.1.7-r0 or newer in the runtime Dockerfile stage and redeploy.",
        "references": ["https://openssl-library.org/news/secadv/20240903.txt"],
    },
    {
        "cve_id": "CVE-2024-7264",
        "ecosystem": "container",
        "package_name": "curl",
        "affected_range": "<8.9.1-r0",
        "fixed_version": "8.9.1-r0",
        "cvss_score": 6.5,
        "epss_score": 0.21,
        "severity": "MEDIUM",
        "title": "curl ASN.1 date parser buffer over-read",
        "summary": "Specially crafted TLS server certificates cause an out-of-bounds read in curl ASN.1 parsing.",
        "breaking_notes": "Drop-in package update for Alpine and Debian base layers.",
        "migration_steps": "Upgrade curl to 8.9.1-r0 and remove curl from final runtime stages if unused.",
        "references": ["https://curl.se/docs/CVE-2024-7264.html"],
    },
    {
        "cve_id": "CVE-2024-28219",
        "ecosystem": "pypi",
        "package_name": "pillow",
        "affected_range": "<10.3.0",
        "fixed_version": "10.3.0",
        "cvss_score": 6.7,
        "epss_score": 0.19,
        "severity": "MEDIUM",
        "title": "Pillow buffer overflow in _imagingcms.c",
        "summary": "Using strcpy instead of strncpy in image color profile handling introduces a buffer overflow risk.",
        "breaking_notes": "Drops Python 3.8 compatibility in Pillow 10.x.",
        "migration_steps": "Upgrade pillow to 10.3.0 if image transformations run on user uploads.",
        "references": ["https://github.com/python-pillow/Pillow/security/advisories/GHSA-44wm-f244-xhp3"],
    },
    {
        "cve_id": "AVD-AWS-0107",
        "ecosystem": "terraform",
        "package_name": "aws_security_group",
        "affected_range": "0.0.0.0/0 ingress",
        "fixed_version": "hardened",
        "cvss_score": 9.1,
        "epss_score": 0.77,
        "severity": "CRITICAL",
        "title": "AWS security group ingress open to 0.0.0.0/0",
        "summary": "Security group ingress exposes administrative or service ports to the public internet without CIDR restrictions.",
        "breaking_notes": "Verify corporate bastion or load balancer CIDR blocks before restricting ingress.",
        "migration_steps": "Replace 0.0.0.0/0 CIDR blocks with approved internal subnets or SSM Session Manager access.",
        "references": ["https://avd.aquasec.com/misconfig/aws/ec2/avd-aws-0107/"],
    },
    {
        "cve_id": "AVD-AWS-0086",
        "ecosystem": "terraform",
        "package_name": "aws_s3_bucket",
        "affected_range": "public-read ACL / block_public_acls=false",
        "fixed_version": "hardened",
        "cvss_score": 8.6,
        "epss_score": 0.65,
        "severity": "HIGH",
        "title": "S3 bucket allows public read access",
        "summary": "Bucket ACL or public access block settings allow anonymous callers to list or read stored objects.",
        "breaking_notes": "Move static assets behind CloudFront Origin Access Control if public delivery is intended.",
        "migration_steps": "Set acl = private and enable block_public_acls and block_public_policy.",
        "references": ["https://avd.aquasec.com/misconfig/aws/s3/avd-aws-0086/"],
    },
    {
        "cve_id": "AVD-AWS-0065",
        "ecosystem": "terraform",
        "package_name": "aws_kms_key",
        "affected_range": "enable_key_rotation=false",
        "fixed_version": "hardened",
        "cvss_score": 6.4,
        "epss_score": 0.16,
        "severity": "MEDIUM",
        "title": "Database or KMS key missing encryption and rotation",
        "summary": "Disabling storage encryption or automatic KMS key rotation exposes persistent backups to offline compromise.",
        "breaking_notes": "Enabling storage_encrypted on an existing RDS instance triggers snapshot migration.",
        "migration_steps": "Set storage_encrypted = true and enable_key_rotation = true in Terraform configuration.",
        "references": ["https://avd.aquasec.com/misconfig/aws/kms/avd-aws-0065/"],
    },
]


def _fintech_gateway_scenario() -> dict[str, Any]:
    files = {
        "requirements.txt": (
            "fastapi==0.115.0\n"
            "starlette==0.38.6\n"
            "cryptography==42.0.1\n"
            "requests==2.31.0\n"
            "jinja2==3.1.3\n"
            "pytest==8.3.2\n"
            "ruff==0.6.4\n"
        ),
        "app/main.py": (
            "from fastapi import FastAPI, UploadFile\n"
            "from starlette.requests import Request\n"
            "import requests\n"
            "from cryptography.hazmat.primitives.serialization import pkcs12\n\n"
            "app = FastAPI(title='FinTech API Gateway')\n\n"
            "@app.post('/webhooks/upload')\n"
            "async def upload_receipt(request: Request, file: UploadFile):\n"
            "    data = await file.read()\n"
            "    return {'bytes': len(data)}\n\n"
            "@app.get('/health')\n"
            "def health():\n"
            "    return {'ok': True, 'requests': requests.__version__, 'pkcs12': bool(pkcs12)}\n"
        ),
        "Dockerfile": (
            "FROM python:3.12-alpine3.20\n"
            "WORKDIR /app\n"
            "COPY requirements.txt .\n"
            "RUN pip install --no-cache-dir -r requirements.txt\n"
            "COPY app/ ./app/\n"
            "EXPOSE 8080\n"
            'CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]\n'
        ),
    }
    trivy_payload = {
        "SchemaVersion": 2,
        "ArtifactName": "fintech-api-gateway:1.4.2",
        "Results": [
            {
                "Target": "requirements.txt",
                "Type": "pip",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-47874",
                        "PkgName": "starlette",
                        "InstalledVersion": "0.38.6",
                        "FixedVersion": "0.40.0",
                        "Severity": "HIGH",
                        "Title": "Starlette multipart form memory exhaustion",
                        "CVSS": {"nvd": {"V3Score": 8.7}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-26130",
                        "PkgName": "cryptography",
                        "InstalledVersion": "42.0.1",
                        "FixedVersion": "42.0.4",
                        "Severity": "HIGH",
                        "Title": "cryptography PKCS12 NULL pointer dereference",
                        "CVSS": {"nvd": {"V3Score": 7.5}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-35195",
                        "PkgName": "requests",
                        "InstalledVersion": "2.31.0",
                        "FixedVersion": "2.32.2",
                        "Severity": "MEDIUM",
                        "Title": "Requests Session TLS verify bypass",
                        "CVSS": {"nvd": {"V3Score": 5.6}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-37891",
                        "PkgName": "urllib3",
                        "InstalledVersion": "2.2.1",
                        "FixedVersion": "2.2.2",
                        "Severity": "MEDIUM",
                        "Title": "urllib3 Proxy-Authorization leak across redirects",
                        "CVSS": {"nvd": {"V3Score": 4.4}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-34064",
                        "PkgName": "jinja2",
                        "InstalledVersion": "3.1.3",
                        "FixedVersion": "3.1.4",
                        "Severity": "MEDIUM",
                        "Title": "Jinja2 xmlattr XSS",
                        "CVSS": {"nvd": {"V3Score": 6.1}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-28219",
                        "PkgName": "pillow",
                        "InstalledVersion": "10.3.0",
                        "FixedVersion": "10.3.0",
                        "Severity": "MEDIUM",
                        "Title": "Pillow _imagingcms buffer overflow (already patched check)",
                        "CVSS": {"nvd": {"V3Score": 6.7}},
                    },
                ],
            },
            {
                "Target": "Dockerfile",
                "Type": "alpine",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-6119",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.1.6-r0",
                        "FixedVersion": "3.1.7-r0",
                        "Severity": "HIGH",
                        "Title": "OpenSSL X.509 certificate check DoS",
                        "CVSS": {"nvd": {"V3Score": 7.5}},
                    },
                    {
                        "VulnerabilityID": "CVE-2024-7264",
                        "PkgName": "curl",
                        "InstalledVersion": "8.8.0-r0",
                        "FixedVersion": "8.9.1-r0",
                        "Severity": "MEDIUM",
                        "Title": "curl ASN.1 buffer over-read",
                        "CVSS": {"nvd": {"V3Score": 6.5}},
                    },
                ],
            },
        ],
    }
    return {
        "key": "fintech-gateway",
        "name": "FinTech API Gateway",
        "description": "Trivy scan for a Python FastAPI payment gateway with Dockerfile base layer CVEs and an already-patched finding.",
        "scanner_format": "trivy",
        "scanner_payload": json.dumps(trivy_payload, indent=2),
        "files": files,
    }


def _banking_auth_scenario() -> dict[str, Any]:
    files = {
        "package.json": json.dumps(
            {
                "name": "banking-auth-service",
                "version": "2.3.1",
                "dependencies": {
                    "express": "^4.18.2",
                    "axios": "^1.6.8",
                    "jsonwebtoken": "8.5.1",
                },
                "devDependencies": {
                    "braces": "3.0.2",
                    "eslint": "^9.0.0",
                },
            },
            indent=2,
        )
        + "\n",
        "src/server.ts": (
            'import express from "express";\n'
            'import axios from "axios";\n'
            'import jwt from "jsonwebtoken";\n\n'
            "export const app = express();\n"
            'app.post("/token/verify", async (req, res) => {\n'
            '  const upstream = await axios.get("https://jwks.internal.example/keys");\n'
            '  const decoded = jwt.verify(req.body.token, upstream.data.pem);\n'
            "  res.json({ decoded });\n"
            "});\n"
        ),
    }
    cyclonedx_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"bom-ref": "pkg:npm/jsonwebtoken@8.5.1", "name": "jsonwebtoken", "version": "8.5.1", "purl": "pkg:npm/jsonwebtoken@8.5.1"},
            {"bom-ref": "pkg:npm/axios@1.6.8", "name": "axios", "version": "1.6.8", "purl": "pkg:npm/axios@1.6.8"},
            {"bom-ref": "pkg:npm/express@4.18.2", "name": "express", "version": "4.18.2", "purl": "pkg:npm/express@4.18.2"},
            {"bom-ref": "pkg:npm/braces@3.0.2", "name": "braces", "version": "3.0.2", "purl": "pkg:npm/braces@3.0.2"},
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2022-23529",
                "description": "jsonwebtoken insecure key verification",
                "ratings": [{"score": 7.6, "severity": "high"}],
                "recommendation": "Upgrade to version 9.0.0",
                "affects": [{"ref": "pkg:npm/jsonwebtoken@8.5.1"}],
            },
            {
                "id": "CVE-2024-39338",
                "description": "axios SSRF via protocol-relative URLs",
                "ratings": [{"score": 7.5, "severity": "high"}],
                "recommendation": "Upgrade to version 1.7.4",
                "affects": [{"ref": "pkg:npm/axios@1.6.8"}],
            },
            {
                "id": "CVE-2024-29041",
                "description": "express open redirect in res.location",
                "ratings": [{"score": 6.1, "severity": "medium"}],
                "recommendation": "Upgrade to version 4.19.2",
                "affects": [{"ref": "pkg:npm/express@4.18.2"}],
            },
            {
                "id": "CVE-2024-4068",
                "description": "braces memory exhaustion in dev tooling",
                "ratings": [{"score": 7.5, "severity": "high"}],
                "recommendation": "Upgrade to version 3.0.3",
                "affects": [{"ref": "pkg:npm/braces@3.0.2"}],
            },
        ],
    }
    return {
        "key": "banking-auth",
        "name": "Banking Auth Service",
        "description": "CycloneDX 1.5 SBOM for a Node.js identity service separating runtime JWT/SSRF risk from dev-only glob tooling.",
        "scanner_format": "cyclonedx",
        "scanner_payload": json.dumps(cyclonedx_payload, indent=2),
        "files": files,
    }


def _terraform_cloud_scenario() -> dict[str, Any]:
    files = {
        "main.tf": (
            'resource "aws_security_group" "admin_sg" {\n'
            '  name = "prod-admin-sg"\n'
            "  ingress {\n"
            "    from_port   = 22\n"
            "    to_port     = 22\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n\n"
            'resource "aws_s3_bucket" "audit_archive" {\n'
            '  bucket = "corp-audit-archive"\n'
            '  acl    = "public-read"\n'
            "}\n\n"
            'resource "aws_s3_bucket_public_access_block" "audit_archive_block" {\n'
            "  bucket              = aws_s3_bucket.audit_archive.id\n"
            "  block_public_acls   = false\n"
            "  block_public_policy = false\n"
            "}\n\n"
            'resource "aws_kms_key" "ledger_key" {\n'
            '  description         = "Ledger encryption key"\n'
            "  enable_key_rotation = false\n"
            "}\n"
        ),
    }
    sarif_payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "trivy-iac",
                        "rules": [
                            {
                                "id": "AVD-AWS-0107",
                                "shortDescription": {"text": "Security group ingress open to 0.0.0.0/0"},
                                "properties": {"security-severity": "9.1"},
                            },
                            {
                                "id": "AVD-AWS-0086",
                                "shortDescription": {"text": "S3 bucket allows public read ACL"},
                                "properties": {"security-severity": "8.6"},
                            },
                            {
                                "id": "AVD-AWS-0065",
                                "shortDescription": {"text": "KMS key rotation disabled"},
                                "properties": {"security-severity": "6.4"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "AVD-AWS-0107",
                        "level": "error",
                        "message": {"text": "AVD-AWS-0107 Package: aws_security_group.admin_sg exposes SSH port 22 to 0.0.0.0/0"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.tf"}, "region": {"startLine": 7}}}],
                    },
                    {
                        "ruleId": "AVD-AWS-0086",
                        "level": "error",
                        "message": {"text": "AVD-AWS-0086 Package: aws_s3_bucket.audit_archive configured with public-read ACL"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.tf"}, "region": {"startLine": 13}}}],
                    },
                    {
                        "ruleId": "AVD-AWS-0065",
                        "level": "warning",
                        "message": {"text": "AVD-AWS-0065 Package: aws_kms_key.ledger_key has enable_key_rotation set to false"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "main.tf"}, "region": {"startLine": 24}}}],
                    },
                ],
            }
        ],
    }
    return {
        "key": "terraform-cloud",
        "name": "Terraform Cloud Infra",
        "description": "SARIF 2.1.0 infrastructure scan targeting open SSH security groups, public S3 ACLs, and KMS key rotation.",
        "scanner_format": "sarif",
        "scanner_payload": json.dumps(sarif_payload, indent=2),
        "files": files,
    }


SCENARIOS: dict[str, dict[str, Any]] = {
    "fintech-gateway": _fintech_gateway_scenario(),
    "banking-auth": _banking_auth_scenario(),
    "terraform-cloud": _terraform_cloud_scenario(),
}
