# `vulnrag`: Architecture, Engineering and Vercel Deployment Master Plan

> Agentic AppSec vulnerability triage, static reachability correlation, and remediation copilot built with Python 3.12, FastAPI, LangGraph, PostgreSQL (`pgvector` + `tsvector`), and Next.js.
> Target positioning: AI Security Engineer, DevSecOps AI Architect, Agentic RAG Developer.
> Workflow scope: Connects scanner outputs (Trivy JSON, SARIF 2.1.0, CycloneDX SBOM) and codebase manifests (`Dockerfile`, `package.json`, `requirements.txt`, Terraform HCL) to hybrid CVE/NVD advisory search and human-approved remediation diffs.

## 1. Executive summary and positioning

### 1.1 Engineering problem

Engineering and AppSec teams running Trivy, Snyk, or Dependabot review large alert queues where raw CVSS severity fails to reflect production exposure:

1. Alert fatigue without reachability: A `CRITICAL` CVSS 9.8 advisory in a transitive dev-only package or an unimported library creates noisy tickets, while a `HIGH` CVE reachable from an exposed FastAPI route or an open Terraform security group rule waits unpatched.
2. Disconnected advisories and code context: Scanners emit flat CVE identifiers such as `CVE-2024-45337` without mapping them to the exact `Dockerfile`, `requirements.txt`, `package.json`, or Terraform resource where remediation happens.
3. Unsafe automatic upgrades: Blindly bumping major versions breaks APIs unless the triage engine verifies fixed versions, checks SemVer/PEP 440 ordering, surfaces migration caveats, and requires human approval before export or webhook notification.

### 1.2 Ecosystem positioning across public repositories (0% overlap)

Every companion repository listed below is public on GitHub and handles a separate operational boundary:

| Companion Repository | Primary Responsibility | Boundary vs `vulnrag` |
| --- | --- | --- |
| [layerscope](https://github.com/alexandrmotologa/layerscope) | OCI and Docker container layer inspector, intermediate secret auditor, multi-arch diffing, SBOM export, and image squashing | Inspects container image layers and exports artifacts; does not ingest Trivy/SARIF findings, compute EPSS reachability, search CVE advisories via `pgvector`, or generate patch diffs |
| [tofuforge](https://github.com/alexandrmotologa/tofuforge) | Interactive Terraform and OpenTofu plan visualizer, blast-radius inspector, and destruction guard | Audits Terraform plan JSON before apply; does not ingest package CVEs, CycloneDX SBOMs, or run hybrid advisory RAG |
| [secretshield](https://github.com/alexandrmotologa/secretshield) | Outbound credential proxy, dynamic token broker, and static secret scanner | Protects API credentials at runtime and in CI; does not triage dependency CVEs or generate upgrade diffs |
| [incidentpilot](https://github.com/alexandrmotologa/incidentpilot) | On-call runtime outage responder and log/trace/git correlator in Go | Investigates live crashes and latency spikes; does not parse SBOM/SARIF/Trivy or map CVEs to manifest patches |
| [auditforge](https://github.com/alexandrmotologa/auditforge) | Immutable Blake3 Merkle DAG audit log daemon and compliance ledger | Stores tamper-evident audit chains; does not perform vulnerability reachability scoring or CVE RAG |
| [n8nflow-guard](https://github.com/alexandrmotologa/n8nflow-guard) | Static analysis linter in Go for n8n workflow JSON with SARIF output | Lints n8n workflows and produces SARIF; does not consume external scanner reports or synthesize remediation diffs |
| [governmesh](https://github.com/alexandrmotologa/governmesh) | AIBOM generator and EU AI Act / ISO 42001 compliance scanner in Go | Checks AI governance compliance; does not triage software package CVEs, EPSS scores, or IaC hardening |
| [reviewforge](https://github.com/alexandrmotologa/reviewforge) | AST-based pull request reviewer for OWASP patterns and unit test synthesis | Reviews git PR diffs; does not ingest Trivy/CycloneDX SBOMs or run LangGraph CVE triage pipelines |
| [tenantrag](https://github.com/alexandrmotologa/tenantrag) | Multi-tenant RAG gateway with PostgreSQL RLS, `pgvector` HNSW, and `tsvector` RRF | General document gateway demonstrating tenant isolation; contains no AppSec parsers, reachability logic, or patch engine |
| [temporag](https://github.com/alexandrmotologa/temporag) | Bi-temporal versioned RAG engine using PostgreSQL `daterange` GiST and `pgvector` | Tracks valid-time policy versions; does not parse scanner formats or score vulnerability exposure |
| [sqlrag](https://github.com/alexandrmotologa/sqlrag) | Dual-plane Text-to-SQL router (PostgreSQL/MySQL AST guard) plus entity-scoped `pgvector` | Routes business SQL and contract queries; unrelated to AppSec vulnerability remediation |
| [ragdoctor](https://github.com/alexandrmotologa/ragdoctor) | RAG knowledge-rot auditor for contradictions, dead chunks, and chunking A/B tests | Audits retrieval corpus quality; does not triage CVEs or generate dependency patches |
| `vulnrag` (this repository) | Agentic SecOps and vulnerability remediation RAG workbench combining Trivy/SARIF/CycloneDX ingestion, `pgvector` CVE/NVD hybrid search, static manifest/Terraform reachability scoring, LangGraph triage state graph, and human-approved remediation diffs | Dedicated AppSec CVE ingestion, reachability, advisory RAG, and patch workbench |

### 1.3 GitHub metadata and demo workflow

- GitHub topics (14 topics across 4 dimensions):
  - Primary domain: `appsec`, `devsecops`, `vulnerability-management`, `agentic-rag`
  - Protocols and formats: `sarif`, `cyclonedx`, `trivy`, `pgvector`
  - Engineering patterns: `reachability-analysis`, `langgraph`, `human-in-the-loop`
  - Stack and category: `python`, `fastapi`, `nextjs`
- Core walkthrough: Load or paste a real Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM bundle with optional `requirements.txt`, `package.json`, `Dockerfile`, `main.tf`, and runtime source snippets. `vulnrag` parses every finding, checks static import/exposure reachability, computes exploitability priority (`CVSS`, `EPSS`, and exposure weight), retrieves matching CVE advisory records through hybrid `pgvector` + `tsvector` Reciprocal Rank Fusion (RRF), produces unified remediation diffs grounded in verified fixed versions, and blocks export or webhook dispatch until a human reviewer approves the patch.

## 2. System architecture

```text
+-----------------------------------------------------------------------+
|       Next.js AppSec Advisory and Remediation Workbench (src/app/)    |
|   Triage Matrix -> Reachability Panel -> Patch Diff and Approval Gate |
+-----------------------------------------------------------------------+
                                   |
                         REST JSON (/api/*)
                                   v
+-----------------------------------------------------------------------+
|         Python 3.12 FastAPI + LangGraph SecOps Engine (vulnrag/)      |
|                                                                       |
|  +-------------------------------+   +-----------------------------+  |
|  | Scanner and Manifest Parsers  |-->| Reachability and Risk Engine|  |
|  | - Trivy JSON / SARIF 2.1.0    |   | - Runtime vs dev scope      |  |
|  | - CycloneDX SBOM JSON         |   | - Python AST / JS import    |  |
|  | - Dockerfile & Terraform HCL  |   | - Composite CVSS+EPSS score |  |
|  +-------------------------------+   +-----------------------------+  |
|                                                    |                  |
|                                                    v                  |
|  +-----------------------------------------------------------------+  |
|  |          LangGraph CVE Triage and Remediation StateGraph        |  |
|  |  [ingest] -> [reachability_check] -> [cve_rag_lookup]           |  |
|  |           -> [patch_synthesizer]  -> [security_gate]            |  |
|  +-----------------------------------------------------------------+  |
+-------------------------------------|---------------------------------+
                                      |
                                      v
+-----------------------------------------------------------------------+
|   PostgreSQL (vulnrag_* with pgvector HNSW and tsvector GIN, RLS)     |
|   + SQLite WAL local persistence when running offline                 |
+-----------------------------------------------------------------------+
```

## 3. Mathematical, algorithmic, and security specifications

### 3.1 Composite exploitability and reachability priority formula

Raw CVSS ignores whether a vulnerable library is imported, exposed via a port, or limited to test tooling. For finding $f$ matching package $p$ and advisory $a$:

1. Exposure multiplier ($E_f$):
   - `1.00`: Direct runtime dependency imported in supplied source code, exposed via a `Dockerfile` `EXPOSE` directive or base image `FROM` line, or referenced by a public `ingress` (`0.0.0.0/0` / `::/0`) rule in Terraform HCL.
   - `0.65`: Transitive runtime dependency, or direct runtime dependency without import evidence when runtime code is provided (or misconfiguration with restricted CIDR).
   - `0.25`: Dev/test-only dependency (`devDependencies`, `pytest`, `ruff`, `eslint`, `black`, `mypy`, `vitest`, `jest`, or optional `dev` group), or unreferenced base-layer utility binary.
2. EPSS normalization:
   - Raw EPSS values fall in `[0.0, 1.0]`. Because real-world EPSS distributions are heavily skewed, values are mapped conservatively via `epss_norm = min(1.0, max(0.0, epss_score ** 0.5))` so high-probability active exploits (for example EPSS `0.64 -> 0.80`) separate cleanly from near-zero probability CVEs (`0.01 -> 0.10`) without inflating noise. When an advisory omits EPSS, the default fallback is `0.05` and marked as estimated.
3. Effective risk score (`0..100`):
   `PriorityScore(f) = round((0.45 * (CVSS / 10.0) + 0.55 * epss_norm) * E_f * 100, 1)`
4. Triage bucket routing:
   - `immediate_patch`: `PriorityScore >= 70.0` (or `CVSS >= 9.0` with `E_f == 1.00` and `EPSS >= 0.25`).
   - `scheduled_upgrade`: `40.0 <= PriorityScore < 70.0`.
   - `suppressed_noise`: `PriorityScore < 40.0` (always logged with explicit reachability evidence so teams can audit why it was suppressed).

### 3.2 Hybrid CVE advisory RAG (`pgvector` + `tsvector` RRF)

- Advisory records store `cve_id`, `ecosystem`, `package_name`, `affected_range`, `fixed_version`, `cvss_score`, `epss_score`, `severity`, `title`, `summary`, `breaking_notes`, and `migration_steps`.
- Every advisory carries a deterministic 384-dimensional normalized embedding generated from hashed character/word n-grams plus explicit token weighting for CVE identifiers, ecosystems, package names, and CWE/vulnerability terms. This guarantees reproducible offline embeddings and identical vector dimensions in both PostgreSQL `pgvector(384)` HNSW and SQLite local cosine scoring.
- Retrieval merges top vector cosine candidates and top full-text (`tsvector` GIN in Postgres, FTS5/BM25-style lexical overlap in SQLite) candidates with Reciprocal Rank Fusion: `RRF(d) = sum(1 / (60 + rank_i(d)))`.
- Exact lookups such as `CVE-2024-45337` or `golang.org/x/crypto` receive clean lexical boosting while symptom queries such as "HTTP/2 rapid reset DoS mitigation" surface relevant advisories semantically.

### 3.3 Deterministic patch and unified diff synthesizer

- Version checks use PEP 440 parsing (`packaging.version`) and SemVer normalization (stripping leading `v`, handling pre-releases and build metadata, and rejecting non-monotonic downgrades) so `2.10.0 > 2.9.0` is never misclassified.
- Unified diffs are computed with Python `difflib.unified_diff` directly against the actual uploaded or seeded manifest lines:
  - `requirements.txt` / `requirements-dev.txt`: updates exact version pins (`==`, `>=`, `~=`) while preserving extras, inline comments, and markers.
  - `package.json`: updates `dependencies` or `devDependencies` version ranges while keeping JSON formatting intact.
  - `Dockerfile`: updates `FROM image:tag` base image tags (or Alpine/Debian package pin hints) deterministically.
  - Terraform (`.tf`): hardens `aws_security_group` ingress `0.0.0.0/0` blocks, enables `aws_s3_bucket_public_access_block`, enforces KMS encryption attributes, or toggles `storage_encrypted = true` without inventing unsupported resource blocks.
- When no verified `fixed_version` exists in the scanner output or advisory corpus, the patch synthesizer refuses to fabricate a version number and emits an explicit mitigation note (`patch_verified: false`).
- Optional LLM rationale layer (Gemini REST API when `GEMINI_API_KEY` is configured) explains blast radius and upgrade caveats under strict Pydantic validation. When the key is absent, times out, or fails schema validation, the deterministic rationale engine completes the run cleanly with `rationale_source = "deterministic"`.

### 3.4 Storage schema (`vulnrag_*` and SQLite WAL fallback)

- `vulnrag_workspaces`: workspace registry with isolated `workspace_id`.
- `vulnrag_advisories`: CVE/GHSA/OSV corpus with `embedding vector(384)`, generated `tsv tsvector`, HNSW cosine index, and GIN full-text index.
- `vulnrag_scans`: scan summary, scanner format, raw vs reachable vs suppressed counts, approval counters, and uploaded manifest bundle metadata.
- `vulnrag_findings`: per-finding reachability status, composite score, triage bucket, evidence locations JSON, advisory grounding, unified patch diff, HITL approval metadata, and LangGraph execution trace.
- `vulnrag_audit_log`: append-only event log covering scan ingestion, advisory additions, patch approvals/deferrals, report exports, and webhook attempts.
- `vulnrag_rate_limits`: fixed-window atomic rate limiter paired with `vulnrag_consume_rate_limit`.

### 3.5 Edge cases and security guardrails

1. Untrusted payloads: strict Pydantic validation, UTF-8 decoding checks, upload cap (`2 MB` total payload, `500` findings max per scan, `100` files max in a manifest bundle), returning structured `422` / `413` responses.
2. Duplicate findings across formats: deduplicated by `(cve_id, normalized_package_name, installed_version, target_file)` while merging evidence locations and retaining the highest confidence advisory metadata.
3. Scoped package name normalization: normalizes Python PEP 503 names (`Requests_Toolbelt` vs `requests-toolbelt`), npm scoped packages (`@babel/core`), Go module paths, and Alpine/Debian OS packages.
4. Already-patched findings: if `installed_version >= fixed_version` under PEP 440 / SemVer comparison, the finding is flagged `already_fixed` with `exposure_weight = 0.0` and routed to `suppressed_noise`.
5. No code execution: `requirements.txt`, `package.json`, `Dockerfile`, `.tf`, `.py`, `.ts`, and `.js` artifacts are analyzed statically via Python `ast` and strict regex tokenization; `pip`, `npm`, `terraform`, or shell commands are never executed on uploaded inputs.
6. Anti-SSRF outbound webhooks: optional Slack/PagerDuty/GitHub SecOps webhook delivery enforces `https://`, rejects loopback/private/link-local/reserved/multicast/metadata IPs after DNS resolution, rejects embedded credentials, disables redirects, enforces a 6s timeout, and signs payloads with `X-VulnRAG-Signature: sha256=<hex>`.
7. Human security sign-off gate: approving, deferring, exporting approved PR patch bundles, or triggering outbound webhooks requires explicit `reviewer_name` and `confirm_patch_review: true`. Unverified patches cannot be silently marked as auto-applied.
8. Workspace isolation: every mutating and read query scopes data to a validated workspace identifier (`X-VulnRAG-Workspace-Id` header or HttpOnly session cookie fallback), backed by fail-closed PostgreSQL Row-Level Security.
9. Rate limiting: atomic per-IP hashed sliding/fixed-window rate limiting on ingestion, RAG search, advisory creation, and webhook endpoints.
10. Missing advisory fallback: scanner findings referencing unknown CVEs still receive deterministic severity/scope scoring from scanner metadata without failing the scan, and clearly display that no local advisory match was found.
11. Prompt injection resistance: untrusted advisory descriptions and scanner messages are delimited as data fields and stripped of control characters before optional LLM rationale generation.
12. Strict schema validation on CSV/SARIF exports: CSV export neutralizes formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

## 4. Core workflows and UI routes

1. `/` (Vulnerability triage and priority matrix):
   - Split master-detail workbench: left prioritized triage queue with filter tabs (`All`, `Immediate Patch`, `Scheduled Upgrade`, `Suppressed Noise`), scan selector, search box, and `CVSS` / `EPSS` / reachability pills; right inspector showing reachability evidence, LangGraph node trace, hybrid CVE advisory RAG grounding, unified patch diff with syntax highlighting, and the human sign-off gate (`Approve Patch`, `Defer`, `Send Webhook`).
2. `/ingest` (Scanner and manifest upload studio):
   - Drag-and-drop or paste Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM JSON alongside `requirements.txt`, `package.json`, `Dockerfile`, `.tf`, and runtime source files. Includes three realistic enterprise scenarios: FinTech API Gateway, Banking Auth Service, and Terraform Cloud Infra.
3. `/advisories` (CVE knowledge base and export ledger):
   - Hybrid `pgvector` + `tsvector` search over ingested CVE/GHSA advisories with score breakdown (`vector_score`, `lexical_score`, `rrf_score`), form to add custom internal advisories, immutable audit log viewer, and CSV / JSON / SARIF-enriched / A4 print report exports.

## 5. UX, visual design identity, and technical stack

### 5.1 Visual identity (AppSec advisory and remediation workbench)

- Palette (Precision Graphite AppSec Terminal):
  - Background Carbon Obsidian: `#09090B`
  - Surface Charcoal: `#141417`
  - Elevated Panel: `#1C1C21`
  - Subtle Border: `#27272A`
  - Crisp Ink: `#FAFAFA`
  - Muted Zinc: `#A1A1AA`
  - Secondary Mute: `#71717A`
  - Reachable Crimson: `#EF4444`
  - Advisory Amber: `#F59E0B`
  - Patch Emerald: `#10B981`
  - Info Slate Blue: `#38BDF8`
- Typography: `IBM Plex Sans` for AppSec labels, navigation, and triage details; `JetBrains Mono` with `tabular-nums` for CVE IDs, CVSS/EPSS metrics, version ranges, file paths, and unified `+`/`-` diff blocks.
- Layout rules: zero decorative gradients or glowing dots, `white-space: nowrap; flex-shrink: 0` on severity badges, scope tags, tabs, and buttons, responsive reflow across `320px`, `375px`, `768px`, `1024px`, `1440px`, and `1920px`, Escape-closable modals/drawers, visible keyboard focus rings, and WCAG 2.1 AA contrast.

### 5.2 Stack and deployment

- Frontend: Next.js 15+ (App Router), React 19, TypeScript, Tailwind CSS v4 (`src/`).
- Backend: Python 3.12, FastAPI, LangGraph (`langgraph`), `packaging`, `httpx`, `pydantic` v2 (`vulnrag/`, `api/index.py`).
- Persistence: Supabase PostgreSQL (`vulnrag_*` tables, `pgvector` HNSW, `tsvector` GIN, fail-closed RLS) via PostgREST + SQLite WAL local fallback when offline.
- Deployment: Vercel hybrid Python ASGI + Next.js routing via `vercel.json` and `next.config.ts` local dev rewrite.
- Localization: English-only AppSec interface with human-readable labels for statuses, scopes, and triage buckets.

## 6. Directory structure

```text
vulnrag/
├── api/
│   └── index.py                             # Vercel Python FastAPI ASGI entrypoint
├── vulnrag/
│   ├── __init__.py
│   ├── config.py                            # Limits, thresholds, env settings
│   ├── models.py                            # Pydantic v2 domain and API schemas
│   ├── parsers.py                           # Trivy, SARIF 2.1.0, CycloneDX, manifests & TF
│   ├── reachability.py                      # Static scope, AST/import & exposure scorer
│   ├── embeddings.py                        # Deterministic 384-dim embeddings
│   ├── rag.py                               # Hybrid pgvector + tsvector RRF search
│   ├── patcher.py                           # Version guard & unified diff synthesizer
│   ├── llm.py                               # Optional Gemini rationale with fallback
│   ├── graph.py                             # LangGraph triage -> RAG -> patch -> HITL
│   ├── webhook.py                           # Anti-SSRF outbound webhook + HMAC-SHA256
│   ├── storage.py                           # Supabase PostgREST + SQLite WAL store
│   ├── seed.py                              # Realistic CVE advisories & scan scenarios
│   └── server.py                            # FastAPI routes, rate limiting, exports
├── src/
│   ├── app/                                 # /, /ingest, /advisories, layout, globals
│   ├── components/                          # NavBar, TriageQueue, FindingInspector, DiffViewer
│   └── lib/                                 # Typed API client, formatters, CSV/JSON/print export
├── docs/
│   ├── ARCHITECTURE.md
│   ├── REACHABILITY_SCORING.md
│   ├── supabase_schema.sql
│   └── images/
├── tests/                                   # pytest suite across engine and API
├── pyproject.toml
├── requirements.txt
├── package.json
├── next.config.ts
├── vercel.json
├── .env.example
├── LICENSE
├── README.md
└── MASTER_PLAN.md
```

## 7. Implementation roadmap

1. Phase 1: Ecosystem verification, docs, and public GitHub repository
   - Verify 0% overlap across public companion repositories, create public GitHub repo with About description and 14 topics, add `LICENSE`, `.env.example`, `docs/`, and initial `README.md`.
2. Phase 2: Database schema (`pgvector` + `tsvector`)
   - Write and apply `docs/supabase_schema.sql` (`vulnrag_*` tables, HNSW + GIN indexes, fail-closed RLS, hybrid search RPC, atomic rate-limit RPC) and match it in SQLite WAL.
3. Phase 3: Python SecOps engine (`vulnrag/`, `api/`, `tests/`)
   - Build parsers, static reachability analyzer, version-safe unified diff patcher, deterministic 384-dim embeddings, hybrid RAG, optional Gemini rationale with deterministic fallback, LangGraph workflow, anti-SSRF HMAC webhooks, storage adapters, and FastAPI server. Pass `pytest` and `ruff`.
4. Phase 4: Next.js AppSec workbench (`src/`)
   - Build `/`, `/ingest`, and `/advisories` with master-detail triage queue, reachability evidence panel, LangGraph trace inspector, unified diff viewer, human approval gate, advisory search, custom advisory form, audit log, and safe exports.
5. Phase 5: QA, Vercel live deployment, and UI/accessibility audit
   - Run `pytest`, `ruff`, `tsc --noEmit`, `eslint .`, and `next build`, deploy to Vercel, verify live API and PostgreSQL persistence, and run responsive/accessibility checks across 6 viewports.
6. Phase 6 (deferred to final stage): Branding, screenshots, and demo GIF
   - Generate logo, capture live screenshots, and record `docs/images/vulnrag_demo.gif` after deployment audit.
