<p align="center">
  <img src="docs/images/logo.png?raw=true" alt="vulnrag Armored Rhino Logo" width="130" style="border-radius: 24px;" />
</p>

<h1 align="center">vulnrag</h1>

<p align="center">
  AppSec vulnerability triage, static reachability analysis, hybrid CVE advisory RAG, and human-approved remediation diff workbench built with Python 3.12, FastAPI, LangGraph, PostgreSQL (<code>pgvector</code> + <code>tsvector</code>), and Next.js.
</p>

<p align="center">
  <a href="https://vulnrag.vercel.app"><strong>Live Demo</strong></a> |
  <a href="docs/ARCHITECTURE.md">Architecture</a> |
  <a href="docs/REACHABILITY_SCORING.md">Scoring Formula</a> |
  <a href="docs/supabase_schema.sql">PostgreSQL Schema</a>
</p>

## Demo

![vulnrag live demo](docs/images/vulnrag_demo.gif)

## Screenshots

| Triage Matrix (`/`) | Ingest Studio (`/ingest`) |
| --- | --- |
| ![Triage matrix desktop view](docs/images/vulnrag_triage_desktop.png) | ![Ingest studio desktop view](docs/images/vulnrag_ingest_desktop.png) |

| CVE Knowledge Base (`/advisories`) | Mobile Triage (`375px`) |
| --- | --- |
| ![CVE hybrid search and audit ledger](docs/images/vulnrag_advisories_desktop.png) | ![Mobile triage view](docs/images/vulnrag_mobile.png) |

## What it does

- Ingests real Trivy JSON, SARIF 2.1.0, and CycloneDX SBOM JSON payloads alongside optional `requirements.txt`, `package.json`, `Dockerfile`, Terraform HCL (`.tf`), `go.mod`, and runtime source files.
- Scores exploitability priority by combining CVSS, normalized EPSS, and static exposure weights (runtime import AST scan checked before dev-only suppression, `Dockerfile` `FROM`/`EXPOSE` checks, and resource-scoped Terraform ingress checks).
- Separates exact CVE matches from read-only related advisories via hybrid `pgvector` HNSW cosine search and `tsvector` GIN full-text search merged with Reciprocal Rank Fusion (RRF, `k = 60`). Only exact CVE matches inherit `fixed_version`, `epss_score`, and breaking-change notes.
- Runs a deterministic LangGraph state pipeline (`ingest -> cve_rag_lookup -> reachability_check -> patch_synthesizer -> security_gate`) with per-finding execution traces and an always-visible rationale block (deterministic fallback offline, or optional Gemini synthesis with strict Pydantic validation).
- Generates unified diffs grounded in verified fixed versions using branch-aware PEP 440 and SemVer comparison. Marks missing manifests and Terraform CIDR placeholders explicitly as `patch_verified: false` for manual review.
- Enforces a human security sign-off gate (`reviewer_name` plus explicit review confirmation, with `manual_risk_acceptance` logged for unverified patches) before patch approval, PR bundle export, or DNS-pinned anti-SSRF HMAC-SHA256 webhook delivery.
- Persists to isolated `vulnrag_*` PostgreSQL tables with fail-closed Row-Level Security, or falls back cleanly to local SQLite WAL when offline.

## Ecosystem positioning (0% overlap)

`vulnrag` focuses strictly on vulnerability ingestion, static reachability scoring, CVE advisory RAG, and patch diffs. Related public repositories cover adjacent operational boundaries:

- [layerscope](https://github.com/alexandrmotologa/layerscope): OCI/Docker container layer inspection, secret auditing, multi-arch diffing, and SBOM export.
- [tofuforge](https://github.com/alexandrmotologa/tofuforge): Terraform and OpenTofu plan visualization and destruction guards.
- [secretshield](https://github.com/alexandrmotologa/secretshield): Outbound credential proxy and dynamic token broker.
- [incidentpilot](https://github.com/alexandrmotologa/incidentpilot): Runtime outage log/trace/git correlator in Go.
- [auditforge](https://github.com/alexandrmotologa/auditforge): Immutable Blake3 Merkle DAG audit log daemon.
- [n8nflow-guard](https://github.com/alexandrmotologa/n8nflow-guard): Static security linter for n8n workflow JSON files.
- [governmesh](https://github.com/alexandrmotologa/governmesh): AIBOM generator and EU AI Act / ISO 42001 compliance scanner.
- [reviewforge](https://github.com/alexandrmotologa/reviewforge): AST-based pull request reviewer for OWASP patterns.
- [tenantrag](https://github.com/alexandrmotologa/tenantrag), [temporag](https://github.com/alexandrmotologa/temporag), [sqlrag](https://github.com/alexandrmotologa/sqlrag), and [ragdoctor](https://github.com/alexandrmotologa/ragdoctor): General RAG patterns (multi-tenant isolation, bi-temporal validity, Text-to-SQL routing, and corpus quality auditing).

## Architecture and documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): Pipeline data flow, storage adapters, and security boundaries.
- [docs/REACHABILITY_SCORING.md](docs/REACHABILITY_SCORING.md): Composite risk formula, exposure multipliers, triage thresholds, and version comparison rules.
- [docs/supabase_schema.sql](docs/supabase_schema.sql): PostgreSQL schema (`vulnrag_*`), HNSW/GIN indexes, hybrid search RPC, atomic rate-limit RPC, and RLS policies.
- [MASTER_PLAN.md](MASTER_PLAN.md): Detailed specification, edge cases, and implementation roadmap.

## Local development

### Prerequisites

- Python 3.12+
- Node.js 20+ and npm

### 1. Configure environment

Copy `.env.example` to `.env`. By default, `VULNRAG_STORAGE_MODE=sqlite` runs locally with zero external dependencies using SQLite WAL at `.vulnrag/vulnrag.db`.

To use PostgreSQL (`pgvector` + `tsvector`), apply `docs/supabase_schema.sql` to your database and set `VULNRAG_STORAGE_MODE=supabase`, `SUPABASE_URL`, and `SUPABASE_ANON_KEY`.

Optional: set `GEMINI_API_KEY` to enrich upgrade rationales via Gemini. When empty or unreachable, the deterministic rationale engine handles every finding.

### 2. Run the Python API

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install pytest ruff
uvicorn vulnrag.server:app --reload --port 8000
```

### 3. Run the Next.js workbench

```bash
npm install
npm run dev
```

Open `http://localhost:3000`. Next.js rewrites `/api/*` requests to `http://127.0.0.1:8000/api/*` in local development.

## Verification

```bash
pytest -v
ruff check vulnrag api tests
npm run typecheck
npm run lint
npm run build
```

## Security design

- Static analysis only: uploaded manifests and code snippets are never executed.
- Payload caps: 2 MB request limit, 500 findings per scan, and 100 files per manifest bundle.
- Outbound webhooks enforce `https://`, pin DNS resolution to prevent rebinding (TOCTOU), restrict ports to `443`/`8443`, block loopback/private/link-local/metadata IP addresses, disable redirects, and sign bodies with `X-VulnRAG-Signature: sha256=<hex>`.
- CSV exports escape spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

## License

MIT. See [LICENSE](LICENSE).
