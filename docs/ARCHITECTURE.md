# Architecture

`vulnrag` splits user interaction and security processing across a Next.js App Router frontend (`src/`) and a Python 3.12 FastAPI + LangGraph engine (`vulnrag/`, exposed on Vercel through `api/index.py`).

## Data flow

1. Ingestion (`/api/scans/ingest` or `/api/scans/load-scenario`):
   - Accepts Trivy JSON, SARIF 2.1.0, or CycloneDX 1.4/1.5/1.6 SBOM payloads (up to 2 MB and 500 findings).
   - Accepts optional manifest and source files (`requirements.txt`, `package.json`, `Dockerfile`, `.tf`, `.py`, `.ts`, `.js`, `.go`) as text strings.
   - Runs strict Pydantic validation and deduplicates findings by `(cve_id, normalized_package, installed_version, target_file)`.
2. LangGraph triage pipeline (`vulnrag/graph.py`):
   - `ingest`: normalizes ecosystems, versions, and target locations.
   - `cve_rag_lookup`: executes hybrid `pgvector` HNSW + `tsvector` GIN search fused with Reciprocal Rank Fusion (RRF, `k = 60`) against the workspace advisory corpus. Strictly distinguishes exact CVE matches from read-only related advisories so `fixed_version`, `epss_score`, and breaking-change notes are never inherited from a different CVE.
   - `reachability_check`: inspects manifests, Python AST imports, JS/TS imports, Go imports, Dockerfile `FROM`/`EXPOSE` lines, and resource-scoped Terraform HCL ingress/encryption blocks without executing user code. Runtime import checks run before dev-only suppression so accidentally imported dev packages are flagged.
   - `patch_synthesizer`: checks branch-aware PEP 440 / SemVer ordering, refuses to fabricate unknown fixed versions, marks missing manifests and Terraform placeholder CIDRs as `patch_verified: false`, builds unified diffs with `difflib.unified_diff`, and appends deterministic or Gemini-validated upgrade rationale.
   - `security_gate`: classifies each finding into `immediate_patch`, `scheduled_upgrade`, or `suppressed_noise`, initializes `approval_status = "pending"`, and records an ordered execution trace for the UI.
3. Persistence (`vulnrag/storage.py`):
   - Production mode uses PostgreSQL via Supabase PostgREST with `vulnrag_*` tables, `pgvector(384)` HNSW cosine indexes, `tsvector` GIN indexes, atomic rate limiting, and fail-closed Row-Level Security keyed on `x-vulnrag-workspace-id`.
   - Local and offline mode uses SQLite with WAL mode and cosine + lexical RRF parity so tests and local runs need zero external services.
4. Human approval and outbound notifications:
   - Approving or deferring a finding requires `reviewer_name` and `confirm_patch_review: true`.
   - Optional webhook notifications validate `https://` URLs, restrict ports to `443`/`8443`, block loopback/private/link-local/metadata IP ranges, pin DNS resolution on the TLS socket to prevent rebinding (TOCTOU), disable redirects, and sign payloads with HMAC-SHA256.
   - CSV, JSON, and SARIF-enriched report exports log audit entries and escape spreadsheet formula characters in CSV cells.

## Security boundaries

- No shell execution, `pip`, `npm`, or `terraform` subprocess calls touch uploaded files.
- Upload caps stop oversized JSON bombs before graph processing.
- Every table in PostgreSQL enforces fail-closed RLS with zero `SECURITY DEFINER` functions.
- Optional LLM calls are bounded by timeouts and strict Pydantic response parsing; if the key is missing or the API fails, deterministic rationale generation completes the pipeline cleanly.
