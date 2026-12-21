-- vulnrag isolated schema for PostgreSQL / Supabase
-- Features: pgvector(384) HNSW cosine index, tsvector GIN full-text index,
-- Reciprocal Rank Fusion (RRF) hybrid advisory search, atomic rate limiting,
-- strict workspace-scoped fail-closed Row-Level Security (RLS), and zero SECURITY DEFINER functions.

CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;

-- Helper: extract and validate workspace ID from PostgREST request headers (fail-closed).
CREATE OR REPLACE FUNCTION public.vulnrag_current_workspace()
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = public, extensions
AS $$
DECLARE
  headers_raw text;
  ws_id text;
BEGIN
  headers_raw := current_setting('request.headers', true);
  IF headers_raw IS NULL OR btrim(headers_raw) = '' THEN
    RETURN NULL;
  END IF;
  ws_id := lower(btrim(coalesce(headers_raw::jsonb ->> 'x-vulnrag-workspace-id', '')));
  IF ws_id ~ '^[a-z0-9][a-z0-9_-]{3,63}$' THEN
    RETURN ws_id;
  END IF;
  RETURN NULL;
EXCEPTION WHEN others THEN
  RETURN NULL;
END;
$$;

-- Helper: extract scoped rate-limit bucket key from PostgREST request headers (fail-closed).
CREATE OR REPLACE FUNCTION public.vulnrag_current_rl_bucket()
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = public, extensions
AS $$
DECLARE
  headers_raw text;
  bucket text;
BEGIN
  headers_raw := current_setting('request.headers', true);
  IF headers_raw IS NULL OR btrim(headers_raw) = '' THEN
    RETURN NULL;
  END IF;
  bucket := btrim(coalesce(headers_raw::jsonb ->> 'x-vulnrag-rl-bucket', ''));
  IF bucket ~ '^[a-z0-9][a-z0-9:_-]{3,120}$' THEN
    RETURN bucket;
  END IF;
  RETURN NULL;
EXCEPTION WHEN others THEN
  RETURN NULL;
END;
$$;

-- 1. Visitor / team workspace registry
CREATE TABLE IF NOT EXISTS public.vulnrag_workspaces (
  id text PRIMARY KEY CHECK (id ~ '^[a-z0-9][a-z0-9_-]{3,63}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now()
);

-- 2. CVE / GHSA / OSV advisory corpus with pgvector(384) and tsvector GIN
CREATE TABLE IF NOT EXISTS public.vulnrag_advisories (
  id text PRIMARY KEY,
  workspace_id text NOT NULL CHECK (workspace_id ~ '^[a-z0-9][a-z0-9_-]{3,63}$'),
  cve_id text NOT NULL,
  ecosystem text NOT NULL,
  package_name text NOT NULL,
  affected_range text NOT NULL DEFAULT '',
  fixed_version text NOT NULL DEFAULT '',
  cvss_score numeric(4,2) NOT NULL CHECK (cvss_score >= 0 AND cvss_score <= 10),
  epss_score numeric(5,4) NOT NULL CHECK (epss_score >= 0 AND epss_score <= 1),
  severity text NOT NULL,
  title text NOT NULL,
  summary text NOT NULL,
  breaking_notes text NOT NULL DEFAULT '',
  migration_steps text NOT NULL DEFAULT '',
  references_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  embedding extensions.vector(384) NOT NULL,
  tsv tsvector GENERATED ALWAYS AS (
    setweight(to_tsvector('simple', coalesce(cve_id, '')), 'A') ||
    setweight(to_tsvector('simple', coalesce(package_name, '')), 'A') ||
    setweight(to_tsvector('english', coalesce(title, '')), 'B') ||
    setweight(to_tsvector('english', coalesce(summary, '') || ' ' || coalesce(breaking_notes, '') || ' ' || coalesce(migration_steps, '')), 'C')
  ) STORED,
  is_seeded boolean NOT NULL DEFAULT false,
  is_custom boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (workspace_id, cve_id, ecosystem, package_name)
);

CREATE INDEX IF NOT EXISTS idx_vulnrag_advisories_hnsw
  ON public.vulnrag_advisories
  USING hnsw (embedding extensions.vector_cosine_ops)
  WITH (m = 16, ef_construction = 64);

CREATE INDEX IF NOT EXISTS idx_vulnrag_advisories_tsv
  ON public.vulnrag_advisories
  USING gin (tsv);

CREATE INDEX IF NOT EXISTS idx_vulnrag_advisories_ws_cve
  ON public.vulnrag_advisories (workspace_id, cve_id);

CREATE INDEX IF NOT EXISTS idx_vulnrag_advisories_ws_eco_pkg
  ON public.vulnrag_advisories (workspace_id, ecosystem, package_name);

-- 3. Ingested scanner runs
CREATE TABLE IF NOT EXISTS public.vulnrag_scans (
  scan_id text PRIMARY KEY,
  workspace_id text NOT NULL CHECK (workspace_id ~ '^[a-z0-9][a-z0-9_-]{3,63}$'),
  project_name text NOT NULL,
  scenario_key text,
  scanner_format text NOT NULL,
  total_raw integer NOT NULL DEFAULT 0 CHECK (total_raw >= 0),
  critical_reachable integer NOT NULL DEFAULT 0 CHECK (critical_reachable >= 0),
  immediate_count integer NOT NULL DEFAULT 0 CHECK (immediate_count >= 0),
  scheduled_count integer NOT NULL DEFAULT 0 CHECK (scheduled_count >= 0),
  suppressed_noise integer NOT NULL DEFAULT 0 CHECK (suppressed_noise >= 0),
  approved_count integer NOT NULL DEFAULT 0 CHECK (approved_count >= 0),
  deferred_count integer NOT NULL DEFAULT 0 CHECK (deferred_count >= 0),
  files_json jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vulnrag_scans_ws_created
  ON public.vulnrag_scans (workspace_id, created_at DESC);

-- 4. Triaged vulnerability findings with reachability evidence, diff & HITL approval
CREATE TABLE IF NOT EXISTS public.vulnrag_findings (
  id text PRIMARY KEY,
  scan_id text NOT NULL REFERENCES public.vulnrag_scans(scan_id) ON DELETE CASCADE,
  workspace_id text NOT NULL CHECK (workspace_id ~ '^[a-z0-9][a-z0-9_-]{3,63}$'),
  cve_id text NOT NULL,
  package_name text NOT NULL,
  ecosystem text NOT NULL,
  installed_version text NOT NULL,
  fixed_version text NOT NULL DEFAULT '',
  cvss_score numeric(4,2) NOT NULL CHECK (cvss_score >= 0 AND cvss_score <= 10),
  epss_score numeric(5,4) NOT NULL CHECK (epss_score >= 0 AND epss_score <= 1),
  epss_estimated boolean NOT NULL DEFAULT false,
  severity text NOT NULL,
  scope text NOT NULL,
  exposure_weight numeric(3,2) NOT NULL CHECK (exposure_weight >= 0 AND exposure_weight <= 1),
  reachability_status text NOT NULL,
  reachability_reason text NOT NULL,
  priority_score numeric(5,2) NOT NULL CHECK (priority_score >= 0 AND priority_score <= 100),
  triage_bucket text NOT NULL CHECK (triage_bucket IN ('immediate_patch', 'scheduled_upgrade', 'suppressed_noise')),
  evidence_locations jsonb NOT NULL DEFAULT '[]'::jsonb,
  advisory_id text,
  matched_advisory_cve text NOT NULL DEFAULT '',
  advisory_match_type text NOT NULL DEFAULT 'none' CHECK (advisory_match_type IN ('exact', 'related', 'none')),
  advisory_vector_score double precision NOT NULL DEFAULT 0.0,
  advisory_lexical_score double precision NOT NULL DEFAULT 0.0,
  advisory_rrf_score double precision NOT NULL DEFAULT 0.0,
  advisory_references jsonb NOT NULL DEFAULT '[]'::jsonb,
  advisory_title text NOT NULL DEFAULT '',
  advisory_summary text NOT NULL DEFAULT '',
  breaking_notes text NOT NULL DEFAULT '',
  migration_notes text NOT NULL DEFAULT '',
  llm_rationale text NOT NULL DEFAULT '',
  rationale_source text NOT NULL DEFAULT 'deterministic',
  patch_diff text NOT NULL DEFAULT '',
  patch_target_file text NOT NULL DEFAULT '',
  patch_verified boolean NOT NULL DEFAULT false,
  approval_status text NOT NULL DEFAULT 'pending' CHECK (approval_status IN ('pending', 'approved', 'deferred')),
  approved_by text,
  approval_note text,
  reviewed_at timestamptz,
  webhook_dispatched_at timestamptz,
  trace_json jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vulnrag_findings_ws_scan_score
  ON public.vulnrag_findings (workspace_id, scan_id, priority_score DESC);

CREATE INDEX IF NOT EXISTS idx_vulnrag_findings_ws_bucket
  ON public.vulnrag_findings (workspace_id, triage_bucket);

-- 5. Append-only security audit log
CREATE TABLE IF NOT EXISTS public.vulnrag_audit_log (
  id bigserial PRIMARY KEY,
  workspace_id text NOT NULL CHECK (workspace_id ~ '^[a-z0-9][a-z0-9_-]{3,63}$'),
  scan_id text,
  finding_id text,
  event_type text NOT NULL,
  actor text NOT NULL DEFAULT 'system',
  summary text NOT NULL DEFAULT '',
  details jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_vulnrag_audit_ws_created
  ON public.vulnrag_audit_log (workspace_id, created_at DESC);

-- 6. Atomic fixed-window rate limits (scoped per request bucket header)
CREATE TABLE IF NOT EXISTS public.vulnrag_rate_limits (
  bucket_key text PRIMARY KEY CHECK (bucket_key ~ '^[a-z0-9][a-z0-9:_-]{3,120}$'),
  window_start timestamptz NOT NULL DEFAULT now(),
  request_count integer NOT NULL DEFAULT 1 CHECK (request_count >= 0)
);

-- Enable Row-Level Security on every table (fail-closed)
ALTER TABLE public.vulnrag_workspaces ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnrag_advisories ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnrag_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnrag_findings ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnrag_audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.vulnrag_rate_limits ENABLE ROW LEVEL SECURITY;

-- Policies: strict workspace scoping
DROP POLICY IF EXISTS vulnrag_workspaces_rw ON public.vulnrag_workspaces;
CREATE POLICY vulnrag_workspaces_rw ON public.vulnrag_workspaces
  FOR ALL TO anon, authenticated
  USING (id = public.vulnrag_current_workspace())
  WITH CHECK (id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_advisories_rw ON public.vulnrag_advisories;
CREATE POLICY vulnrag_advisories_rw ON public.vulnrag_advisories
  FOR ALL TO anon, authenticated
  USING (workspace_id = public.vulnrag_current_workspace())
  WITH CHECK (workspace_id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_scans_rw ON public.vulnrag_scans;
CREATE POLICY vulnrag_scans_rw ON public.vulnrag_scans
  FOR ALL TO anon, authenticated
  USING (workspace_id = public.vulnrag_current_workspace())
  WITH CHECK (workspace_id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_findings_rw ON public.vulnrag_findings;
CREATE POLICY vulnrag_findings_rw ON public.vulnrag_findings
  FOR ALL TO anon, authenticated
  USING (workspace_id = public.vulnrag_current_workspace())
  WITH CHECK (workspace_id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_audit_rw ON public.vulnrag_audit_log;
CREATE POLICY vulnrag_audit_rw ON public.vulnrag_audit_log
  FOR SELECT TO anon, authenticated
  USING (workspace_id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_audit_insert ON public.vulnrag_audit_log;
CREATE POLICY vulnrag_audit_insert ON public.vulnrag_audit_log
  FOR INSERT TO anon, authenticated
  WITH CHECK (workspace_id = public.vulnrag_current_workspace());

DROP POLICY IF EXISTS vulnrag_rate_limits_rw ON public.vulnrag_rate_limits;
CREATE POLICY vulnrag_rate_limits_rw ON public.vulnrag_rate_limits
  FOR ALL TO anon, authenticated
  USING (bucket_key = public.vulnrag_current_rl_bucket())
  WITH CHECK (bucket_key = public.vulnrag_current_rl_bucket());

-- Hybrid search RPC: pgvector HNSW cosine + tsvector GIN fused with RRF (k=60)
CREATE OR REPLACE FUNCTION public.vulnrag_hybrid_search_advisories(
  p_workspace_id text,
  p_query_text text,
  p_query_embedding text,
  p_ecosystem text DEFAULT NULL,
  p_limit integer DEFAULT 10
)
RETURNS TABLE (
  id text,
  cve_id text,
  ecosystem text,
  package_name text,
  affected_range text,
  fixed_version text,
  cvss_score numeric,
  epss_score numeric,
  severity text,
  title text,
  summary text,
  breaking_notes text,
  migration_steps text,
  references_json jsonb,
  is_seeded boolean,
  is_custom boolean,
  created_at timestamptz,
  vector_score double precision,
  lexical_score double precision,
  rrf_score double precision
)
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = public, extensions
AS $$
DECLARE
  active_ws text;
  q_vec extensions.vector(384);
  safe_limit integer;
  clean_query text;
  ts_q tsquery;
BEGIN
  active_ws := public.vulnrag_current_workspace();
  IF active_ws IS NULL OR active_ws <> lower(btrim(coalesce(p_workspace_id, ''))) THEN
    RETURN;
  END IF;

  safe_limit := greatest(1, least(coalesce(p_limit, 10), 50));
  q_vec := p_query_embedding::extensions.vector(384);
  clean_query := btrim(coalesce(p_query_text, ''));
  IF clean_query <> '' THEN
    ts_q := plainto_tsquery('english', clean_query);
  ELSE
    ts_q := NULL;
  END IF;

  RETURN QUERY
  WITH scoped AS (
    SELECT a.*
    FROM public.vulnrag_advisories a
    WHERE a.workspace_id = active_ws
      AND (p_ecosystem IS NULL OR btrim(p_ecosystem) = '' OR lower(a.ecosystem) = lower(btrim(p_ecosystem)))
  ),
  vec_ranked AS (
    SELECT
      s.id,
      (1.0 - (s.embedding <=> q_vec))::double precision AS v_score,
      row_number() OVER (ORDER BY s.embedding <=> q_vec ASC) AS v_rank
    FROM scoped s
    ORDER BY s.embedding <=> q_vec ASC
    LIMIT 40
  ),
  lex_ranked AS (
    SELECT
      s.id,
      (
        CASE WHEN clean_query <> '' AND lower(s.cve_id) = lower(clean_query) THEN 5.0 ELSE 0.0 END +
        CASE WHEN clean_query <> '' AND position(lower(s.cve_id) IN lower(clean_query)) > 0 THEN 4.0 ELSE 0.0 END +
        CASE WHEN clean_query <> '' AND position(lower(s.package_name) IN lower(clean_query)) > 0 THEN 2.0 ELSE 0.0 END +
        CASE WHEN ts_q IS NOT NULL THEN ts_rank_cd(s.tsv, ts_q)::double precision ELSE 0.0 END
      ) AS l_score,
      row_number() OVER (
        ORDER BY (
          CASE WHEN clean_query <> '' AND lower(s.cve_id) = lower(clean_query) THEN 5.0 ELSE 0.0 END +
          CASE WHEN clean_query <> '' AND position(lower(s.cve_id) IN lower(clean_query)) > 0 THEN 4.0 ELSE 0.0 END +
          CASE WHEN clean_query <> '' AND position(lower(s.package_name) IN lower(clean_query)) > 0 THEN 2.0 ELSE 0.0 END +
          CASE WHEN ts_q IS NOT NULL THEN ts_rank_cd(s.tsv, ts_q)::double precision ELSE 0.0 END
        ) DESC, s.cvss_score DESC
      ) AS l_rank
    FROM scoped s
    WHERE (
      clean_query <> '' AND (
        lower(s.cve_id) = lower(clean_query)
        OR position(lower(s.cve_id) IN lower(clean_query)) > 0
        OR position(lower(s.package_name) IN lower(clean_query)) > 0
        OR (ts_q IS NOT NULL AND s.tsv @@ ts_q)
      )
    )
    LIMIT 40
  ),
  fused AS (
    SELECT
      coalesce(v.id, l.id) AS id,
      coalesce(v.v_score, 0.0) AS vector_score,
      coalesce(l.l_score, 0.0) AS lexical_score,
      (coalesce(1.0 / (60.0 + v.v_rank), 0.0) + coalesce(1.0 / (60.0 + l.l_rank), 0.0)) AS rrf_score
    FROM vec_ranked v
    FULL OUTER JOIN lex_ranked l ON v.id = l.id
  )
  SELECT
    s.id,
    s.cve_id,
    s.ecosystem,
    s.package_name,
    s.affected_range,
    s.fixed_version,
    s.cvss_score,
    s.epss_score,
    s.severity,
    s.title,
    s.summary,
    s.breaking_notes,
    s.migration_steps,
    s.references_json,
    s.is_seeded,
    s.is_custom,
    s.created_at,
    round(f.vector_score::numeric, 4)::double precision AS vector_score,
    round(f.lexical_score::numeric, 4)::double precision AS lexical_score,
    round(f.rrf_score::numeric, 6)::double precision AS rrf_score
  FROM fused f
  JOIN scoped s ON s.id = f.id
  ORDER BY f.rrf_score DESC, s.cvss_score DESC
  LIMIT safe_limit;
END;
$$;

-- Atomic fixed-window rate limiter RPC (scoped by x-vulnrag-rl-bucket header)
CREATE OR REPLACE FUNCTION public.vulnrag_consume_rate_limit(
  p_bucket_key text,
  p_limit integer DEFAULT 60,
  p_window_seconds integer DEFAULT 60
)
RETURNS TABLE (
  allowed boolean,
  remaining integer,
  retry_after_seconds integer
)
LANGUAGE plpgsql
VOLATILE
SECURITY INVOKER
SET search_path = public, extensions
AS $$
DECLARE
  active_bucket text;
  now_ts timestamptz := now();
  win_interval interval;
  rec public.vulnrag_rate_limits%ROWTYPE;
BEGIN
  active_bucket := public.vulnrag_current_rl_bucket();
  IF active_bucket IS NULL OR active_bucket <> btrim(coalesce(p_bucket_key, '')) THEN
    RETURN QUERY SELECT false, 0, greatest(1, coalesce(p_window_seconds, 60));
    RETURN;
  END IF;

  win_interval := make_interval(secs => greatest(1, coalesce(p_window_seconds, 60)));

  INSERT INTO public.vulnrag_rate_limits AS rl (bucket_key, window_start, request_count)
  VALUES (active_bucket, now_ts, 1)
  ON CONFLICT (bucket_key) DO UPDATE SET
    request_count = CASE
      WHEN rl.window_start + win_interval <= now_ts THEN 1
      ELSE rl.request_count + 1
    END,
    window_start = CASE
      WHEN rl.window_start + win_interval <= now_ts THEN now_ts
      ELSE rl.window_start
    END
  RETURNING * INTO rec;

  IF rec.request_count > p_limit THEN
    RETURN QUERY SELECT
      false,
      0,
      greatest(1, ceil(extract(epoch FROM ((rec.window_start + win_interval) - now_ts)))::integer);
  ELSE
    RETURN QUERY SELECT
      true,
      greatest(0, p_limit - rec.request_count),
      0;
  END IF;
END;
$$;
