"""Persistence adapters: SQLite WAL (local/offline) and Supabase PostgREST + pgvector."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import httpx

from vulnrag.config import RRF_K, Settings
from vulnrag.embeddings import cosine_similarity, embed_text, format_pgvector
from vulnrag.models import (
    AdvisoryRecord,
    AdvisorySearchResult,
    AuditEntry,
    CreateAdvisoryRequest,
    EvidenceLocation,
    FindingRecord,
    ScanDetail,
    ScanSummary,
    TraceStep,
)
from vulnrag.parsers import normalize_package_name
from vulnrag.seed import SEED_ADVISORIES


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _advisory_embedding(adv: dict[str, Any]) -> list[float]:
    text = " ".join(
        [
            adv.get("cve_id", ""),
            adv.get("ecosystem", ""),
            adv.get("package_name", ""),
            adv.get("title", ""),
            adv.get("summary", ""),
            adv.get("breaking_notes", ""),
            adv.get("migration_steps", ""),
        ]
    )
    return embed_text(
        text,
        boost_terms=[
            str(adv.get("cve_id", "")).lower(),
            normalize_package_name(str(adv.get("package_name", "")), str(adv.get("ecosystem", ""))),
            str(adv.get("ecosystem", "")).lower(),
        ],
    )


def _advisory_id(workspace_id: str, cve_id: str, ecosystem: str, package_name: str) -> str:
    raw = f"{workspace_id}:{cve_id.upper()}:{ecosystem.lower()}:{package_name.lower()}"
    return "adv_" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


class VulnragStore(Protocol):
    backend_name: str

    def ensure_workspace(self, workspace_id: str) -> bool: ...
    def search_advisories(
        self,
        workspace_id: str,
        query_text: str,
        query_embedding: list[float],
        *,
        ecosystem: str | None = None,
        limit: int = 10,
    ) -> list[AdvisorySearchResult]: ...
    def list_advisories(self, workspace_id: str, ecosystem: str | None = None, limit: int = 100) -> list[AdvisoryRecord]: ...
    def create_advisory(self, workspace_id: str, req: CreateAdvisoryRequest) -> AdvisoryRecord: ...
    def delete_custom_advisory(self, workspace_id: str, advisory_id: str) -> bool: ...
    def save_scan(
        self,
        workspace_id: str,
        *,
        project_name: str,
        scenario_key: str | None,
        scanner_format: str,
        files: dict[str, str],
        findings: list[FindingRecord],
        scan_id: str | None = None,
    ) -> ScanDetail: ...
    def list_scans(self, workspace_id: str, limit: int = 50) -> list[ScanSummary]: ...
    def get_scan(self, workspace_id: str, scan_id: str) -> ScanDetail | None: ...
    def delete_scan(self, workspace_id: str, scan_id: str) -> bool: ...
    def get_finding(self, workspace_id: str, finding_id: str) -> FindingRecord | None: ...
    def update_finding_review(
        self,
        workspace_id: str,
        finding_id: str,
        *,
        decision: str,
        reviewer_name: str,
        note: str,
    ) -> FindingRecord | None: ...
    def mark_finding_webhook(self, workspace_id: str, finding_id: str, dispatched_at: str) -> None: ...
    def log_audit(
        self,
        workspace_id: str,
        *,
        event_type: str,
        actor: str,
        summary: str,
        scan_id: str | None = None,
        finding_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None: ...
    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditEntry]: ...
    def consume_rate_limit(self, bucket_key: str, limit: int = 60, window_seconds: int = 60) -> tuple[bool, int, int]: ...


def _compute_scan_counts(findings: list[FindingRecord]) -> dict[str, int]:
    immediate = sum(1 for f in findings if f.triage_bucket == "immediate_patch")
    scheduled = sum(1 for f in findings if f.triage_bucket == "scheduled_upgrade")
    suppressed = sum(1 for f in findings if f.triage_bucket == "suppressed_noise")
    crit_reach = sum(
        1
        for f in findings
        if f.exposure_weight >= 1.0 and f.severity in {"CRITICAL", "HIGH"} and f.reachability_status != "already_fixed"
    )
    approved = sum(1 for f in findings if f.approval_status == "approved")
    deferred = sum(1 for f in findings if f.approval_status == "deferred")
    return {
        "total_raw": len(findings),
        "critical_reachable": crit_reach,
        "immediate_count": immediate,
        "scheduled_count": scheduled,
        "suppressed_noise": suppressed,
        "approved_count": approved,
        "deferred_count": deferred,
    }


def _lexical_score(query_text: str, cve_id: str, pkg: str, title: str, summary: str) -> float:
    q = (query_text or "").strip().lower()
    if not q:
        return 0.0
    score = 0.0
    cve_low = cve_id.lower()
    pkg_low = pkg.lower()
    if q == cve_low:
        score += 5.0
    elif cve_low in q:
        score += 4.0
    if pkg_low and pkg_low in q:
        score += 2.0
    haystack = f"{cve_low} {pkg_low} {title.lower()} {summary.lower()}"
    tokens = [t for t in re.split(r"[^a-z0-9./]+", q) if len(t) >= 2]
    hits = 0
    for tok in tokens:
        if re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", haystack):
            hits += 1
    if tokens:
        score += round((hits / len(tokens)) * 1.8, 4)
    return round(score, 4)


class SQLiteStore:
    """Offline SQLite WAL persistence matching the PostgreSQL schema and RRF retrieval."""

    backend_name = "sqlite"

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS vulnrag_workspaces (
              id TEXT PRIMARY KEY,
              created_at TEXT NOT NULL,
              last_seen_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnrag_advisories (
              id TEXT PRIMARY KEY,
              workspace_id TEXT NOT NULL,
              cve_id TEXT NOT NULL,
              ecosystem TEXT NOT NULL,
              package_name TEXT NOT NULL,
              affected_range TEXT NOT NULL,
              fixed_version TEXT NOT NULL,
              cvss_score REAL NOT NULL,
              epss_score REAL NOT NULL,
              severity TEXT NOT NULL,
              title TEXT NOT NULL,
              summary TEXT NOT NULL,
              breaking_notes TEXT NOT NULL,
              migration_steps TEXT NOT NULL,
              references_json TEXT NOT NULL,
              embedding_json TEXT NOT NULL,
              is_seeded INTEGER NOT NULL DEFAULT 0,
              is_custom INTEGER NOT NULL DEFAULT 0,
              created_at TEXT NOT NULL,
              UNIQUE(workspace_id, cve_id, ecosystem, package_name)
            );
            CREATE TABLE IF NOT EXISTS vulnrag_scans (
              scan_id TEXT PRIMARY KEY,
              workspace_id TEXT NOT NULL,
              project_name TEXT NOT NULL,
              scenario_key TEXT,
              scanner_format TEXT NOT NULL,
              total_raw INTEGER NOT NULL,
              critical_reachable INTEGER NOT NULL,
              immediate_count INTEGER NOT NULL,
              scheduled_count INTEGER NOT NULL,
              suppressed_noise INTEGER NOT NULL,
              approved_count INTEGER NOT NULL,
              deferred_count INTEGER NOT NULL,
              files_json TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnrag_findings (
              id TEXT PRIMARY KEY,
              scan_id TEXT NOT NULL REFERENCES vulnrag_scans(scan_id) ON DELETE CASCADE,
              workspace_id TEXT NOT NULL,
              cve_id TEXT NOT NULL,
              package_name TEXT NOT NULL,
              ecosystem TEXT NOT NULL,
              installed_version TEXT NOT NULL,
              fixed_version TEXT NOT NULL,
              cvss_score REAL NOT NULL,
              epss_score REAL NOT NULL,
              epss_estimated INTEGER NOT NULL DEFAULT 0,
              severity TEXT NOT NULL,
              scope TEXT NOT NULL,
              exposure_weight REAL NOT NULL,
              reachability_status TEXT NOT NULL,
              reachability_reason TEXT NOT NULL,
              priority_score REAL NOT NULL,
              triage_bucket TEXT NOT NULL,
              evidence_locations TEXT NOT NULL,
              advisory_id TEXT,
              matched_advisory_cve TEXT NOT NULL DEFAULT '',
              advisory_match_type TEXT NOT NULL DEFAULT 'none',
              advisory_vector_score REAL NOT NULL DEFAULT 0.0,
              advisory_lexical_score REAL NOT NULL DEFAULT 0.0,
              advisory_rrf_score REAL NOT NULL DEFAULT 0.0,
              advisory_references TEXT NOT NULL DEFAULT '[]',
              advisory_title TEXT NOT NULL,
              advisory_summary TEXT NOT NULL,
              breaking_notes TEXT NOT NULL,
              migration_notes TEXT NOT NULL,
              llm_rationale TEXT NOT NULL,
              rationale_source TEXT NOT NULL,
              patch_diff TEXT NOT NULL,
              patch_target_file TEXT NOT NULL,
              patch_verified INTEGER NOT NULL DEFAULT 0,
              approval_status TEXT NOT NULL,
              approved_by TEXT,
              approval_note TEXT,
              reviewed_at TEXT,
              webhook_dispatched_at TEXT,
              trace_json TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnrag_audit_log (
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              workspace_id TEXT NOT NULL,
              scan_id TEXT,
              finding_id TEXT,
              event_type TEXT NOT NULL,
              actor TEXT NOT NULL,
              summary TEXT NOT NULL,
              details_json TEXT NOT NULL,
              created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS vulnrag_rate_limits (
              bucket_key TEXT PRIMARY KEY,
              window_start REAL NOT NULL,
              request_count INTEGER NOT NULL
            );
            """
        )
        self._conn.commit()
        existing_cols = {
            r["name"] for r in self._conn.execute("PRAGMA table_info(vulnrag_findings)").fetchall()
        }
        for col_name, col_def in (
            ("matched_advisory_cve", "TEXT NOT NULL DEFAULT ''"),
            ("advisory_match_type", "TEXT NOT NULL DEFAULT 'none'"),
            ("advisory_vector_score", "REAL NOT NULL DEFAULT 0.0"),
            ("advisory_lexical_score", "REAL NOT NULL DEFAULT 0.0"),
            ("advisory_rrf_score", "REAL NOT NULL DEFAULT 0.0"),
            ("advisory_references", "TEXT NOT NULL DEFAULT '[]'"),
        ):
            if col_name not in existing_cols:
                self._conn.execute(f"ALTER TABLE vulnrag_findings ADD COLUMN {col_name} {col_def}")
        self._conn.commit()

    def ensure_workspace(self, workspace_id: str) -> bool:
        """Ensure workspace exists and seed CVE advisories. Returns True if newly created."""
        now = _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM vulnrag_workspaces WHERE id = ?", (workspace_id,)
            ).fetchone()
            created = row is None
            if created:
                self._conn.execute(
                    "INSERT INTO vulnrag_workspaces (id, created_at, last_seen_at) VALUES (?, ?, ?)",
                    (workspace_id, now, now),
                )
            else:
                self._conn.execute(
                    "UPDATE vulnrag_workspaces SET last_seen_at = ? WHERE id = ?",
                    (now, workspace_id),
                )
            # Ensure seeded advisories exist
            adv_count = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM vulnrag_advisories WHERE workspace_id = ?",
                (workspace_id,),
            ).fetchone()["cnt"]
            if adv_count == 0:
                for adv in SEED_ADVISORIES:
                    vec = _advisory_embedding(adv)
                    self._conn.execute(
                        """
                        INSERT OR IGNORE INTO vulnrag_advisories (
                          id, workspace_id, cve_id, ecosystem, package_name, affected_range,
                          fixed_version, cvss_score, epss_score, severity, title, summary,
                          breaking_notes, migration_steps, references_json, embedding_json,
                          is_seeded, is_custom, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 0, ?)
                        """,
                        (
                            _advisory_id(workspace_id, adv["cve_id"], adv["ecosystem"], adv["package_name"]),
                            workspace_id,
                            adv["cve_id"],
                            adv["ecosystem"],
                            adv["package_name"],
                            adv["affected_range"],
                            adv["fixed_version"],
                            adv["cvss_score"],
                            adv["epss_score"],
                            adv["severity"],
                            adv["title"],
                            adv["summary"],
                            adv["breaking_notes"],
                            adv["migration_steps"],
                            json.dumps(adv.get("references", [])),
                            json.dumps(vec),
                            now,
                        ),
                    )
            self._conn.commit()
            return created

    def _row_to_advisory(self, row: sqlite3.Row) -> AdvisoryRecord:
        return AdvisoryRecord(
            id=row["id"],
            cve_id=row["cve_id"],
            ecosystem=row["ecosystem"],
            package_name=row["package_name"],
            affected_range=row["affected_range"],
            fixed_version=row["fixed_version"],
            cvss_score=float(row["cvss_score"]),
            epss_score=float(row["epss_score"]),
            severity=row["severity"],
            title=row["title"],
            summary=row["summary"],
            breaking_notes=row["breaking_notes"],
            migration_steps=row["migration_steps"],
            references=json.loads(row["references_json"] or "[]"),
            is_seeded=bool(row["is_seeded"]),
            is_custom=bool(row["is_custom"]),
            created_at=row["created_at"],
        )

    def search_advisories(
        self,
        workspace_id: str,
        query_text: str,
        query_embedding: list[float],
        *,
        ecosystem: str | None = None,
        limit: int = 10,
    ) -> list[AdvisorySearchResult]:
        safe_limit = max(1, min(limit, 50))
        with self._lock:
            if ecosystem:
                rows = self._conn.execute(
                    "SELECT * FROM vulnrag_advisories WHERE workspace_id = ? AND lower(ecosystem) = lower(?)",
                    (workspace_id, ecosystem),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM vulnrag_advisories WHERE workspace_id = ?",
                    (workspace_id,),
                ).fetchall()
        if not rows:
            return []

        vec_scored: list[tuple[sqlite3.Row, float]] = []
        lex_scored: list[tuple[sqlite3.Row, float]] = []
        for row in rows:
            emb = json.loads(row["embedding_json"])
            v_score = cosine_similarity(query_embedding, emb)
            l_score = _lexical_score(
                query_text, row["cve_id"], row["package_name"], row["title"], row["summary"]
            )
            vec_scored.append((row, v_score))
            if l_score > 0.0:
                lex_scored.append((row, l_score))

        vec_scored.sort(key=lambda pair: pair[1], reverse=True)
        lex_scored.sort(key=lambda pair: (pair[1], float(pair[0]["cvss_score"])), reverse=True)

        v_ranks = {row["id"]: (idx + 1, score) for idx, (row, score) in enumerate(vec_scored[:40])}
        l_ranks = {row["id"]: (idx + 1, score) for idx, (row, score) in enumerate(lex_scored[:40])}
        row_map = {row["id"]: row for row in rows}

        fused: list[AdvisorySearchResult] = []
        for adv_id in set(v_ranks) | set(l_ranks):
            vr, vs = v_ranks.get(adv_id, (None, 0.0))
            lr, ls = l_ranks.get(adv_id, (None, 0.0))
            rrf = (1.0 / (RRF_K + vr) if vr else 0.0) + (1.0 / (RRF_K + lr) if lr else 0.0)
            base = self._row_to_advisory(row_map[adv_id])
            fused.append(
                AdvisorySearchResult(
                    **base.model_dump(),
                    vector_score=round(vs, 4),
                    lexical_score=round(ls, 4),
                    rrf_score=round(rrf, 6),
                )
            )
        fused.sort(key=lambda item: (item.rrf_score, item.cvss_score), reverse=True)
        return fused[:safe_limit]

    def list_advisories(self, workspace_id: str, ecosystem: str | None = None, limit: int = 100) -> list[AdvisoryRecord]:
        safe_limit = max(1, min(limit, 200))
        with self._lock:
            if ecosystem:
                rows = self._conn.execute(
                    "SELECT * FROM vulnrag_advisories WHERE workspace_id = ? AND lower(ecosystem) = lower(?) ORDER BY cvss_score DESC, cve_id ASC LIMIT ?",
                    (workspace_id, ecosystem, safe_limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM vulnrag_advisories WHERE workspace_id = ? ORDER BY is_custom DESC, cvss_score DESC, cve_id ASC LIMIT ?",
                    (workspace_id, safe_limit),
                ).fetchall()
        return [self._row_to_advisory(r) for r in rows]

    def create_advisory(self, workspace_id: str, req: CreateAdvisoryRequest) -> AdvisoryRecord:
        now = _utc_now_iso()
        adv_id = _advisory_id(workspace_id, req.cve_id, req.ecosystem, req.package_name)
        payload = req.model_dump()
        vec = _advisory_embedding(payload)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vulnrag_advisories (
                  id, workspace_id, cve_id, ecosystem, package_name, affected_range,
                  fixed_version, cvss_score, epss_score, severity, title, summary,
                  breaking_notes, migration_steps, references_json, embedding_json,
                  is_seeded, is_custom, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?)
                ON CONFLICT(workspace_id, cve_id, ecosystem, package_name) DO UPDATE SET
                  affected_range=excluded.affected_range,
                  fixed_version=excluded.fixed_version,
                  cvss_score=excluded.cvss_score,
                  epss_score=excluded.epss_score,
                  severity=excluded.severity,
                  title=excluded.title,
                  summary=excluded.summary,
                  breaking_notes=excluded.breaking_notes,
                  migration_steps=excluded.migration_steps,
                  references_json=excluded.references_json,
                  embedding_json=excluded.embedding_json,
                  is_custom=1
                """,
                (
                    adv_id,
                    workspace_id,
                    req.cve_id,
                    req.ecosystem,
                    req.package_name,
                    req.affected_range,
                    req.fixed_version,
                    req.cvss_score,
                    req.epss_score,
                    req.severity,
                    req.title,
                    req.summary,
                    req.breaking_notes,
                    req.migration_steps,
                    json.dumps(req.references),
                    json.dumps(vec),
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM vulnrag_advisories WHERE id = ? AND workspace_id = ?",
                (adv_id, workspace_id),
            ).fetchone()
        return self._row_to_advisory(row)

    def delete_custom_advisory(self, workspace_id: str, advisory_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM vulnrag_advisories WHERE id = ? AND workspace_id = ? AND is_custom = 1",
                (advisory_id, workspace_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def _row_to_finding(self, row: sqlite3.Row) -> FindingRecord:
        return FindingRecord(
            id=row["id"],
            scan_id=row["scan_id"],
            cve_id=row["cve_id"],
            package_name=row["package_name"],
            ecosystem=row["ecosystem"],
            installed_version=row["installed_version"],
            fixed_version=row["fixed_version"],
            cvss_score=float(row["cvss_score"]),
            epss_score=float(row["epss_score"]),
            epss_estimated=bool(row["epss_estimated"]),
            severity=row["severity"],
            scope=row["scope"],
            exposure_weight=float(row["exposure_weight"]),
            reachability_status=row["reachability_status"],
            reachability_reason=row["reachability_reason"],
            priority_score=float(row["priority_score"]),
            triage_bucket=row["triage_bucket"],
            evidence_locations=[EvidenceLocation(**e) for e in json.loads(row["evidence_locations"] or "[]")],
            advisory_id=row["advisory_id"],
            matched_advisory_cve=row["matched_advisory_cve"] or "",
            advisory_match_type=row["advisory_match_type"] or "none",
            advisory_vector_score=float(row["advisory_vector_score"] or 0.0),
            advisory_lexical_score=float(row["advisory_lexical_score"] or 0.0),
            advisory_rrf_score=float(row["advisory_rrf_score"] or 0.0),
            advisory_references=json.loads(row["advisory_references"] or "[]"),
            advisory_title=row["advisory_title"],
            advisory_summary=row["advisory_summary"],
            breaking_notes=row["breaking_notes"],
            migration_notes=row["migration_notes"],
            llm_rationale=row["llm_rationale"],
            rationale_source=row["rationale_source"],
            patch_diff=row["patch_diff"],
            patch_target_file=row["patch_target_file"],
            patch_verified=bool(row["patch_verified"]),
            approval_status=row["approval_status"],
            approved_by=row["approved_by"],
            approval_note=row["approval_note"],
            reviewed_at=row["reviewed_at"],
            webhook_dispatched_at=row["webhook_dispatched_at"],
            trace=[TraceStep(**t) for t in json.loads(row["trace_json"] or "[]")],
            created_at=row["created_at"],
        )

    def save_scan(
        self,
        workspace_id: str,
        *,
        project_name: str,
        scenario_key: str | None,
        scanner_format: str,
        files: dict[str, str],
        findings: list[FindingRecord],
        scan_id: str | None = None,
    ) -> ScanDetail:
        now = _utc_now_iso()
        sid = scan_id or f"scan_{uuid.uuid4().hex[:12]}"
        ordered = sorted(findings, key=lambda f: (f.priority_score, f.cvss_score), reverse=True)
        counts = _compute_scan_counts(ordered)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vulnrag_scans (
                  scan_id, workspace_id, project_name, scenario_key, scanner_format,
                  total_raw, critical_reachable, immediate_count, scheduled_count,
                  suppressed_noise, approved_count, deferred_count, files_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sid,
                    workspace_id,
                    project_name,
                    scenario_key,
                    scanner_format,
                    counts["total_raw"],
                    counts["critical_reachable"],
                    counts["immediate_count"],
                    counts["scheduled_count"],
                    counts["suppressed_noise"],
                    counts["approved_count"],
                    counts["deferred_count"],
                    json.dumps(files),
                    now,
                ),
            )
            for f in ordered:
                f.scan_id = sid
                f.created_at = now
                self._conn.execute(
                    """
                    INSERT INTO vulnrag_findings (
                      id, scan_id, workspace_id, cve_id, package_name, ecosystem,
                      installed_version, fixed_version, cvss_score, epss_score, epss_estimated,
                      severity, scope, exposure_weight, reachability_status, reachability_reason,
                      priority_score, triage_bucket, evidence_locations, advisory_id,
                      matched_advisory_cve, advisory_match_type, advisory_vector_score,
                      advisory_lexical_score, advisory_rrf_score, advisory_references,
                      advisory_title, advisory_summary, breaking_notes, migration_notes,
                      llm_rationale, rationale_source, patch_diff, patch_target_file,
                      patch_verified, approval_status, approved_by, approval_note,
                      reviewed_at, webhook_dispatched_at, trace_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        f.id,
                        sid,
                        workspace_id,
                        f.cve_id,
                        f.package_name,
                        f.ecosystem,
                        f.installed_version,
                        f.fixed_version,
                        f.cvss_score,
                        f.epss_score,
                        int(f.epss_estimated),
                        f.severity,
                        f.scope,
                        f.exposure_weight,
                        f.reachability_status,
                        f.reachability_reason,
                        f.priority_score,
                        f.triage_bucket,
                        json.dumps([e.model_dump() for e in f.evidence_locations]),
                        f.advisory_id,
                        f.matched_advisory_cve,
                        f.advisory_match_type,
                        f.advisory_vector_score,
                        f.advisory_lexical_score,
                        f.advisory_rrf_score,
                        json.dumps(f.advisory_references),
                        f.advisory_title,
                        f.advisory_summary,
                        f.breaking_notes,
                        f.migration_notes,
                        f.llm_rationale,
                        f.rationale_source,
                        f.patch_diff,
                        f.patch_target_file,
                        int(f.patch_verified),
                        f.approval_status,
                        f.approved_by,
                        f.approval_note,
                        f.reviewed_at,
                        f.webhook_dispatched_at,
                        json.dumps([t.model_dump() for t in f.trace]),
                        now,
                    ),
                )
            self._conn.commit()
        return ScanDetail(
            scan_id=sid,
            project_name=project_name,
            scenario_key=scenario_key,
            scanner_format=scanner_format,
            files=files,
            findings=ordered,
            created_at=now,
            **counts,
        )

    def list_scans(self, workspace_id: str, limit: int = 50) -> list[ScanSummary]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM vulnrag_scans WHERE workspace_id = ? ORDER BY created_at DESC LIMIT ?",
                (workspace_id, max(1, min(limit, 100))),
            ).fetchall()
        return [
            ScanSummary(
                scan_id=r["scan_id"],
                project_name=r["project_name"],
                scenario_key=r["scenario_key"],
                scanner_format=r["scanner_format"],
                total_raw=r["total_raw"],
                critical_reachable=r["critical_reachable"],
                immediate_count=r["immediate_count"],
                scheduled_count=r["scheduled_count"],
                suppressed_noise=r["suppressed_noise"],
                approved_count=r["approved_count"],
                deferred_count=r["deferred_count"],
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def get_scan(self, workspace_id: str, scan_id: str) -> ScanDetail | None:
        with self._lock:
            srow = self._conn.execute(
                "SELECT * FROM vulnrag_scans WHERE workspace_id = ? AND scan_id = ?",
                (workspace_id, scan_id),
            ).fetchone()
            if not srow:
                return None
            frows = self._conn.execute(
                "SELECT * FROM vulnrag_findings WHERE workspace_id = ? AND scan_id = ? ORDER BY priority_score DESC, cvss_score DESC",
                (workspace_id, scan_id),
            ).fetchall()
        return ScanDetail(
            scan_id=srow["scan_id"],
            project_name=srow["project_name"],
            scenario_key=srow["scenario_key"],
            scanner_format=srow["scanner_format"],
            total_raw=srow["total_raw"],
            critical_reachable=srow["critical_reachable"],
            immediate_count=srow["immediate_count"],
            scheduled_count=srow["scheduled_count"],
            suppressed_noise=srow["suppressed_noise"],
            approved_count=srow["approved_count"],
            deferred_count=srow["deferred_count"],
            files=json.loads(srow["files_json"] or "{}"),
            findings=[self._row_to_finding(r) for r in frows],
            created_at=srow["created_at"],
        )

    def delete_scan(self, workspace_id: str, scan_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM vulnrag_scans WHERE workspace_id = ? AND scan_id = ?",
                (workspace_id, scan_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_finding(self, workspace_id: str, finding_id: str) -> FindingRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM vulnrag_findings WHERE workspace_id = ? AND id = ?",
                (workspace_id, finding_id),
            ).fetchone()
        return self._row_to_finding(row) if row else None

    def update_finding_review(
        self,
        workspace_id: str,
        finding_id: str,
        *,
        decision: str,
        reviewer_name: str,
        note: str,
    ) -> FindingRecord | None:
        now = _utc_now_iso()
        with self._lock:
            row = self._conn.execute(
                "SELECT scan_id FROM vulnrag_findings WHERE workspace_id = ? AND id = ?",
                (workspace_id, finding_id),
            ).fetchone()
            if not row:
                return None
            scan_id = row["scan_id"]
            self._conn.execute(
                """
                UPDATE vulnrag_findings
                SET approval_status = ?, approved_by = ?, approval_note = ?, reviewed_at = ?
                WHERE workspace_id = ? AND id = ?
                """,
                (decision, reviewer_name, note, now, workspace_id, finding_id),
            )
            approved = self._conn.execute(
                "SELECT COUNT(*) AS c FROM vulnrag_findings WHERE workspace_id = ? AND scan_id = ? AND approval_status = 'approved'",
                (workspace_id, scan_id),
            ).fetchone()["c"]
            deferred = self._conn.execute(
                "SELECT COUNT(*) AS c FROM vulnrag_findings WHERE workspace_id = ? AND scan_id = ? AND approval_status = 'deferred'",
                (workspace_id, scan_id),
            ).fetchone()["c"]
            self._conn.execute(
                "UPDATE vulnrag_scans SET approved_count = ?, deferred_count = ? WHERE workspace_id = ? AND scan_id = ?",
                (approved, deferred, workspace_id, scan_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM vulnrag_findings WHERE workspace_id = ? AND id = ?",
                (workspace_id, finding_id),
            ).fetchone()
        return self._row_to_finding(updated) if updated else None

    def mark_finding_webhook(self, workspace_id: str, finding_id: str, dispatched_at: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE vulnrag_findings SET webhook_dispatched_at = ? WHERE workspace_id = ? AND id = ?",
                (dispatched_at, workspace_id, finding_id),
            )
            self._conn.commit()

    def log_audit(
        self,
        workspace_id: str,
        *,
        event_type: str,
        actor: str,
        summary: str,
        scan_id: str | None = None,
        finding_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO vulnrag_audit_log (workspace_id, scan_id, finding_id, event_type, actor, summary, details_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    workspace_id,
                    scan_id,
                    finding_id,
                    event_type,
                    actor,
                    summary,
                    json.dumps(details or {}),
                    _utc_now_iso(),
                ),
            )
            self._conn.commit()

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM vulnrag_audit_log WHERE workspace_id = ? ORDER BY id DESC LIMIT ?",
                (workspace_id, max(1, min(limit, 200))),
            ).fetchall()
        return [
            AuditEntry(
                id=int(r["id"]),
                scan_id=r["scan_id"],
                finding_id=r["finding_id"],
                event_type=r["event_type"],
                actor=r["actor"],
                summary=r["summary"],
                details=json.loads(r["details_json"] or "{}"),
                created_at=r["created_at"],
            )
            for r in rows
        ]

    def consume_rate_limit(self, bucket_key: str, limit: int = 60, window_seconds: int = 60) -> tuple[bool, int, int]:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT window_start, request_count FROM vulnrag_rate_limits WHERE bucket_key = ?",
                (bucket_key,),
            ).fetchone()
            if row is None or (row["window_start"] + window_seconds <= now):
                self._conn.execute(
                    """
                    INSERT INTO vulnrag_rate_limits (bucket_key, window_start, request_count)
                    VALUES (?, ?, 1)
                    ON CONFLICT(bucket_key) DO UPDATE SET window_start = excluded.window_start, request_count = 1
                    """,
                    (bucket_key, now),
                )
                self._conn.commit()
                return True, max(0, limit - 1), 0

            new_count = int(row["request_count"]) + 1
            self._conn.execute(
                "UPDATE vulnrag_rate_limits SET request_count = ? WHERE bucket_key = ?",
                (new_count, bucket_key),
            )
            self._conn.commit()
            if new_count > limit:
                retry_after = max(1, int((row["window_start"] + window_seconds) - now))
                return False, 0, retry_after
            return True, max(0, limit - new_count), 0


class SupabaseStore:
    """PostgreSQL / Supabase PostgREST persistence with pgvector HNSW + tsvector GIN RRF."""

    backend_name = "supabase"

    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.supabase_url.rstrip("/")
        self.anon_key = settings.supabase_anon_key
        self._client = httpx.Client(timeout=12.0)

    def _headers(self, *, workspace_id: str | None = None, rl_bucket: str | None = None, prefer: str | None = None) -> dict[str, str]:
        headers = {
            "apikey": self.anon_key,
            "Authorization": f"Bearer {self.anon_key}",
            "Content-Type": "application/json",
        }
        if workspace_id:
            headers["x-vulnrag-workspace-id"] = workspace_id
        if rl_bucket:
            headers["x-vulnrag-rl-bucket"] = rl_bucket
        if prefer:
            headers["Prefer"] = prefer
        return headers

    def _rest(self, method: str, path: str, *, workspace_id: str | None = None, rl_bucket: str | None = None, params: dict[str, str] | None = None, json_body: Any = None, prefer: str | None = None) -> Any:
        url = f"{self.base_url}/rest/v1/{path.lstrip('/')}"
        resp = self._client.request(
            method,
            url,
            headers=self._headers(workspace_id=workspace_id, rl_bucket=rl_bucket, prefer=prefer),
            params=params,
            json=json_body,
        )
        resp.raise_for_status()
        if not resp.content:
            return None
        return resp.json()

    def ensure_workspace(self, workspace_id: str) -> bool:
        existing = self._rest(
            "GET",
            "vulnrag_workspaces",
            workspace_id=workspace_id,
            params={"id": f"eq.{workspace_id}", "select": "id"},
        )
        created = not bool(existing)
        now = _utc_now_iso()
        if created:
            self._rest(
                "POST",
                "vulnrag_workspaces",
                workspace_id=workspace_id,
                json_body={"id": workspace_id, "created_at": now, "last_seen_at": now},
                prefer="resolution=merge-duplicates,return=minimal",
            )
        else:
            self._rest(
                "PATCH",
                "vulnrag_workspaces",
                workspace_id=workspace_id,
                params={"id": f"eq.{workspace_id}"},
                json_body={"last_seen_at": now},
                prefer="return=minimal",
            )

        adv_rows = self._rest(
            "GET",
            "vulnrag_advisories",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "select": "id", "limit": "1"},
        )
        if not adv_rows:
            batch = []
            for adv in SEED_ADVISORIES:
                vec = _advisory_embedding(adv)
                batch.append(
                    {
                        "id": _advisory_id(workspace_id, adv["cve_id"], adv["ecosystem"], adv["package_name"]),
                        "workspace_id": workspace_id,
                        "cve_id": adv["cve_id"],
                        "ecosystem": adv["ecosystem"],
                        "package_name": adv["package_name"],
                        "affected_range": adv["affected_range"],
                        "fixed_version": adv["fixed_version"],
                        "cvss_score": adv["cvss_score"],
                        "epss_score": adv["epss_score"],
                        "severity": adv["severity"],
                        "title": adv["title"],
                        "summary": adv["summary"],
                        "breaking_notes": adv["breaking_notes"],
                        "migration_steps": adv["migration_steps"],
                        "references_json": adv.get("references", []),
                        "embedding": format_pgvector(vec),
                        "is_seeded": True,
                        "is_custom": False,
                    }
                )
            self._rest(
                "POST",
                "vulnrag_advisories",
                workspace_id=workspace_id,
                json_body=batch,
                prefer="resolution=ignore-duplicates,return=minimal",
            )
        return created

    def _row_to_advisory(self, r: dict[str, Any]) -> AdvisoryRecord:
        return AdvisoryRecord(
            id=r["id"],
            cve_id=r["cve_id"],
            ecosystem=r["ecosystem"],
            package_name=r["package_name"],
            affected_range=r.get("affected_range") or "",
            fixed_version=r.get("fixed_version") or "",
            cvss_score=float(r["cvss_score"]),
            epss_score=float(r["epss_score"]),
            severity=r["severity"],
            title=r["title"],
            summary=r["summary"],
            breaking_notes=r.get("breaking_notes") or "",
            migration_steps=r.get("migration_steps") or "",
            references=list(r.get("references_json") or []),
            is_seeded=bool(r.get("is_seeded")),
            is_custom=bool(r.get("is_custom")),
            created_at=str(r.get("created_at") or ""),
        )

    def search_advisories(
        self,
        workspace_id: str,
        query_text: str,
        query_embedding: list[float],
        *,
        ecosystem: str | None = None,
        limit: int = 10,
    ) -> list[AdvisorySearchResult]:
        rows = self._rest(
            "POST",
            "rpc/vulnrag_hybrid_search_advisories",
            workspace_id=workspace_id,
            json_body={
                "p_workspace_id": workspace_id,
                "p_query_text": query_text,
                "p_query_embedding": format_pgvector(query_embedding),
                "p_ecosystem": ecosystem or None,
                "p_limit": max(1, min(limit, 50)),
            },
        )
        results: list[AdvisorySearchResult] = []
        for r in rows or []:
            base = self._row_to_advisory(r)
            results.append(
                AdvisorySearchResult(
                    **base.model_dump(),
                    vector_score=float(r.get("vector_score") or 0.0),
                    lexical_score=float(r.get("lexical_score") or 0.0),
                    rrf_score=float(r.get("rrf_score") or 0.0),
                )
            )
        return results

    def list_advisories(self, workspace_id: str, ecosystem: str | None = None, limit: int = 100) -> list[AdvisoryRecord]:
        params = {
            "workspace_id": f"eq.{workspace_id}",
            "select": "id,cve_id,ecosystem,package_name,affected_range,fixed_version,cvss_score,epss_score,severity,title,summary,breaking_notes,migration_steps,references_json,is_seeded,is_custom,created_at",
            "order": "is_custom.desc,cvss_score.desc,cve_id.asc",
            "limit": str(max(1, min(limit, 200))),
        }
        if ecosystem:
            params["ecosystem"] = f"eq.{ecosystem.lower()}"
        rows = self._rest("GET", "vulnrag_advisories", workspace_id=workspace_id, params=params)
        return [self._row_to_advisory(r) for r in (rows or [])]

    def create_advisory(self, workspace_id: str, req: CreateAdvisoryRequest) -> AdvisoryRecord:
        adv_id = _advisory_id(workspace_id, req.cve_id, req.ecosystem, req.package_name)
        vec = _advisory_embedding(req.model_dump())
        body = {
            "id": adv_id,
            "workspace_id": workspace_id,
            "cve_id": req.cve_id,
            "ecosystem": req.ecosystem,
            "package_name": req.package_name,
            "affected_range": req.affected_range,
            "fixed_version": req.fixed_version,
            "cvss_score": req.cvss_score,
            "epss_score": req.epss_score,
            "severity": req.severity,
            "title": req.title,
            "summary": req.summary,
            "breaking_notes": req.breaking_notes,
            "migration_steps": req.migration_steps,
            "references_json": req.references,
            "embedding": format_pgvector(vec),
            "is_seeded": False,
            "is_custom": True,
        }
        rows = self._rest(
            "POST",
            "vulnrag_advisories",
            workspace_id=workspace_id,
            json_body=body,
            prefer="resolution=merge-duplicates,return=representation",
        )
        return self._row_to_advisory(rows[0])

    def delete_custom_advisory(self, workspace_id: str, advisory_id: str) -> bool:
        rows = self._rest(
            "DELETE",
            "vulnrag_advisories",
            workspace_id=workspace_id,
            params={"id": f"eq.{advisory_id}", "workspace_id": f"eq.{workspace_id}", "is_custom": "eq.true"},
            prefer="return=representation",
        )
        return bool(rows)

    def _row_to_finding(self, r: dict[str, Any]) -> FindingRecord:
        return FindingRecord(
            id=r["id"],
            scan_id=r["scan_id"],
            cve_id=r["cve_id"],
            package_name=r["package_name"],
            ecosystem=r["ecosystem"],
            installed_version=r["installed_version"],
            fixed_version=r.get("fixed_version") or "",
            cvss_score=float(r["cvss_score"]),
            epss_score=float(r["epss_score"]),
            epss_estimated=bool(r.get("epss_estimated")),
            severity=r["severity"],
            scope=r["scope"],
            exposure_weight=float(r["exposure_weight"]),
            reachability_status=r["reachability_status"],
            reachability_reason=r["reachability_reason"],
            priority_score=float(r["priority_score"]),
            triage_bucket=r["triage_bucket"],
            evidence_locations=[EvidenceLocation(**e) for e in (r.get("evidence_locations") or [])],
            advisory_id=r.get("advisory_id"),
            matched_advisory_cve=r.get("matched_advisory_cve") or "",
            advisory_match_type=r.get("advisory_match_type") or "none",
            advisory_vector_score=float(r.get("advisory_vector_score") or 0.0),
            advisory_lexical_score=float(r.get("advisory_lexical_score") or 0.0),
            advisory_rrf_score=float(r.get("advisory_rrf_score") or 0.0),
            advisory_references=list(r.get("advisory_references") or []),
            advisory_title=r.get("advisory_title") or "",
            advisory_summary=r.get("advisory_summary") or "",
            breaking_notes=r.get("breaking_notes") or "",
            migration_notes=r.get("migration_notes") or "",
            llm_rationale=r.get("llm_rationale") or "",
            rationale_source=r.get("rationale_source") or "deterministic",
            patch_diff=r.get("patch_diff") or "",
            patch_target_file=r.get("patch_target_file") or "",
            patch_verified=bool(r.get("patch_verified")),
            approval_status=r.get("approval_status") or "pending",
            approved_by=r.get("approved_by"),
            approval_note=r.get("approval_note"),
            reviewed_at=r.get("reviewed_at"),
            webhook_dispatched_at=r.get("webhook_dispatched_at"),
            trace=[TraceStep(**t) for t in (r.get("trace_json") or [])],
            created_at=str(r.get("created_at") or ""),
        )

    def save_scan(
        self,
        workspace_id: str,
        *,
        project_name: str,
        scenario_key: str | None,
        scanner_format: str,
        files: dict[str, str],
        findings: list[FindingRecord],
        scan_id: str | None = None,
    ) -> ScanDetail:
        now = _utc_now_iso()
        sid = scan_id or f"scan_{uuid.uuid4().hex[:12]}"
        ordered = sorted(findings, key=lambda f: (f.priority_score, f.cvss_score), reverse=True)
        counts = _compute_scan_counts(ordered)
        self._rest(
            "POST",
            "vulnrag_scans",
            workspace_id=workspace_id,
            json_body={
                "scan_id": sid,
                "workspace_id": workspace_id,
                "project_name": project_name,
                "scenario_key": scenario_key,
                "scanner_format": scanner_format,
                "files_json": files,
                "created_at": now,
                **counts,
            },
            prefer="return=minimal",
        )
        if ordered:
            rows = []
            for f in ordered:
                f.scan_id = sid
                f.created_at = now
                rows.append(
                    {
                        "id": f.id,
                        "scan_id": sid,
                        "workspace_id": workspace_id,
                        "cve_id": f.cve_id,
                        "package_name": f.package_name,
                        "ecosystem": f.ecosystem,
                        "installed_version": f.installed_version,
                        "fixed_version": f.fixed_version,
                        "cvss_score": f.cvss_score,
                        "epss_score": f.epss_score,
                        "epss_estimated": f.epss_estimated,
                        "severity": f.severity,
                        "scope": f.scope,
                        "exposure_weight": f.exposure_weight,
                        "reachability_status": f.reachability_status,
                        "reachability_reason": f.reachability_reason,
                        "priority_score": f.priority_score,
                        "triage_bucket": f.triage_bucket,
                        "evidence_locations": [e.model_dump() for e in f.evidence_locations],
                        "advisory_id": f.advisory_id,
                        "matched_advisory_cve": f.matched_advisory_cve,
                        "advisory_match_type": f.advisory_match_type,
                        "advisory_vector_score": f.advisory_vector_score,
                        "advisory_lexical_score": f.advisory_lexical_score,
                        "advisory_rrf_score": f.advisory_rrf_score,
                        "advisory_references": f.advisory_references,
                        "advisory_title": f.advisory_title,
                        "advisory_summary": f.advisory_summary,
                        "breaking_notes": f.breaking_notes,
                        "migration_notes": f.migration_notes,
                        "llm_rationale": f.llm_rationale,
                        "rationale_source": f.rationale_source,
                        "patch_diff": f.patch_diff,
                        "patch_target_file": f.patch_target_file,
                        "patch_verified": f.patch_verified,
                        "approval_status": f.approval_status,
                        "approved_by": f.approved_by,
                        "approval_note": f.approval_note,
                        "reviewed_at": f.reviewed_at,
                        "webhook_dispatched_at": f.webhook_dispatched_at,
                        "trace_json": [t.model_dump() for t in f.trace],
                        "created_at": now,
                    }
                )
            self._rest(
                "POST",
                "vulnrag_findings",
                workspace_id=workspace_id,
                json_body=rows,
                prefer="return=minimal",
            )
        return ScanDetail(
            scan_id=sid,
            project_name=project_name,
            scenario_key=scenario_key,
            scanner_format=scanner_format,
            files=files,
            findings=ordered,
            created_at=now,
            **counts,
        )

    def list_scans(self, workspace_id: str, limit: int = 50) -> list[ScanSummary]:
        rows = self._rest(
            "GET",
            "vulnrag_scans",
            workspace_id=workspace_id,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "select": "scan_id,project_name,scenario_key,scanner_format,total_raw,critical_reachable,immediate_count,scheduled_count,suppressed_noise,approved_count,deferred_count,created_at",
                "order": "created_at.desc",
                "limit": str(max(1, min(limit, 100))),
            },
        )
        return [ScanSummary(**r) for r in (rows or [])]

    def get_scan(self, workspace_id: str, scan_id: str) -> ScanDetail | None:
        srows = self._rest(
            "GET",
            "vulnrag_scans",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "scan_id": f"eq.{scan_id}", "limit": "1"},
        )
        if not srows:
            return None
        srow = srows[0]
        frows = self._rest(
            "GET",
            "vulnrag_findings",
            workspace_id=workspace_id,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "scan_id": f"eq.{scan_id}",
                "order": "priority_score.desc,cvss_score.desc",
            },
        )
        return ScanDetail(
            scan_id=srow["scan_id"],
            project_name=srow["project_name"],
            scenario_key=srow.get("scenario_key"),
            scanner_format=srow["scanner_format"],
            total_raw=int(srow["total_raw"]),
            critical_reachable=int(srow["critical_reachable"]),
            immediate_count=int(srow["immediate_count"]),
            scheduled_count=int(srow["scheduled_count"]),
            suppressed_noise=int(srow["suppressed_noise"]),
            approved_count=int(srow["approved_count"]),
            deferred_count=int(srow["deferred_count"]),
            files=dict(srow.get("files_json") or {}),
            findings=[self._row_to_finding(r) for r in (frows or [])],
            created_at=str(srow.get("created_at") or ""),
        )

    def delete_scan(self, workspace_id: str, scan_id: str) -> bool:
        rows = self._rest(
            "DELETE",
            "vulnrag_scans",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "scan_id": f"eq.{scan_id}"},
            prefer="return=representation",
        )
        return bool(rows)

    def get_finding(self, workspace_id: str, finding_id: str) -> FindingRecord | None:
        rows = self._rest(
            "GET",
            "vulnrag_findings",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "id": f"eq.{finding_id}", "limit": "1"},
        )
        return self._row_to_finding(rows[0]) if rows else None

    def update_finding_review(
        self,
        workspace_id: str,
        finding_id: str,
        *,
        decision: str,
        reviewer_name: str,
        note: str,
    ) -> FindingRecord | None:
        now = _utc_now_iso()
        rows = self._rest(
            "PATCH",
            "vulnrag_findings",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "id": f"eq.{finding_id}"},
            json_body={
                "approval_status": decision,
                "approved_by": reviewer_name,
                "approval_note": note,
                "reviewed_at": now,
            },
            prefer="return=representation",
        )
        if not rows:
            return None
        updated = self._row_to_finding(rows[0])
        scan_findings = self._rest(
            "GET",
            "vulnrag_findings",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "scan_id": f"eq.{updated.scan_id}", "select": "approval_status"},
        ) or []
        approved = sum(1 for r in scan_findings if r.get("approval_status") == "approved")
        deferred = sum(1 for r in scan_findings if r.get("approval_status") == "deferred")
        self._rest(
            "PATCH",
            "vulnrag_scans",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "scan_id": f"eq.{updated.scan_id}"},
            json_body={"approved_count": approved, "deferred_count": deferred},
            prefer="return=minimal",
        )
        return updated

    def mark_finding_webhook(self, workspace_id: str, finding_id: str, dispatched_at: str) -> None:
        self._rest(
            "PATCH",
            "vulnrag_findings",
            workspace_id=workspace_id,
            params={"workspace_id": f"eq.{workspace_id}", "id": f"eq.{finding_id}"},
            json_body={"webhook_dispatched_at": dispatched_at},
            prefer="return=minimal",
        )

    def log_audit(
        self,
        workspace_id: str,
        *,
        event_type: str,
        actor: str,
        summary: str,
        scan_id: str | None = None,
        finding_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        self._rest(
            "POST",
            "vulnrag_audit_log",
            workspace_id=workspace_id,
            json_body={
                "workspace_id": workspace_id,
                "scan_id": scan_id,
                "finding_id": finding_id,
                "event_type": event_type,
                "actor": actor,
                "summary": summary,
                "details": details or {},
            },
            prefer="return=minimal",
        )

    def list_audit(self, workspace_id: str, limit: int = 100) -> list[AuditEntry]:
        rows = self._rest(
            "GET",
            "vulnrag_audit_log",
            workspace_id=workspace_id,
            params={
                "workspace_id": f"eq.{workspace_id}",
                "order": "id.desc",
                "limit": str(max(1, min(limit, 200))),
            },
        )
        return [
            AuditEntry(
                id=int(r["id"]),
                scan_id=r.get("scan_id"),
                finding_id=r.get("finding_id"),
                event_type=r["event_type"],
                actor=r["actor"],
                summary=r["summary"],
                details=dict(r.get("details") or {}),
                created_at=str(r.get("created_at") or ""),
            )
            for r in (rows or [])
        ]

    def consume_rate_limit(self, bucket_key: str, limit: int = 60, window_seconds: int = 60) -> tuple[bool, int, int]:
        rows = self._rest(
            "POST",
            "rpc/vulnrag_consume_rate_limit",
            rl_bucket=bucket_key,
            json_body={
                "p_bucket_key": bucket_key,
                "p_limit": limit,
                "p_window_seconds": window_seconds,
            },
        )
        if not rows:
            return False, 0, window_seconds
        first = rows[0]
        return bool(first.get("allowed")), int(first.get("remaining") or 0), int(first.get("retry_after_seconds") or 0)


def create_store(settings: Settings) -> VulnragStore:
    if settings.storage_mode == "supabase" and settings.supabase_configured:
        return SupabaseStore(settings)
    return SQLiteStore(settings.sqlite_path)
