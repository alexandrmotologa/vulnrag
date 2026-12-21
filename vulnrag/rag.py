"""Hybrid CVE advisory RAG retrieval coordinator."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from vulnrag.embeddings import embed_text, extract_boost_terms
from vulnrag.models import AdvisoryMatchType, AdvisorySearchResult, RawFinding
from vulnrag.parsers import normalize_package_name


class AdvisorySearchBackend(Protocol):
    def search_advisories(
        self,
        workspace_id: str,
        query_text: str,
        query_embedding: list[float],
        *,
        ecosystem: str | None = None,
        limit: int = 10,
    ) -> list[AdvisorySearchResult]: ...


@dataclass(frozen=True)
class AdvisoryMatch:
    advisory: AdvisorySearchResult | None
    match_type: AdvisoryMatchType


def find_best_advisory_for_finding(
    backend: AdvisorySearchBackend,
    workspace_id: str,
    finding: RawFinding,
) -> AdvisoryMatch:
    """Query hybrid RAG and distinguish exact CVE matches from read-only related advisories."""
    query_text = " ".join(
        part for part in (finding.cve_id, finding.package_name, finding.title) if part
    ).strip()
    boost_terms = extract_boost_terms(
        finding.title,
        extra=[
            finding.cve_id.lower(),
            normalize_package_name(finding.package_name, finding.ecosystem),
            finding.ecosystem,
        ],
    )
    vec = embed_text(query_text, boost_terms=boost_terms)
    candidates = backend.search_advisories(
        workspace_id,
        query_text,
        vec,
        ecosystem=finding.ecosystem if finding.ecosystem not in {"unknown", ""} else None,
        limit=5,
    )
    if not candidates:
        candidates = backend.search_advisories(
            workspace_id,
            query_text,
            vec,
            ecosystem=None,
            limit=5,
        )
    if not candidates:
        return AdvisoryMatch(advisory=None, match_type="none")

    target_cve = finding.cve_id.upper()
    norm_pkg = normalize_package_name(finding.package_name, finding.ecosystem)
    for item in candidates:
        if item.cve_id.upper() == target_cve:
            return AdvisoryMatch(advisory=item, match_type="exact")
    for item in candidates:
        if normalize_package_name(item.package_name, item.ecosystem) == norm_pkg and item.rrf_score >= 0.015:
            return AdvisoryMatch(advisory=item, match_type="related")
    top = candidates[0]
    if top.vector_score >= 0.35 or top.lexical_score >= 1.0:
        return AdvisoryMatch(advisory=top, match_type="related")
    return AdvisoryMatch(advisory=None, match_type="none")
