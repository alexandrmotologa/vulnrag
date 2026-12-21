"""LangGraph StateGraph orchestrating CVE triage, RAG lookup, patch synthesis, and gate routing."""

from __future__ import annotations

import time
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from vulnrag.config import Settings
from vulnrag.llm import generate_rationale
from vulnrag.models import AdvisoryMatchType, AdvisorySearchResult, FindingRecord, RawFinding, TraceStep
from vulnrag.parsers import WorkspaceCodeContext, select_target_fixed_version
from vulnrag.patcher import PatchResult, synthesize_patch
from vulnrag.rag import AdvisorySearchBackend, find_best_advisory_for_finding
from vulnrag.reachability import ReachabilityResult, evaluate_reachability


class TriageState(TypedDict, total=False):
    workspace_id: str
    scan_id: str
    finding_id: str
    raw: RawFinding
    files: dict[str, str]
    code_ctx: WorkspaceCodeContext
    advisory: AdvisorySearchResult | None
    advisory_match_type: AdvisoryMatchType
    effective_fixed_version: str
    reachability: ReachabilityResult
    patch: PatchResult
    rationale: str
    rationale_source: str
    trace: list[TraceStep]
    record: FindingRecord


def build_triage_graph(backend: AdvisorySearchBackend, settings: Settings) -> Any:
    """Compile the deterministic LangGraph pipeline for vulnerability triage."""

    def ingest_node(state: TriageState) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw = state["raw"]
        trace = list(state.get("trace") or [])
        trace.append(
            TraceStep(
                node="ingest",
                status="ok",
                summary=f"Normalized {raw.cve_id} for {raw.package_name} ({raw.ecosystem}@{raw.installed_version}).",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )
        return {"trace": trace}

    def rag_lookup_node(state: TriageState) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw = state["raw"]
        match = find_best_advisory_for_finding(backend, state["workspace_id"], raw)
        advisory = match.advisory
        match_type = match.match_type
        # Only inherit fixed_version from exact CVE matches to prevent cross-CVE contamination.
        raw_fixed = raw.fixed_version or (advisory.fixed_version if advisory and match_type == "exact" else "")
        effective_fixed = select_target_fixed_version(raw.installed_version, raw_fixed) if not raw.is_misconfig else raw_fixed
        trace = list(state.get("trace") or [])
        if advisory and match_type == "exact":
            summary = (
                f"Exact CVE match {advisory.cve_id} via hybrid RRF "
                f"(vec={advisory.vector_score:.3f}, lex={advisory.lexical_score:.3f}, rrf={advisory.rrf_score:.4f})."
            )
            status = "ok"
        elif advisory and match_type == "related":
            summary = (
                f"No exact match for {raw.cve_id}; linked related advisory {advisory.cve_id} as read-only context "
                f"(vec={advisory.vector_score:.3f}, lex={advisory.lexical_score:.3f}, rrf={advisory.rrf_score:.4f}; fix/EPSS not inherited)."
            )
            status = "warn"
        else:
            summary = "No local advisory corpus match; proceeding with scanner metadata only."
            status = "warn"
        trace.append(
            TraceStep(
                node="cve_rag_lookup",
                status=status,
                summary=summary,
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )
        return {
            "advisory": advisory,
            "advisory_match_type": match_type,
            "effective_fixed_version": effective_fixed,
            "trace": trace,
        }

    def reachability_node(state: TriageState) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw = state["raw"]
        advisory = state.get("advisory")
        match_type = state.get("advisory_match_type", "none")
        reach = evaluate_reachability(
            raw,
            state["code_ctx"],
            effective_fixed_version=state.get("effective_fixed_version", ""),
            advisory_epss=advisory.epss_score if advisory and match_type == "exact" else None,
        )
        trace = list(state.get("trace") or [])
        trace.append(
            TraceStep(
                node="reachability_check",
                status="ok",
                summary=(
                    f"{reach.reachability_status} (scope={reach.scope}, weight={reach.exposure_weight:.2f}, "
                    f"score={reach.priority_score:.1f}, bucket={reach.triage_bucket})."
                ),
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )
        return {"reachability": reach, "trace": trace}

    def patch_node(state: TriageState) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw = state["raw"]
        reach = state["reachability"]
        advisory = state.get("advisory")
        match_type = state.get("advisory_match_type", "none")
        exact_adv = advisory if advisory and match_type == "exact" else None
        fixed = state.get("effective_fixed_version", "")

        if reach.reachability_status == "already_fixed":
            patch = PatchResult(
                target_file=raw.target_file or "manifest",
                patch_diff="",
                patch_verified=True,
                note=reach.reachability_reason,
            )
        else:
            patch = synthesize_patch(raw, state["files"], effective_fixed_version=fixed)

        rationale, source = generate_rationale(settings, raw, reach, exact_adv, fixed, patch.patch_verified)
        trace = list(state.get("trace") or [])
        status = "ok" if patch.patch_verified else "warn"
        trace.append(
            TraceStep(
                node="patch_synthesizer",
                status=status,
                summary=f"{patch.note} (rationale={source}).",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )
        return {
            "patch": patch,
            "rationale": rationale,
            "rationale_source": source,
            "trace": trace,
        }

    def security_gate_node(state: TriageState) -> dict[str, Any]:
        t0 = time.perf_counter()
        raw = state["raw"]
        reach = state["reachability"]
        advisory = state.get("advisory")
        match_type = state.get("advisory_match_type", "none")
        exact_adv = advisory if advisory and match_type == "exact" else None
        patch = state["patch"]
        fixed = state.get("effective_fixed_version", "")
        trace = list(state.get("trace") or [])
        trace.append(
            TraceStep(
                node="security_gate",
                status="ok",
                summary=f"Routed to {reach.triage_bucket}; awaiting human security sign-off.",
                duration_ms=round((time.perf_counter() - t0) * 1000, 2),
            )
        )
        refs = exact_adv.references if exact_adv else (advisory.references if advisory else raw.references)
        record = FindingRecord(
            id=state["finding_id"],
            scan_id=state["scan_id"],
            cve_id=raw.cve_id,
            package_name=raw.package_name,
            ecosystem=raw.ecosystem,
            installed_version=raw.installed_version,
            fixed_version=fixed,
            cvss_score=raw.cvss_score,
            epss_score=reach.epss_score,
            epss_estimated=reach.epss_estimated,
            severity=raw.severity,
            scope=reach.scope,
            exposure_weight=reach.exposure_weight,
            reachability_status=reach.reachability_status,
            reachability_reason=reach.reachability_reason,
            priority_score=reach.priority_score,
            triage_bucket=reach.triage_bucket,
            evidence_locations=reach.evidence_locations,
            advisory_id=advisory.id if advisory else None,
            matched_advisory_cve=advisory.cve_id if advisory else "",
            advisory_match_type=match_type,
            advisory_vector_score=advisory.vector_score if advisory else 0.0,
            advisory_lexical_score=advisory.lexical_score if advisory else 0.0,
            advisory_rrf_score=advisory.rrf_score if advisory else 0.0,
            advisory_references=list(refs or [])[:8],
            advisory_title=exact_adv.title if exact_adv else raw.title,
            advisory_summary=exact_adv.summary if exact_adv else raw.description,
            breaking_notes=exact_adv.breaking_notes if exact_adv else "",
            migration_notes=exact_adv.migration_steps if exact_adv else "",
            llm_rationale=state["rationale"],
            rationale_source="gemini" if state["rationale_source"] == "gemini" else "deterministic",
            patch_diff=patch.patch_diff,
            patch_target_file=patch.target_file,
            patch_verified=patch.patch_verified,
            approval_status="pending",
            trace=trace,
        )
        return {"record": record, "trace": trace}

    workflow = StateGraph(TriageState)
    workflow.add_node("ingest", ingest_node)
    workflow.add_node("cve_rag_lookup", rag_lookup_node)
    workflow.add_node("reachability_check", reachability_node)
    workflow.add_node("patch_synthesizer", patch_node)
    workflow.add_node("security_gate", security_gate_node)

    workflow.add_edge(START, "ingest")
    workflow.add_edge("ingest", "cve_rag_lookup")
    workflow.add_edge("cve_rag_lookup", "reachability_check")
    workflow.add_edge("reachability_check", "patch_synthesizer")
    workflow.add_edge("patch_synthesizer", "security_gate")
    workflow.add_edge("security_gate", END)
    return workflow.compile()
