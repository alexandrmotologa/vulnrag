"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  CheckCircle,
  Clock,
  DownloadSimple,
  FileCode,
  GitBranch,
  MagnifyingGlass,
  Printer,
  ShieldWarning,
  Trash,
  UploadSimple,
  PaperPlaneTilt,
  CircleNotch,
} from "@phosphor-icons/react";
import { api, downloadScanExport } from "@/lib/api";
import type { ApprovalStatus, FindingRecord, ScanDetail, ScanSummary, TriageBucket } from "@/lib/types";
import {
  APPROVAL_LABEL,
  BUCKET_LABEL,
  REACHABILITY_LABEL,
  SCOPE_LABEL,
  approvalClasses,
  bucketClasses,
  formatShortDate,
  severityClasses,
} from "@/lib/format";
import { DiffViewer } from "./DiffViewer";

type FilterBucket = "all" | TriageBucket;
type FilterApproval = "all" | ApprovalStatus;

export function TriageWorkbench({
  initialScanId,
  initialFindingId,
}: {
  initialScanId?: string;
  initialFindingId?: string;
}) {
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [activeScan, setActiveScan] = useState<ScanDetail | null>(null);
  const [selectedId, setSelectedId] = useState<string>(initialFindingId ?? "");
  const [bucketFilter, setBucketFilter] = useState<FilterBucket>("all");
  const [approvalFilter, setApprovalFilter] = useState<FilterApproval>("all");
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Human Security Sign-Off Gate state
  const [reviewerName, setReviewerName] = useState("");
  const [reviewNote, setReviewNote] = useState("");
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [exporting, setExporting] = useState<string>("");
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("vulnrag_reviewer_name");
      if (saved) setReviewerName(saved);
    } catch {
      // ignore storage access errors
    }
  }, []);

  const updateReviewerName = (val: string) => {
    setReviewerName(val);
    try {
      window.localStorage.setItem("vulnrag_reviewer_name", val);
    } catch {
      // ignore storage access errors
    }
  };

  const loadScanDetail = useCallback(async (scanId: string, preferredFindingId?: string) => {
    setError("");
    const detail = await api.getScan(scanId);
    setActiveScan(detail);
    setSelectedId((prev) => {
      if (preferredFindingId && detail.findings.some((f) => f.id === preferredFindingId)) {
        return preferredFindingId;
      }
      if (detail.findings.some((f) => f.id === prev)) {
        return prev;
      }
      return detail.findings[0]?.id ?? "";
    });
  }, []);

  const refreshAll = useCallback(
    async (preferredScanId?: string) => {
      setLoading(true);
      setError("");
      try {
        const list = await api.listScans();
        setScans(list);
        const target =
          preferredScanId && list.some((s) => s.scan_id === preferredScanId)
            ? preferredScanId
            : initialScanId && list.some((s) => s.scan_id === initialScanId)
              ? initialScanId
              : list[0]?.scan_id;
        if (target) {
          await loadScanDetail(target, initialFindingId);
        } else {
          setActiveScan(null);
          setSelectedId("");
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load triage workspace.");
      } finally {
        setLoading(false);
      }
    },
    [initialScanId, initialFindingId, loadScanDetail],
  );

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const filteredFindings = useMemo(() => {
    if (!activeScan) return [];
    const q = search.trim().toLowerCase();
    return activeScan.findings.filter((f) => {
      if (bucketFilter !== "all" && f.triage_bucket !== bucketFilter) return false;
      if (approvalFilter !== "all" && f.approval_status !== approvalFilter) return false;
      if (!q) return true;
      return (
        f.cve_id.toLowerCase().includes(q) ||
        f.package_name.toLowerCase().includes(q) ||
        f.advisory_title.toLowerCase().includes(q) ||
        f.ecosystem.toLowerCase().includes(q)
      );
    });
  }, [activeScan, bucketFilter, approvalFilter, search]);

  const approvalCounts = useMemo(() => {
    const list = activeScan?.findings ?? [];
    return {
      all: list.length,
      pending: list.filter((f) => f.approval_status === "pending").length,
      approved: list.filter((f) => f.approval_status === "approved").length,
      deferred: list.filter((f) => f.approval_status === "deferred").length,
    };
  }, [activeScan]);

  const selectedFinding: FindingRecord | null = useMemo(() => {
    if (!activeScan) return null;
    return (
      filteredFindings.find((f) => f.id === selectedId) ??
      activeScan.findings.find((f) => f.id === selectedId) ??
      filteredFindings[0] ??
      null
    );
  }, [activeScan, filteredFindings, selectedId]);

  useEffect(() => {
    if (selectedFinding) {
      setReviewNote(selectedFinding.approval_note ?? "");
      setConfirmChecked(false);
    }
  }, [selectedFinding?.id]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    setConfirmDeleteOpen(false);
  }, [activeScan?.scan_id]);

  // Keep active scan and finding deep-linkable in the URL without triggering navigation.
  useEffect(() => {
    if (!activeScan || typeof window === "undefined") return;
    const params = new URLSearchParams(window.location.search);
    params.set("scan", activeScan.scan_id);
    if (selectedFinding?.id) {
      params.set("finding", selectedFinding.id);
    } else {
      params.delete("finding");
    }
    const nextUrl = `${window.location.pathname}?${params.toString()}`;
    window.history.replaceState(null, "", nextUrl);
  }, [activeScan, selectedFinding?.id]);

  // Keyboard navigation across the triage queue (j/k or ArrowDown/ArrowUp).
  useEffect(() => {
    if (filteredFindings.length === 0) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      const tag = (ev.target as HTMLElement | null)?.tagName?.toLowerCase();
      if (tag === "input" || tag === "textarea" || tag === "select" || ev.metaKey || ev.ctrlKey || ev.altKey) {
        return;
      }
      if (ev.key === "Escape" && confirmDeleteOpen) {
        setConfirmDeleteOpen(false);
        return;
      }
      if (ev.key !== "ArrowDown" && ev.key !== "ArrowUp" && ev.key !== "j" && ev.key !== "k") {
        return;
      }
      const curIdx = filteredFindings.findIndex((f) => f.id === selectedId);
      const nextIdx =
        ev.key === "ArrowDown" || ev.key === "j"
          ? Math.min(filteredFindings.length - 1, curIdx < 0 ? 0 : curIdx + 1)
          : Math.max(0, curIdx <= 0 ? 0 : curIdx - 1);
      const next = filteredFindings[nextIdx];
      if (next && next.id !== selectedId) {
        ev.preventDefault();
        setSelectedId(next.id);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [filteredFindings, selectedId, confirmDeleteOpen]);

  const handleReview = async (decision: "approved" | "deferred") => {
    if (!selectedFinding || !activeScan) return;
    setNotice(null);
    if (reviewerName.trim().length < 2) {
      setNotice({ kind: "err", text: "Enter your reviewer name before signing off." });
      return;
    }
    if (!confirmChecked) {
      setNotice({
        kind: "err",
        text: "Confirm that you inspected the reachability evidence and patch diff.",
      });
      return;
    }
    setSubmitting(true);
    try {
      const updated = await api.reviewFinding(selectedFinding.id, {
        decision,
        reviewer_name: reviewerName.trim(),
        confirm_patch_review: true,
        note: reviewNote.trim(),
      });
      setActiveScan((prev) => {
        if (!prev) return prev;
        const nextFindings = prev.findings.map((f) => (f.id === updated.id ? updated : f));
        return {
          ...prev,
          findings: nextFindings,
          approved_count: nextFindings.filter((f) => f.approval_status === "approved").length,
          deferred_count: nextFindings.filter((f) => f.approval_status === "deferred").length,
        };
      });
      setScans((prev) =>
        prev.map((s) =>
          s.scan_id === activeScan.scan_id
            ? {
                ...s,
                approved_count:
                  activeScan.findings.filter((f) =>
                    f.id === updated.id ? decision === "approved" : f.approval_status === "approved",
                  ).length,
                deferred_count:
                  activeScan.findings.filter((f) =>
                    f.id === updated.id ? decision === "deferred" : f.approval_status === "deferred",
                  ).length,
              }
            : s,
        ),
      );
      setNotice({
        kind: "ok",
        text: `${updated.cve_id} marked as ${APPROVAL_LABEL[updated.approval_status]} by ${updated.approved_by}.`,
      });
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Review failed." });
    } finally {
      setSubmitting(false);
    }
  };

  const handleWebhook = async () => {
    if (!selectedFinding) return;
    setNotice(null);
    if (!confirmChecked || reviewerName.trim().length < 2) {
      setNotice({
        kind: "err",
        text: "Provide reviewer name and confirm patch review before dispatching.",
      });
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.dispatchWebhook(selectedFinding.id, {
        webhook_url: webhookUrl.trim() || undefined,
        reviewer_name: reviewerName.trim(),
        confirm_patch_review: true,
      });
      setNotice({
        kind: "ok",
        text: `Webhook delivered (HTTP ${res.status_code}${res.signed ? ", HMAC-SHA256 signed" : ""}).`,
      });
      if (activeScan) {
        await loadScanDetail(activeScan.scan_id);
      }
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Webhook failed." });
    } finally {
      setSubmitting(false);
    }
  };

  const handleExport = async (format: "json" | "csv" | "sarif" | "patches") => {
    if (!activeScan) return;
    setNotice(null);
    setExporting(format);
    try {
      await downloadScanExport(activeScan.scan_id, format);
      setNotice({ kind: "ok", text: `Downloaded ${format.toUpperCase()} report for ${activeScan.project_name}.` });
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Export failed." });
    } finally {
      setExporting("");
    }
  };

  const handleDeleteScan = async () => {
    if (!activeScan) return;
    setSubmitting(true);
    setNotice(null);
    setConfirmDeleteOpen(false);
    try {
      await api.deleteScan(activeScan.scan_id);
      setNotice({ kind: "ok", text: `Deleted scan ${activeScan.project_name}.` });
      await refreshAll();
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Failed to delete scan." });
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return (
      <div className="flex min-h-[55vh] flex-col items-center justify-center gap-3 rounded-lg border border-[#27272A] bg-[#141417] p-8 text-sm text-[#A1A1AA]">
        <CircleNotch size={24} className="animate-spin text-[#10B981]" aria-hidden="true" />
        <h1 className="text-base font-medium text-[#FAFAFA]">Loading vulnerability triage matrix</h1>
      </div>
    );
  }

  if (error) {
    return (
      <div className="rounded-lg border border-[#EF4444]/40 bg-[#141417] p-6">
        <h1 className="text-lg font-semibold text-[#FCA5A5]">Unable to reach the vulnrag API</h1>
        <p className="mt-1 text-sm text-[#A1A1AA]">{error}</p>
        <button type="button" onClick={() => void refreshAll()} className="ui-btn mt-4">
          Retry connection
        </button>
      </div>
    );
  }

  if (!activeScan) {
    return (
      <div className="rounded-lg border border-[#27272A] bg-[#141417] p-8 text-center">
        <h1 className="text-xl font-semibold text-[#FAFAFA]">No scans in this workspace</h1>
        <p className="mt-2 text-sm text-[#A1A1AA]">
          Upload a Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM bundle, or load a sample enterprise service.
        </p>
        <Link href="/ingest" className="ui-btn ui-btn-primary mt-5">
          <UploadSimple size={15} aria-hidden="true" />
          <span>Open Ingest Studio</span>
        </Link>
      </div>
    );
  }

  const filterCounts: Record<FilterBucket, number> = {
    all: activeScan.total_raw,
    immediate_patch: activeScan.immediate_count,
    scheduled_upgrade: activeScan.scheduled_count,
    suppressed_noise: activeScan.suppressed_noise,
  };

  return (
    <div className="space-y-4">
      {/* Top workspace toolbar */}
      <section className="no-print flex flex-wrap items-end justify-between gap-3 rounded-lg border border-[#27272A] bg-[#141417] p-4">
        <div className="flex min-w-0 flex-1 flex-col gap-1 sm:max-w-md">
          <label htmlFor="scan-selector" className="text-xs font-medium text-[#A1A1AA]">
            Active scan run
          </label>
          <select
            id="scan-selector"
            value={activeScan.scan_id}
            onChange={(e) => void loadScanDetail(e.target.value)}
            className="ui-select font-mono-num text-xs"
          >
            {scans.map((s) => (
              <option key={s.scan_id} value={s.scan_id}>
                {s.project_name} ({s.scanner_format.toUpperCase()} · {s.total_raw} findings)
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link href="/ingest" className="ui-btn ui-btn-primary">
            <UploadSimple size={14} aria-hidden="true" />
            <span>New Scan</span>
          </Link>
          <button
            type="button"
            onClick={() => void handleExport("patches")}
            disabled={!!exporting}
            className="ui-btn"
          >
            <DownloadSimple size={14} aria-hidden="true" />
            <span>{exporting === "patches" ? "Exporting..." : "Approved Patch"}</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport("sarif")}
            disabled={!!exporting}
            className="ui-btn"
          >
            <span>SARIF</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport("csv")}
            disabled={!!exporting}
            className="ui-btn"
          >
            <span>CSV</span>
          </button>
          <button
            type="button"
            onClick={() => void handleExport("json")}
            disabled={!!exporting}
            className="ui-btn"
          >
            <span>JSON</span>
          </button>
          <button type="button" onClick={() => window.print()} className="ui-btn" aria-label="Print A4 report">
            <Printer size={14} aria-hidden="true" />
            <span>Print</span>
          </button>
          {confirmDeleteOpen ? (
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                onClick={() => void handleDeleteScan()}
                disabled={submitting}
                className="ui-btn ui-btn-danger"
              >
                <span>{submitting ? "Deleting..." : "Confirm Delete"}</span>
              </button>
              <button
                type="button"
                onClick={() => setConfirmDeleteOpen(false)}
                disabled={submitting}
                className="ui-btn"
              >
                <span>Cancel</span>
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setConfirmDeleteOpen(true)}
              disabled={submitting}
              className="ui-btn ui-btn-danger"
              aria-label="Delete active scan"
            >
              <Trash size={14} aria-hidden="true" />
              <span>Delete</span>
            </button>
          )}
        </div>
      </section>

      {/* Summary metrics row */}
      <section aria-label="Scan risk metrics" className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="print-surface rounded-lg border border-[#27272A] bg-[#141417] p-3.5">
          <p className="text-xs text-[#A1A1AA]">Total parsed findings</p>
          <p className="font-mono-num mt-1 text-2xl font-semibold text-[#FAFAFA]">{activeScan.total_raw}</p>
          <p className="font-mono-num mt-0.5 text-[11px] text-[#A1A1AA]">
            {activeScan.scanner_format.toUpperCase()} · {formatShortDate(activeScan.created_at)}
          </p>
        </div>
        <div className="print-surface rounded-lg border border-[#EF4444]/30 bg-[#141417] p-3.5">
          <p className="text-xs text-[#A1A1AA]">Immediate patch</p>
          <p className="font-mono-num mt-1 text-2xl font-semibold text-[#FCA5A5]">
            {activeScan.immediate_count}
          </p>
          <p className="mt-0.5 text-[11px] text-[#A1A1AA]">
            {activeScan.critical_reachable} high/critical exposed
          </p>
        </div>
        <div className="print-surface rounded-lg border border-[#27272A] bg-[#141417] p-3.5">
          <p className="text-xs text-[#A1A1AA]">Suppressed noise</p>
          <p className="font-mono-num mt-1 text-2xl font-semibold text-[#D4D4D8]">
            {activeScan.suppressed_noise}
          </p>
          <p className="mt-0.5 text-[11px] text-[#A1A1AA]">Dev-only, unreferenced, or patched</p>
        </div>
        <div className="print-surface rounded-lg border border-[#10B981]/30 bg-[#141417] p-3.5">
          <p className="text-xs text-[#A1A1AA]">Human-approved fixes</p>
          <p className="font-mono-num mt-1 text-2xl font-semibold text-[#6EE7B7]">
            {activeScan.approved_count}
          </p>
          <p className="mt-0.5 text-[11px] text-[#A1A1AA]">{activeScan.deferred_count} deferred with note</p>
        </div>
      </section>

      {notice ? (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-md border px-3.5 py-2.5 text-sm ${
            notice.kind === "ok"
              ? "border-[#10B981]/40 bg-[#10B981]/10 text-[#6EE7B7]"
              : "border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]"
          }`}
        >
          <span>{notice.text}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-xs underline underline-offset-2 whitespace-nowrap shrink-0"
          >
            Dismiss
          </button>
        </div>
      ) : null}

      {/* Master-detail split workbench */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left column: Prioritized triage queue */}
        <section
          aria-label="Vulnerability triage queue"
          className="flex flex-col rounded-lg border border-[#27272A] bg-[#141417] lg:col-span-5 xl:col-span-4"
        >
          <div className="space-y-3 border-b border-[#27272A] p-3.5">
            <div className="relative">
              <MagnifyingGlass
                size={15}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#A1A1AA]"
                aria-hidden="true"
              />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by CVE, package, ecosystem..."
                className="ui-input !pl-9 !text-xs"
                aria-label="Filter vulnerability findings"
              />
            </div>

            <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Triage bucket filter">
              {(["all", "immediate_patch", "scheduled_upgrade", "suppressed_noise"] as FilterBucket[]).map(
                (bucket) => {
                  const active = bucketFilter === bucket;
                  const label = bucket === "all" ? "All" : BUCKET_LABEL[bucket];
                  return (
                    <button
                      key={bucket}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setBucketFilter(bucket)}
                      className={`ui-tab inline-flex min-h-[28px] items-center gap-1.5 rounded border px-2 text-[11px] font-medium transition-colors ${
                        active
                          ? "border-[#3F3F46] bg-[#1C1C21] text-[#FAFAFA]"
                          : "border-[#27272A] bg-transparent text-[#A1A1AA] hover:text-[#FAFAFA]"
                      }`}
                    >
                      <span>{label}</span>
                      <span className="font-mono-num text-[#A1A1AA]">{filterCounts[bucket]}</span>
                    </button>
                  );
                },
              )}
            </div>

            <div className="flex flex-wrap gap-1.5" role="group" aria-label="Approval status filter">
              {(["all", "pending", "approved", "deferred"] as FilterApproval[]).map((status) => {
                const active = approvalFilter === status;
                const label =
                  status === "all"
                    ? "Any review"
                    : status === "pending"
                      ? "Pending"
                      : status === "approved"
                        ? "Approved"
                        : "Deferred";
                return (
                  <button
                    key={status}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setApprovalFilter(status)}
                    className={`ui-tab inline-flex min-h-[26px] items-center gap-1 rounded border px-2 text-[10px] font-medium transition-colors ${
                      active
                        ? "border-[#10B981]/50 bg-[#10B981]/15 text-[#6EE7B7]"
                        : "border-[#27272A] bg-[#0D0D10] text-[#A1A1AA] hover:text-[#FAFAFA]"
                    }`}
                  >
                    <span>{label}</span>
                    <span className="font-mono-num">{approvalCounts[status]}</span>
                  </button>
                );
              })}
            </div>
          </div>

          <ul className="divide-y divide-[#27272A] lg:max-h-[calc(100vh-280px)] lg:overflow-y-auto">
            {filteredFindings.length === 0 ? (
              <li className="p-6 text-center text-sm text-[#A1A1AA]">
                No findings match the current filter.
              </li>
            ) : (
              filteredFindings.map((f) => {
                const isSelected = selectedFinding?.id === f.id;
                return (
                  <li key={f.id}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(f.id)}
                      className={`w-full px-3.5 py-3 text-left transition-colors ${
                        isSelected
                          ? "border-l-2 border-l-[#10B981] bg-[#1C1C21]"
                          : "border-l-2 border-l-transparent hover:bg-[#19191E]"
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <span className="font-mono-num text-xs font-semibold text-[#FAFAFA]">
                          {f.cve_id}
                        </span>
                        <span
                          className={`ui-chip rounded border px-1.5 py-0.5 font-mono-num text-[11px] font-semibold ${bucketClasses(f.triage_bucket)}`}
                        >
                          {f.priority_score.toFixed(1)}
                        </span>
                      </div>

                      <p className="mt-1 truncate text-xs font-medium text-[#D4D4D8]">
                        {f.package_name}{" "}
                        <span className="font-mono-num text-[#A1A1AA]">{f.installed_version}</span>
                      </p>

                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        <span
                          className={`ui-chip rounded border px-1.5 py-0.5 text-[10px] font-medium ${severityClasses(f.severity)}`}
                        >
                          {f.severity}
                        </span>
                        <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-1.5 py-0.5 text-[10px] text-[#A1A1AA]">
                          {SCOPE_LABEL[f.scope] ?? f.scope}
                        </span>
                        {f.approval_status !== "pending" ? (
                          <span
                            className={`ui-chip rounded border px-1.5 py-0.5 text-[10px] font-medium ${approvalClasses(f.approval_status)}`}
                          >
                            {APPROVAL_LABEL[f.approval_status]}
                          </span>
                        ) : null}
                      </div>
                    </button>
                  </li>
                );
              })
            )}
          </ul>
        </section>

        {/* Right column: Finding detail, RAG context, patch diff, and HITL approval */}
        <section
          aria-label="Finding remediation inspector"
          className="print-surface rounded-lg border border-[#27272A] bg-[#141417] p-4 sm:p-5 lg:col-span-7 xl:col-span-8"
        >
          {!selectedFinding ? (
            <p className="py-12 text-center text-sm text-[#A1A1AA]">
              Select a vulnerability from the queue to inspect reachability evidence and patch diffs.
            </p>
          ) : (
            <div className="space-y-5">
              {/* Header */}
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#27272A] pb-4">
                <div className="min-w-0 space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <h1 className="font-mono-num text-lg font-semibold text-[#FAFAFA]">
                      {selectedFinding.cve_id}
                    </h1>
                    <span
                      className={`ui-chip rounded border px-2 py-0.5 text-xs font-medium ${severityClasses(selectedFinding.severity)}`}
                    >
                      {selectedFinding.severity}
                    </span>
                    <span
                      className={`ui-chip rounded border px-2 py-0.5 text-xs font-medium ${bucketClasses(selectedFinding.triage_bucket)}`}
                    >
                      {BUCKET_LABEL[selectedFinding.triage_bucket]}
                    </span>
                    <span
                      className={`ui-chip rounded border px-2 py-0.5 text-xs font-medium ${approvalClasses(selectedFinding.approval_status)}`}
                    >
                      {APPROVAL_LABEL[selectedFinding.approval_status]}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-[#FAFAFA]">
                    {selectedFinding.advisory_title || selectedFinding.package_name}
                  </p>
                  <p className="font-mono-num text-xs text-[#A1A1AA]">
                    {selectedFinding.ecosystem} · {selectedFinding.package_name}{" "}
                    {selectedFinding.installed_version}
                    {selectedFinding.fixed_version ? ` -> ${selectedFinding.fixed_version}` : " (no fixed version)"}
                  </p>
                </div>

                <div className="flex shrink-0 flex-wrap gap-2">
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] px-2.5 py-1.5 text-center">
                    <p className="text-[10px] text-[#A1A1AA]">Priority</p>
                    <p className="font-mono-num text-sm font-semibold text-[#FAFAFA]">
                      {selectedFinding.priority_score.toFixed(1)}
                    </p>
                  </div>
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] px-2.5 py-1.5 text-center">
                    <p className="text-[10px] text-[#A1A1AA]">CVSS</p>
                    <p className="font-mono-num text-sm font-semibold text-[#FAFAFA]">
                      {selectedFinding.cvss_score.toFixed(1)}
                    </p>
                  </div>
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] px-2.5 py-1.5 text-center">
                    <p className="text-[10px] text-[#A1A1AA]">
                      EPSS{selectedFinding.epss_estimated ? "*" : ""}
                    </p>
                    <p className="font-mono-num text-sm font-semibold text-[#FAFAFA]">
                      {(selectedFinding.epss_score * 100).toFixed(0)}%
                    </p>
                  </div>
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] px-2.5 py-1.5 text-center">
                    <p className="text-[10px] text-[#A1A1AA]">Exposure</p>
                    <p className="font-mono-num text-sm font-semibold text-[#FAFAFA]">
                      {selectedFinding.exposure_weight.toFixed(2)}
                    </p>
                  </div>
                </div>
              </div>

              {/* Transparent score formula strip */}
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-[#27272A] bg-[#0D0D10] px-3 py-2 text-[11px] text-[#A1A1AA]">
                <span className="font-mono-num">
                  Score = (0.45 × {(selectedFinding.cvss_score / 10).toFixed(2)} + 0.55 ×{" "}
                  {Math.sqrt(Math.max(0, selectedFinding.epss_score)).toFixed(2)}) ×{" "}
                  {selectedFinding.exposure_weight.toFixed(2)} × 100 ={" "}
                  <strong className="text-[#FAFAFA]">{selectedFinding.priority_score.toFixed(1)}</strong>
                </span>
                {selectedFinding.epss_estimated ? (
                  <span className="text-[#FCD34D]">*EPSS fallback (5%) used because advisory lacked EPSS</span>
                ) : (
                  <span className="text-[#A1A1AA]">Use j/k or ↑/↓ to step through queue</span>
                )}
              </div>

              {/* Reachability Evidence */}
              <div className="space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="flex items-center gap-1.5 text-sm font-semibold text-[#FAFAFA]">
                    <FileCode size={16} className="text-[#38BDF8]" aria-hidden="true" />
                    <span>Static reachability evidence</span>
                  </h2>
                  <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-2 py-0.5 text-[11px] text-[#A1A1AA]">
                    {REACHABILITY_LABEL[selectedFinding.reachability_status] ?? selectedFinding.reachability_status}
                  </span>
                </div>
                <p className="text-sm text-[#D4D4D8]">{selectedFinding.reachability_reason}</p>
                {selectedFinding.evidence_locations.length > 0 ? (
                  <ul className="space-y-1.5">
                    {selectedFinding.evidence_locations.map((loc, idx) => (
                      <li
                        key={`${loc.file}-${loc.line}-${idx}`}
                        className="rounded-md border border-[#27272A] bg-[#0D0D10] px-3 py-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-mono-num text-xs text-[#38BDF8]">
                            {loc.file}:{loc.line}
                          </span>
                          <span className="ui-chip font-mono-num text-[10px] text-[#A1A1AA]">
                            {loc.kind.replace(/_/g, " ")}
                          </span>
                        </div>
                        {loc.snippet ? (
                          <code className="mt-1 block overflow-x-auto font-mono-num text-xs text-[#D4D4D8]">
                            {loc.snippet}
                          </code>
                        ) : null}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>

              {/* CVE Advisory RAG Grounding */}
              <div className="space-y-2.5 border-t border-[#27272A] pt-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="flex items-center gap-1.5 text-sm font-semibold text-[#FAFAFA]">
                    <ShieldWarning size={16} className="text-[#F59E0B]" aria-hidden="true" />
                    <span>CVE advisory context &amp; upgrade rationale</span>
                  </h2>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`ui-chip rounded border px-2 py-0.5 text-[10px] font-medium ${
                        selectedFinding.advisory_match_type === "exact"
                          ? "border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]"
                          : selectedFinding.advisory_match_type === "related"
                            ? "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FCD34D]"
                            : "border-[#27272A] bg-[#0D0D10] text-[#A1A1AA]"
                      }`}
                    >
                      {selectedFinding.advisory_match_type === "exact"
                        ? "Exact CVE Match"
                        : selectedFinding.advisory_match_type === "related"
                          ? `Related: ${selectedFinding.matched_advisory_cve || "read-only"}`
                          : "No Corpus Match"}
                    </span>
                    {selectedFinding.advisory_match_type !== "none" ? (
                      <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-2 py-0.5 font-mono-num text-[10px] text-[#A1A1AA]">
                        vec {selectedFinding.advisory_vector_score.toFixed(2)} · lex{" "}
                        {selectedFinding.advisory_lexical_score.toFixed(2)} · rrf{" "}
                        {selectedFinding.advisory_rrf_score.toFixed(4)}
                      </span>
                    ) : null}
                    <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-2 py-0.5 font-mono-num text-[10px] text-[#A1A1AA]">
                      rationale: {selectedFinding.rationale_source}
                    </span>
                  </div>
                </div>
                {selectedFinding.advisory_summary ? (
                  <p className="text-sm text-[#D4D4D8]">{selectedFinding.advisory_summary}</p>
                ) : null}
                {selectedFinding.llm_rationale ? (
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] px-3 py-2.5 text-xs leading-relaxed text-[#D4D4D8]">
                    <span className="mr-1.5 font-mono-num text-[10px] uppercase text-[#38BDF8]">
                      Rationale ({selectedFinding.rationale_source}):
                    </span>
                    {selectedFinding.llm_rationale}
                  </div>
                ) : null}
                {selectedFinding.advisory_match_type === "related" ? (
                  <p className="text-xs text-[#FCD34D]">
                    Related advisory {selectedFinding.matched_advisory_cve} is shown as read-only context; fixed version and EPSS were not inherited from a different CVE.
                  </p>
                ) : null}
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] p-3">
                    <p className="text-[11px] font-medium text-[#FCD34D]">Breaking change caveats</p>
                    <p className="mt-1 text-xs text-[#A1A1AA]">
                      {selectedFinding.breaking_notes || "No breaking changes recorded for this upgrade path."}
                    </p>
                  </div>
                  <div className="rounded-md border border-[#27272A] bg-[#0D0D10] p-3">
                    <p className="text-[11px] font-medium text-[#6EE7B7]">Migration steps</p>
                    <p className="mt-1 text-xs text-[#A1A1AA]">
                      {selectedFinding.migration_notes || "Verify unit and integration tests after upgrading."}
                    </p>
                  </div>
                </div>
                {selectedFinding.advisory_references.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px]">
                    <span className="text-[#A1A1AA]">References:</span>
                    {selectedFinding.advisory_references
                      .filter((u) => u.startsWith("https://") || u.startsWith("http://"))
                      .slice(0, 3)
                      .map((refUrl) => {
                        let label = refUrl;
                        try {
                          label = new URL(refUrl).hostname.replace(/^www\./, "");
                        } catch {
                          // keep raw url
                        }
                        return (
                          <a
                            key={refUrl}
                            href={refUrl}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-mono-num text-[#38BDF8] underline underline-offset-2 hover:text-[#7DD3FC]"
                          >
                            {label}
                          </a>
                        );
                      })}
                  </div>
                ) : null}
              </div>

              {/* Unified Patch Diff */}
              <div className="space-y-2.5 border-t border-[#27272A] pt-4">
                <h2 className="text-sm font-semibold text-[#FAFAFA]">Proposed unified patch diff</h2>
                <DiffViewer
                  diff={selectedFinding.patch_diff}
                  targetFile={selectedFinding.patch_target_file}
                  verified={selectedFinding.patch_verified}
                />
              </div>

              {/* Human Security Sign-Off Gate */}
              <div className="no-print space-y-3 rounded-lg border border-[#27272A] bg-[#0D0D10] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-[#FAFAFA]">Human security sign-off gate</h2>
                  {selectedFinding.approved_by ? (
                    <span className="font-mono-num text-xs text-[#6EE7B7]">
                      Reviewed by {selectedFinding.approved_by}
                    </span>
                  ) : null}
                </div>

                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="reviewer-name" className="mb-1 block text-xs text-[#A1A1AA]">
                      Reviewer name
                    </label>
                    <input
                      id="reviewer-name"
                      type="text"
                      value={reviewerName}
                      onChange={(e) => updateReviewerName(e.target.value)}
                      placeholder="e.g. Elena AppSec"
                      className="ui-input !text-xs"
                    />
                  </div>
                  <div>
                    <label htmlFor="webhook-url" className="mb-1 block text-xs text-[#A1A1AA]">
                      Optional SecOps webhook (HTTPS public URL)
                    </label>
                    <input
                      id="webhook-url"
                      type="url"
                      value={webhookUrl}
                      onChange={(e) => setWebhookUrl(e.target.value)}
                      placeholder="https://hooks.example.com/secops"
                      className="ui-input font-mono-num !text-xs"
                    />
                  </div>
                </div>

                <div>
                  <label htmlFor="review-note" className="mb-1 block text-xs text-[#A1A1AA]">
                    Approval or deferral note
                  </label>
                  <input
                    id="review-note"
                    type="text"
                    value={reviewNote}
                    onChange={(e) => setReviewNote(e.target.value)}
                    placeholder="Document verification checks, risk acceptance, or rollout ticket..."
                    className="ui-input !text-xs"
                  />
                </div>

                {!selectedFinding.patch_verified ? (
                  <p className="rounded-md border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#FCD34D]">
                    Manual review required: this patch contains a placeholder or lacks a verified automated manifest diff. Approving records manual review / risk acceptance in the audit log.
                  </p>
                ) : null}

                <label className="flex cursor-pointer items-start gap-2.5 text-xs text-[#D4D4D8]">
                  <input
                    type="checkbox"
                    checked={confirmChecked}
                    onChange={(e) => setConfirmChecked(e.target.checked)}
                    className="mt-0.5 h-4 w-4 rounded border-[#3F3F46] bg-[#141417] accent-[#10B981]"
                  />
                  <span>
                    I reviewed the reachability evidence, breaking-change notes, and unified diff before approving or deferring.
                  </span>
                </label>

                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleReview("approved")}
                    className="ui-btn ui-btn-primary"
                  >
                    <CheckCircle size={15} weight="bold" aria-hidden="true" />
                    <span>{submitting ? "Saving..." : "Approve Patch"}</span>
                  </button>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={() => void handleReview("deferred")}
                    className="ui-btn"
                  >
                    <Clock size={15} aria-hidden="true" />
                    <span>Defer</span>
                  </button>
                  <button
                    type="button"
                    disabled={submitting || selectedFinding.approval_status !== "approved"}
                    onClick={() => void handleWebhook()}
                    className="ui-btn"
                    title="Approve patch first to unlock signed outbound webhook dispatch"
                  >
                    <PaperPlaneTilt size={15} aria-hidden="true" />
                    <span>Send Webhook</span>
                  </button>
                  {selectedFinding.approval_status !== "approved" ? (
                    <span className="text-[11px] text-[#A1A1AA]">
                      Approve finding first to enable webhook dispatch.
                    </span>
                  ) : selectedFinding.webhook_dispatched_at ? (
                    <span className="font-mono-num text-[11px] text-[#6EE7B7]">
                      Sent {formatShortDate(selectedFinding.webhook_dispatched_at)}
                    </span>
                  ) : null}
                </div>
              </div>

              {/* LangGraph Execution Trace */}
              <div className="space-y-2 border-t border-[#27272A] pt-4">
                <h2 className="flex items-center gap-1.5 text-sm font-semibold text-[#FAFAFA]">
                  <GitBranch size={16} className="text-[#10B981]" aria-hidden="true" />
                  <span>LangGraph triage trace</span>
                </h2>
                <ol className="space-y-1.5">
                  {selectedFinding.trace.map((step, idx) => (
                    <li
                      key={`${step.node}-${idx}`}
                      className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-[#27272A] bg-[#0D0D10] px-3 py-2 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <span className="font-mono-num font-semibold text-[#FAFAFA]">{step.node}</span>
                        <span className="ml-2 text-[#A1A1AA]">{step.summary}</span>
                      </div>
                      <span className="ui-chip font-mono-num text-[11px] text-[#A1A1AA]">
                        {step.duration_ms.toFixed(2)} ms
                      </span>
                    </li>
                  ))}
                </ol>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
