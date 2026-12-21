"use client";

import { useCallback, useEffect, useState } from "react";
import { MagnifyingGlass, Plus, Trash, CircleNotch, ClockCounterClockwise } from "@phosphor-icons/react";
import { api } from "@/lib/api";
import type { AdvisorySearchResult, AuditEntry } from "@/lib/types";
import { formatShortDate, severityClasses } from "@/lib/format";

export default function AdvisoriesPage() {
  const [query, setQuery] = useState("");
  const [appliedQuery, setAppliedQuery] = useState("");
  const [ecosystem, setEcosystem] = useState("");
  const [results, setResults] = useState<AdvisorySearchResult[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [showAddForm, setShowAddForm] = useState(false);

  const [cveId, setCveId] = useState("");
  const [advEco, setAdvEco] = useState("pypi");
  const [pkgName, setPkgName] = useState("");
  const [fixedVer, setFixedVer] = useState("");
  const [cvss, setCvss] = useState("7.5");
  const [epss, setEpss] = useState("0.25");
  const [severity, setSeverity] = useState<"CRITICAL" | "HIGH" | "MEDIUM" | "LOW">("HIGH");
  const [title, setTitle] = useState("");
  const [summary, setSummary] = useState("");
  const [breakingNotes, setBreakingNotes] = useState("");
  const [migrationSteps, setMigrationSteps] = useState("");
  const [saving, setSaving] = useState(false);

  const loadData = useCallback(async (qVal: string, ecoVal: string) => {
    setLoading(true);
    try {
      const [advs, logs] = await Promise.all([
        api.searchAdvisories(qVal, ecoVal),
        api.listAudit(30),
      ]);
      setResults(advs);
      setAppliedQuery(qVal.trim());
      setAudit(logs);
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Failed to load advisories." });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadData("", "");
  }, [loadData]);

  useEffect(() => {
    if (!showAddForm) return;
    const onKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") setShowAddForm(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showAddForm]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    void loadData(query, ecosystem);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setNotice(null);
    setSaving(true);
    try {
      const created = await api.createAdvisory({
        cve_id: cveId.trim(),
        ecosystem: advEco,
        package_name: pkgName.trim(),
        affected_range: fixedVer.trim() ? `<${fixedVer.trim()}` : "",
        fixed_version: fixedVer.trim(),
        cvss_score: Number(cvss),
        epss_score: Number(epss),
        severity,
        title: title.trim(),
        summary: summary.trim(),
        breaking_notes: breakingNotes.trim(),
        migration_steps: migrationSteps.trim(),
        references: [],
      });
      setNotice({ kind: "ok", text: `Indexed advisory ${created.cve_id} for ${created.package_name}.` });
      setShowAddForm(false);
      setCveId("");
      setPkgName("");
      setFixedVer("");
      setTitle("");
      setSummary("");
      setBreakingNotes("");
      setMigrationSteps("");
      await loadData(query, ecosystem);
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Failed to save advisory." });
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id: string) => {
    setNotice(null);
    try {
      await api.deleteAdvisory(id);
      setNotice({ kind: "ok", text: "Removed custom advisory." });
      await loadData(query, ecosystem);
    } catch (err) {
      setNotice({ kind: "err", text: err instanceof Error ? err.message : "Delete failed." });
    }
  };

  return (
    <div className="space-y-6">
      <section className="flex flex-wrap items-end justify-between gap-3">
        <div className="space-y-1">
          <h1 className="text-xl font-semibold text-[#FAFAFA]">CVE Knowledge Base &amp; Audit Ledger</h1>
          <p className="text-sm text-[#A1A1AA]">
            Hybrid vector cosine and full-text search fused with Reciprocal Rank Fusion (RRF, k=60).
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowAddForm((v) => !v)}
          className="ui-btn ui-btn-primary"
        >
          <Plus size={15} weight="bold" aria-hidden="true" />
          <span>{showAddForm ? "Close Form" : "Add Advisory"}</span>
        </button>
      </section>

      {notice ? (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-md border px-4 py-2.5 text-sm ${
            notice.kind === "ok"
              ? "border-[#10B981]/40 bg-[#10B981]/10 text-[#6EE7B7]"
              : "border-[#EF4444]/40 bg-[#EF4444]/10 text-[#FCA5A5]"
          }`}
        >
          <span>{notice.text}</span>
          <button type="button" onClick={() => setNotice(null)} className="text-xs underline whitespace-nowrap">
            Dismiss
          </button>
        </div>
      ) : null}

      {showAddForm ? (
        <form
          onSubmit={(e) => void handleCreate(e)}
          className="space-y-4 rounded-lg border border-[#3F3F46] bg-[#141417] p-4 sm:p-5"
        >
          <h2 className="text-sm font-semibold text-[#FAFAFA]">Add internal security advisory</h2>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <label htmlFor="adv-cve" className="mb-1 block text-xs text-[#A1A1AA]">
                Advisory / CVE ID
              </label>
              <input id="adv-cve" className="ui-input font-mono-num text-xs" value={cveId} onChange={(e) => setCveId(e.target.value)} placeholder="CVE-2025-42001" required />
            </div>
            <div>
              <label htmlFor="adv-eco" className="mb-1 block text-xs text-[#A1A1AA]">
                Ecosystem
              </label>
              <select id="adv-eco" className="ui-select text-xs" value={advEco} onChange={(e) => setAdvEco(e.target.value)}>
                <option value="pypi">pypi</option>
                <option value="npm">npm</option>
                <option value="go">go</option>
                <option value="container">container</option>
                <option value="terraform">terraform</option>
              </select>
            </div>
            <div>
              <label htmlFor="adv-pkg" className="mb-1 block text-xs text-[#A1A1AA]">
                Package / resource
              </label>
              <input id="adv-pkg" className="ui-input font-mono-num text-xs" value={pkgName} onChange={(e) => setPkgName(e.target.value)} placeholder="requests" required />
            </div>
            <div>
              <label htmlFor="adv-fix" className="mb-1 block text-xs text-[#A1A1AA]">
                Fixed version
              </label>
              <input id="adv-fix" className="ui-input font-mono-num text-xs" value={fixedVer} onChange={(e) => setFixedVer(e.target.value)} placeholder="2.32.2" />
            </div>
            <div>
              <label htmlFor="adv-cvss" className="mb-1 block text-xs text-[#A1A1AA]">
                CVSS (0-10)
              </label>
              <input id="adv-cvss" type="number" step="0.1" min="0" max="10" className="ui-input font-mono-num text-xs" value={cvss} onChange={(e) => setCvss(e.target.value)} required />
            </div>
            <div>
              <label htmlFor="adv-epss" className="mb-1 block text-xs text-[#A1A1AA]">
                EPSS (0-1)
              </label>
              <input id="adv-epss" type="number" step="0.01" min="0" max="1" className="ui-input font-mono-num text-xs" value={epss} onChange={(e) => setEpss(e.target.value)} required />
            </div>
            <div>
              <label htmlFor="adv-sev" className="mb-1 block text-xs text-[#A1A1AA]">
                Severity
              </label>
              <select id="adv-sev" className="ui-select text-xs" value={severity} onChange={(e) => setSeverity(e.target.value as typeof severity)}>
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="MEDIUM">MEDIUM</option>
                <option value="LOW">LOW</option>
              </select>
            </div>
            <div>
              <label htmlFor="adv-title" className="mb-1 block text-xs text-[#A1A1AA]">
                Short title
              </label>
              <input id="adv-title" className="ui-input text-xs" value={title} onChange={(e) => setTitle(e.target.value)} required />
            </div>
          </div>
          <div>
            <label htmlFor="adv-summary" className="mb-1 block text-xs text-[#A1A1AA]">
              Summary
            </label>
            <textarea id="adv-summary" rows={2} className="ui-textarea text-xs" value={summary} onChange={(e) => setSummary(e.target.value)} required minLength={10} />
          </div>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="adv-break" className="mb-1 block text-xs text-[#A1A1AA]">
                Breaking notes
              </label>
              <input id="adv-break" className="ui-input text-xs" value={breakingNotes} onChange={(e) => setBreakingNotes(e.target.value)} />
            </div>
            <div>
              <label htmlFor="adv-mig" className="mb-1 block text-xs text-[#A1A1AA]">
                Migration steps
              </label>
              <input id="adv-mig" className="ui-input text-xs" value={migrationSteps} onChange={(e) => setMigrationSteps(e.target.value)} />
            </div>
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setShowAddForm(false)} className="ui-btn">
              Cancel
            </button>
            <button type="submit" disabled={saving} className="ui-btn ui-btn-primary">
              <span>{saving ? "Indexing..." : "Save Advisory"}</span>
            </button>
          </div>
        </form>
      ) : null}

      {/* Hybrid search form */}
      <form
        onSubmit={handleSearch}
        className="flex flex-wrap items-end gap-2.5 rounded-lg border border-[#27272A] bg-[#141417] p-4"
      >
        <div className="min-w-[200px] flex-1">
          <label htmlFor="rag-query" className="mb-1 block text-xs text-[#A1A1AA]">
            Exact CVE ID or symptom query
          </label>
          <div className="relative">
            <MagnifyingGlass
              size={15}
              className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-[#A1A1AA]"
              aria-hidden="true"
            />
            <input
              id="rag-query"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="e.g. CVE-2024-45337 or HTTP/2 rapid reset DoS"
              className="ui-input !pl-9 text-xs"
            />
          </div>
        </div>
        <div className="w-full sm:w-44">
          <label htmlFor="rag-eco" className="mb-1 block text-xs text-[#A1A1AA]">
            Ecosystem filter
          </label>
          <select
            id="rag-eco"
            value={ecosystem}
            onChange={(e) => {
              setEcosystem(e.target.value);
              void loadData(query, e.target.value);
            }}
            className="ui-select text-xs"
          >
            <option value="">All ecosystems</option>
            <option value="pypi">pypi</option>
            <option value="npm">npm</option>
            <option value="go">go</option>
            <option value="container">container</option>
            <option value="terraform">terraform</option>
          </select>
        </div>
        <button type="submit" className="ui-btn ui-btn-primary">
          <span>Search Corpus</span>
        </button>
      </form>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        {/* Advisory cards */}
        <section aria-label="Advisory search results" className="space-y-3 xl:col-span-8">
          {loading ? (
            <div className="flex items-center gap-2 rounded-lg border border-[#27272A] bg-[#141417] p-6 text-sm text-[#A1A1AA]">
              <CircleNotch size={16} className="animate-spin text-[#10B981]" aria-hidden="true" />
              <span>Searching advisories...</span>
            </div>
          ) : results.length === 0 ? (
            <div className="rounded-lg border border-[#27272A] bg-[#141417] p-6 text-center text-sm text-[#A1A1AA]">
              No matching advisories found.
            </div>
          ) : (
            results.map((adv) => (
              <article
                key={adv.id}
                className="space-y-2 rounded-lg border border-[#27272A] bg-[#141417] p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <h2 className="font-mono-num text-sm font-semibold text-[#FAFAFA]">{adv.cve_id}</h2>
                    <span className={`ui-chip rounded border px-1.5 py-0.5 text-[10px] font-medium ${severityClasses(adv.severity)}`}>
                      {adv.severity}
                    </span>
                    <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-1.5 py-0.5 font-mono-num text-[10px] text-[#A1A1AA]">
                      {adv.ecosystem} · {adv.package_name}
                    </span>
                    {adv.is_custom ? (
                      <span className="ui-chip rounded border border-[#38BDF8]/40 bg-[#38BDF8]/10 px-1.5 py-0.5 text-[10px] text-[#7DD3FC]">
                        Custom
                      </span>
                    ) : null}
                  </div>
                  <div className="flex items-center gap-2">
                    {appliedQuery ? (
                      <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-2 py-0.5 font-mono-num text-[10px] text-[#A1A1AA]">
                        vec {adv.vector_score.toFixed(2)} · lex {adv.lexical_score.toFixed(2)} · rrf {adv.rrf_score.toFixed(4)}
                      </span>
                    ) : null}
                    {adv.is_custom ? (
                      <button
                        type="button"
                        onClick={() => void handleDelete(adv.id)}
                        className="ui-btn ui-btn-danger !min-h-[28px] !px-2"
                        aria-label={`Delete custom advisory ${adv.cve_id}`}
                      >
                        <Trash size={12} aria-hidden="true" />
                      </button>
                    ) : null}
                  </div>
                </div>
                <p className="text-sm font-medium text-[#FAFAFA]">{adv.title}</p>
                <p className="text-xs leading-relaxed text-[#A1A1AA]">{adv.summary}</p>
                <div className="flex flex-wrap items-center gap-4 pt-1 font-mono-num text-[11px] text-[#A1A1AA]">
                  <span>CVSS {adv.cvss_score.toFixed(1)}</span>
                  <span>EPSS {(adv.epss_score * 100).toFixed(0)}%</span>
                  <span>Fixed: {adv.fixed_version || "unfixed"}</span>
                </div>
              </article>
            ))
          )}
        </section>

        {/* Audit Ledger */}
        <section
          aria-label="Workspace audit log"
          className="rounded-lg border border-[#27272A] bg-[#141417] p-4 xl:col-span-4"
        >
          <h2 className="mb-3 flex items-center gap-1.5 text-sm font-semibold text-[#FAFAFA]">
            <ClockCounterClockwise size={16} className="text-[#38BDF8]" aria-hidden="true" />
            <span>Audit ledger</span>
          </h2>
          {audit.length === 0 ? (
            <p className="text-xs text-[#A1A1AA]">No audit events recorded yet.</p>
          ) : (
            <ul className="space-y-2.5">
              {audit.map((entry) => (
                <li
                  key={entry.id}
                  className="rounded-md border border-[#27272A] bg-[#0D0D10] p-2.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-1">
                    <span className="font-mono-num text-[10px] font-medium text-[#6EE7B7]">
                      {entry.event_type}
                    </span>
                    <span className="font-mono-num text-[10px] text-[#A1A1AA]">
                      {formatShortDate(entry.created_at)}
                    </span>
                  </div>
                  <p className="mt-1 text-[#D4D4D8]">{entry.summary}</p>
                  <p className="mt-0.5 text-[10px] text-[#A1A1AA]">Actor: {entry.actor}</p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}
