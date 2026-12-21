"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import {
  FileArrowUp,
  Play,
  Plus,
  Trash,
  CircleNotch,
  Package,
} from "@phosphor-icons/react";
import { api } from "@/lib/api";
import type { ScenarioMeta } from "@/lib/types";

interface ManifestDraft {
  id: string;
  path: string;
  content: string;
}

const DEFAULT_TRIVY_SAMPLE = `{
  "SchemaVersion": 2,
  "ArtifactName": "custom-service:1.0.0",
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
          "Title": "Starlette multipart form memory exhaustion"
        }
      ]
    }
  ]
}`;

export default function IngestPage() {
  const router = useRouter();
  const [scenarios, setScenarios] = useState<ScenarioMeta[]>([]);
  const [loadingScenarios, setLoadingScenarios] = useState(true);
  const [projectName, setProjectName] = useState("Payment Worker Service");
  const [scannerFormat, setScannerFormat] = useState<"auto" | "trivy" | "sarif" | "cyclonedx">("auto");
  const [scannerPayload, setScannerPayload] = useState(DEFAULT_TRIVY_SAMPLE);
  const [manifests, setManifests] = useState<ManifestDraft[]>([
    {
      id: "m1",
      path: "requirements.txt",
      content: "fastapi==0.115.0\nstarlette==0.38.6\npytest==8.3.2\n",
    },
    {
      id: "m2",
      path: "app/main.py",
      content: "from fastapi import FastAPI\nfrom starlette.requests import Request\n\napp = FastAPI()\n",
    },
  ]);
  const [busyKey, setBusyKey] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    api
      .scenarios()
      .then((list) => setScenarios(list))
      .catch(() => setScenarios([]))
      .finally(() => setLoadingScenarios(false));
  }, []);

  const handleLoadScenario = async (key: ScenarioMeta["key"]) => {
    setError("");
    setBusyKey(key);
    try {
      const scan = await api.loadScenario(key);
      router.push(`/?scan=${encodeURIComponent(scan.scan_id)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scenario.");
      setBusyKey("");
    }
  };

  const handleScannerFileUpload = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 2 * 1024 * 1024) {
      setError("Scanner file exceeds the 2 MB upload limit.");
      return;
    }
    const text = await file.text();
    setScannerPayload(text);
    setError("");
  };

  const handleManifestFileUpload = async (file: File | undefined) => {
    if (!file) return;
    if (file.size > 200_000) {
      setError("Manifest or source file exceeds 200 KB.");
      return;
    }
    const text = await file.text();
    setManifests((prev) => [
      ...prev,
      { id: `m_${Date.now()}`, path: file.name, content: text },
    ]);
    setError("");
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (projectName.trim().length < 2) {
      setError("Provide a project name with at least 2 characters.");
      return;
    }
    const filesMap: Record<string, string> = {};
    for (const draft of manifests) {
      const p = draft.path.trim();
      if (p) filesMap[p] = draft.content;
    }
    setBusyKey("ingest");
    try {
      const scan = await api.ingestScan({
        project_name: projectName.trim(),
        scanner_format: scannerFormat,
        scanner_payload: scannerPayload,
        files: filesMap,
      });
      router.push(`/?scan=${encodeURIComponent(scan.scan_id)}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan ingestion failed.");
      setBusyKey("");
    }
  };

  return (
    <div className="space-y-6">
      <section className="space-y-1">
        <h1 className="text-xl font-semibold text-[#FAFAFA]">Scanner &amp; Manifest Ingest Studio</h1>
        <p className="text-sm text-[#A1A1AA]">
          Parse Trivy JSON, SARIF 2.1.0, or CycloneDX SBOM reports alongside static manifests and source snippets. No uploaded code is ever executed.
        </p>
      </section>

      {error ? (
        <div
          role="alert"
          className="rounded-md border border-[#EF4444]/40 bg-[#EF4444]/10 px-4 py-2.5 text-sm text-[#FCA5A5]"
        >
          {error}
        </div>
      ) : null}

      {/* Realistic sample scenarios */}
      <section aria-label="Sample enterprise scenarios" className="space-y-3">
        <h2 className="text-sm font-semibold text-[#FAFAFA]">Load enterprise scenario</h2>
        {loadingScenarios ? (
          <div className="flex items-center gap-2 text-xs text-[#A1A1AA]">
            <CircleNotch size={14} className="animate-spin" aria-hidden="true" />
            <span>Loading scenarios...</span>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {scenarios.map((sc) => (
              <div
                key={sc.key}
                className="flex flex-col justify-between gap-4 rounded-lg border border-[#27272A] bg-[#141417] p-4"
              >
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="flex items-center gap-1.5 text-sm font-semibold text-[#FAFAFA]">
                      <Package size={15} className="text-[#10B981]" aria-hidden="true" />
                      <span>{sc.name}</span>
                    </h3>
                    <span className="ui-chip rounded border border-[#27272A] bg-[#0D0D10] px-1.5 py-0.5 font-mono-num text-[10px] uppercase text-[#A1A1AA]">
                      {sc.scanner_format}
                    </span>
                  </div>
                  <p className="text-xs leading-relaxed text-[#A1A1AA]">{sc.description}</p>
                </div>
                <div className="flex items-center justify-between gap-2 border-t border-[#27272A] pt-3">
                  <span className="font-mono-num text-[11px] text-[#A1A1AA]">
                    {sc.finding_count} {sc.finding_count === 1 ? "finding" : "findings"} · {sc.file_count}{" "}
                    {sc.file_count === 1 ? "file" : "files"}
                  </span>
                  <button
                    type="button"
                    disabled={!!busyKey}
                    onClick={() => void handleLoadScenario(sc.key)}
                    className="ui-btn !min-h-[32px]"
                  >
                    {busyKey === sc.key ? (
                      <CircleNotch size={13} className="animate-spin" aria-hidden="true" />
                    ) : (
                      <Play size={13} weight="fill" aria-hidden="true" />
                    )}
                    <span>
                      {busyKey === sc.key ? "Running..." : "Run Triage"}
                      <span className="sr-only"> for {sc.name}</span>
                    </span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Custom scan upload form */}
      <form
        onSubmit={(e) => void handleSubmit(e)}
        className="space-y-5 rounded-lg border border-[#27272A] bg-[#141417] p-4 sm:p-6"
      >
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-3">
          <div className="sm:col-span-2">
            <label htmlFor="project-name" className="mb-1 block text-xs font-medium text-[#A1A1AA]">
              Project name
            </label>
            <input
              id="project-name"
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              className="ui-input"
              required
            />
          </div>
          <div>
            <label htmlFor="scanner-format" className="mb-1 block text-xs font-medium text-[#A1A1AA]">
              Scanner format
            </label>
            <select
              id="scanner-format"
              value={scannerFormat}
              onChange={(e) => setScannerFormat(e.target.value as typeof scannerFormat)}
              className="ui-select"
            >
              <option value="auto">Auto-detect JSON</option>
              <option value="trivy">Trivy JSON</option>
              <option value="sarif">SARIF 2.1.0</option>
              <option value="cyclonedx">CycloneDX SBOM</option>
            </select>
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label htmlFor="scanner-payload" className="text-xs font-medium text-[#A1A1AA]">
              Scanner report JSON (max 2 MB)
            </label>
            <label className="ui-btn !min-h-[30px] !px-2.5 !text-xs cursor-pointer">
              <FileArrowUp size={13} aria-hidden="true" />
              <span>Upload JSON</span>
              <input
                type="file"
                accept=".json,.sarif,application/json"
                className="sr-only"
                onChange={(e) => void handleScannerFileUpload(e.target.files?.[0])}
              />
            </label>
          </div>
          <textarea
            id="scanner-payload"
            rows={10}
            value={scannerPayload}
            onChange={(e) => setScannerPayload(e.target.value)}
            className="ui-textarea font-mono-num text-xs leading-5"
            required
          />
        </div>

        <div className="space-y-3 border-t border-[#27272A] pt-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#FAFAFA]">Manifests &amp; runtime source files</h2>
              <p className="text-xs text-[#A1A1AA]">
                Optional context used for AST import checks, dev-only suppression, and grounded unified diff generation.
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <label className="ui-btn !min-h-[32px] !text-xs cursor-pointer">
                <FileArrowUp size={13} aria-hidden="true" />
                <span>Add File</span>
                <input
                  type="file"
                  className="sr-only"
                  onChange={(e) => void handleManifestFileUpload(e.target.files?.[0])}
                />
              </label>
              <button
                type="button"
                onClick={() =>
                  setManifests((prev) => [
                    ...prev,
                    { id: `m_${Date.now()}`, path: "Dockerfile", content: "FROM python:3.12-alpine\nEXPOSE 8080\n" },
                  ])
                }
                className="ui-btn !min-h-[32px] !text-xs"
              >
                <Plus size={13} aria-hidden="true" />
                <span>Blank Slot</span>
              </button>
            </div>
          </div>

          <div className="space-y-3">
            {manifests.map((item) => (
              <div
                key={item.id}
                className="space-y-2 rounded-md border border-[#27272A] bg-[#0D0D10] p-3"
              >
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={item.path}
                    onChange={(e) =>
                      setManifests((prev) =>
                        prev.map((m) => (m.id === item.id ? { ...m, path: e.target.value } : m)),
                      )
                    }
                    placeholder="e.g. requirements.txt, package.json, Dockerfile, main.tf"
                    className="ui-input font-mono-num !text-xs"
                    aria-label="Manifest file path"
                  />
                  <button
                    type="button"
                    onClick={() => setManifests((prev) => prev.filter((m) => m.id !== item.id))}
                    className="ui-btn ui-btn-danger !min-h-[34px] !px-2.5"
                    aria-label={`Remove ${item.path || "manifest"}`}
                  >
                    <Trash size={14} aria-hidden="true" />
                  </button>
                </div>
                <textarea
                  rows={4}
                  value={item.content}
                  onChange={(e) =>
                    setManifests((prev) =>
                      prev.map((m) => (m.id === item.id ? { ...m, content: e.target.value } : m)),
                    )
                  }
                  className="ui-textarea font-mono-num text-xs leading-5"
                  aria-label={`Contents of ${item.path || "manifest"}`}
                />
              </div>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-3 border-t border-[#27272A] pt-4">
          <button type="submit" disabled={!!busyKey} className="ui-btn ui-btn-primary">
            {busyKey === "ingest" ? (
              <CircleNotch size={15} className="animate-spin" aria-hidden="true" />
            ) : (
              <Play size={15} weight="fill" aria-hidden="true" />
            )}
            <span>{busyKey === "ingest" ? "Running LangGraph Pipeline..." : "Ingest & Run Triage"}</span>
          </button>
        </div>
      </form>
    </div>
  );
}
