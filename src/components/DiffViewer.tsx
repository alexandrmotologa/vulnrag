"use client";

import { Copy, Check } from "@phosphor-icons/react";
import { useState } from "react";

interface DiffViewerProps {
  diff: string;
  targetFile: string;
  verified: boolean;
}

export function DiffViewer({ diff, targetFile, verified }: DiffViewerProps) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    if (!diff) return;
    try {
      await navigator.clipboard.writeText(diff);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  if (!diff.trim()) {
    return (
      <div className="rounded-lg border border-[#27272A] bg-[#0D0D10] p-4 text-sm text-[#A1A1AA]">
        {verified
          ? "No manifest edit is needed because the installed version already satisfies the verified fix."
          : "No verified automated diff is available. Review upstream advisories and apply manual mitigation before sign-off."}
      </div>
    );
  }

  const lines = diff.split("\n");

  return (
    <div className="overflow-hidden rounded-lg border border-[#27272A] bg-[#0D0D10]">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#27272A] bg-[#141417] px-3 py-2">
        <div className="flex min-w-0 items-center gap-2">
          <span className="truncate font-mono-num text-xs text-[#FAFAFA]">{targetFile || "manifest"}</span>
          <span
            className={`ui-chip rounded border px-1.5 py-0.5 text-[10px] font-medium ${
              verified
                ? "border-[#10B981]/40 bg-[#10B981]/15 text-[#6EE7B7]"
                : "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#FCD34D]"
            }`}
          >
            {verified ? "Grounded Fix" : "Manual Review"}
          </span>
        </div>
        <button
          type="button"
          onClick={handleCopy}
          className="ui-btn !min-h-[28px] !px-2.5 !text-xs"
          aria-label="Copy unified patch diff"
        >
          {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}
          <span>{copied ? "Copied" : "Copy diff"}</span>
        </button>
      </div>
      <div className="overflow-x-auto p-2">
        <pre className="font-mono-num text-xs leading-5">
          {lines.map((line, index) => {
            let rowClass = "text-[#D4D4D8]";
            if (line.startsWith("+") && !line.startsWith("+++")) {
              rowClass = "bg-[#10B981]/15 text-[#6EE7B7]";
            } else if (line.startsWith("-") && !line.startsWith("---")) {
              rowClass = "bg-[#EF4444]/15 text-[#FCA5A5]";
            } else if (line.startsWith("@@")) {
              rowClass = "bg-[#38BDF8]/10 text-[#7DD3FC]";
            } else if (line.startsWith("---") || line.startsWith("+++")) {
              rowClass = "text-[#A1A1AA]";
            }
            return (
              <div key={`${index}-${line.slice(0, 12)}`} className={`px-2 whitespace-pre ${rowClass}`}>
                {line || " "}
              </div>
            );
          })}
        </pre>
      </div>
    </div>
  );
}
