import type { ApprovalStatus, SeverityLevel, TriageBucket } from "./types";

export const BUCKET_LABEL: Record<TriageBucket, string> = {
  immediate_patch: "Immediate Patch",
  scheduled_upgrade: "Scheduled Upgrade",
  suppressed_noise: "Suppressed Noise",
};

export const SCOPE_LABEL: Record<string, string> = {
  direct_runtime: "Direct Runtime",
  transitive_runtime: "Transitive",
  dev_only: "Dev Only",
  iac_public: "Public IaC",
  iac_restricted: "Restricted IaC",
  container_base: "Base Layer",
  unknown: "Unclassified",
};

export const REACHABILITY_LABEL: Record<string, string> = {
  reachable_imported: "Imported in Code",
  reachable_exposed: "Exposed Runtime",
  possibly_reachable: "Possibly Reachable",
  unreachable_dev: "Dev Tooling Only",
  unreachable_unreferenced: "Unreferenced Layer",
  already_fixed: "Already Patched",
};

export const APPROVAL_LABEL: Record<ApprovalStatus, string> = {
  pending: "Pending Review",
  approved: "Approved",
  deferred: "Deferred",
};

export function severityClasses(severity: SeverityLevel): string {
  switch (severity) {
    case "CRITICAL":
      return "bg-[#EF4444]/15 text-[#FCA5A5] border-[#EF4444]/40";
    case "HIGH":
      return "bg-[#F59E0B]/15 text-[#FCD34D] border-[#F59E0B]/40";
    case "MEDIUM":
      return "bg-[#38BDF8]/15 text-[#7DD3FC] border-[#38BDF8]/40";
    case "LOW":
      return "bg-[#71717A]/20 text-[#D4D4D8] border-[#52525B]/50";
    default:
      return "bg-[#27272A] text-[#A1A1AA] border-[#3F3F46]";
  }
}

export function bucketClasses(bucket: TriageBucket): string {
  switch (bucket) {
    case "immediate_patch":
      return "bg-[#EF4444]/15 text-[#FCA5A5] border-[#EF4444]/40";
    case "scheduled_upgrade":
      return "bg-[#F59E0B]/15 text-[#FCD34D] border-[#F59E0B]/40";
    case "suppressed_noise":
      return "bg-[#27272A] text-[#A1A1AA] border-[#3F3F46]";
  }
}

export function approvalClasses(status: ApprovalStatus): string {
  switch (status) {
    case "approved":
      return "bg-[#10B981]/15 text-[#6EE7B7] border-[#10B981]/40";
    case "deferred":
      return "bg-[#F59E0B]/15 text-[#FCD34D] border-[#F59E0B]/40";
    default:
      return "bg-[#27272A] text-[#D4D4D8] border-[#3F3F46]";
  }
}

export function formatShortDate(iso: string): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("en-US", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
