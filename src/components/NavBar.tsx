"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, UploadSimple, Database } from "@phosphor-icons/react";
import { useEffect, useState } from "react";
import { api } from "@/lib/api";

const NAV_ITEMS = [
  { href: "/", label: "Triage Matrix", icon: ShieldCheck },
  { href: "/ingest", label: "Ingest Studio", icon: UploadSimple },
  { href: "/advisories", label: "CVE Knowledge Base", icon: Database },
];

export function NavBar() {
  const pathname = usePathname();
  const [backendLabel, setBackendLabel] = useState<string>("");

  useEffect(() => {
    let active = true;
    api
      .health()
      .then((h) => {
        if (!active) return;
        const db = h.storage_backend === "supabase" ? "pgvector" : "SQLite WAL";
        setBackendLabel(`${db} · ${h.llm_mode}`);
      })
      .catch(() => {
        if (active) setBackendLabel("");
      });
    return () => {
      active = false;
    };
  }, []);

  return (
    <header className="sticky top-0 z-30 border-b border-[#27272A] bg-[#09090B]/95 backdrop-blur">
      <div className="mx-auto flex w-full max-w-[1600px] flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex min-w-0 items-center gap-3">
          <Link
            href="/"
            className="flex shrink-0 items-center gap-2 text-[#FAFAFA] focus-visible:outline-2"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-md border border-[#27272A] bg-[#141417] text-[#10B981]">
              <ShieldCheck size={18} weight="bold" aria-hidden="true" />
            </span>
            <span className="font-mono-num text-base font-semibold tracking-tight whitespace-nowrap">
              vulnrag
            </span>
          </Link>
          <span className="hidden h-4 w-px bg-[#27272A] md:block" aria-hidden="true" />
          <span className="hidden text-xs text-[#A1A1AA] md:inline whitespace-nowrap">
            AppSec Triage &amp; Reachability Workbench
          </span>
        </div>

        <nav
          aria-label="Primary navigation"
          className="flex flex-wrap items-center gap-1.5"
        >
          {NAV_ITEMS.map(({ href, label, icon: Icon }) => {
            const active = href === "/" ? pathname === "/" : pathname.startsWith(href);
            return (
              <Link
                key={href}
                href={href}
                className={`ui-tab inline-flex min-h-[34px] items-center gap-1.5 rounded-md border px-3 text-xs font-medium transition-colors ${
                  active
                    ? "border-[#3F3F46] bg-[#1C1C21] text-[#FAFAFA]"
                    : "border-transparent text-[#A1A1AA] hover:border-[#27272A] hover:bg-[#141417] hover:text-[#FAFAFA]"
                }`}
              >
                <Icon size={14} weight={active ? "bold" : "regular"} aria-hidden="true" />
                <span>{label}</span>
              </Link>
            );
          })}
          {backendLabel ? (
            <span
              className="ui-chip ml-1 hidden rounded-md border border-[#27272A] bg-[#141417] px-2.5 py-1 font-mono-num text-[11px] text-[#A1A1AA] lg:inline-flex"
              title="Active persistence and rationale backend"
            >
              {backendLabel}
            </span>
          ) : null}
        </nav>
      </div>
    </header>
  );
}
