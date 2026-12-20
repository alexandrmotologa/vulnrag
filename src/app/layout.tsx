import type { Metadata } from "next";
import { IBM_Plex_Sans, JetBrains_Mono } from "next/font/google";
import "./globals.css";
import { NavBar } from "@/components/NavBar";

const ibmPlexSans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-ibm-plex-sans",
  display: "swap",
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600"],
  variable: "--font-jetbrains-mono",
  display: "swap",
});

export const metadata: Metadata = {
  title: "vulnrag | AppSec Triage & Remediation Workbench",
  description:
    "Vulnerability triage, static reachability analysis, hybrid CVE advisory RAG, and human-approved remediation diffs.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${ibmPlexSans.variable} ${jetbrainsMono.variable}`}>
      <body className="min-h-screen bg-[#09090B] text-[#FAFAFA]">
        <a
          href="#main-content"
          className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-md focus:bg-[#FAFAFA] focus:px-3 focus:py-2 focus:text-sm focus:font-semibold focus:text-[#09090B]"
        >
          Skip to main content
        </a>
        <NavBar />
        <main id="main-content" className="mx-auto w-full max-w-[1600px] px-4 py-5 sm:px-6">
          {children}
        </main>
      </body>
    </html>
  );
}
