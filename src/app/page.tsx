import { TriageWorkbench } from "@/components/TriageWorkbench";

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ scan?: string; finding?: string }>;
}) {
  const params = await searchParams;
  return <TriageWorkbench initialScanId={params.scan} initialFindingId={params.finding} />;
}
