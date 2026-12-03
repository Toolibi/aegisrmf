"use client";

import Link from "next/link";
import { useApi } from "./Workspace";
import { FreshnessReport, FreshState } from "@/lib/api";

const LABEL: Record<FreshState, string> = { CURRENT: "Current", EXPIRING_SOON: "Expires soon", STALE: "Stale" };
const TONE: Record<FreshState, string> = {
  CURRENT: "border-met/40 text-met", EXPIRING_SOON: "border-insufficient/50 text-insufficient", STALE: "border-notmet/50 text-notmet",
};
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });

export function FreshBadge({ state }: { state: FreshState }) {
  return <span className={`inline-block rounded border bg-white px-2 py-0.5 text-[13px] font-semibold ${TONE[state]}`}>{LABEL[state]}</span>;
}

function useFreshness(assessmentId: string) {
  return useApi<FreshnessReport>(`/v1/assessments/${assessmentId}/evidence-freshness`);
}

/** Overview callout: only shows up when something needs attention. */
export function FreshnessCallout({ assessmentId }: { assessmentId: string }) {
  const { data } = useFreshness(assessmentId);
  if (!data) return null;
  const stale = data.counts.STALE, soon = data.counts.EXPIRING_SOON, risk = data.met_objectives_at_risk.length;
  if (!stale && !soon) return null;
  return (
    <section aria-label="Evidence freshness" className="rounded-lg border border-insufficient/40 bg-white p-4 text-[15px]">
      <p>
        <span className="font-semibold">{stale} evidence file{stale === 1 ? " is" : "s are"} stale</span>
        {soon > 0 && <>, {soon} will be soon</>}.{" "}
        {risk > 0 && <>{risk} objective{risk === 1 ? " is" : "s are"} recorded as met using only stale evidence. </>}
        <Link href="/evidence#freshness" className="text-navy underline">See which files</Link>
      </p>
    </section>
  );
}

/** Evidence page: every file with its age, and the met results that depend on stale files. */
export function FreshnessPanel({ assessmentId }: { assessmentId: string }) {
  const { data, error } = useFreshness(assessmentId);
  if (error) return <p role="alert" className="text-notmet">{error}</p>;
  if (!data || data.artifacts.length === 0) return null;
  const order: FreshState[] = ["STALE", "EXPIRING_SOON", "CURRENT"];
  const rows = [...data.artifacts].sort((a, b) => order.indexOf(a.state) - order.indexOf(b.state) || a.days_left - b.days_left);
  return (
    <section id="freshness" aria-labelledby="fresh-h" className="rounded-lg border border-line bg-panel p-5 grid gap-4">
      <div>
        <h2 id="fresh-h" className="text-lg font-bold">How current is the evidence?</h2>
        <p className="mt-1 text-steel text-[15px] max-w-[72ch]">
          Exports and logs drift: a Conditional Access export from last quarter may not match today&apos;s settings.
          Each file is judged by the date it was collected. The windows are defaults (90 days for configuration exports,
          30 for logs and scans, a year for policies), not CMMC rules. The assessor decides what counts as current.
        </p>
      </div>
      {data.met_objectives_at_risk.length > 0 && (
        <div className="rounded border border-notmet/30 bg-white p-3 text-[15px]">
          <p className="font-semibold">Met, but only on stale evidence</p>
          <ul className="mt-1 grid gap-0.5">
            {data.met_objectives_at_risk.map((r) => (
              <li key={r.objective_id} className="break-words"><span className="font-semibold">{r.objective_id}</span> <span className="text-steel">relies on {r.stale_artifacts.join(", ")}</span></li>
            ))}
          </ul>
          <p className="mt-2 text-steel text-sm">Upload a fresh export and re-review these objectives before relying on the score.</p>
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-[15px]">
          <thead><tr className="text-left text-sm text-steel">
            <th className="py-1.5 pr-3 font-semibold">File</th><th className="py-1.5 pr-3 font-semibold">State</th>
            <th className="hidden sm:table-cell py-1.5 pr-3 font-semibold">Collected</th><th className="hidden sm:table-cell py-1.5 pr-3 font-semibold">Current until</th>
            <th className="hidden sm:table-cell py-1.5 font-semibold">Objectives</th>
          </tr></thead>
          <tbody>
            {rows.map((a) => (
              <tr key={a.artifact_id} className="border-t border-line align-top">
                <td className="py-2 pr-3 break-all"><span className="font-medium">{a.filename}</span> <span className="text-steel text-sm">v{a.version}</span>
                  <span className="sm:hidden block text-steel text-sm break-normal">Collected {day(a.collected_at)}, {a.age_days} days ago</span></td>
                <td className="py-2 pr-3 whitespace-nowrap"><FreshBadge state={a.state} /></td>
                <td className="hidden sm:table-cell py-2 pr-3 whitespace-nowrap">{day(a.collected_at)} <span className="text-steel text-sm">({a.age_days} days)</span></td>
                <td className="hidden sm:table-cell py-2 pr-3 whitespace-nowrap" title={a.window}>{day(a.expires_at)}</td>
                <td className="hidden sm:table-cell py-2 text-steel text-sm">{a.objectives.length ? `${a.objectives.length} linked` : "none"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
