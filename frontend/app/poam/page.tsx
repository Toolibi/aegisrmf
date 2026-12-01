"use client";

import { useState } from "react";
import { useApi, useWorkspace } from "@/components/Workspace";
import { api } from "@/lib/api";
import { Empty } from "@/components/Status";
import { Poam } from "@/lib/api";

const COLUMNS: { key: string[]; label: string }[] = [
  { key: ["DRAFT"], label: "Draft" },
  { key: ["OPEN", "IN_PROGRESS", "BLOCKED"], label: "Open" },
  { key: ["PENDING_VERIFICATION"], label: "Awaiting verification" },
  { key: ["CLOSED", "ACCEPTED_RISK"], label: "Closed or risk accepted" },
];

export default function PoamBoard() {
  const { current, cfg, me, refresh } = useWorkspace();
  const poams = useApi<Poam[]>(current ? `/v1/assessments/${current.id}/poams` : null);
  const [msg, setMsg] = useState<string | null>(null);
  if (!current || !cfg) return <Empty title="No assessment selected" />;
  const generate = async () => {
    setMsg(null);
    try {
      const made = await api<Poam[]>(cfg, `/v1/assessments/${current.id}/poams/generate`, { method: "POST" });
      setMsg(made.length ? `Created ${made.length} POA&M item${made.length > 1 ? "s" : ""} from requirements marked not met.` : "No new POA&M items: every requirement marked not met already has one.");
      refresh();
    } catch (x) { setMsg(x instanceof Error ? x.message : String(x)); }
  };
  const today = new Date().toISOString().slice(0, 10);
  return (
    <div className="grid gap-5">
      <header>
        <h1 className="text-[26px] font-bold">POA&amp;M</h1>
        <p className="mt-1 text-steel max-w-[72ch] leading-relaxed">
          Each item is checked against 32 CFR 170.21. Items marked not permitted must be fixed before a conditional status is possible; accepting the risk does not count as met.
        </p>
        {me?.scopes.includes("poam:write") && current.framework_id === "cmmc-l2" && (
          <button onClick={generate} className="mt-3 rounded bg-navy px-4 py-2 font-semibold text-white">Create POA&amp;M items from gaps</button>
        )}
        {msg && <p className="mt-2" aria-live="polite">{msg}</p>}
      </header>
      {poams.data && poams.data.length === 0 && <Empty title="No POA&M items yet">Mark requirements not met, then create items from those gaps.</Empty>}
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4 items-start">
        {COLUMNS.map((c) => {
          const items = (poams.data ?? []).filter((p) => c.key.includes(p.status));
          return (
            <section key={c.label} aria-label={c.label} className="rounded-lg bg-[#e9edf1] p-3">
              <h2 className="px-1 pb-2 font-semibold">{c.label} <span className="text-steel font-normal">{items.length}</span></h2>
              <ul className="grid gap-2">
                {items.map((p) => {
                  const overdue = p.scheduled_completion && p.scheduled_completion < today && !["CLOSED", "ACCEPTED_RISK"].includes(p.status);
                  return (
                    <li key={p.id} className="rounded bg-panel p-3 grid gap-1.5 border border-line">
                      <div className="flex justify-between gap-2 text-sm"><span className="font-semibold">{p.display_id}</span><span className="text-steel">{p.requirement_id}, {p.point_value} pt</span></div>
                      <p className="text-[15px] leading-snug">{p.weakness}</p>
                      <p className={`text-sm ${p.cmmc_poam_permitted ? "text-met" : "text-notmet font-semibold"}`}>
                        {p.cmmc_poam_permitted ? "Permitted on a CMMC POA&M" : `Not permitted: ${p.cmmc_poam_basis}`}
                      </p>
                      {p.status === "ACCEPTED_RISK" && <p className="text-sm text-insufficient">Risk accepted; still counted as not met</p>}
                      <p className="text-sm text-steel">{p.remediation_owner || "No owner yet"}{p.scheduled_completion ? `, due ${p.scheduled_completion}` : ""}{overdue ? " — overdue" : ""}</p>
                    </li>
                  );
                })}
              </ul>
            </section>
          );
        })}
      </div>
    </div>
  );
}
