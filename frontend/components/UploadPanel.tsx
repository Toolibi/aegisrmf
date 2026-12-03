"use client";

import { useRef, useState } from "react";
import { useWorkspace } from "./Workspace";
import { api, apiUpload } from "@/lib/api";

type Row = { name: string; state: "waiting" | "uploading" | "done" | "rejected"; note: string };
const ACCEPT = ".pdf,.docx,.xlsx,.csv,.txt,.md,.json,.xml,.png,.jpg,.jpeg,.log";
const KIND: Record<string, string> = {
  ssp: "System security plan", policy: "Policy", procedure: "Procedure", technical_specification: "Technical specification",
  incident_response_plan: "Incident response plan", configuration: "Configuration export", log_export: "Log export",
  vulnerability_report: "Vulnerability scan", access_review: "Access review", training_record: "Training record",
  network_diagram: "Network diagram", other: "Other",
};

export function UploadPanel({ onDone }: { onDone: () => void }) {
  const { cfg, current, me, refresh } = useWorkspace();
  const input = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [classification, setClassification] = useState("INTERNAL");
  const [collected, setCollected] = useState("");
  const [rows, setRows] = useState<Row[]>([]);
  const [busy, setBusy] = useState(false);
  const [summary, setSummary] = useState<string | null>(null);
  if (!cfg || !current || !me?.scopes.includes("evidence:write")) return null;
  const finalized = current.status === "FINALIZED";

  const run = async () => {
    setBusy(true); setSummary(null);
    const out: Row[] = files.map((f) => ({ name: f.name, state: "waiting", note: "" }));
    setRows([...out]);
    for (let i = 0; i < files.length; i++) {
      out[i] = { ...out[i], state: "uploading" }; setRows([...out]);
      const form = new FormData();
      form.append("file", files[i]);
      form.append("classification", classification);
      if (collected) form.append("collected_at", collected);
      try {
        const e = await apiUpload<{ evidence_kind: string; text_extracted: boolean; extraction_note: string; injection_flags: string[] }>(
          cfg, `/v1/systems/${current.system_id}/evidence`, form);
        const parts = [KIND[e.evidence_kind] ?? e.evidence_kind];
        if (!e.text_extracted) parts.push(e.extraction_note || "no text extracted");
        if (e.injection_flags.length) parts.push("text addressed to an AI was found, so this file is left out of analysis");
        out[i] = { ...out[i], state: "done", note: parts.join("; ") };
      } catch (err) {
        out[i] = { ...out[i], state: "rejected", note: err instanceof Error ? err.message : String(err) };
      }
      setRows([...out]);
    }
    try {
      const res = await api<{ proposed_links: number; skipped: { reason: string }[] }>(cfg, `/v1/assessments/${current.id}/analyze`, { method: "POST" });
      await api(cfg, `/v1/assessments/${current.id}/findings/propose`, { method: "POST" });
      setSummary(`Analysis proposed ${res.proposed_links} new evidence link${res.proposed_links === 1 ? "" : "s"} for review.` +
        (res.skipped.length ? ` ${res.skipped.length} file(s) were not sent to the AI: ${res.skipped[0].reason}.` : ""));
    } catch (err) {
      setSummary(`Files uploaded, but analysis failed: ${err instanceof Error ? err.message : String(err)}`);
    }
    setFiles([]); if (input.current) input.current.value = "";
    setBusy(false); refresh(); onDone();
  };

  return (
    <section aria-labelledby="up-h" className="rounded-lg border border-line bg-panel p-5 grid gap-4">
      <div>
        <h2 id="up-h" className="text-lg font-bold">Add evidence</h2>
        <p className="mt-1 text-steel text-[15px] max-w-[72ch]">
          Text PDFs, Word, Excel, CSV, text, JSON or XML, up to 25 MB each. Every file is checked, hashed and sorted by kind,
          then the analyzer proposes links for you to review below. Policies and plans can show a control is defined; only
          exports, logs and scans can show it is working.
        </p>
      </div>
      {finalized ? <p className="text-insufficient">This assessment is finalized. Reopen it to add evidence.</p> : (
        <div className="flex flex-wrap items-end gap-3">
          <label className="grid gap-1 text-sm text-steel">Files
            <input ref={input} type="file" multiple accept={ACCEPT} disabled={busy}
              onChange={(e) => setFiles(Array.from(e.target.files ?? []))}
              className="text-[15px] text-ink file:mr-3 file:rounded file:border file:border-line file:bg-white file:px-3 file:py-1.5 file:font-semibold" />
          </label>
          <label className="grid gap-1 text-sm text-steel">Classification
            <select value={classification} onChange={(e) => setClassification(e.target.value)} disabled={busy}
              className="rounded border border-line px-2 py-1.5 text-[15px] text-ink">
              <option value="PUBLIC">Public</option><option value="INTERNAL">Internal</option>
              <option value="FCI">FCI</option><option value="CUI">CUI</option>
            </select>
          </label>
          <label className="grid gap-1 text-sm text-steel">Collected on <span className="sr-only">(leave empty for today)</span>
            <input type="date" value={collected} onChange={(e) => setCollected(e.target.value)} disabled={busy}
              max={new Date().toISOString().slice(0, 10)} title="When the export or screenshot was taken. Leave empty for today."
              className="rounded border border-line px-2 py-1 text-[15px] text-ink" />
          </label>
          <button onClick={run} disabled={busy || files.length === 0}
            className="rounded bg-navy px-4 py-2 font-semibold text-white disabled:opacity-50">
            {busy ? "Uploading…" : files.length > 1 ? `Upload ${files.length} files and analyze` : "Upload and analyze"}
          </button>
        </div>
      )}
      {classification === "CUI" && !finalized && (
        <p className="text-sm text-steel">CUI stays with the local analyzer unless your AI deployment passes the CUI check.</p>
      )}
      {rows.length > 0 && (
        <ul className="grid gap-1 text-[15px]" aria-live="polite">
          {rows.map((r) => (
            <li key={r.name} className="flex flex-wrap gap-x-2">
              <span className={r.state === "rejected" ? "text-notmet font-semibold" : r.state === "done" ? "text-met font-semibold" : "text-steel"}>
                {r.state === "done" ? "Added" : r.state === "rejected" ? "Rejected" : r.state === "uploading" ? "Uploading" : "Waiting"}
              </span>
              <span className="font-semibold">{r.name}</span>
              {r.note && <span className="text-steel">{r.note}</span>}
            </li>
          ))}
        </ul>
      )}
      {summary && <p className="font-semibold">{summary}</p>}
    </section>
  );
}
