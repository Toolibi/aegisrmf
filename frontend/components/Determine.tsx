"use client";

import { useState } from "react";
import { useWorkspace } from "./Workspace";
import { api, canDetermine, Status, STATUS_LABEL } from "@/lib/api";

const CHOICES: Status[] = ["MET", "NOT_MET", "INSUFFICIENT_EVIDENCE", "NOT_APPLICABLE", "NOT_ASSESSED"];

/** Human assessor records the result for one objective. The only input that moves the score. */
export function RecordResult({ objectiveId, status, acceptedLinkIds }: { objectiveId: string; status: Status; acceptedLinkIds: string[] }) {
  const { cfg, current, me, refresh } = useWorkspace();
  const [open, setOpen] = useState(false);
  const [value, setValue] = useState<Status>(status === "NOT_ASSESSED" ? "MET" : status);
  const [why, setWhy] = useState("");
  const [cite, setCite] = useState(true);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  if (!cfg || !current || !canDetermine(me) || current.status === "FINALIZED") return null;
  const needsWhy = value === "NOT_APPLICABLE" || (value === "MET" && !(cite && acceptedLinkIds.length));

  if (!open) return (
    <button onClick={() => setOpen(true)} className="justify-self-start text-sm font-semibold text-navy underline underline-offset-2">
      {status === "NOT_ASSESSED" ? "Record result" : "Change result"}
    </button>
  );
  return (
    <form className="grid gap-2 rounded border border-navy/40 bg-navy-soft/40 p-3" onSubmit={async (e) => {
      e.preventDefault(); setBusy(true); setErr(null);
      try {
        await api(cfg, `/v1/assessments/${current.id}/objectives/${encodeURIComponent(objectiveId)}`, {
          method: "PUT",
          body: JSON.stringify({ status: value, rationale: why, methods: ["examine"], evidence_link_ids: cite ? acceptedLinkIds : [] }),
        });
        setOpen(false); setWhy(""); refresh();
      } catch (x) { setErr(x instanceof Error ? x.message : String(x)); } finally { setBusy(false); }
    }}>
      <fieldset className="flex flex-wrap gap-x-4 gap-y-1">
        <legend className="sr-only">Result for {objectiveId}</legend>
        {CHOICES.map((c) => (
          <label key={c} className="flex items-center gap-1.5 text-[15px]">
            <input type="radio" name={`r-${objectiveId}`} checked={value === c} onChange={() => setValue(c)} />{STATUS_LABEL[c]}
          </label>
        ))}
      </fieldset>
      {acceptedLinkIds.length > 0 && (
        <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={cite} onChange={(e) => setCite(e.target.checked)} />
          Cite the {acceptedLinkIds.length} accepted evidence link{acceptedLinkIds.length > 1 ? "s" : ""}</label>
      )}
      <label className="grid gap-1 text-sm text-steel">
        {value === "NOT_APPLICABLE" ? "Why it does not apply (required)" : needsWhy ? "What you examined (required)" : "Notes (optional)"}
        <textarea value={why} onChange={(e) => setWhy(e.target.value)} rows={2} required={needsWhy}
          className="rounded border border-line bg-white px-2 py-1.5 text-[15px] text-ink" />
      </label>
      {err && <p role="alert" className="text-sm text-notmet">{err}</p>}
      <div className="flex gap-2">
        <button disabled={busy} className="rounded bg-navy px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50">{busy ? "Saving…" : "Save result"}</button>
        <button type="button" onClick={() => setOpen(false)} className="rounded border border-line bg-white px-3 py-1.5 text-sm font-semibold">Cancel</button>
      </div>
    </form>
  );
}

const PARTIAL: Record<string, { value: string; label: string }> = {
  "3.5.3": { value: "mfa_remote_and_privileged_only", label: "MFA covers remote and privileged users only (3 points instead of 5)" },
  "3.13.11": { value: "encryption_not_fips_validated", label: "Encryption is used but not FIPS-validated (3 points instead of 5)" },
};

/** Implementation statement (feeds the SSP draft) and, for 3.5.3 / 3.13.11, the partial-credit condition. */
export function RequirementEditor({ reqKey, statement, partial }: { reqKey: string; statement: string | null; partial: string | null }) {
  const { cfg, current, me, refresh } = useWorkspace();
  const [text, setText] = useState(statement ?? "");
  const [p, setP] = useState(partial ?? "");
  const [msg, setMsg] = useState<string | null>(null);
  if (!cfg || !current || !me?.scopes.includes("assessment:write") || current.status === "FINALIZED") return null;
  const opt = PARTIAL[reqKey];
  return (
    <form className="grid gap-2" onSubmit={async (e) => {
      e.preventDefault(); setMsg(null);
      try {
        const body: Record<string, string | null> = { implementation_statement: text };
        if (opt) body.partial_condition = p;
        await api(cfg, `/v1/assessments/${current.id}/requirements/${reqKey}`, { method: "PUT", body: JSON.stringify(body) });
        setMsg("Saved"); refresh();
      } catch (x) { setMsg(x instanceof Error ? x.message : String(x)); }
    }}>
      <label className="grid gap-1 text-sm text-steel">How this requirement is implemented (goes into the SSP draft)
        <textarea value={text} onChange={(e) => setText(e.target.value)} rows={3}
          className="rounded border border-line bg-white px-2 py-1.5 text-[15px] text-ink" />
      </label>
      {opt && (
        <label className="flex items-start gap-2 text-[15px]">
          <input type="checkbox" className="mt-1" checked={p === opt.value} onChange={(e) => setP(e.target.checked ? opt.value : "")} />
          <span>{opt.label}. Applies only when this requirement is not met.</span>
        </label>
      )}
      <div className="flex items-center gap-3">
        <button className="rounded border border-line bg-white px-3 py-1.5 text-sm font-semibold">Save statement</button>
        {msg && <span className={`text-sm ${msg === "Saved" ? "text-met" : "text-notmet"}`}>{msg}</span>}
      </div>
    </form>
  );
}
