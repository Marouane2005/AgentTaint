"use client";

import { useState } from "react";
import type { FormEvent } from "react";
import { Download } from "lucide-react";
import { DecisionReasons } from "@/components/DecisionReasons";
import { DecisionTable } from "@/components/DecisionTable";
import { ProBody, ProHead } from "@/components/pro/ProPage";
import { useProResource } from "@/components/pro/useProResource";
import { StatePanel } from "@/components/StatePanel";
import {
  fetchHistory,
  historyExport,
  ProLockedError,
  type Decision,
  type HistoryQuery,
} from "@/lib/api";
import { formatUtcDateTime } from "@/lib/when";
import { downloadText } from "@/lib/download";
import { friendlyError } from "@/lib/errors";

const PAGE = 50;

type Draft = { q: string; tool: string; verdict: string; risk: string; from: string; to: string };
const EMPTY: Draft = { q: "", tool: "", verdict: "", risk: "", from: "", to: "" };

const isEmpty = (d: Draft) => JSON.stringify(d) === JSON.stringify(EMPTY);

// The API's upper bound is exclusive, so "to" means the start of the following UTC day.
function dayAfter(day: string): string {
  const next = new Date(Date.parse(`${day}T00:00:00Z`) + 86_400_000);
  return `${next.toISOString().slice(0, 10)}T00:00:00Z`;
}

function toQuery(d: Draft): Omit<HistoryQuery, "limit" | "cursor"> {
  return {
    q: d.q.trim(),
    tool: d.tool.trim(),
    verdict: d.verdict,
    risk: d.risk,
    since: d.from ? `${d.from}T00:00:00Z` : "",
    until: d.to ? dayAfter(d.to) : "",
  };
}

export default function HistoryPage() {
  const [draft, setDraft] = useState<Draft>(EMPTY);
  const [applied, setApplied] = useState<Draft>(EMPTY);
  // Cursors are forward-only, so remember the one that opened each page to allow "Newer".
  const [cursors, setCursors] = useState<string[]>([""]);
  const [selected, setSelected] = useState<Decision | null>(null);
  const [exporting, setExporting] = useState<"csv" | "json" | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);

  const cursor = cursors[cursors.length - 1];
  const { state, reload } = useProResource(
    () => fetchHistory({ ...toQuery(applied), limit: PAGE, cursor }),
    [applied, cursor],
  );

  function onApply(e: FormEvent) {
    e.preventDefault();
    setCursors([""]);
    setSelected(null);
    setApplied(draft);
  }

  function onClear() {
    setDraft(EMPTY);
    setApplied(EMPTY);
    setCursors([""]);
    setSelected(null);
  }

  async function onExport(format: "csv" | "json") {
    setExporting(format);
    setExportError(null);
    try {
      const text = await historyExport(toQuery(applied), format);
      downloadText(
        `agenttaint-history.${format}`,
        text,
        format === "csv" ? "text/csv" : "application/json",
      );
    } catch (err) {
      setExportError(
        err instanceof ProLockedError
          ? "Export needs an active AgentTaint Pro license."
          : friendlyError(err),
      );
    } finally {
      setExporting(null);
    }
  }

  const filtered = !isEmpty(applied);
  const locked = state.status === "locked";
  const exportBusy = exporting !== null || state.status !== "ok";

  return (
    <div className="console pro-page">
      <ProHead
        title="Decision history"
        sub="Every decision the gateway has recorded, newest first. Filter, page through and export the rows you filtered."
        actions={
          locked ? null : (
            <>
              <button
                type="button"
                className="btn secondary"
                disabled={exportBusy}
                onClick={() => void onExport("csv")}
              >
                <Download size={14} aria-hidden /> {exporting === "csv" ? "Exporting…" : "Export CSV"}
              </button>
              <button
                type="button"
                className="btn secondary"
                disabled={exportBusy}
                onClick={() => void onExport("json")}
              >
                <Download size={14} aria-hidden />{" "}
                {exporting === "json" ? "Exporting…" : "Export JSON"}
              </button>
            </>
          )
        }
      />
      {exportError ? (
        <StatePanel kind="error" title="Export failed">
          {exportError}
        </StatePanel>
      ) : null}

      {locked ? null : (
        <form className="filters pro-filters" onSubmit={onApply} aria-label="Filter decisions">
          <label className="grow">
            Search
            <input
              type="search"
              value={draft.q}
              maxLength={200}
              placeholder="Text in the explanation or reason"
              onChange={(e) => setDraft({ ...draft, q: e.target.value })}
            />
          </label>
          <label>
            Tool
            <input
              value={draft.tool}
              maxLength={128}
              placeholder="email.send"
              onChange={(e) => setDraft({ ...draft, tool: e.target.value })}
            />
          </label>
          <label>
            Verdict
            <select
              value={draft.verdict}
              onChange={(e) => setDraft({ ...draft, verdict: e.target.value })}
            >
              <option value="">Any</option>
              <option value="ALLOW">Allow</option>
              <option value="CONFIRM">Confirm</option>
              <option value="BLOCK">Block</option>
            </select>
          </label>
          <label>
            Risk
            <select value={draft.risk} onChange={(e) => setDraft({ ...draft, risk: e.target.value })}>
              <option value="">Any</option>
              <option value="LOW">Low</option>
              <option value="MEDIUM">Medium</option>
              <option value="HIGH">High</option>
            </select>
          </label>
          <label>
            From (UTC)
            <input
              type="date"
              value={draft.from}
              onChange={(e) => setDraft({ ...draft, from: e.target.value })}
            />
          </label>
          <label>
            To (UTC)
            <input
              type="date"
              value={draft.to}
              onChange={(e) => setDraft({ ...draft, to: e.target.value })}
            />
          </label>
          <div className="filter-actions">
            <button className="btn" type="submit">
              Apply filters
            </button>
            {filtered || !isEmpty(draft) ? (
              <button className="btn secondary" type="button" onClick={onClear}>
                Clear
              </button>
            ) : null}
          </div>
        </form>
      )}

      <ProBody
        state={state}
        onRetry={() => reload()}
        skeletonLabel="Loading decision history"
        demo={(d) => d.demo}
        demoNote="These rows are the seeded demo session. Filters and exports work; nothing can be changed."
      >
        {(data) => {
          const start = (cursors.length - 1) * PAGE + 1;
          return (
            <div className="history-grid">
              <section className="pro-section" aria-label="Decisions">
                <header>
                  <h2>Decisions</h2>
                  <span className="meta">
                    {data.items.length
                      ? `${start}–${start + data.items.length - 1} of ${data.total}`
                      : "0 matches"}
                  </span>
                </header>
                {data.items.length ? (
                  <DecisionTable
                    rows={data.items}
                    onSelect={setSelected}
                    selectedId={selected?.call_id}
                    showDate
                  />
                ) : (
                  <StatePanel kind="empty">
                    {filtered
                      ? "No decision matches these filters. Widen the time range or clear a filter."
                      : "No decisions recorded yet. Run a scenario or connect a proxy, and they appear here."}
                  </StatePanel>
                )}
                <nav className="pager" aria-label="History pages">
                  <button
                    type="button"
                    className="btn secondary"
                    disabled={cursors.length === 1}
                    onClick={() => setCursors((c) => c.slice(0, -1))}
                  >
                    Newer
                  </button>
                  <button
                    type="button"
                    className="btn secondary"
                    disabled={!data.next_cursor}
                    onClick={() =>
                      data.next_cursor && setCursors((c) => [...c, data.next_cursor as string])
                    }
                  >
                    Older
                  </button>
                </nav>
              </section>
              <section className="history-detail audit-detail" aria-label="Decision detail">
                {selected ? (
                  <>
                    <header>
                      <h2 className="mono">{selected.tool}</h2>
                      <span className={`dec ${selected.decision}`}>{selected.decision}</span>
                    </header>
                    <dl>
                      <dt>Time</dt>
                      <dd className="mono">{formatUtcDateTime(selected.created_at)}</dd>
                      <dt>Agent</dt>
                      <dd className="mono">{selected.agent_id || "—"}</dd>
                      <dt>Risk / provenance</dt>
                      <dd>
                        {selected.risk_tier} · {selected.provenance_status}
                      </dd>
                      <dt>Policy</dt>
                      <dd className="mono">{selected.policy_id || "—"}</dd>
                      <dt>Explanation</dt>
                      <dd>{selected.explanation || "—"}</dd>
                    </dl>
                    <DecisionReasons decision={selected} />
                  </>
                ) : (
                  <StatePanel kind="empty">
                    Select a row to see why the gateway decided as it did.
                  </StatePanel>
                )}
              </section>
            </div>
          );
        }}
      </ProBody>
    </div>
  );
}
