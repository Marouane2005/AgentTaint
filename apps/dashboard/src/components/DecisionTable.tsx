"use client";

import type { Decision } from "@/lib/api";
import { formatUtcTime, parseTs } from "@/lib/derive";
import { utcDateAndTime } from "@/lib/when";

function When({ value }: { value: string }) {
  const parts = utcDateAndTime(value);
  if (!parts) return <>—</>;
  return (
    <time dateTime={value}>
      <span className="dim">{parts[0]}</span> {parts[1]}
    </time>
  );
}

export function DecisionTable({
  rows,
  onSelect,
  selectedId,
  showDate = false,
}: {
  rows: Decision[];
  onSelect?: (d: Decision) => void;
  selectedId?: string | null;
  /** Long-range views (Pro history) span days, so they show the date as well. */
  showDate?: boolean;
}) {
  if (!rows.length) {
    return <div className="empty">No decisions yet. Seed the demo or connect a live proxy.</div>;
  }
  return (
    <div className="table-wrap">
      <table className={showDate ? "data-table decision-table dated" : "data-table decision-table"}>
        <thead>
          <tr>
            <th>{showDate ? "Date and time (UTC)" : "Time (UTC)"}</th>
            <th className="opt">Agent</th>
            <th>Tool</th>
            <th className="opt">Risk</th>
            <th className="opt">Provenance</th>
            <th>Decision</th>
            <th className="opt">Policy</th>
            <th className="num opt">Latency</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => (
            <tr
              key={d.call_id}
              className={selectedId === d.call_id ? "selected" : undefined}
              onClick={onSelect ? () => onSelect(d) : undefined}
              style={onSelect ? { cursor: "pointer" } : undefined}
            >
              <td className="mono">
                {showDate ? <When value={d.created_at} /> : formatUtcTime(parseTs(d.created_at))}
              </td>
              <td className="mono opt">{d.agent_id || "—"}</td>
              <td className="mono">{d.tool}</td>
              <td className="opt">
                <span className={`tier ${d.risk_tier}`}>{d.risk_tier}</span>
              </td>
              <td className="opt">
                <span className={`pill ${d.provenance_status}`}>{d.provenance_status}</span>
              </td>
              <td>
                <span className={`dec ${d.decision}`}>{d.decision}</span>
              </td>
              <td className="mono small opt">{d.policy_id || "—"}</td>
              <td className="num mono opt">{d.latency_ms ?? "—"} ms</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
