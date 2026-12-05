"use client";

import { useState } from "react";
import { Download } from "lucide-react";
import { BarList, DECISION_COLORS, Donut, UntrustedTrend } from "@/components/charts";
import { ProBody, ProHead } from "@/components/pro/ProPage";
import { useProResource } from "@/components/pro/useProResource";
import { StatePanel } from "@/components/StatePanel";
import { fetchReport, ProLockedError, reportDownload } from "@/lib/api";
import { formatUtcDateTime } from "@/lib/when";
import { downloadText } from "@/lib/download";
import { friendlyError } from "@/lib/errors";

type Period = "week" | "month";

export default function ReportsPage() {
  const [period, setPeriod] = useState<Period>("week");
  const { state, reload } = useProResource(() => fetchReport(period), [period]);
  const [downloading, setDownloading] = useState<"md" | "csv" | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  async function onDownload(format: "md" | "csv") {
    setDownloading(format);
    setDownloadError(null);
    try {
      const text = await reportDownload(period, format);
      downloadText(
        `agenttaint-${period}-report.${format}`,
        text,
        format === "md" ? "text/markdown" : "text/csv",
      );
    } catch (err) {
      setDownloadError(
        err instanceof ProLockedError
          ? "Downloads need an active AgentTaint Pro license."
          : friendlyError(err),
      );
    } finally {
      setDownloading(null);
    }
  }

  const locked = state.status === "locked";
  const downloadBusy = downloading !== null || state.status !== "ok";

  return (
    <div className="console pro-page">
      <ProHead
        title="Team report"
        sub="What your agents tried and what the gateway did about it, for the last 7 or 30 UTC days."
        actions={
          locked ? null : (
            <>
              <div className="pro-seg" role="group" aria-label="Report period">
                {(["week", "month"] as const).map((p) => (
                  <button
                    key={p}
                    type="button"
                    className={period === p ? "on" : undefined}
                    aria-pressed={period === p}
                    onClick={() => setPeriod(p)}
                  >
                    {p === "week" ? "Week" : "Month"}
                  </button>
                ))}
              </div>
              <button
                type="button"
                className="btn secondary"
                disabled={downloadBusy}
                onClick={() => void onDownload("md")}
              >
                <Download size={14} aria-hidden /> Markdown
              </button>
              <button
                type="button"
                className="btn secondary"
                disabled={downloadBusy}
                onClick={() => void onDownload("csv")}
              >
                <Download size={14} aria-hidden /> CSV
              </button>
            </>
          )
        }
      />
      {downloadError ? (
        <StatePanel kind="error" title="Download failed">
          {downloadError}
        </StatePanel>
      ) : null}
      <ProBody
        state={state}
        onRetry={() => reload()}
        skeletonLabel="Loading report"
        demo={(r) => r.demo}
        demoNote="This report covers the seeded demo session. Downloads work; nothing can be changed."
      >
        {(r) => {
          const t = r.totals;
          const share = (n: number) => (t.decisions ? `${Math.round((n / t.decisions) * 100)}% of decisions` : "no decisions");
          const untrusted = r.untrusted_trend.reduce((s, d) => s + d.untrusted, 0);
          return (
            <>
              <p className="meta report-window">
                {r.start} to {r.end} (UTC, inclusive) · generated {formatUtcDateTime(r.generated_at)}
              </p>
              {r.truncated ? (
                <div className="banner warn" role="status">
                  <strong>Partial period.</strong> Only the newest {t.decisions} decisions were counted.
                </div>
              ) : null}
              <div className="kpi-row report-kpis">
                <div className="kpi cyan">
                  <div className="kpi-label">Decisions</div>
                  <div className="kpi-value">{t.decisions}</div>
                  <div className="kpi-hint">{untrusted} with untrusted influence</div>
                </div>
                <div className="kpi allow">
                  <div className="kpi-label">Allowed</div>
                  <div className="kpi-value">{t.allowed}</div>
                  <div className="kpi-hint">{share(t.allowed)}</div>
                </div>
                <div className="kpi confirm">
                  <div className="kpi-label">Confirmed</div>
                  <div className="kpi-value">{t.confirmed}</div>
                  <div className="kpi-hint">{share(t.confirmed)}</div>
                </div>
                <div className="kpi block">
                  <div className="kpi-label">Blocked</div>
                  <div className="kpi-value">{t.blocked}</div>
                  <div className="kpi-hint">{share(t.blocked)}</div>
                </div>
              </div>

              <div className="report-grid">
                <section className="card" aria-label="Decisions by verdict">
                  <header>
                    <h2>Verdicts</h2>
                  </header>
                  {t.decisions ? (
                    <Donut
                      data={{ ALLOW: t.allowed, CONFIRM: t.confirmed, BLOCK: t.blocked }}
                      colors={DECISION_COLORS}
                    />
                  ) : (
                    <StatePanel kind="empty">No decisions in this period.</StatePanel>
                  )}
                </section>
                <section className="card" aria-label="Top risky tools">
                  <header>
                    <h2>Riskiest tools</h2>
                    <span className="meta">blocked + confirmed</span>
                  </header>
                  {r.top_risky_tools.length ? (
                    <BarList
                      data={Object.fromEntries(
                        r.top_risky_tools.map((x) => [x.tool, x.blocked + x.confirmed]),
                      )}
                      max={8}
                    />
                  ) : (
                    <StatePanel kind="empty">No blocked, confirmed or high-risk calls.</StatePanel>
                  )}
                </section>
                <section className="card span-all" aria-label="Untrusted influence by day">
                  <header>
                    <h2>Untrusted influence by day</h2>
                    <span className="legend-inline">
                      <span>
                        <i style={{ background: "#4a6fa5" }} />
                        All decisions
                      </span>
                      <span>
                        <i style={{ background: "#22d3ee" }} />
                        Argument traced to untrusted content
                      </span>
                    </span>
                  </header>
                  <div className="report-trend">
                    <UntrustedTrend days={r.untrusted_trend} />
                  </div>
                  <p className="meta">Untrusted: {r.definitions.untrusted}.</p>
                </section>
              </div>

              <section className="card" aria-label="Top risky tools table">
                <header>
                  <h2>Tool detail</h2>
                </header>
                {r.top_risky_tools.length ? (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Tool</th>
                          <th className="num">Calls</th>
                          <th className="num">Blocked</th>
                          <th className="num">Confirmed</th>
                          <th className="num">High risk</th>
                        </tr>
                      </thead>
                      <tbody>
                        {r.top_risky_tools.map((x) => (
                          <tr key={x.tool}>
                            <td className="mono">{x.tool}</td>
                            <td className="num mono">{x.calls}</td>
                            <td className="num mono">{x.blocked}</td>
                            <td className="num mono">{x.confirmed}</td>
                            <td className="num mono">{x.high_risk_calls}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <StatePanel kind="empty">Nothing risky happened in this period.</StatePanel>
                )}
              </section>

              <section className="card" aria-label="Policy changes">
                <header>
                  <h2>Policy changes</h2>
                  <span className="meta">{r.policy_changes.length} in this period</span>
                </header>
                {r.policy_changes.length ? (
                  <ul className="change-list">
                    {r.policy_changes.map((c, i) => (
                      <li key={`${c.at}-${i}`}>
                        <span className="mono">
                          {c.name} v{c.version}
                        </span>{" "}
                        {c.action}
                        {c.author ? ` by ${c.author}` : ""}
                        <span className="dim"> · {formatUtcDateTime(c.at)}</span>
                        {c.note ? <span className="dim"> · {c.note}</span> : null}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <StatePanel kind="empty">No policy was saved or activated in this period.</StatePanel>
                )}
              </section>
            </>
          );
        }}
      </ProBody>
    </div>
  );
}
