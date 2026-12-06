"use client";

import { useState } from "react";
import { Download } from "lucide-react";
import { UntrustedTrend, VerdictBar } from "@/components/charts";
import { ProBody, ProHead } from "@/components/pro/ProPage";
import { useProResource } from "@/components/pro/useProResource";
import { StatePanel } from "@/components/StatePanel";
import { fetchReport, ProLockedError, reportDownload } from "@/lib/api";
import { formatUtcDateTime } from "@/lib/when";
import { downloadText } from "@/lib/download";
import { friendlyError } from "@/lib/errors";

type Period = "week" | "month";

const VERDICTS = [
  { key: "allowed", label: "Allowed" },
  { key: "confirmed", label: "Confirmed" },
  { key: "blocked", label: "Blocked" },
] as const;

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
          const topRisk = Math.max(1, ...r.top_risky_tools.map((x) => x.blocked + x.confirmed));
          return (
            <>
              <p className="meta report-window">
                {r.start} to {r.end}, UTC days inclusive. Generated {formatUtcDateTime(r.generated_at)}.
              </p>
              {r.truncated ? (
                <div className="banner warn" role="status">
                  <strong>Partial period.</strong> Only the newest {t.decisions} decisions were counted.
                </div>
              ) : null}
              <section className="report-summary" aria-label="Summary">
                <div className="report-stats">
                  <div className="report-stat">
                    <div className="kpi-label">Decisions</div>
                    <div className="report-num">{t.decisions}</div>
                    <div className="report-hint">{untrusted} with untrusted influence</div>
                  </div>
                  {VERDICTS.map((v) => (
                    <div className={`report-stat ${v.key}`} key={v.key}>
                      <div className="kpi-label">
                        <i aria-hidden />
                        {v.label}
                      </div>
                      <div className="report-num">{t[v.key]}</div>
                      <div className="report-hint">{share(t[v.key])}</div>
                    </div>
                  ))}
                </div>
                {t.decisions ? (
                  <VerdictBar allowed={t.allowed} confirmed={t.confirmed} blocked={t.blocked} />
                ) : (
                  <StatePanel kind="empty">No decisions in this period.</StatePanel>
                )}
              </section>

              <div className="report-cols">
                <section className="pro-section" aria-label="Untrusted influence by day">
                  <header>
                    <h2>Untrusted influence by day</h2>
                    <span className="legend-inline">
                      <span>
                        <i className="key-all" />
                        All decisions
                      </span>
                      <span>
                        <i className="key-untrusted" />
                        Traced to untrusted content
                      </span>
                    </span>
                  </header>
                  <div className="report-trend">
                    <UntrustedTrend days={r.untrusted_trend} />
                  </div>
                  <p className="meta">Untrusted: {r.definitions.untrusted}.</p>
                </section>

                <section className="pro-section" aria-label="Top risky tools table">
                  <header>
                    <h2>Riskiest tools</h2>
                    <span className="meta">by blocked + confirmed</span>
                  </header>
                  {r.top_risky_tools.length ? (
                    <div className="table-wrap">
                      <table className="data-table risky-table">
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
                              <td>
                                <span className="mono">{x.tool}</span>
                                <span className="risk-meter" aria-hidden>
                                  <span style={{ width: `${((x.blocked + x.confirmed) / topRisk) * 100}%` }} />
                                </span>
                              </td>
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
              </div>

              <section className="pro-section" aria-label="Policy changes">
                <header>
                  <h2>Policy changes</h2>
                  <span className="meta">{r.policy_changes.length} in this period</span>
                </header>
                {r.policy_changes.length ? (
                  <ul className="change-list">
                    {r.policy_changes.map((c, i) => (
                      <li key={`${c.at}-${i}`}>
                        <time className="mono dim" dateTime={c.at}>
                          {formatUtcDateTime(c.at)}
                        </time>
                        <span>
                          <span className="mono">
                            {c.name} v{c.version}
                          </span>{" "}
                          {c.action}
                          {c.author ? ` by ${c.author}` : ""}
                          {c.note ? <span className="dim">. {c.note}</span> : null}
                        </span>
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
