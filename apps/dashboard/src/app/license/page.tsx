"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { CircleAlert, CircleCheck } from "lucide-react";
import { DemoNote } from "@/components/pro/DemoNote";
import { Skeleton } from "@/components/Skeleton";
import { StatePanel } from "@/components/StatePanel";
import { CodeBlock } from "@/components/site/CopyCommand";
import { fetchLicense, type LicenseStatus } from "@/lib/api";
import { formatUtcTime, parseTs } from "@/lib/derive";
import { friendlyError } from "@/lib/errors";

const FEATURES: Record<string, { label: string; what: string }> = {
  history: { label: "Decision history", what: "Search and export every decision" },
  policies: { label: "Policy versions", what: "Versions, diffs, activate and rollback" },
  reports: { label: "Team reports", what: "Weekly and monthly summaries" },
  support: { label: "Priority email support", what: "Best effort, no response-time guarantee" },
};

const REASONS: Record<string, string> = {
  no_license: "No license key is set on this server.",
  expired: "The license key has expired.",
  bad_signature: "The license key is not signed by AgentTaint.",
  malformed: "The license key could not be read. Check it was copied whole.",
  wrong_plan: "The license key is not for AgentTaint Pro.",
};

const ACTIVATE = `agenttaint license activate <key>
agenttaint license status`;

export default function LicensePage() {
  const [status, setStatus] = useState<LicenseStatus | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let live = true;
    setStatus(null);
    setError(null);
    fetchLicense()
      .then((s) => live && setStatus(s))
      .catch((e) => live && setError(friendlyError(e)));
    return () => {
      live = false;
    };
  }, [attempt]);

  return (
    <div className="console pro-page">
      <div className="console-head">
        <div>
          <h1>License</h1>
          <p className="sub">
            Whether this server has an AgentTaint Pro key and what it unlocks. The key is checked
            offline, and this page never shows it.
          </p>
        </div>
      </div>

      {error ? (
        <StatePanel kind="error" title="Could not read the license" onRetry={() => setAttempt((n) => n + 1)}>
          {error}
        </StatePanel>
      ) : !status ? (
        <Skeleton label="Loading license" rows={4} />
      ) : (
        <>
          {status.demo_preview ? (
            <DemoNote>
              Pro pages here show seeded demo data. No license key is read from this server, and
              nothing can be changed.
            </DemoNote>
          ) : null}
          <section className="card license-status" aria-label="License status">
            {status.active ? (
              <>
                <div className="license-state ok">
                  <CircleCheck size={20} aria-hidden />
                  <div>
                    <h2>AgentTaint Pro is active</h2>
                    <p>
                      Plan <strong>{status.plan}</strong>
                    </p>
                  </div>
                </div>
                <dl className="license-facts">
                  <dt>Expires</dt>
                  <dd>
                    {status.expires_at ? `${formatUtcTime(parseTs(status.expires_at))} UTC` : "—"}
                    {typeof status.days_left === "number" ? (
                      <span className="dim">
                        {" "}
                        · {status.days_left} {status.days_left === 1 ? "day" : "days"} left
                      </span>
                    ) : null}
                  </dd>
                  <dt>Renewal</dt>
                  <dd>
                    Each paid renewal extends the key by one period. Run{" "}
                    <code>agenttaint license refresh</code> to fetch the renewed key.
                  </dd>
                </dl>
                {typeof status.days_left === "number" && status.days_left <= 7 ? (
                  <div className="banner warn" role="status">
                    <strong>Expires soon.</strong> After that the Pro pages lock. Enforcement keeps
                    working either way.
                  </div>
                ) : null}
              </>
            ) : (
              <>
                <div className="license-state off">
                  <CircleAlert size={20} aria-hidden />
                  <div>
                    <h2>{status.demo_preview ? "No license in the public demo" : "No active license"}</h2>
                    <p>
                      {status.demo_preview
                        ? "The demo opens the Pro pages read-only instead."
                        : (status.reason && REASONS[status.reason]) || "Pro pages are locked on this server."}
                    </p>
                  </div>
                </div>
                {!status.demo_preview ? (
                  <p className="meta">
                    The proxy, policies and approvals are unaffected. Only the Pro pages are locked.
                  </p>
                ) : null}
              </>
            )}
          </section>

          <section className="card" aria-label="Features">
            <header>
              <h2>What the key unlocks</h2>
            </header>
            <ul className="feature-rows">
              {Object.entries(FEATURES).map(([id, f]) => {
                const on = Boolean(status.active && status.features?.includes(id));
                return (
                  <li key={id}>
                    <span className={on ? "feature-dot on" : "feature-dot"} aria-hidden />
                    <div>
                      <strong>{f.label}</strong>
                      <span className="dim"> · {f.what}</span>
                    </div>
                    <span className={on ? "feature-state on" : "feature-state"}>{on ? "Unlocked" : "Locked"}</span>
                  </li>
                );
              })}
            </ul>
          </section>

          {!status.active && !status.demo_preview ? (
            <section className="card" aria-label="Activate a key">
              <header>
                <h2>Activate a key</h2>
              </header>
              <p className="sub">
                After checkout the success page shows your key once. Run this on the machine that
                runs the AgentTaint API, then reload this page. You can also set{" "}
                <code>AGENTTAINT_LICENSE_KEY</code> in its environment.
              </p>
              <CodeBlock code={ACTIVATE} label="activation commands" title="Terminal" />
              <p className="meta">
                No key yet? <Link href="/pricing">See AgentTaint Pro</Link>.
              </p>
            </section>
          ) : null}
        </>
      )}
    </div>
  );
}
