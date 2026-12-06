import Link from "next/link";
import { Lock } from "lucide-react";

const COPY: Record<string, { title: string; what: string; points: string[] }> = {
  history: {
    title: "Decision history is part of AgentTaint Pro",
    what: "Search every decision across sessions, not just the recent ones the free dashboard shows.",
    points: [
      "Filter by tool, verdict, risk tier, time range and free text",
      "Page through the full history",
      "Export the filtered rows as CSV or JSON",
    ],
  },
  policies: {
    title: "Policy versions are part of AgentTaint Pro",
    what: "Keep every revision of a policy with who changed it and why, and go back when a change was wrong.",
    points: [
      "Upload new versions, checked by the same loaders the proxy uses",
      "See a diff against the previous version",
      "Record an active version and roll back to an older one",
    ],
  },
  reports: {
    title: "Team reports are part of AgentTaint Pro",
    what: "A weekly or monthly summary of what your agents tried and what was stopped.",
    points: [
      "Blocked, confirmed and allowed decisions",
      "The riskiest tools and the untrusted-influence trend by day",
      "Policy changes in the period, as Markdown or CSV",
    ],
  },
};

const FALLBACK = {
  title: "This feature is part of AgentTaint Pro",
  what: "It needs a license key on this server.",
  points: [] as string[],
};

/** Shown when a Pro route answers 402. Says what the feature does and where to get a key. */
export function ProLocked({ feature }: { feature: string }) {
  const copy = COPY[feature] ?? FALLBACK;
  return (
    <section className="pro-locked" aria-labelledby="pro-locked-title">
      <Lock size={20} aria-hidden className="pro-locked-icon" />
      <div>
        <h2 id="pro-locked-title">{copy.title}</h2>
        <p>{copy.what}</p>
        {copy.points.length ? (
          <ul>
            {copy.points.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        ) : null}
        <div className="pro-locked-actions">
          <Link className="btn" href="/pricing">
            See AgentTaint Pro
          </Link>
          <Link className="btn secondary" href="/license">
            I already have a key
          </Link>
        </div>
        <p className="meta">
          Locking only affects this page. The proxy, your policies and approvals keep enforcing
          exactly as before.
        </p>
      </div>
    </section>
  );
}
