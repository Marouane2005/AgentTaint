import Link from "next/link";
import { Check, Minus } from "lucide-react";
import { SiteFooter, SiteHeader } from "@/components/site/SiteHeader";
import { ProCta } from "@/components/site/ProCta";
import { PRO_GRACE_DAYS, PRO_PRICE, SUPPORT_EMAIL } from "@/lib/site";

export const metadata = {
  title: "AgentTaint · Pricing",
  description:
    "AgentTaint is free and open source. AgentTaint Pro adds decision history, policy versions, team reports and an offline license key for $15 USD/month per workspace.",
};

type Row = { feature: string; detail: string; free: boolean };

const CORE_ROWS: Row[] = [
  {
    feature: "Proxy and enforcement",
    detail: "Provenance tracking, policies, approvals and the audit store.",
    free: true,
  },
  {
    feature: "Local dashboard",
    detail: "Overview, live activity, provenance graph, audit and confirmations.",
    free: true,
  },
];

const PRO_ROWS: Row[] = [
  {
    feature: "Decision history search and export",
    detail: "Filter every session by tool, verdict, risk and time. CSV and JSON export.",
    free: false,
  },
  {
    feature: "Policy versioning and rollback",
    detail: "Validated versions with diffs and notes; activate or roll back.",
    free: false,
  },
  {
    feature: "Team reports",
    detail: "Weekly and monthly blocked, confirmed and allowed counts. Markdown and CSV.",
    free: false,
  },
  {
    feature: "Offline license key",
    detail: "Verified on your machine. No account, no call home.",
    free: false,
  },
  {
    feature: "Priority email support",
    detail: "Best effort, no response-time guarantee.",
    free: false,
  },
];

function Mark({ included, plan }: { included: boolean; plan: string }) {
  return included ? (
    <>
      <Check size={18} aria-hidden className="mark-yes" />
      <span className="sr-only">Included in {plan}</span>
    </>
  ) : (
    <>
      <Minus size={18} aria-hidden className="mark-no" />
      <span className="sr-only">Not included in {plan}</span>
    </>
  );
}

function Group({ title, rows }: { title: string; rows: Row[] }) {
  return (
    <tbody>
      <tr className="group-row">
        <th scope="colgroup" colSpan={3}>
          {title}
        </th>
      </tr>
      {rows.map((r) => (
        <tr key={r.feature}>
          <th scope="row">
            {r.feature}
            <span className="row-detail">{r.detail}</span>
          </th>
          <td className="mark-cell">
            <Mark included={r.free} plan="Free" />
          </td>
          <td className="mark-cell">
            <Mark included plan="Pro" />
          </td>
        </tr>
      ))}
    </tbody>
  );
}

export default function PricingPage() {
  return (
    <div className="site plain">
      <SiteHeader quietCta />
      <main id="main" className="pricing-page">
        <section className="price-intro" aria-labelledby="pricing-heading">
          <h1 id="pricing-heading">Free to enforce. Pro for teams.</h1>
          <p className="lead">
            Everything that stops a tool call is free and open source under Apache-2.0, and it
            keeps working without a key. AgentTaint Pro adds the history, policy and reporting
            tools a team needs on top.
          </p>
        </section>

        <section className="price-strip" aria-label="AgentTaint Pro subscription">
          <div>
            <h2>AgentTaint Pro</h2>
            <p className="buy-price">
              <strong>{PRO_PRICE}</strong> USD per month, per workspace
            </p>
            <p className="fine">
              Billed by Paddle, our merchant of record. Cancel anytime. Refunds within 14 days:{" "}
              <Link href="/refunds">Refund Policy</Link>.
            </p>
          </div>
          <div className="price-strip-action">
            <ProCta source="pricing-page" />
          </div>
        </section>

        <section className="price-compare" aria-labelledby="compare-title">
          <h2 id="compare-title">Free and Pro compared</h2>
          <div className="table-wrap">
            <table className="table compare price-table">
              <caption className="sr-only">Features in Free and in AgentTaint Pro</caption>
              <colgroup>
                <col />
                <col className="mark-col" />
                <col className="mark-col pro-col" />
              </colgroup>
              <thead>
                <tr>
                  <th scope="col">Feature</th>
                  <th scope="col" className="mark-col">
                    Free
                    <span className="col-price" aria-hidden>
                      $0
                    </span>
                  </th>
                  <th scope="col" className="mark-col">
                    Pro
                    <span className="col-price" aria-hidden>
                      {PRO_PRICE}/mo
                    </span>
                  </th>
                </tr>
              </thead>
              <Group title="Open source core" rows={CORE_ROWS} />
              <Group title="Team features" rows={PRO_ROWS} />
            </table>
          </div>
          <p className="fine compare-note">
            Free needs no account: <code>pip install agenttaint</code>. See the{" "}
            <Link href="/product#install">install steps</Link>.
          </p>
        </section>

        <section className="price-faq" aria-labelledby="faq-title">
          <h2 id="faq-title">Questions</h2>
          <dl>
            <div>
              <dt>Does it work offline?</dt>
              <dd>
                Yes. A license key is a signed text string. The software checks the signature
                against a public key built into it, so air-gapped installs work and nothing calls
                home. <code>agenttaint license refresh</code> is optional and only fetches a renewed
                key.
              </dd>
            </div>
            <div>
              <dt>What happens if I cancel?</dt>
              <dd>
                Cancelling stops renewals. Your key keeps working until the end of the period you
                paid for plus {PRO_GRACE_DAYS} days, then the Pro pages lock. Enforcement never
                weakens: the proxy, your policies and approvals behave the same with or without a
                key.
              </dd>
            </div>
            <div>
              <dt>Who takes the payment?</dt>
              <dd>
                Paddle is the merchant of record. It handles payment, tax and VAT, and sends the
                receipt. We never see your card details. See the <Link href="/terms">Terms</Link>.
              </dd>
            </div>
            <div>
              <dt>Can I get a refund?</dt>
              <dd>
                Yes, within 14 days of a payment, no reason needed. The details are in the{" "}
                <Link href="/refunds">Refund Policy</Link>.
              </dd>
            </div>
            <div>
              <dt>How do I get my key?</dt>
              <dd>
                After checkout you land on a page that shows the key once, with the command to
                activate it. No email is sent, so copy it then. Lost it? Write to{" "}
                <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a> with your Paddle receipt.
              </dd>
            </div>
          </dl>
        </section>
      </main>
      <SiteFooter />
    </div>
  );
}
