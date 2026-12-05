import { LegalPage } from "@/components/site/LegalPage";
import { PRO_GRACE_DAYS, PRO_PRICE_LABEL, SUPPORT_EMAIL } from "@/lib/site";

export const metadata = { title: "AgentTaint · Refund Policy" };

export default function RefundsPage() {
  return (
    <LegalPage title="Refund Policy" updated="5 December 2026">
      <p>
        AgentTaint software itself is free, open-source software under the Apache License 2.0.
        The AgentTaint Pro subscription ({PRO_PRICE_LABEL} per workspace) is billed through Paddle,
        our merchant of record, which processes all refunds.
      </p>
      <h2>14-day refunds</h2>
      <p>
        If you are not satisfied, you can request a full refund of any AgentTaint Pro payment
        within 14 days of that payment. No reason is required. A refund ends the subscription and stops
        renewing your license key. Refunds go back to the original payment method; Paddle typically processes them within a few business days, and your bank
        may take longer to show them.
      </p>
      <h2>How to request one</h2>
      <ul>
        <li>Reply to your Paddle receipt or use the support link on it, or</li>
        <li>
          email <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a> with the email address
          used for the purchase.
        </li>
      </ul>
      <h2>Cancelling</h2>
      <p>
        You can cancel anytime to stop future renewals. After 14 days, a payment is not refunded.
        Your license key keeps working until the end of the period already paid for plus{" "}
        {PRO_GRACE_DAYS} days, then Pro features lock. The proxy, your policies and approvals are
        never affected, and you can always continue using and self-hosting AgentTaint for free
        under Apache-2.0.
      </p>
      <p>
        This policy does not limit any rights you have under applicable consumer protection law.
      </p>
    </LegalPage>
  );
}
