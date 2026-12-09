"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { CheckCircle2, CircleAlert, Clock, Loader2 } from "lucide-react";
import type { ClaimedLicense } from "@/lib/api";
import { claimWithRetries, transactionIdFromSearch } from "@/lib/claim";
import { SUPPORT_EMAIL } from "@/lib/site";
import { CopyCommand } from "./CopyCommand";

type View =
  | { kind: "loading" }
  | { kind: "no-id" }
  | { kind: "pending" }
  | { kind: "error"; message: string }
  | { kind: "ok"; license: ClaimedLicense };

const FRIENDLY_DATE = new Intl.DateTimeFormat("en-GB", { dateStyle: "long", timeZone: "UTC" });

function expiryLabel(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : `${FRIENDLY_DATE.format(date)} (UTC)`;
}

/**
 * Claims the license key for a finished checkout. The key lives only in this
 * component's state: the query string is removed once it arrives, so a reload
 * does not show it again.
 */
export function ClaimKey() {
  const [view, setView] = useState<View>({ kind: "loading" });
  const [transactionId, setTransactionId] = useState<string | null>(null);

  const run = useCallback((id: string, isCancelled: () => boolean) => {
    setView({ kind: "loading" });
    void claimWithRetries(id, { cancelled: isCancelled }).then((outcome) => {
      if (outcome.kind === "cancelled" || isCancelled()) return;
      if (outcome.kind === "ok") {
        // Drop the transaction id from the address bar and history.
        window.history.replaceState(null, "", window.location.pathname);
        setView({ kind: "ok", license: outcome.license });
      } else if (outcome.kind === "error") {
        setView({ kind: "error", message: outcome.message });
      } else {
        setView({ kind: "pending" });
      }
    });
  }, []);

  useEffect(() => {
    const id = transactionIdFromSearch(window.location.search);
    setTransactionId(id);
    if (!id) {
      setView({ kind: "no-id" });
      return;
    }
    let stop = false;
    run(id, () => stop);
    return () => {
      stop = true;
    };
  }, [run]);

  if (view.kind === "loading") {
    return (
      <section className="claim claim-wait" role="status" aria-live="polite">
        <Loader2 className="spin" size={22} aria-hidden />
        <div>
          <h2>Confirming your payment</h2>
          <p>
            Paddle tells us about the payment a few seconds after checkout. This page checks
            again by itself; keep it open.
          </p>
        </div>
      </section>
    );
  }

  if (view.kind === "pending") {
    return (
      <section className="claim claim-warn" role="status">
        <Clock size={22} aria-hidden />
        <div>
          <h2>Still processing</h2>
          <p>
            Your payment has not reached us yet. That is usually a delay on Paddle&apos;s side and
            clears within a few minutes. You have not been charged twice and you do not need to pay
            again.
          </p>
          <div className="claim-actions">
            {transactionId ? (
              <button type="button" className="btn" onClick={() => run(transactionId, () => false)}>
                Check again
              </button>
            ) : null}
            <a className="btn secondary" href={`mailto:${SUPPORT_EMAIL}?subject=AgentTaint%20Pro%20key`}>
              Email us your receipt
            </a>
          </div>
          <p className="fine">Keep this page&apos;s address: it is how we find your payment.</p>
        </div>
      </section>
    );
  }

  if (view.kind === "error") {
    return (
      <section className="claim claim-bad" role="alert">
        <CircleAlert size={22} aria-hidden />
        <div>
          <h2>Could not fetch your key</h2>
          <p>{view.message}</p>
          <div className="claim-actions">
            {transactionId ? (
              <button type="button" className="btn" onClick={() => run(transactionId, () => false)}>
                Try again
              </button>
            ) : null}
            <a className="btn secondary" href={`mailto:${SUPPORT_EMAIL}?subject=AgentTaint%20Pro%20key`}>
              Email us your receipt
            </a>
          </div>
        </div>
      </section>
    );
  }

  if (view.kind === "no-id") {
    return (
      <section className="claim claim-warn">
        <CircleAlert size={22} aria-hidden />
        <div>
          <h2>No payment found in this link</h2>
          <p>
            This page opens from the Paddle checkout and needs its transaction reference. If you
            already paid, open the link from your Paddle receipt, or email us the receipt and we
            will send the key.
          </p>
          <div className="claim-actions">
            <Link className="btn secondary" href="/pricing">
              Back to pricing
            </Link>
            <a className="btn secondary" href={`mailto:${SUPPORT_EMAIL}?subject=AgentTaint%20Pro%20key`}>
              Email us your receipt
            </a>
          </div>
        </div>
      </section>
    );
  }

  const { key, expires_at: expiresAt } = view.license;
  return (
    <section className="claim claim-ok" aria-labelledby="claim-ok-title">
      <div className="claim-head">
        <CheckCircle2 size={22} aria-hidden />
        <div>
          <h2 id="claim-ok-title">Your AgentTaint Pro key</h2>
          <p>
            Valid until {expiryLabel(expiresAt)}, and extended with each paid renewal. This page
            shows the key once and no email is sent, so copy it now.
          </p>
        </div>
      </div>
      <div className="codeblock">
        <div className="codeblock-bar">
          <span>License key</span>
          <CopyCommand text={key} label="license key" />
        </div>
        <pre className="code key-code">
          <code data-testid="license-key">{key}</code>
        </pre>
      </div>
      <h3>Activate it</h3>
      <p>
        Install AgentTaint Pro where AgentTaint runs (the steps are in your receipt email) and
        enable it with <code>AGENTTAINT_PLUGINS=pro</code>; it adds the{" "}
        <code>agenttaint license</code> command. Then run this. The copy button includes your key.
        Or set <code>AGENTTAINT_LICENSE_KEY</code> in the environment instead.
      </p>
      <div className="codeblock">
        <div className="codeblock-bar">
          <span>Terminal</span>
          <CopyCommand text={`agenttaint license activate ${key}`} label="activate command" />
        </div>
        <pre className="code">
          <code>agenttaint license activate &lt;key&gt;</code>
        </pre>
      </div>
      <p className="fine">
        Check it with <code>agenttaint license status</code>. Keys are checked offline on your
        machine. Questions: <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a>.
      </p>
    </section>
  );
}
