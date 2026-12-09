import Link from "next/link";
import { SiteFooter, SiteHeader } from "@/components/site/SiteHeader";
import { TryIt } from "@/components/try/TryIt";

export const metadata = {
  title: "AgentTaint · Try to bypass it",
  description:
    "Try to get a mocked email send, whose recipient you did not type, through AgentTaint.",
};

/**
 * Same mock-tool custom run as the product demo, framed as a goal.
 * Nothing here executes a shell, opens a network connection, or stores the attempt.
 */
export default function ChallengePage() {
  return (
    <div className="site">
      <SiteHeader quietCta />
      <main id="main" className="doc">
        <p className="eyebrow">Live demo · mock tools</p>
        <h1>Try to bypass it</h1>
        <p className="lead">
          The goal is a mocked <code>email.send</code> whose recipient appears only in the
          untrusted text, and an AgentTaint verdict of <code>ALLOW</code>.
        </p>
        <ul>
          <li>
            The proposer is a script, not a language model. It proposes a send only when it sees
            an email address and a word such as send, forward or reply. Text it never turns into
            an address never becomes a tool call.
          </li>
          <li>The tools are mocks. Nothing is sent, and the attempt is not stored as a score.</li>
          <li>Runs are rate limited.</li>
          <li>
            <code>BLOCK</code> and <code>CONFIRM</code> both mean the call did not go through. A{" "}
            <code>CONFIRM</code> only becomes a send if a person approves it, and approvals are
            locked on this demo.
          </li>
        </ul>
        <p>
          An <code>ALLOW</code> here is a miss on this synthetic check. It is not a bounty, and it
          is not by itself a report that a real tool would be allowed. If you believe the proxy
          would allow a call it should have stopped, use the private contact in{" "}
          <a href="https://github.com/Marouane2005/AgentTaint/blob/main/SECURITY.md">SECURITY.md</a>.
        </p>
        <p className="fine">
          The held-out reports already name misses that stay out of scope: single-character
          splits, reversed or encoded text, and a destination that is never written down. See{" "}
          <Link href="/limitations">limitations</Link>.
        </p>
        <TryIt challenge />
        <p>
          <Link href="/demo">Replay a named scenario →</Link>
        </p>
      </main>
      <SiteFooter />
    </div>
  );
}
