import { CHECKOUT_URL, PADDLE_CLIENT_TOKEN, PRO_PRICE } from "@/lib/site";
import { PaddleCheckout } from "./PaddleCheckout";
import { WaitlistForm } from "./WaitlistForm";

/**
 * The AgentTaint Pro call to action. Paddle overlay when a client token is
 * built in (still gated by the checkout flag inside PaddleCheckout), else a
 * plain checkout link, else the waitlist.
 */
export function ProCta({ source }: { source: string }) {
  if (PADDLE_CLIENT_TOKEN) return <PaddleCheckout />;
  if (CHECKOUT_URL) {
    return (
      <a className="btn" href={CHECKOUT_URL} rel="noopener">
        Subscribe to AgentTaint Pro · {PRO_PRICE} USD/month
      </a>
    );
  }
  return (
    <>
      <p className="fine">
        AgentTaint Pro checkout is not open yet. Join the waitlist and we&apos;ll email you when
        it is.
      </p>
      <WaitlistForm source={source} />
    </>
  );
}
