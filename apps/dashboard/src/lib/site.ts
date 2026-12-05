/**
 * Product site settings (read at build time: static export).
 *
 * AgentTaint itself is free, open-source software under Apache-2.0.
 * Paddle: PADDLE_CLIENT_TOKEN (a Paddle client-side token, public by design)
 * is mapped in next.config.ts. When it is empty the AgentTaint Pro card
 * falls back to the waitlist. Overlay checkout also requires
 * NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED=true at build time; any other value
 * keeps the email request and does not open Paddle. The price id below is
 * for the AgentTaint Pro subscription ($15.00 USD/month per workspace).
 */
export const PADDLE_CLIENT_TOKEN = process.env.NEXT_PUBLIC_PADDLE_CLIENT_TOKEN || "";
export const PADDLE_PRICE_ID = "pri_01m7r7zmmk1g29rp2y6t6px3mq";

/** Live overlay. Only the exact string "true" opens Paddle; default is off. */
export const PADDLE_CHECKOUT_ENABLED = process.env.NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED === "true";

export const PRO_MAIL_SUBJECT = "AgentTaint Pro";

/** Optional plain checkout link (e.g. a hosted checkout); used only without Paddle.js. */
export const CHECKOUT_URL = process.env.NEXT_PUBLIC_CHECKOUT_URL || "";

export const SUPPORT_EMAIL = process.env.NEXT_PUBLIC_SUPPORT_EMAIL || "maroozi2018@gmail.com";

export function proMailto(): string {
  return `mailto:${SUPPORT_EMAIL}?subject=${encodeURIComponent(PRO_MAIL_SUBJECT)}`;
}
export const SELLER = "Marouane El Aasri";
export const SELLER_COUNTRY = "Morocco";

export const PRO_PRICE = "$15.00";
/** Days a key keeps working after the paid period ends (matches the license server). */
export const PRO_GRACE_DAYS = 14;
export const PRO_PRICE_LABEL = "$15.00 USD/month";

export const GITHUB_URL = "https://github.com/Marouane2005/AgentTaint";
export const PYPI_URL = "https://pypi.org/project/agenttaint/";
export const RESULTS_DOC_URL = `${GITHUB_URL}/blob/main/docs/external_results_agentdojo.md`;
