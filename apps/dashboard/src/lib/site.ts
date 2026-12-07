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

/**
 * Origin of the separate AgentTaint license server that issues keys after checkout
 * (e.g. https://license.example.com). This site never issues keys itself, so without
 * it no checkout of any kind is offered: nobody can pay without receiving a key.
 */
export const LICENSE_SERVER_URL = (process.env.NEXT_PUBLIC_LICENSE_SERVER_URL || "")
  .trim()
  .replace(/\/+$/, "");

/** Live overlay: the exact string "true" AND a license server. Default is off. */
export const PADDLE_CHECKOUT_ENABLED =
  process.env.NEXT_PUBLIC_PADDLE_CHECKOUT_ENABLED === "true" && LICENSE_SERVER_URL !== "";

export const PRO_MAIL_SUBJECT = "AgentTaint Pro";

/** Optional plain checkout link, used only without Paddle.js and only with a license server. */
export const CHECKOUT_URL = LICENSE_SERVER_URL ? process.env.NEXT_PUBLIC_CHECKOUT_URL || "" : "";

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
