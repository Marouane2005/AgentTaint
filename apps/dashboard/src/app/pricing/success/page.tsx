import { ClaimKey } from "@/components/site/ClaimKey";
import { SiteFooter, SiteHeader } from "@/components/site/SiteHeader";

export const metadata = {
  title: "AgentTaint · Your Pro key",
  robots: { index: false, follow: false },
};

export default function PricingSuccessPage() {
  return (
    <div className="site plain">
      <SiteHeader quietCta />
      <main id="main" className="doc success-page">
        <h1>Thanks for subscribing</h1>
        <ClaimKey />
      </main>
      <SiteFooter />
    </div>
  );
}
