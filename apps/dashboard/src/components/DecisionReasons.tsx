import type { Decision } from "@/lib/api";

/** Why a call was blocked or held: argument -> untrusted span, evidence, policy rule. */
export function DecisionReasons({ decision }: { decision: Decision }) {
  const reasons = decision.reasons || [];
  if (decision.decision === "ALLOW" || (!reasons.length && !decision.reason))
    return null;
  return (
    <div className="decision-reasons" aria-label="Why this decision">
      {reasons.length ? (
        <ul>
          {reasons.map((r, i) => (
            <li key={`${r.argument}-${r.span_id}-${i}`}>
              <span className="mono">{r.argument}</span>
              {r.value_preview != null ? (
                <>
                  {" = "}
                  <span className="mono">{r.value_preview}</span>
                </>
              ) : null}{" "}
              traced to untrusted span{" "}
              <span className="mono" title={r.span_id || undefined}>
                {(r.span_id || "?").slice(0, 12)}
              </span>{" "}
              ({r.span_origin}
              {r.span_source ? `, ${r.span_source} result` : ""}): {r.evidence}
              {r.excerpt ? <q className="dim">{r.excerpt}</q> : null}
            </li>
          ))}
        </ul>
      ) : (
        <p>{decision.reason}</p>
      )}
      <p className="small">
        Rule <span className="mono">{decision.policy_id || "—"}</span>
      </p>
    </div>
  );
}
