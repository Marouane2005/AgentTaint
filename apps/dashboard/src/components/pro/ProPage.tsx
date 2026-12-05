"use client";

import type { ReactNode } from "react";
import { Skeleton } from "@/components/Skeleton";
import { StatePanel } from "@/components/StatePanel";
import { DemoNote } from "./DemoNote";
import { ProLocked } from "./ProLocked";
import type { ProState } from "./useProResource";

/** Head block shared by the Pro console pages. */
export function ProHead({
  title,
  sub,
  actions,
}: {
  title: string;
  sub: string;
  actions?: ReactNode;
}) {
  return (
    <div className="console-head">
      <div>
        <h1>
          {title} <span className="pro-mark">Pro</span>
        </h1>
        <p className="sub">{sub}</p>
      </div>
      {actions ? <div className="actions">{actions}</div> : null}
    </div>
  );
}

/**
 * One switch for the four states every Pro page has: loading, locked (402),
 * error and content. `demo` adds the read-only note above the content.
 */
export function ProBody<T>({
  state,
  onRetry,
  skeletonLabel,
  demo,
  demoNote,
  children,
}: {
  state: ProState<T>;
  onRetry: () => void;
  skeletonLabel: string;
  demo?: (data: T) => boolean;
  demoNote?: string;
  children: (data: T) => ReactNode;
}) {
  if (state.status === "loading") return <Skeleton label={skeletonLabel} rows={5} />;
  if (state.status === "locked") return <ProLocked feature={state.feature} />;
  if (state.status === "error") {
    return (
      <StatePanel kind="error" title="Could not load this page" onRetry={onRetry}>
        {state.message}
      </StatePanel>
    );
  }
  return (
    <>
      {demo?.(state.data) ? <DemoNote>{demoNote}</DemoNote> : null}
      {children(state.data)}
    </>
  );
}
