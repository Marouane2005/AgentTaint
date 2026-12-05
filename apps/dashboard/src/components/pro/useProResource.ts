"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { ProLockedError } from "@/lib/api";
import { friendlyError } from "@/lib/errors";

export type ProState<T> =
  | { status: "loading" }
  | { status: "ok"; data: T }
  | { status: "locked"; feature: string }
  | { status: "error"; message: string };

/**
 * Load one Pro resource. A 402 becomes `locked` (a designed state, not an error);
 * everything else becomes a retryable error. `reload` refetches without
 * flashing the loading state when data is already on screen.
 */
export function useProResource<T>(load: () => Promise<T>, deps: unknown[]) {
  const [state, setState] = useState<ProState<T>>({ status: "loading" });
  const seq = useRef(0);
  // The caller passes the deps that change `load`; the lint rule cannot see through that.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const loader = useCallback(load, deps);

  const reload = useCallback(
    (quiet = false) => {
      const mine = ++seq.current;
      if (!quiet) setState({ status: "loading" });
      loader()
        .then((data) => {
          if (mine === seq.current) setState({ status: "ok", data });
        })
        .catch((err: unknown) => {
          if (mine !== seq.current) return;
          if (err instanceof ProLockedError) setState({ status: "locked", feature: err.feature });
          else setState({ status: "error", message: friendlyError(err) });
        });
    },
    [loader],
  );

  useEffect(() => {
    reload();
    return () => {
      seq.current += 1;
    };
  }, [reload]);

  return { state, reload };
}
