"use client";

import { useEffect, useRef, useState } from "react";

/**
 * Copies a command or code block. The visible label resets after a short
 * confirmation; `label` names what is copied for screen readers.
 */
export function CopyCommand({ text, label = "command" }: { text: string; label?: string }) {
  const [state, setState] = useState<"Copy" | "Copied" | "Copy failed">("Copy");
  const timer = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (timer.current !== null) window.clearTimeout(timer.current);
    };
  }, []);

  async function onCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setState("Copied");
    } catch {
      setState("Copy failed");
    }
    if (timer.current !== null) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setState("Copy"), 2000);
  }

  return (
    <button
      type="button"
      className="btn secondary copy-btn"
      onClick={() => void onCopy()}
      aria-live="polite"
    >
      {state}{" "}
      <span className="sr-only">{label}</span>
    </button>
  );
}

/** A titled code block with a copy button. */
export function CodeBlock({
  code,
  label,
  title,
}: {
  code: string;
  label: string;
  title?: string;
}) {
  return (
    <div className="codeblock">
      <div className="codeblock-bar">
        <span>{title ?? label}</span>
        <CopyCommand text={code} label={label} />
      </div>
      <pre className="code">
        <code>{code}</code>
      </pre>
    </div>
  );
}
