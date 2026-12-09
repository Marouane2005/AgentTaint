"use client";

import { useId, useState } from "react";
import type { FormEvent } from "react";
import { joinWaitlist } from "@/lib/api";

export function WaitlistForm({ source = "landing" }: { source?: string }) {
  const [email, setEmail] = useState("");
  const [protecting, setProtecting] = useState("");
  const [website, setWebsite] = useState("");
  const [state, setState] = useState<"idle" | "busy" | "done" | "error">("idle");
  const [message, setMessage] = useState("");
  const emailId = useId();
  const protectingId = useId();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setState("busy");
    try {
      setMessage(await joinWaitlist(email.trim(), website, source, protecting.trim()));
      setState("done");
      setEmail("");
      setProtecting("");
    } catch (err) {
      setMessage(err instanceof Error ? err.message : String(err));
      setState("error");
    }
  }

  return (
    <form className="waitlist" onSubmit={onSubmit} aria-label="Join the AgentTaint Pro waitlist">
      <label className="waitlist-label" htmlFor={emailId}>
        Email address
      </label>
      <div className="waitlist-row">
        <input
          id={emailId}
          type="email"
          required
          maxLength={254}
          autoComplete="email"
          placeholder="you@company.com"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
        />
        <button className="btn" type="submit" disabled={state === "busy"}>
          {state === "busy" ? "Joining…" : "Join waitlist"}
        </button>
      </div>
      <label className="waitlist-label" htmlFor={protectingId}>
        What are you protecting? <span className="fine">Optional.</span>
      </label>
      <input
        id={protectingId}
        type="text"
        maxLength={200}
        autoComplete="off"
        placeholder="An MCP server, a repo, a mailbox…"
        value={protecting}
        onChange={(e) => setProtecting(e.target.value)}
      />
      {/* Honeypot for bots; hidden from people and screen readers. */}
      <input
        className="hp"
        tabIndex={-1}
        autoComplete="off"
        aria-hidden="true"
        name="website"
        value={website}
        onChange={(e) => setWebsite(e.target.value)}
      />
      {message ? (
        <p className={state === "error" ? "form-msg error" : "form-msg"} role="status">
          {message}
        </p>
      ) : null}
      <p className="fine">
        We store your email and, if you answer, what you are protecting, to tell you about
        AgentTaint releases and when AgentTaint Pro checkout opens. No spam.
      </p>
    </form>
  );
}
