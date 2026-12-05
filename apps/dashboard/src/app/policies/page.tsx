"use client";

import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import { DiffView } from "@/components/pro/DiffView";
import { ProBody, ProHead } from "@/components/pro/ProPage";
import { useProResource } from "@/components/pro/useProResource";
import { StatePanel } from "@/components/StatePanel";
import {
  activatePolicyVersion,
  createPolicyVersion,
  fetchPolicies,
  fetchPolicyVersions,
  ProLockedError,
  ValidationError,
  type PolicyVersion,
} from "@/lib/api";
import { formatUtcTime, parseTs } from "@/lib/derive";
import { friendlyError } from "@/lib/errors";

const when = (iso: string | null) => (iso ? `${formatUtcTime(parseTs(iso))} UTC` : "—");
const NAME_HINT = "Lowercase letters, digits, dot, dash or underscore (max 64).";

type Pending = { version: PolicyVersion; rollback: boolean };

export default function PoliciesPage() {
  const list = useProResource(fetchPolicies, []);
  const [name, setName] = useState<string | null>(null);
  const [view, setView] = useState<{ version: number; mode: "diff" | "content" } | null>(null);
  const [pending, setPending] = useState<Pending | null>(null);
  const [approver, setApprover] = useState("");
  const [author, setAuthor] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [writeError, setWriteError] = useState<string | null>(null);

  // Open the first policy once the list arrives.
  const firstName = list.state.status === "ok" ? list.state.data.policies[0]?.name : undefined;
  useEffect(() => {
    if (name === null && firstName) setName(firstName);
  }, [name, firstName]);

  const versions = useProResource(
    () => (name ? fetchPolicyVersions(name) : Promise.resolve(null)),
    [name],
  );

  // Editor
  const [formName, setFormName] = useState("");
  const [content, setContent] = useState("");
  const [note, setNote] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  function refresh() {
    list.reload(true);
    versions.reload(true);
  }

  async function onActivate(p: Pending) {
    setBusy(true);
    setWriteError(null);
    setNotice(null);
    try {
      await activatePolicyVersion(approver, p.version.name, p.version.version, {
        note: p.rollback ? "Rollback from the dashboard" : "Activated from the dashboard",
        author: author.trim(),
      });
      setNotice(
        `${p.version.name} v${p.version.version} is now recorded as active. Export it and restart the proxy to apply it.`,
      );
      setPending(null);
      refresh();
    } catch (err) {
      setWriteError(
        err instanceof ProLockedError
          ? "Changing policies needs an active AgentTaint Pro license."
          : friendlyError(err),
      );
    } finally {
      setBusy(false);
    }
  }

  async function onCreate(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setFormError(null);
    setNotice(null);
    try {
      const created = await createPolicyVersion(approver, {
        name: formName.trim(),
        content,
        note: note.trim(),
        author: author.trim(),
      });
      setNotice(`Saved ${created.name} v${created.version}. It is not active yet.`);
      setName(created.name);
      setView({ version: created.version, mode: "diff" });
      setNote("");
      refresh();
    } catch (err) {
      if (err instanceof ValidationError) setFormError(err.message);
      else if (err instanceof ProLockedError)
        setFormError("Saving a version needs an active AgentTaint Pro license.");
      else setFormError(friendlyError(err));
    } finally {
      setBusy(false);
    }
  }

  function startFrom(v: PolicyVersion) {
    setFormName(v.name);
    setContent(v.content);
    setFormError(null);
    document.getElementById("new-version")?.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  return (
    <div className="console pro-page">
      <ProHead
        title="Policy versions"
        sub="Keep every revision of a policy with a note and an author, compare it with the one before, and record which version should be active."
      />
      <ProBody
        state={list.state}
        onRetry={() => list.reload()}
        skeletonLabel="Loading policies"
        demo={(d) => d.demo}
        demoNote="This is a fixed example policy. Saving and activating versions is switched off."
      >
        {(data) => {
          const readOnly = data.demo;
          const detail = versions.state.status === "ok" ? versions.state.data : null;
          const activeVersion = detail?.versions.find((v) => v.active)?.version ?? null;
          const shown = detail?.versions.find((v) => v.version === view?.version) ?? null;
          return (
            <>
              <div className="banner" role="note">
                <strong>Activating records a choice; it does not reload the proxy.</strong>{" "}
                {data.note}
              </div>
              {notice ? (
                <div className="banner ok" role="status">
                  {notice}
                </div>
              ) : null}
              {writeError ? (
                <StatePanel kind="error" title="Could not change the policy">
                  {writeError}
                </StatePanel>
              ) : null}

              <section className="card" aria-label="Policies">
                <header>
                  <h2>Policies</h2>
                  <span className="meta">{data.policies.length} stored</span>
                </header>
                {data.policies.length ? (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>Name</th>
                          <th>Active</th>
                          <th>Latest</th>
                          <th>Versions</th>
                          <th>Updated</th>
                          <th>
                            <span className="sr-only">Open</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {data.policies.map((p) => (
                          <tr key={p.name} className={p.name === name ? "selected" : undefined}>
                            <td className="mono">{p.name}</td>
                            <td className="mono">
                              {p.active_version ? `v${p.active_version}` : "none"}
                            </td>
                            <td className="mono">{p.latest_version ? `v${p.latest_version}` : "—"}</td>
                            <td className="mono">{p.versions}</td>
                            <td className="mono">{when(p.updated_at)}</td>
                            <td>
                              <button
                                type="button"
                                className="btn secondary"
                                aria-pressed={p.name === name}
                                onClick={() => {
                                  setName(p.name);
                                  setView(null);
                                  setPending(null);
                                }}
                              >
                                {p.name === name ? "Showing" : "Show versions"}
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <StatePanel kind="empty">
                    No policy stored yet. Paste the contents of your proxy policy file in the form
                    below to save it as version 1.
                  </StatePanel>
                )}
              </section>

              {name ? (
                <section className="card" aria-label={`Versions of ${name}`}>
                  <header>
                    <h2>
                      Versions of <span className="mono">{name}</span>
                    </h2>
                    <span className="meta">newest first</span>
                  </header>
                  <ProBody
                    state={versions.state}
                    onRetry={() => versions.reload()}
                    skeletonLabel="Loading versions"
                  >
                    {(d) =>
                      d ? (
                        <ol className="version-list">
                          {d.versions.map((v) => {
                            const isOpen = view?.version === v.version;
                            const rollback = activeVersion !== null && v.version < activeVersion;
                            const confirming = pending?.version.version === v.version;
                            return (
                              <li key={v.version} className={v.active ? "version active" : "version"}>
                                <div className="version-top">
                                  <strong className="mono">v{v.version}</strong>
                                  {v.active ? <span className="tag-active">Active</span> : null}
                                  <span className="dim">
                                    {v.author || "unknown author"} · {when(v.created_at)}
                                  </span>
                                </div>
                                <p className="version-note">{v.note || "No note."}</p>
                                <div className="version-actions">
                                  <button
                                    type="button"
                                    className="btn secondary"
                                    aria-expanded={isOpen}
                                    onClick={() =>
                                      setView(isOpen ? null : { version: v.version, mode: "diff" })
                                    }
                                  >
                                    {isOpen ? "Hide" : "View diff"}
                                  </button>
                                  <button
                                    type="button"
                                    className="btn secondary"
                                    onClick={() => startFrom(v)}
                                    disabled={readOnly}
                                  >
                                    Edit as new version
                                  </button>
                                  {!v.active ? (
                                    <button
                                      type="button"
                                      className="btn"
                                      disabled={readOnly || busy}
                                      onClick={() => setPending({ version: v, rollback })}
                                    >
                                      {rollback ? "Roll back to this" : "Activate"}
                                    </button>
                                  ) : null}
                                </div>
                                {confirming && pending ? (
                                  <div className="confirm-box" role="alertdialog" aria-label="Confirm">
                                    <p>
                                      <strong>
                                        {pending.rollback ? "Roll back" : "Activate"} {v.name} v
                                        {v.version}?
                                      </strong>{" "}
                                      This records v{v.version} as the active version
                                      {activeVersion ? ` instead of v${activeVersion}` : ""}. The
                                      running proxy is not changed until you export the content and
                                      restart it.
                                    </p>
                                    <div className="version-actions">
                                      <button
                                        type="button"
                                        className="btn"
                                        disabled={busy}
                                        onClick={() => void onActivate(pending)}
                                      >
                                        {busy
                                          ? "Recording…"
                                          : pending.rollback
                                            ? "Confirm rollback"
                                            : "Confirm activation"}
                                      </button>
                                      <button
                                        type="button"
                                        className="btn secondary"
                                        disabled={busy}
                                        onClick={() => setPending(null)}
                                      >
                                        Cancel
                                      </button>
                                    </div>
                                  </div>
                                ) : null}
                                {isOpen && shown ? (
                                  <div className="version-body">
                                    <div className="pro-seg" role="group" aria-label="What to show">
                                      <button
                                        type="button"
                                        className={view?.mode === "diff" ? "on" : undefined}
                                        aria-pressed={view?.mode === "diff"}
                                        onClick={() => setView({ version: v.version, mode: "diff" })}
                                      >
                                        Diff
                                      </button>
                                      <button
                                        type="button"
                                        className={view?.mode === "content" ? "on" : undefined}
                                        aria-pressed={view?.mode === "content"}
                                        onClick={() =>
                                          setView({ version: v.version, mode: "content" })
                                        }
                                      >
                                        Full policy
                                      </button>
                                    </div>
                                    {view?.mode === "content" ? (
                                      <pre className="diff-view" tabIndex={0} aria-label={`${v.name} v${v.version} content`}>
                                        {shown.content}
                                      </pre>
                                    ) : (
                                      <DiffView
                                        diff={shown.diff}
                                        label={`Changes in ${v.name} v${v.version}`}
                                      />
                                    )}
                                  </div>
                                ) : null}
                              </li>
                            );
                          })}
                        </ol>
                      ) : null
                    }
                  </ProBody>
                </section>
              ) : null}

              <section className="card" id="new-version" aria-label="New version">
                <header>
                  <h2>New version</h2>
                  <span className="meta">checked by the same loaders as the proxy</span>
                </header>
                <form className="policy-form" onSubmit={onCreate} aria-describedby={formError ? "policy-error" : undefined}>
                  <div className="field">
                    <label htmlFor="policy-name">Policy name</label>
                    <input
                      id="policy-name"
                      value={formName}
                      onChange={(e) => setFormName(e.target.value)}
                      list="policy-names"
                      required
                      maxLength={64}
                      disabled={readOnly}
                      placeholder="default"
                      aria-describedby="name-hint"
                    />
                    <datalist id="policy-names">
                      {data.policies.map((p) => (
                        <option key={p.name} value={p.name} />
                      ))}
                    </datalist>
                    <span id="name-hint" className="meta">
                      {NAME_HINT} An existing name adds a version.
                    </span>
                  </div>
                  <label>
                    Policy file contents (YAML)
                    <textarea
                      className="mono"
                      value={content}
                      onChange={(e) => setContent(e.target.value)}
                      required
                      rows={10}
                      spellCheck={false}
                      disabled={readOnly}
                      aria-invalid={formError ? true : undefined}
                      placeholder={"engine: cedar\nconfirm_untrusted_influence: true"}
                    />
                  </label>
                  {formError ? (
                    <pre id="policy-error" className="form-error" role="alert">
                      {formError}
                    </pre>
                  ) : null}
                  <div className="policy-form-row">
                    <label>
                      What changed
                      <input
                        value={note}
                        onChange={(e) => setNote(e.target.value)}
                        maxLength={500}
                        disabled={readOnly}
                        placeholder="Confirm medium-risk calls with untrusted input"
                      />
                    </label>
                    <label>
                      Your name
                      <input
                        value={author}
                        onChange={(e) => setAuthor(e.target.value)}
                        maxLength={80}
                        disabled={readOnly}
                      />
                    </label>
                    <div className="field">
                      <label htmlFor="approver-token">Approver token</label>
                      <input
                        id="approver-token"
                        type="password"
                        autoComplete="off"
                        value={approver}
                        onChange={(e) => setApprover(e.target.value)}
                        disabled={readOnly}
                        aria-describedby="approver-hint"
                      />
                      <span id="approver-hint" className="meta">
                        Only if this server requires one. Kept in memory for this tab.
                      </span>
                    </div>
                  </div>
                  <div>
                    <button className="btn" type="submit" disabled={readOnly || busy || !formName || !content}>
                      {busy ? "Checking…" : "Validate and save version"}
                    </button>
                  </div>
                </form>
              </section>
            </>
          );
        }}
      </ProBody>
    </div>
  );
}
