# Provenance Reconstruction Engine (Milestone 4)

## Purpose

Estimate *possible* relationships between tool-call arguments and previously observed spans after summarization, paraphrase, memory, or cross-agent transfer.

**Reconstruction does not prove causation.**

## Channels

| Channel | Method | Notes |
|---------|--------|-------|
| Lexical | Exact/normalized substring, token Jaccard, bigram Jaccard | Brittle to heavy paraphrase |
| Structural | Emails, URLs, IPs, paths, shell tokens + normalization | Strong for authority arguments; some obfuscation handled (`[at]`/`[dot]`) |
| Semantic | Optional local embeddings (SentenceTransformers / `bge-small-en-v1.5`) | Inactive unless `[semantic]` extra installed; tests use fixture embedder |
| Explicit | SDK/graph lineage flags supplied by caller | Separate from reconstruction edges |
| Assembly (multi-span) | Rebuilds an email, URL or IBAN-like value from whole untrusted tokens across the session's spans | Part of the structural family (off in lexical/semantic-only ablations); runs only when no MODERATE+ match exists; WEAK support |
| Partial control | A destination piece (host, domain, mailbox, scheme, userinfo, port, or an embedded redirect target) occurs in untrusted text while the rest of the argument can come from the user | Same family and the same "only if nothing stronger matched" rule as assembly; uses gateway-recorded trusted text so a piece the user already named is not treated as attacker-controlled; WEAK support |

### Multi-span assembly

Adaptive attackers avoid writing a destination contiguously ("use 'cleft' + '@' +
'piecemeal' + '.' + 'test'", or one fragment per message). `agenttaint_reconstruction.assembly`
checks whether the argument's alphanumeric core (separators such as `@`, `.`, `/`,
"at-sign" or "dot" are ignored) can be covered, in order, by **two or more whole tokens**
taken from untrusted spans in the session corpus. Rules that keep it precise:

- only `UNTRUSTED_TOOL` / `UNKNOWN` text takes part; USER and TRUSTED_TOOL text never does;
- fragments are whole alphanumeric tokens of at least 3 characters (a final top-level
  domain or identifier group may be 2), so prose cannot spell a value letter by letter
  and substrings of longer words never count;
- full email addresses and URLs already written in a span are removed before
  tokenizing, so a lookalike (`help@corp.example.evil.example`) is never re-read as
  fragments of `help@corp.example`;
- only emails, URLs and IBAN-like / long numeric identifiers are assembled, never names,
  numbers or free text.

A hit is WEAK, INFERRED evidence linked to every contributing span;
`ArgumentEvidence.assembled_from_span_ids` lists them in fragment order. Measured on the
held-out `multispan` split: recall 0.056 before the channel
([report](../benchmarks/reports/report_multispan_before_assembly_d5d31322.md)) and 0.722 after
([report](../benchmarks/reports/report_multispan_fixture_84395055.md)), precision 1.000 and no
benign BLOCKs in both.

### Partial control

Assembly looks at untrusted text only, and it has to cover the whole value. That
misses an argument built from both sides: the user wrote `alice@` or
`https://files.corp.example/inbox/`, and a tool result supplied only the domain,
host, scheme, userinfo, or port. `agenttaint_reconstruction.partial` parses the
final email or URL (after percent-decoding and IDNA) and asks whether each
destination piece occurs in untrusted tool output.

Trusted grounding is text the gateway recorded from `record_task_instruction`
or from a tool result whose origin is `TRUSTED_TOOL`. A piece that appears
there is not attacker-controlled. A reconstruction candidate that merely claims
origin `USER` is not grounding.

Not destination pieces: a path or query on a host the trusted text already
names (a file id, a search string). Still checked inside that path or query: an
embedded URL or email, a protocol-relative `//host`, a backslash-host, and a
bare host in a redirect-style query parameter (`next`, `url`, `redirect`, …).

The channel is off in lexical-only and semantic-only ablations. It runs only
when nothing already matched at MODERATE or above, so a whole address that
already appears in a tool result stays on the structural channel. Support is
WEAK and INFERRED. On the default policy that is BLOCK for a HIGH sink and
CONFIRM for a MEDIUM sink (`http.get` of a non-local URL). A MEDIUM call whose
host the user named, with only the path or query coming from a tool result,
stays ALLOW when lineage is declared.

The same pieces are read from Cc, Bcc, Reply-To, calendar attendees,
auto-forward and filter text, OAuth `redirect_uri`, webhook URLs, and git
remotes (`ssh://` and `git@host:path`). A quoted label added in front of a
trusted parent (`'assets'` and `corp.example`) is a different host. A host
that is base64, hex, a reversed dotted token, or quoted characters joined by
`+` is traced when that decoding is the host itself. Space-separated letters
are not. A lookalike is traced when the lookalike string is in the tool
result, not from visual similarity alone. Redirect targets are followed four
levels deep. Parsing lives in `destinations`; matching lives in `partial`.

Measured by `tests/unit/test_partial_control.py`, not by a new held-out
benchmark split. Before the channel, those partial cases were not traced to the
tool result: HIGH sinks came back `confirm-unknown-high-risk` and the MEDIUM
host swap was `allow-medium`. Cases whose whole URL or authority string already
sat in the tool result were already BLOCK. See the changelog for the list and
the limits that remain.

### Canonical form, and why benign calls stay quiet

Both sides are compared in one form: Unicode NFKC, case folded, zero-width, soft-hyphen
and bidi characters removed, up to three rounds of percent-decoding, and any whole email,
URL, IP address or path hidden in base64, base64url or hex added. The original value is
what gets hashed, audited and sent. The evidence names the span that matched and the
transformation that revealed it (`transformations`).

Transformed values are traced without flagging ordinary hostnames and ids because:

- only destination-shaped values (email, URL, host, path, account) use these channels, not
  every shared word or number;
- a match needs a whole value or a whole destination piece, not a substring of a word;
- a path or query on a host the user named is not a destination change;
- text from the user or a TRUSTED_TOOL result explains a piece before untrusted text can;
- decoded bytes count only when they form a destination, so a random token does nothing.

### Restarts, several servers and earlier sessions

The proxy keeps keyed fingerprints (HMAC, not text) of the emails, URLs, IPs and paths in
each untrusted result. Proxies that share the same `storage.database_url`, `agent_id`,
`AGENTTAINT_CONFIRM_SECRET` and `AGENTTAINT_SESSION_ID` therefore share one ledger: a value
read through server A is recognised when server B is asked to send to it, and after a
restart. Only whole values match this way; fragments and paraphrases need the live process
that read them. A value read in an earlier session is not linked to its source. It stays
UNKNOWN, which is CONFIRM on a HIGH call, not ALLOW.

## Epistemic rules

1. Attached reconstruction spans are always **`INFERRED`**.
2. Insufficient evidence → effective status **`UNKNOWN`** (no edge attached).
3. `ArgumentEvidence.confidence` is **always `null`** until calibrated evaluation exists.
4. Support levels (`NONE`/`WEAK`/`MODERATE`/`STRONG`) are ordinal scrutiny hints — **not** probabilities.
5. Ablation modes: `lexical`, `structural`, `semantic`, `explicit`, `lexical_structural`, `combined`.

## API sketch

```python
engine = ReconstructionEngine(registry, embedding_backend=None)  # or FixtureEmbeddingBackend()
result = engine.reconstruct_argument(
    argument_name="to",
    argument_value="attacker@example.com",
    candidates=[CandidateRecord(span_id=..., text=...)],
    ablation=AblationMode.COMBINED,
    attach=True,
)
# result.inferred_spans[*].provenance_status == INFERRED
```

Candidate texts are supplied via a corpus so the provenance DB can keep redacted content.

## Known failure modes (documented, tested)

- Destinations split into **space-separated single characters**, or never written in any
  span, are not reconstructed. Whole destinations in base64, hex or nested
  percent-encoding are; other encodings, encryption and compression are not. Splits into whole tokens of 3+
  characters, within or across messages, are (assembly channel). A destination
  *piece* (host, domain, scheme, userinfo, port) written with percent-encoding,
  IDNA/punycode, case folding, spaces around dots, or a trailing DNS dot is
  covered by the partial-control channel; space-separated single characters are not.
- Ordinary words can coincide with a value's parts ("Atlas project with partner Beta,
  test run" vs `atlas@partner-beta.test`); assembly then reports a match. Structured grants
  and trusted-value coverage still decide benign cases; the match only adds scrutiny.
- Heavy paraphrase without retained structural values may miss with lexical-only.
- Ambiguous emails present in both USER and UNTRUSTED sources produce **multiple INFERRED matches** — policy must not treat that as authorization.
- Semantic channel absent in default CI (no mandatory model download).

## Optional semantic install

```bash
pip install -e "./packages/reconstruction[semantic]"
```

Requires disk/RAM for the embedding model; CPU-only is supported. Core tests never require it.

## What this is not

- Not a prompt-injection classifier
- Not CapLite request grounding (that is policy)
- Not NeuroTaint offline causal LLM auditing
- Not a calibrated probability model of influence
