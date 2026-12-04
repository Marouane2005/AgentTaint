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

- Destinations split into **single characters**, reversed, encoded (base64 and similar) or
  never written in any span are not reconstructed. Splits into whole tokens of 3+
  characters, within or across messages, are (assembly channel).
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
