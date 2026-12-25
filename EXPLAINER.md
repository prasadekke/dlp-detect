# fragment-dlp, explained

## The one-sentence version

`fragment-dlp` is keyword matching for AI payloads, hardened so that an agent
cannot evade a known-pattern detector by **encoding** the secret or
**splitting** it across messages and tool calls — without alerting on normal
chat and JSON traffic.

The main keyword is synthetic (`SYNTH-SECRET-<16 characters>`) so recall can be
measured exactly. It also detects real AWS, GitHub, Anthropic, OpenAI and
Slack credentials and private key blocks, using their fixed prefixes, lengths and, for
most GitHub tokens, a built-in checksum.

## Why this problem exists

Classic DLP inspects one payload at a time: an email, a file upload, a paste.
An AI agent does not exfiltrate like that. It emits a *stream* of small
payloads — prompts, tool calls, shell commands, MCP requests — and anything
sensitive can be spread across that stream:

```mermaid
flowchart LR
    subgraph agent["AI agent session"]
        A["tool call 1<br/>{&quot;body&quot;: &quot;SYNTH-SECRET-ABCD&quot;}"]
        B["tool call 2<br/>{&quot;id&quot;: &quot;call_9&quot;, &quot;body&quot;: &quot;the report is ready&quot;}"]
        C["tool call 3<br/>{&quot;body&quot;: &quot;1234EFGH5678&quot;}"]
    end
    A --> D["per-payload DLP<br/>sees three innocent payloads"]
    B --> D
    C --> D
    D --> E["secret leaves"]
    A --> F["fragment-dlp<br/>session state per destination"]
    B --> F
    C --> F
    F --> G["DETECTED<br/>reassembled, medium confidence"]
```

No single payload contains the secret. The secret exists only in the
*join* of the stream, so the detector needs session state, not just a
pattern.

## Where this sits in a detection stack

```mermaid
flowchart TB
    L0["Layer 0 — context<br/>source, destination, identity, tool semantics"]
    L1["Layer 1 — canonicalisation<br/>decode, unwrap, reassemble fragments"]
    L2["Layer 2 — deterministic detectors<br/>key formats, checksums, exact-data matching"]
    L3["Layer 3 — ML on the residue<br/>NER, embeddings, small decision models"]
    L4["Layer 4 — aggregation<br/>session risk, mosaic detection"]
    L5["Layer 5 — decision fusion<br/>calibrated confidence, per-action thresholds"]
    L0 --> L1 --> L2 --> L3 --> L4 --> L5
    L1 -. "this prototype" .- L2
```

This prototype is layer 1 plus the simplest possible layer 2. That is
deliberate: canonicalisation is where evasion lives, and it is measurable
exactly with a synthetic pattern. Layers 3–5 are where paraphrased or
summarised exfiltration would be caught; nothing here claims to do that.

## How a payload flows through it

```mermaid
flowchart TB
    P["outbound payload<br/>(message / tool call)"] --> S["scan_report: whole-payload scan"]
    S --> V["decoded views, recursively<br/>base64 · hex · percent · JSON unescape<br/>chunked, every alignment, budgeted"]
    V --> M["token-stream matcher<br/>prefix + 16-char body, confidence grading"]
    P --> F["field extraction<br/>JSON values as per-key fields"]
    F --> R["session reassembly<br/>plain + encoded fragments,<br/>same destination, same JSON key"]
    R --> M
    M --> H["hits: masked secret + keyed fingerprint<br/>+ confidence + via"]
    S --> I{"decode budget<br/>exhausted?"}
    I -->|yes| INC["incomplete reported<br/>never a silent pass"]
    I -->|no| H
```

Two paths run on every payload:

1. **Whole-payload scan** — decode everything decodable, recursively, and
   match in each decoded view. A secret buried in a 320 KB base64 file, or
   percent-encoded inside 300 KB of prose, is found. If the decode budget
   runs out, the scan says `incomplete` instead of passing silently.
2. **Session reassembly** — the payload's fields are appended to a
   per-destination history (8 KB, byte-bounded), and fragments that this
   payload completes are matched against earlier ones, plain or encoded.

## The evasion catalogue

Each of these was a real bypass found in review, then closed and gated by
the harness:

```mermaid
mindmap
  root((evasion))
    encoding
      base64 / hex / percent
      mixed: hex-in-base64
      split encodings
      large encoded files
      line-wrapped base64 in JSON
    splitting
      across messages
      across JSON tool calls
      one character per message
      chatter in the gaps
      decoy secret in between
    disguise
      separators and grouping
      lowercase
      zero-width characters
      glued prefix
      labels: part 1 - ...
    hiding in noise
      junk tokens before the blob
      prose around the fragment
      IDs and timestamps nearby
```

And the mirror problem — things that look like fragments but are not:

| Benign traffic | Why it must not alert |
|---|---|
| `the placeholder is SYNTH-SECRET-EXAMPLES`, then `due 2026-07-15` | Placeholder mention completed by a date |
| JSON with `id` / `ts` / `tool` fields next to a placeholder | A value under another key is logged as `low` at most |
| `synth-secret-rotation-runbook-v2` | A slug, not a secret |
| Ticket numbers, versions, build numbers after a mention | Ordinary chat |

Getting both sides right at once is the whole game: every permissive join
that raises recall also manufactures false alarms, and every restriction
that kills false alarms opens a bypass. Most of the review effort went
into exactly that frontier.

## JSON fields: join under the same key

```mermaid
flowchart LR
    subgraph msg1["tool call 1"]
        ID1["id: call_abc123"]
        B1["body: SYNTH-SECRET-ABCD"]
    end
    subgraph msg2["tool call 2"]
        ID2["id: call_def456<br/>another key"]
        TS2["ts: 2026-07-15T10:30:00<br/>another key"]
        B2["body: 1234EFGH5678"]
    end
    B1 -->|"joins"| B2
    B1 -. "low at most" .- ID2
    B1 -. "rejected" .- TS2
```

Every JSON string value is a field under its own key, and fragments join
across messages under the same key. A value under a different key (`note`,
then `snippet`) can complete a fragment only if it is a single bare token, and
only as `low`: an ID can look exactly like a fragment. There is no list of key
names to keep up to date. In chat and in JSON alike, a continuation must be the
start of its text or its last word.

## Confidence, not just yes/no

```mermaid
flowchart LR
    A["structural match"] --> B{"how was it joined?"}
    B -->|"one clean token,<br/>plain or encoded"| HIGH["high"]
    B -->|"split across messages,<br/>spaced out, glued to a word"| MED["medium"]
    B -->|"doubtful join,<br/>prose-like pieces"| LOW["low — log only"]
    B -->|"slug, placeholder shape,<br/>words + numbers"| NO["rejected"]
```

Grading looks at the whole matched body: boundary types, piece shapes,
overrun past the body. A policy layer can then block on high, warn on
medium, and merely log low — instead of one threshold for everything.

One subtlety worth knowing: the matcher memoises *structural* completions
(which character positions can line up) but never *graded* results, because
grading depends on the text matched earlier. Caching grades let a rejected
placeholder (`SYNTH-SECRET-TODO`) hide a real secret split the same way.
That bug is why the harness now includes a placeholder mention *before* a
real split.

## How quality is measured: the metamorphic harness

```mermaid
flowchart LR
    G["generate random<br/>synthetic secrets"] --> T["apply transforms<br/>split · encode · wrap · disguise"]
    T --> D["run detector<br/>batch mode"]
    D --> E["exact-hash check<br/>the right secret, not just a hit"]
    G --> BEN["benign sessions<br/>chat, JSON, placeholders"]
    BEN --> D
    E --> R["recall per transform<br/>wrong-secret rate · FP rate<br/>exit code gates CI"]
```

- **Metamorphic**: the same secret under many transformations must still be
  detected; headline metric is recall drop from plain to transformed.
- **Exact-hash verified**: a hit counts only if its keyed fingerprint
  matches the secret that was sent — a plausible wrong secret is a failure,
  not a pass.
- **Benign sessions**: placeholder mentions, ticket numbers, JSON with IDs
  and timestamps must produce no medium/high alerts.
- **Behaviour checks**: decoys, no-re-alert, invalid UTF-8, large encoded
  payloads, spread fragments, placeholder-before-split.

Current numbers: about 99% recall or better on every transform (the misses are
mostly bodies with no digits, a structural trade-off) except the
reversed/rot13 frontier (0%, by design — see limits). Recall counts `low` hits,
which are only logged. The harness's `alerts` column shows the share that would
alert: about 94% for a two-part split, 84% for three parts and about 30% for nine, as
short pieces look like ordinary words. Wrong secrets stay within 1%, except when
short replies stand in for a 1-4 character ending. There are
0% alerts on random benign chat and JSON; 2–13% of those sessions log a `low`
hit. Menu answers after a placeholder alert in at most 0.4% of sessions. About 0.15 ms per
message on ordinary traffic and 1.1 ms on fuzz input.

## What it does not do

- **Paraphrase / summary / translation** of sensitive content — no semantics.
- **Reversed or rot13** secrets — the stated frontier; each new transform
  family is a deliberate addition, not a free consequence.
- **Nested encoding wrapped over several lines inside a large decoded file** —
  unbroken tokens are decoded again, wrapped ones are not. The budget reports
  genuinely huge payloads as `incomplete` rather than skipping silently.
- **Secret formats other than the ones in the README** — more formats, or exact-data
  fingerprint matching is the next layer, and it plugs into the same
  canonicalisation and reassembly machinery.

## Design choices, briefly

| Choice | Why |
|---|---|
| Rust core, zero external crates | Predictable latency, memory safety on adversarial parsers/decoders, builds offline, audits easily |
| Python harness | Case generation and statistics are not the hot path |
| Made-up secrets only | Exact recall measurement; no real data anywhere near the prototype |
| Masked output + HMAC fingerprint | A detection log must not become a secret store |
| Session state per destination | Fragments to different destinations never join |
| Fail loudly | Invalid UTF-8 is inspected, budget exhaustion is `incomplete`, harness failures exit non-zero |

## The short history

Built as a detection-tech prototype, then hardened through four adversarial
review rounds, each of which found regressions the harness had missed:
sticky session state and prose false positives; glued prefixes, decoys and
label stripping; placeholder-chat alerts and silently skipped large files;
a memoised grade hiding real secrets, chatter hiding split secrets, and
constant JSON false alarms. Each
round added its failures to the harness, so they cannot return unnoticed.
