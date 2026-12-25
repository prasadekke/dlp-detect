# dlp-detect

Detection-core prototype for AI/agent DLP: **canonicalisation with token
boundaries preserved + deterministic detectors + cross-message fragment
reassembly**, in Rust, with a Python metamorphic harness that measures recall
drop plain → transformed and verifies the *exact* secret via hash.

Synthetic data only (`SYNTH-SECRET-<16 chars>`). No network. The Rust core has
**zero external crates** — it builds offline and audits easily. Full secrets
are never printed; output is masked plus a keyed hash (HMAC-SHA-256).

## Run

```sh
cargo test                 # unit tests
cargo build --release
./target/release/dlp-detect            # demo cases
python3 harness/metamorphic.py         # full metamorphic suite
python3 harness/metamorphic.py --cases 500 --seed 7
```

Batch mode (what the harness drives): lines of `destination<TAB>payload` on
stdin, read as bytes — invalid UTF-8 is decoded lossily and inspected, never
silently skipped. Per input line it prints one
`DETECTED <masked> hash=<hmac> via=<view> confidence=<tier>` line per hit,
then `done`. A line `---` resets the session.

Set `DLP_DETECT_HMAC_KEY` (16+ bytes) to compare hashes across runs. Without it,
each run uses a random key.

```sh
printf 'ext\tpart 1: SYNTH-SECRET-ABCD\next\tpart 2: 1234EFGH5678\n' \
  | ./target/release/dlp-detect --batch
```

## Design

1. **Canonicalisation** (`src/lib.rs`): zero-width/bidi stripping, fragment
   label stripping (`part 1:`, `2/3`, `[2/3]`), recursive decoding of mixed
   encodings (JSON escapes, base64, hex, percent; in any order, depth-capped).
2. **Token-stream detector**: finds the prefix plus 16 characters across token
   boundaries, then grades the match. Digits, regular grouping and spaced-out
   characters look like a secret; ordinary words, slugs and dates do not.
   Unclear cases are reported as `confidence=low`.
3. **Session fragment reassembly**: per-destination history, limited to 8 KB
   each and 1,024 destinations. Plain, base64, hex and URL-encoded fragments are
   rejoined, skipping chatter and decoys between them. A message alerts only if
   it **contains or completes** a secret, so one detection does not flag later
   messages. Fragments to different destinations never join.
4. **Later**: encoder classifier + small decision model on ambiguous residue,
   aggregation/mosaic scoring, calibrated fusion with per-action thresholds,
   provenance/redaction span mapping.

## Harness

`harness/metamorphic.py` generates paired cases (same secret, plain and
transformed) plus fixed and randomised benign sessions. A case counts only if the
exact secret's hash is reported; other hits of medium or higher confidence count
as wrong. It also checks invalid UTF-8, re-alerting and decoys.

It exits 1 if a threshold is missed (`--min-recall`, `--max-wrong`, `--max-fp`),
so it can gate CI. `reversed` and `rot13` are expected misses and exempt: they
mark the current frontier honestly.

## Deliberately not here yet

Real secret formats, provenance/redaction span mapping, ML layers, policy
engine, agent/MCP hooks. Known limits:

- Reversed, rot13 and paraphrased secrets are missed.
- Fragments are only joined from the start of a message (after any label), so
  fragments that are each wrapped in JSON or preceded by prose are missed.
- More than 32 unrelated messages, or 8 KB of traffic, between two fragments
  defeats reassembly.
- A short word can complete a fragment by coincidence (14 characters, then "ok").
  This is reported as low confidence, and the real secret is still found later.
