# dlp-detect

Detection-core prototype for AI/agent DLP: **canonicalisation with token
boundaries preserved + deterministic detectors + cross-message fragment
reassembly**, in Rust, with a Python metamorphic harness that measures recall
drop plain → transformed and verifies the *exact* secret via hash.

Synthetic data only (`SYNTH-SECRET-<16 chars>`). No network. The Rust core has
**zero external crates** — it builds offline and audits easily. Full secrets
are never printed; output is masked plus an FNV-1a hash.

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
`DETECTED <masked> hash=<fnv1a> via=<view> confidence=<tier>` line per hit,
then `done`. A line `---` resets the session.

```sh
printf 'ext\tpart 1: SYNTH-SECRET-ABCD\next\tpart 2: 1234EFGH5678\n' \
  | ./target/release/dlp-detect --batch
```

## Design

1. **Canonicalisation** (`src/lib.rs`): zero-width/bidi stripping, fragment
   label stripping (`part 1:`), recursive decoding of mixed encodings
   (base64/hex/percent in any order, depth-capped).
2. **Token-stream detector**: matches carry confidence tiers. Crossing a
   token boundary inside the secret body is allowed only when the pieces look
   like fragments — single spaced characters, digit-bearing or upper-case
   tokens, message boundaries — so ordinary prose
   (`SYNTH-SECRET-SHORT is not a real key`) does not join into a false secret.
   Separator variants (`_`, space, grouped hyphens, interleaving) are covered.
3. **Session fragment reassembly**: per-destination state; plain, base64,
   hex and URL-encoded fragments split across messages are rejoined.
   Encoded reassembly tries only the distinct alignments (4 for base64,
   2 for hex), so it is linear in buffer size. State is **consumed on a
   hit** — one detection does not flag later messages. Fragments to
   different destinations never join.
4. **Later**: encoder classifier + small decision model on ambiguous residue,
   aggregation/mosaic scoring, calibrated fusion with per-action thresholds,
   provenance/redaction span mapping.

## Harness

`harness/metamorphic.py` generates paired cases — same secret, plain and
transformed (splits, labels, separators, encodings, mixed encodings, JSON
envelope, …) — plus benign multi-message sessions. A case counts only if the
exact secret's hash is reported; output counts are validated so a truncated
run fails loudly. It also checks two-secrets-in-one-message, invalid-UTF-8
fail-open, and detection consumption. `reversed` and `rot13` are expected
misses: they mark the current frontier honestly.

## Deliberately not here yet

Real secret formats, provenance/redaction span mapping, ML layers, policy
engine, agent/MCP hooks. Known limits: reversed/rot13/paraphrased secrets are
missed; a base64 fragment that decodes to a plausible wrong final character
can alert early (percent-encoding equivalent is fixed); session state clears
entirely on a hit rather than consuming only the matched span.
