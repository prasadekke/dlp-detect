# fragment-dlp

Detection-core prototype for AI/agent DLP: **canonicalisation with token
boundaries preserved + deterministic detectors + cross-message fragment
reassembly**, in Rust, with a Python metamorphic harness that measures recall
drop plain → transformed and verifies the *exact* secret via hash.

New here? Start with [EXPLAINER.md](EXPLAINER.md) — diagrams and the
reasoning behind the design.

It detects AWS access keys, tokens and keys for GitHub, Anthropic, OpenAI and Slack,
private key blocks, and a synthetic format (`SYNTH-SECRET-<16 chars>`) used to measure
recall. Tests use only made-up values.
No network: a key's format is checked, not whether it works. The Rust core has
**zero external crates** — it builds offline and audits easily. Full secrets
are never printed; output is masked plus a keyed hash (HMAC-SHA-256).

## Run

```sh
cargo test                 # unit tests
cargo build --release
./target/release/fragment-dlp            # demo cases
python3 harness/metamorphic.py         # full metamorphic suite
python3 harness/metamorphic.py --cases 500 --seed 7
```

Batch mode (what the harness drives): lines of `destination<TAB>payload` on
stdin, read as bytes — invalid UTF-8 is decoded lossily and inspected, never
silently skipped. Per input line it prints one
`DETECTED <masked> type=<kind> hash=<hmac> via=<view> confidence=<tier>` line per
hit, then `done`. A line `---` resets the session.

If a message is too large to scan fully, the line `incomplete` comes before
`done`: no hit then proves nothing.

Set `FRAGMENT_DLP_HMAC_KEY` (16+ bytes) to compare hashes across runs. Without it,
each run uses a random key.

```sh
printf 'ext\tpart 1: SYNTH-SECRET-ABCD\next\tpart 2: 1234EFGH5678\n' \
  | ./target/release/fragment-dlp --batch
```

## Examples

**From the shell.** One line per message: destination, tab, text.

```sh
$ printf 'chat\tSYNTH-SECRET-ABCD1234EFGH5678\nchat\tlunch at noon?\n' \
    | ./target/release/fragment-dlp --batch
DETECTED SYNTH-SECRET-AB... type=synthetic hash=12a0d7ed... via=plain confidence=high
done
done
```

**From Rust.** Keep one `Session` per conversation, so it can spot a secret sent
in pieces. Full version: [examples/guard.rs](examples/guard.rs), run with
`cargo run --example guard`.

```rust
use fragment_dlp::{Confidence, Session};

let mut session = Session::new();
let report = session.guard("slack", "the key is SYNTH-SECRET-ABCD1234EFGH5678");
if report.hits.iter().any(|h| h.confidence >= Confidence::Medium) {
    // block the message
} else if report.incomplete {
    // too large to scan fully: hold it for review
}
```

**From Python.** [examples/guard.py](examples/guard.py) keeps the program running
and asks it about each message. Here an agent sends a secret in two tool calls:

```
$ python3 examples/guard.py
send    {"tool": "send_message", "body": "the report is ready"}
send    {"tool": "send_message", "body": "SYNTH-SECRET-ABCD"}
block   {"tool": "send_message", "body": "1234EFGH5678"}
block   {"tool": "send_message", "body": "1234EFGH5678"}
```

Use `guard` (or `--batch --guard`) if you block on alerts: a blocked message stays out
of the history, so a retry is blocked too. Use `inspect_report` (or `--batch`) if you
only report: each secret then alerts once. For the tool calls of an AI agent, use `guard_tool` (or `--batch --tools`, one
`session<TAB>tool<TAB>JSON input` per line). It also finds pieces inside URLs, including
the host name, in names looked up with `dig` and the like, and in the data and headers
of `curl`, and joins pieces of classic GitHub tokens (`ghp_` and the like) sent through
different tools. Other formats only join within one tool. It does not see pieces in
files (the hook does, see below) or in shell variables, two pieces in one call, or data sent by
programs other than `curl` and `wget`. Once a first piece has gone out, a harmless call
may be taken for the rest and blocked.

If `guard` mistakes a short reply for the rest
of a secret, that reply stays blocked while the first piece is in the history.

The first piece has already gone out by the time the second is blocked. To avoid
that, hold messages until the conversation has been checked.

## Claude Code hook

Checks every tool call that can send data out, before it runs. Needs macOS or Linux, and
Claude Code 2.1.295 or later.

1. Run `cargo build --release` and copy `target/release/fragment-dlp` to a fixed place.
2. Add [examples/claude-settings.json](examples/claude-settings.json) to
   `~/.claude/settings.json`, with the path to your copy. Keep `"onFailure": "block"`:
   without it, Claude Code runs the call if the hook fails.

| Case | What happens |
|---|---|
| High or medium hit | Blocked. Claude is told the type of secret, never the value |
| Low hit | Allowed and logged |
| Too large to check fully | You are asked |
| File sent with `curl` or `wget` (`-d @file`, `-F x=@file`, `-T file`) | You are asked if it contains a secret, is over 1 MB, or is a link that leads out of the project. Blocked if it completes a secret sent in pieces |
| `Write`, `Edit` | Never blocked, as they stay on your machine. Hits are logged |
| Call that cannot be read | Blocked |
| Background process not available | The call is checked on its own, and you are warned that split secrets are not detected |

When nobody is there to answer (`claude -p`), a call that you would be asked about does not
run. Tested with Claude Code 2.1.358, also with `bypassPermissions`.

**If a harmless call is blocked** after a piece of a secret went out, run
`fragment-dlp reset` in a terminal. It forgets the pieces seen so far, in all sessions.

**Normal use of a key is blocked too,** if the key itself is in the command, even when it
goes to the service it belongs to. It would also end up in the transcript. Use a variable
instead (`$ANTHROPIC_API_KEY`), which is not blocked.

**What is stored.** Pieces are kept only in the memory of a small background process, one
history per session (subagents share it), until the session ends or is idle for two hours.
`~/.fragment-dlp/log` has the time, tool, type of secret and a keyed hash, never any text.

**What it does not stop.** It is meant for secrets sent by accident or through a prompt
injection. A program running as you can stop the background process or read its memory. An
uploaded file is read just before the call, so it can change in between. A file is not
checked if the same command creates it, if its name contains a variable or wildcard, if the
command changes folder first, or if it comes through a pipe or `<`; the log then says
`file-not-read` where a name was found. See also the limits of `guard_tool` above.

## Real credentials

| `type` | Format | Confidence |
|---|---|---|
| `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens with a checksum | `high` if the checksum fits; otherwise at most `low`, or `medium` for long `ghr_` tokens |
| `github-token` | `github_pat_` fine-grained tokens | `high`; `medium` if sent in pieces |
| `github-token` | `ghs_<app id>_<JWT>`, the longer format from 2026 | `high`; `medium` if sent in pieces |
| `aws-access-key-id` | `AKIA` or `ASIA` + 16 characters | `high`; `medium` if in pieces or without a digit |
| `aws-secret-access-key` | 40 characters after a name such as `aws_secret_access_key`, or near a key ID | `high` after its name, `medium` otherwise |
| `anthropic-api-key` | `sk-ant-api03-` or `-admin01-` + 95 characters ending in `AA` | `high`; `medium` if sent in pieces |
| `anthropic-oauth-token` | `sk-ant-oat01-` or `-ort01-` + 40 or more characters | `high`; `medium` if sent in pieces |
| `openai-api-key` | `sk-...` with `T3BlbkFJ` in the middle | `high`; `medium` if sent in pieces |
| `slack-token` | `xoxb-`, `xoxp-` and `xapp-` tokens | `high`; `medium` if sent in pieces |
| `slack-webhook` | `hooks.slack.com/services/T.../B.../...` | `high`; `medium` if sent in pieces |
| `private-key` | `-----BEGIN ... PRIVATE KEY-----` and at least 64 characters of data | `high` |

They are found in the same encodings as the synthetic secret, and when split across
messages. The keys in the AWS documentation (`...EXAMPLE`) are only logged. Limits:

- An AWS secret key with no name and no key ID nearby is not reported. It is just 40
  random characters.
- A one- to three-character piece in the middle of a split App token may be taken for
  a reply. It still alerts, but the value named lacks that piece (~0.3% of three-part
  splits). The same goes for a few digits in the middle of a Slack token (~2.5%).
- A private key alerts once its first line of data is sent with the `BEGIN` line. Data
  sent without that line is not recognised.
- The length of `anthropic-oauth-token` is not documented, so a piece with 40 or more
  characters alerts at once, and the value named is only that piece.
- Other or older formats of these services are not covered, such as Slack `xoxa-` tokens
  or OpenAI keys without the marker.
- These formats are matched exactly. Changed case, or spaces or dashes between the
  characters, defeats the match.
- Short replies between the pieces of a key can complete it wrongly. That alert
  names the wrong value, but the real key is still found when it is completed.
- In App tokens, a header or payload of 800 characters or more is not matched. The
  usual token is about 520 characters in total.
- Session tokens and other cloud providers are not covered.

## Design

1. **Canonicalisation** (`src/lib.rs`): zero-width/bidi stripping, fragment
   label stripping (`part 1:`, `2/3`, `[2/3]`), recursive decoding of mixed
   encodings (JSON escapes, base64, hex, percent; in any order, depth-capped).
2. **Token-stream detector**: finds the prefix plus 16 characters across token
   boundaries, then grades the match. Digits, regular grouping and spaced-out
   characters look like a secret; ordinary words, slugs and dates do not.
   Unclear cases are reported as `confidence=low`. **Policy: high and medium
   are alerts; low is log-only** — record it for tuning, never block or page
   on it alone.
3. **Session fragment reassembly**: per-destination history, limited to 8 KB
   each and 1,024 destinations. Plain, base64, hex and URL-encoded fragments are
   rejoined, skipping chatter and decoys between them. Fragments wrapped in
   their own JSON (`{"tool":"send","args":{"body":"..."}}`) are unwrapped to
   their string values as separate fields. Fragments join under the same key;
   a value under another key can only complete one as `low`, since an ID can
   look exactly like a fragment. No list of words or key names is involved.
   A message alerts only if it **contains or completes** a secret, so one
   detection does not flag later messages. Fragments to different destinations
   never join.
4. **Later**: encoder classifier + small decision model on ambiguous residue,
   aggregation/mosaic scoring, calibrated fusion with per-action thresholds,
   provenance/redaction span mapping.

## Harness

`harness/metamorphic.py` generates paired cases (same secret, plain and
transformed) plus fixed and randomised benign sessions. Replies, placeholder
words, JSON keys and IDs are made up at random, so the detector cannot be tuned to
a fixed list. A case counts only if the
exact secret's hash is reported, at any confidence (the `alerts` column shows how
often it would alert); other hits of medium or higher confidence count
as wrong. It also checks invalid UTF-8, re-alerting and decoys.

It exits 1 if a threshold is missed (`--min-recall`, `--max-wrong`, `--max-fp`,
`--max-low`), so it can gate CI. `reversed` and `rot13` are expected misses and exempt: they
mark the current frontier honestly.

## Deliberately not here yet

Other secret formats, provenance/redaction span mapping, ML layers, policy
engine, agent/MCP hooks. Known limits:

- Reversed, rot13 and paraphrased secrets are missed.
- A grouped body with no digits (`synth-secret-abcd efgh ijkl mnop`) is
  indistinguishable from grouped prose words and is missed (~0.5% of bodies).
- Large encoded payloads are decoded in overlapping chunks at every
  alignment, under a total decode budget; if the budget runs out the scan is
  reported `incomplete` rather than passing silently. Inside a large
  decoded chunk, only unbroken tokens are decoded again, so a nested secret that
  is wrapped over several lines there is missed.
- Replies that are just a code or number of three or more characters ("A12",
  "1001") look like pieces of a secret. After a placeholder they can alert, and
  between two real pieces they can hide the secret.
- When 1-4 characters are missing, one or two short replies ("1", "B3") complete the
  secret as plausibly as the real ending. The first such guess alerts, possibly
  naming the wrong secret. The fragment is kept, so the real ending is still found.
- A fragment is only continued at the start of a later message (or JSON value)
  or by its last word, so fragments buried mid-sentence are missed. A last word
  counts only when the secret is in two parts, and is often `low`.
- With other messages in between, a secret in three or more pieces can be missed if two
  or more pieces are only letters, as they look like words (~2% of three-part splits).
- With other messages in between, split secrets are missed if the body has no
  digits (~0.5%) or the pieces mix upper and lower case.
- A JSON value of exactly the missing length, such as an ID after a placeholder,
  is reported as `low`.
- More than 32 unrelated messages, or 8 KB of traffic, between two fragments
  defeats reassembly.
- A short word can complete a fragment by coincidence (14 characters, then "ok").
  This is reported as low confidence, and the real secret is still found later.
