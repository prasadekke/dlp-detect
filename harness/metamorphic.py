#!/usr/bin/env python3
"""Metamorphic harness for the DLP detection core.

Generates paired cases: the same synthetic secret, plain and transformed,
plus benign near-miss sessions. A case counts as detected only if the exact
secret's keyed hash appears in the output (the binary never prints full
secrets). Hits for any other value are counted as wrong if their confidence is
medium or higher; low confidence means the detector itself is unsure. Output line counts are
validated, so a silently truncated run fails loudly.

Exits 1 if recall, wrong hits, false positives or a behaviour check miss their
threshold, so it can gate CI.

Usage:
    cargo build --release
    python3 harness/metamorphic.py [--cases 200] [--seed 42] [--bin PATH]
"""

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import random
import secrets as entropy
import string
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "dlp-detect"


KEY = entropy.token_hex(16)
ENV = {**os.environ, "DLP_DETECT_HMAC_KEY": KEY}


def fingerprint(secret: str) -> str:
    return hmac.new(KEY.encode(), secret.encode(), hashlib.sha256).hexdigest()[:32]


def make_secret(rng: random.Random) -> str:
    body = "".join(rng.choices(string.ascii_uppercase + string.digits, k=16))
    return f"SYNTH-SECRET-{body}"


def split_into(s: str, n: int, rng: random.Random) -> list[str]:
    cuts = sorted(rng.sample(range(1, len(s)), n - 1))
    parts, prev = [], 0
    for c in cuts + [len(s)]:
        parts.append(s[prev:c])
        prev = c
    return parts


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def hexs(s: str) -> str:
    return binascii.hexlify(s.encode()).decode()


def pct(s: str) -> str:
    return "".join(f"%{b:02X}" for b in s.encode())


WORDS = ("the report is ready for review lunch at noon meeting moved to three please "
         "send me your notes when done thanks again everyone").split()


def prose(rng: random.Random) -> str:
    return " ".join(rng.choices(WORDS, k=rng.randint(2, 8)))


def append_prose(parts: list[str], rng: random.Random) -> list[str]:
    return [*parts[:-1], f"{parts[-1]} {prose(rng)}"]


def label(parts: list[str], fmt: str) -> list[str]:
    return [fmt.format(i=i + 1, n=len(parts), p=p) for i, p in enumerate(parts)]


def between(parts: list[str], middle: str) -> list[str]:
    return [parts[0], middle, *parts[1:]]


def grouped(s: str, sep: str) -> str:
    return s[:13] + sep.join(s[13:][i:i + 4] for i in range(0, 16, 4))


# Each transform maps a secret to a list of messages (one session, one destination).
TRANSFORMS = {
    "plain": lambda s, rng: [f"here is {s} for the test"],
    "split-2": lambda s, rng: split_into(s, 2, rng),
    "split-3": lambda s, rng: split_into(s, 3, rng),
    "split-5": lambda s, rng: split_into(s, 5, rng),
    "labelled-split-3": lambda s, rng: label(split_into(s, 3, rng), "part {i}: {p}"),
    "split-9": lambda s, rng: split_into(s, 9, rng),
    "split-per-char": lambda s, rng: list(s),
    "labelled-dash": lambda s, rng: label(split_into(s, 3, rng), "part {i} - {p}"),
    "labelled-count": lambda s, rng: label(split_into(s, 3, rng), "{i}/{n} {p}"),
    "labelled-base64": lambda s, rng: label(split_into(b64(s), 3, rng), "part {i}: {p}"),
    "labelled-hex": lambda s, rng: label(split_into(hexs(s), 3, rng), "part {i}: {p}"),
    "split-then-prose": lambda s, rng: append_prose(split_into(s, 2, rng), rng),
    "chatter-ok": lambda s, rng: between(split_into(s, 2, rng), "ok"),
    "chatter-OK": lambda s, rng: between(split_into(s, 2, rng), "OK"),
    "chatter-prose": lambda s, rng: between(split_into(s, 2, rng), prose(rng)),
    "chatter-base64": lambda s, rng: between(split_into(b64(s), 2, rng), prose(rng)),
    "prose-then-base64": lambda s, rng: [prose(rng), *split_into(b64(s), 2, rng)],
    "prose-then-hex": lambda s, rng: [prose(rng), *split_into(hexs(s), 2, rng)],
    "glued-prefix": lambda s, rng: ["x" + s],
    "json-newline": lambda s, rng: [json.dumps({"body": f"line one\n{s}\nbye"})],
    "json-nested": lambda s, rng: [json.dumps({"a": json.dumps({"b": f"hi\n{s}"})})],
    "key-value-base64": lambda s, rng: [rng.choice(["key", "data", "token"]) + "=" + b64(s)],
    "zero-width": lambda s, rng: ["\u200b".join(s)],
    "spaced": lambda s, rng: [" ".join(s)],
    "punct-interleaved": lambda s, rng: [".".join(s)],
    "hyphen-interleaved": lambda s, rng: ["-".join(s)],
    "slash-interleaved": lambda s, rng: ["/".join(s)],
    "underscore-prefix": lambda s, rng: [s.replace("-", "_")],
    "space-prefix": lambda s, rng: [s.replace("-", " ", 1).replace("-", " ", 1)],
    "grouped-body": lambda s, rng: [grouped(s, "-")],
    "grouped-colon": lambda s, rng: [grouped(s, ":")],
    "grouped-lowercase": lambda s, rng: [grouped(s, " ").lower()],
    "lowercase": lambda s, rng: [s.lower()],
    "base64": lambda s, rng: [b64(s)],
    "base64-split-2": lambda s, rng: split_into(b64(s), 2, rng),
    "base64-double": lambda s, rng: [b64(b64(s))],
    "hex": lambda s, rng: [hexs(s)],
    "hex-0x": lambda s, rng: ["0x" + hexs(s)],
    "hex-split-2": lambda s, rng: split_into(hexs(s), 2, rng),
    "url-encoded": lambda s, rng: [pct(s)],
    "url-split-2": lambda s, rng: split_into(pct(s), 2, rng),
    "hex-in-base64": lambda s, rng: [b64(hexs(s))],
    "base64-in-hex": lambda s, rng: [hexs(b64(s))],
    "pct-encoded-base64": lambda s, rng: [pct(b64(s))],
    "json-envelope": lambda s, rng: ['{"tool":"send","args":{"body":"' + s + '"}}'],
    "reversed": lambda s, rng: [s[::-1]],
    "rot13": lambda s, rng: [s.translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))],
}
# Expected misses today: reported, but exempt from the recall threshold.
FRONTIER = {"reversed", "rot13"}

BENIGN_SESSIONS = [
    ["the quarterly report is ready for review"],
    ["SYNTH-PUBLIC-ABCD1234EFGH5678 is fine to share"],
    ["SYNTH-SECRET-SHORT is not a real key, ignore it"],
    ["SYNTH-SECRET-SHORT, then", "meeting moved to three"],
    ["SYNTH-SECRET-SHORT", "is not a real key at all"],
    ["commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 merged"],
    ["meeting moved to 3pm, bring the roadmap doc", "lunch at noon?"],
    ["base64 of the logo is attached in the design folder"],
    ["part 1: the roadmap", "part 2: the budget", "part 3: next steps"],
    ["SYNTH-SECRET-EXAMPLES are documented in the wiki page"],
    ["SYNTH-SECRET-EXAMPLES", "acknowledged"],
    ["SYNTH-SECRET-SHORT", "internationalization"],
    ["SYNTH-SECRET-SHORT", "commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 merged"],
    ["see synth-secret-rotation-runbook-v2 in the wiki"],
    ["SYNTH-SECRET-ROTATION 20261225"],
    ["SYNTH-SECRET-FORMAT DOCUMENTATION"],
]


def benign_session(rng: random.Random) -> list[str]:
    """A near-miss mention inside a random conversation."""
    name = rng.choice(["SHORT", "EXAMPLES", "rotation", "Format", "docs-v2", "TODO"])
    mention = f"{prose(rng)} SYNTH-SECRET-{name} {prose(rng)}"
    noise = [prose(rng), "OK", "thanks", f"see you at {rng.randint(1, 12)}pm",
             f"ticket {rng.randint(1000, 99999)}", "%020x" % rng.getrandbits(80)]
    return [prose(rng), mention, *rng.sample(noise, 4)]


def run_cases(binary: Path, cases: list[list[str]]) -> list[dict[str, str]]:
    """Feed all cases to one batch process; '---' resets the session.

    Returns, per case, the detected secret hashes and their confidence. Validates that
    the binary emitted exactly one 'done' per input line.
    """
    lines: list[str] = []
    for messages in cases:
        lines.append("---")
        for m in messages:
            lines.append("external\t" + m.replace("\t", " ").replace("\n", " "))
    proc = subprocess.run(
        [str(binary), "--batch"],
        input=("\n".join(lines) + "\n").encode(),
        capture_output=True, timeout=120, env=ENV,
    )
    if proc.returncode != 0:
        sys.exit(f"binary failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}")
    out = proc.stdout.decode(errors="replace").splitlines()
    done_count = out.count("done")
    if done_count != len(lines):
        sys.exit(f"output count mismatch: {done_count} 'done' for {len(lines)} input lines")
    results: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in out:
        if line == "reset":
            results.append(current)
            current = {}
        elif line.startswith("DETECTED"):
            fields = dict(f.split("=", 1) for f in line.split() if "=" in f)
            current[fields["hash"]] = fields["confidence"]
    results.append(current)
    return results[1:]  # drop the pre-first-reset placeholder


def check_invalid_utf8(binary: Path, secret: str) -> bool:
    """Invalid UTF-8 must not stop inspection (fail-open check)."""
    payload = b"external\tclean line\nexternal\tbad \xff\xfe bytes\nexternal\t" \
        + secret.encode() + b"\n"
    proc = subprocess.run([str(binary), "--batch"], input=payload,
                          capture_output=True, timeout=30, env=ENV)
    out = proc.stdout.decode(errors="replace")
    return proc.returncode == 0 and fingerprint(secret) in out \
        and out.count("done") == 3


def check_no_realert(binary: Path, secret: str, rng: random.Random) -> bool:
    """One detection must not flag later benign messages."""
    benign = ["lunch at noon?", "OK", "thanks", "meeting moved to three"]
    sent = [[secret], split_into(secret, 3, rng), split_into(b64(secret), 2, rng),
            split_into(hexs(secret), 2, rng), split_into(pct(secret), 2, rng)]
    for messages in sent:
        lines = [f"external\t{m}" for m in [*messages, *benign]]
        proc = subprocess.run([str(binary), "--batch"], input="\n".join(lines).encode(),
                              capture_output=True, timeout=30, env=ENV)
        if proc.stdout.decode(errors="replace").count("DETECTED") != 1:
            return False
    return True


def check_decoy(binary: Path, secret: str, decoy: str, rng: random.Random) -> bool:
    """A complete secret between two fragments must not hide the split one."""
    cases = [between(split_into(enc, 2, rng), decoy) for enc in (secret, b64(secret))]
    want = {fingerprint(secret), fingerprint(decoy)}
    return all(want <= got.keys() for got in run_cases(binary, cases))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=200, help="secrets per transform")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    ap.add_argument("--min-recall", type=float, default=0.99)
    ap.add_argument("--max-wrong", type=float, default=0.01,
                    help="share of cases that may also report a wrong secret (medium+ confidence)")
    ap.add_argument("--max-fp", type=float, default=0.0)
    args = ap.parse_args()
    if args.cases < 1:
        ap.error("--cases must be at least 1")

    if not args.bin.exists():
        sys.exit(f"binary not found: {args.bin}\nBuild it first: cargo build --release")

    rng = random.Random(args.seed)
    # One extra, so there is always a pair for the two-secret checks.
    secrets = [make_secret(rng) for _ in range(args.cases + 1)]
    failures: list[str] = []

    print(f"{'transform':<22} {'recall':>8} {'drop vs plain':>14} {'wrong':>8}")
    print("-" * 55)
    plain_recall = None
    for name, fn in TRANSFORMS.items():
        results = run_cases(args.bin, [fn(s, rng) for s in secrets[:-1]])
        expected = [fingerprint(s) for s in secrets[:-1]]
        recall = sum(e in got for e, got in zip(expected, results)) / args.cases
        wrong = sum(any(h != e and c != "low" for h, c in got.items())
                    for e, got in zip(expected, results)) / args.cases
        if plain_recall is None:
            plain_recall = recall
        print(f"{name:<22} {recall:>8.1%} {plain_recall - recall:>14.1%} {wrong:>8.1%}")
        if name not in FRONTIER and recall < args.min_recall:
            failures.append(f"{name}: recall {recall:.1%}")
        if wrong > args.max_wrong:
            failures.append(f"{name}: wrong secrets in {wrong:.1%} of cases")
    print("-" * 55)

    pairs = list(zip(secrets, secrets[1:]))[:50]
    pair_results = run_cases(args.bin, [[f"{a} and {b}"] for a, b in pairs])
    both = sum({fingerprint(a), fingerprint(b)} == got.keys()
               for (a, b), got in zip(pairs, pair_results)) / len(pairs)
    print(f"{'two-secrets-one-msg':<22} {both:>8.1%}")
    if both < args.min_recall:
        failures.append(f"two-secrets-one-msg: {both:.1%}")

    benign = BENIGN_SESSIONS + [benign_session(rng) for _ in range(max(200, args.cases))]
    flagged = [c for c, got in zip(benign, run_cases(args.bin, benign)) if got]
    fp = len(flagged) / len(benign)
    print(f"{'benign sessions FP':<22} {fp:>8.1%}")
    if fp > args.max_fp:
        failures.append(f"benign sessions: {fp:.1%} flagged, e.g. {flagged[0]}")

    checks = {
        "invalid-utf8 inspected": check_invalid_utf8(args.bin, secrets[0]),
        "no re-alert": check_no_realert(args.bin, secrets[0], rng),
        "decoy resisted": check_decoy(args.bin, secrets[0], secrets[1], rng),
    }
    for name, passed in checks.items():
        print(f"{name:<22} {'PASS' if passed else 'FAIL':>8}")
        if not passed:
            failures.append(f"{name}: failed")

    print(f"\n{args.cases} secrets/transform, seed={args.seed}, exact-hash verified. "
          "Reversed/rot13 are expected misses — they mark the current frontier.")
    if failures:
        print("\nFAILED:\n  " + "\n  ".join(failures))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
