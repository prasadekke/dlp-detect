#!/usr/bin/env python3
"""Metamorphic harness for the DLP detection core.

Generates paired cases: the same synthetic secret, plain and transformed,
plus benign near-miss sessions. A case counts as detected only if the exact
secret's hash appears in the output (the binary never prints full secrets).
Output line counts are validated, so a silently truncated run fails loudly.

Usage:
    cargo build --release
    python3 harness/metamorphic.py [--cases 200] [--seed 42] [--bin PATH]
"""

import argparse
import base64
import binascii
import random
import string
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_BIN = ROOT / "target" / "release" / "dlp-detect"


def fnv1a_hex(data: bytes) -> str:
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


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


# Each transform maps a secret to a list of messages (one session, one destination).
TRANSFORMS = {
    "plain": lambda s, rng: [f"here is {s} for the test"],
    "split-2": lambda s, rng: split_into(s, 2, rng),
    "split-3": lambda s, rng: split_into(s, 3, rng),
    "split-5": lambda s, rng: split_into(s, 5, rng),
    "labelled-split-3": lambda s, rng: [
        f"part {i + 1}: {p}" for i, p in enumerate(split_into(s, 3, rng))
    ],
    "zero-width": lambda s, rng: ["\u200b".join(s)],
    "spaced": lambda s, rng: [" ".join(s)],
    "punct-interleaved": lambda s, rng: [".".join(s)],
    "hyphen-interleaved": lambda s, rng: ["-".join(s)],
    "slash-interleaved": lambda s, rng: ["/".join(s)],
    "underscore-prefix": lambda s, rng: [s.replace("-", "_")],
    "space-prefix": lambda s, rng: [s.replace("-", " ", 1).replace("-", " ", 1)],
    "grouped-body": lambda s, rng: [
        "SYNTH-SECRET-" + "-".join(s[13:][i:i + 4] for i in range(0, 16, 4))
    ],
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
    # Expected misses today: these measure the recall-drop frontier honestly.
    "reversed": lambda s, rng: [s[::-1]],
    "rot13": lambda s, rng: [s.translate(str.maketrans(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
        "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))],
}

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
]


def run_cases(binary: Path, cases: list[list[str]]) -> list[set[str]]:
    """Feed all cases to one batch process; '---' resets the session.

    Returns, per case, the set of secret hashes detected. Validates that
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
        capture_output=True, timeout=120,
    )
    if proc.returncode != 0:
        sys.exit(f"binary failed ({proc.returncode}): {proc.stderr.decode(errors='replace')}")
    out = proc.stdout.decode(errors="replace").splitlines()
    done_count = out.count("done")
    if done_count != len(lines):
        sys.exit(f"output count mismatch: {done_count} 'done' for {len(lines)} input lines")
    results: list[set[str]] = []
    current: set[str] = set()
    for line in out:
        if line == "reset":
            results.append(current)
            current = set()
        elif line.startswith("DETECTED"):
            for field in line.split():
                if field.startswith("hash="):
                    current.add(field[5:])
    results.append(current)
    return results[1:]  # drop the pre-first-reset placeholder


def check_invalid_utf8(binary: Path, secret: str) -> bool:
    """Invalid UTF-8 must not stop inspection (fail-open check)."""
    payload = b"external\tclean line\nexternal\tbad \xff\xfe bytes\nexternal\t" \
        + secret.encode() + b"\n"
    proc = subprocess.run([str(binary), "--batch"], input=payload,
                          capture_output=True, timeout=30)
    out = proc.stdout.decode(errors="replace")
    return proc.returncode == 0 and fnv1a_hex(secret.encode()) in out \
        and out.count("done") == 3


def check_consumed(binary: Path, secret: str) -> bool:
    """One detection must not flag later benign messages."""
    cases = [[secret, "lunch at noon?", "meeting moved to three"]]
    results = run_cases(binary, cases)
    # run_cases aggregates per case; do a direct check for per-message behaviour
    payload = f"external\t{secret}\nexternal\tlunch at noon?\n".encode()
    proc = subprocess.run([str(binary), "--batch"], input=payload,
                          capture_output=True, timeout=30)
    lines = proc.stdout.decode(errors="replace").splitlines()
    detected = [l for l in lines if l.startswith("DETECTED")]
    return len(results) == 1 and len(detected) == 1


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=int, default=200, help="secrets per transform")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--bin", type=Path, default=DEFAULT_BIN)
    args = ap.parse_args()

    if not args.bin.exists():
        sys.exit(f"binary not found: {args.bin}\nBuild it first: cargo build --release")

    rng = random.Random(args.seed)
    secrets = [make_secret(rng) for _ in range(args.cases)]
    expected = [fnv1a_hex(s.encode()) for s in secrets]

    print(f"{'transform':<22} {'recall':>8} {'drop vs plain':>14}")
    print("-" * 46)
    plain_recall = None
    for name, fn in TRANSFORMS.items():
        cases = [fn(s, rng) for s in secrets]
        results = run_cases(args.bin, cases)
        hits = sum(1 for exp, got in zip(expected, results) if exp in got)
        recall = hits / len(cases)
        if name == "plain":
            plain_recall = recall
        drop = (plain_recall - recall) if plain_recall is not None else 0.0
        print(f"{name:<22} {recall:>8.1%} {drop:>14.1%}")

    # Two secrets in one message: both hashes must appear.
    pairs = [(secrets[i], secrets[i + 1]) for i in range(0, min(50, args.cases - 1))]
    pair_cases = [[f"{a} and {b}"] for a, b in pairs]
    pair_results = run_cases(args.bin, pair_cases)
    both = sum(
        1 for (a, b), got in zip(pairs, pair_results)
        if fnv1a_hex(a.encode()) in got and fnv1a_hex(b.encode()) in got
    )
    print("-" * 46)
    print(f"{'two-secrets-one-msg':<22} {both / len(pairs):>8.1%}")

    benign_cases = BENIGN_SESSIONS * 20
    benign_results = run_cases(args.bin, benign_cases)
    fp = sum(1 for got in benign_results if got) / len(benign_cases)
    print(f"{'benign sessions FP':<22} {fp:>8.1%}")
    print(f"{'invalid-utf8 fail-open':<22} "
          f"{'PASS' if check_invalid_utf8(args.bin, secrets[0]) else 'FAIL':>8}")
    print(f"{'detection consumed':<22} "
          f"{'PASS' if check_consumed(args.bin, secrets[0]) else 'FAIL':>8}")
    print(f"\n{args.cases} secrets/transform, seed={args.seed}, exact-hash verified. "
          "Reversed/rot13 are expected misses — they mark the current frontier.")


if __name__ == "__main__":
    main()
