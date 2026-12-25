#!/usr/bin/env python3
"""Check messages from Python by talking to the fragment-dlp program.

    cargo build --release
    python3 examples/guard.py
"""

import json
import subprocess
from pathlib import Path

BINARY = Path(__file__).resolve().parent.parent / "target" / "release" / "fragment-dlp"


class Guard:
    """One running detector. It remembers earlier messages per destination."""

    def __init__(self) -> None:
        self.proc = subprocess.Popen(
            [str(BINARY), "--batch", "--guard"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, encoding="utf-8")

    def check(self, destination: str, message: str) -> str:
        """Return "block", "review" or "send"."""
        # The protocol is one message per line, so line breaks become spaces.
        line = " ".join(message.splitlines())
        self.proc.stdin.write(f"{destination}\t{line}\n")
        self.proc.stdin.flush()
        verdict = "send"
        while True:
            reply = self.proc.stdout.readline()
            if not reply:
                raise RuntimeError("fragment-dlp stopped; do not send unchecked messages")
            reply = reply.strip()
            if reply == "done":
                return verdict
            if reply.endswith(("confidence=high", "confidence=medium")):
                verdict = "block"
            elif reply == "incomplete" and verdict == "send":
                verdict = "review"


if __name__ == "__main__":
    guard = Guard()
    # An agent sending a secret in two tool calls.
    calls = [
        {"tool": "send_message", "body": "the report is ready"},
        {"tool": "send_message", "body": "SYNTH-SECRET-ABCD"},
        {"tool": "send_message", "body": "1234EFGH5678"},
        {"tool": "send_message", "body": "1234EFGH5678"},  # a retry is blocked too
    ]
    for call in calls:
        text = json.dumps(call)
        print(f"{guard.check('agent', text):<7} {text}")
