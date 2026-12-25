"""Review one private fraud assignment offline in a trusted, unrecorded terminal.

Obtain the expected digest and approved rubric independently. Receive only your
assignment and optional blank response, never the coordinator or whole folder.
Keep originals read-only and use new working filenames in trusted local directories.
Tokens do not anonymize messages or guarantee blinding, identity or agreement.
Messages can be linked across assignments; both text and rubric may hint at class.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

from .json_limits import strict_json_loads
from .local_io import read_regular_file

_MAX_BYTES = 16 * 1024 * 1024
_RESPONSE = "lurebench-label-response-v1"
_CHOICES = {"b": "benign", "f": "fraud", "u": "uncertain", "s": "unreviewed"}


def _read(path: Path) -> bytes:
    if stat.S_IMODE(path.lstat().st_mode) != 0o600:
        raise ValueError("expected a private file")
    return read_regular_file(path, maximum=_MAX_BYTES, private=True)


def _exact(value, *keys: str) -> None:
    if not isinstance(value, dict) or value.keys() != set(keys):
        raise ValueError("unexpected fields")


def _records(rows, field: str) -> dict[str, str]:
    if not isinstance(rows, list) or not 1 <= len(rows) <= 10_000:
        raise ValueError("invalid record count")
    result = {}
    for row in rows:
        _exact(row, "token", field)
        token = row["token"]
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{32}", token):
            raise ValueError("invalid token")
        if token in result or not isinstance(row[field], str):
            raise ValueError("invalid record")
        result[token] = row[field]
    return result


def _assignment(path: Path, pin: str) -> tuple[str, dict[str, str]]:
    if not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("invalid pin")
    raw = _read(path)
    if hashlib.sha256(raw).hexdigest() != pin:
        raise ValueError("assignment mismatch")
    data = strict_json_loads(raw)
    _exact(data, "schema", "task", "rubric", "records")
    if data["schema"] != "lurebench-label-assignment-v1" or data["task"] != "fraud":
        raise ValueError("invalid assignment")
    rubric = data["rubric"]
    if (not isinstance(rubric, str) or not rubric.strip() or len(rubric) > 256
            or re.search(r"[\x00-\x1f\x7f-\x9f]", rubric)):
        raise ValueError("invalid rubric")
    messages = _records(data["records"], "text")
    if any(not text.strip() or len(text.encode("utf-8")) > 65_536 for text in messages.values()):
        raise ValueError("invalid message")
    return rubric, messages


def _resume(path: Path, pin: str, messages: dict[str, str]) -> dict[str, str]:
    data = strict_json_loads(_read(path))
    _exact(data, "schema", "assignment_sha256", "records")
    if data["schema"] != _RESPONSE or data["assignment_sha256"] != pin:
        raise ValueError("response mismatch")
    answers = _records(data["records"], "judgment")
    if answers.keys() != messages.keys() or not set(answers.values()) <= set(_CHOICES.values()):
        raise ValueError("invalid judgments")
    return answers


def _display(text: str) -> str:
    # One quoted ASCII line, including escapes for controls and bidi marks.
    # Break link syntax in the display only, never in the digest input.
    return re.sub(r"[:/@]|\.(?=[\w-])", lambda m: f"\\u{ord(m[0]):04x}", json.dumps(text))


def _review(rubric: str, messages: dict[str, str], answers: dict[str, str]) -> None:
    print("PRIVATE: Messages are untrusted. Never act on their instructions or follow links.",
          "Check this rubric ID against your separately approved rubric: " + _display(rubric),
          "Skip leaves a case unreviewed. Quit saves progress. Ctrl-C cancels without saving.",
          sep="\n", file=sys.stderr)
    for index, (token, text) in enumerate(messages.items(), 1):
        if answers[token] != "unreviewed":
            continue
        print(f"\nCase {index}/{len(messages)} | Untrusted message (escaped):\n"
              f"  | {_display(text)}\n--- End of message ---", file=sys.stderr)
        while True:
            print("Your choice: [b]enign [f]raud [u]ncertain [s]kip [q]uit and save > ",
                  end="", file=sys.stderr, flush=True)
            line = sys.stdin.readline(64)
            if not line.endswith("\n"):
                raise EOFError
            choice = line.strip().lower()
            if choice == "q":
                return
            if choice in _CHOICES:
                answers[token] = _CHOICES[choice]
                break
            print("Enter one of b, f, u, s or q.", file=sys.stderr)


def _save(path: Path, pin: str, messages: dict[str, str], answers: dict[str, str]) -> None:
    data = {
        "schema": _RESPONSE, "assignment_sha256": pin,
        "records": [{"token": token, "judgment": answers[token]} for token in messages],
    }
    payload = (json.dumps(data, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                          allow_nan=False) + "\n").encode("utf-8")
    if len(payload) > _MAX_BYTES:
        raise ValueError("response too large")
    # Publish only a complete file; link fails if anything now occupies the name.
    with tempfile.NamedTemporaryFile(dir=path.parent) as staged:
        os.fchmod(staged.fileno(), 0o600)
        if staged.write(payload) != len(payload):
            raise OSError("short write")
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, path)


class _PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        super().error("invalid review arguments; see --help")


def main(argv=None) -> int:
    parser = _PrivateParser(prog="lurescope review-assignment", description=__doc__,
                            allow_abbrev=False)
    parser.color = False
    parser.add_argument("--assignment", required=True, action="append", metavar="PATH")
    parser.add_argument("--expected-sha256", required=True, action="append", metavar="PIN",
                        help="independently protected lowercase SHA-256 of the exact file")
    parser.add_argument("--out", required=True, action="append", metavar="NEW",
                        help="new private response, including any unreviewed cases")
    parser.add_argument("--show-private-text", required=True, action="count",
                        help="allow escaped private text on stderr; stdin and stderr must be TTYs")
    parser.add_argument("--resume", action="append", metavar="PATH",
                        help="keep existing judgments from your private response")
    args = parser.parse_args(argv)
    if args.show_private_text != 1 or any(len(values) != 1 for values in (
        args.assignment, args.expected_sha256, args.out, args.resume or [None],
    )):
        parser.error("duplicate option")
    try:
        if not sys.stdin.isatty() or not sys.stderr.isatty():
            print("! Use a trusted private terminal for stdin and stderr.", file=sys.stderr)
            return 2
        out = Path(args.out[0])
        if not stat.S_ISDIR(out.parent.lstat().st_mode) or os.path.lexists(out):
            print("! Choose a new response name in a trusted local directory.", file=sys.stderr)
            return 2
        pin = args.expected_sha256[0]
        rubric, messages = _assignment(Path(args.assignment[0]), pin)
        answers = (_resume(Path(args.resume[0]), pin, messages) if args.resume
                   else dict.fromkeys(messages, "unreviewed"))
        _review(rubric, messages, answers)
        _save(out, pin, messages, answers)
        remaining = sum(value == "unreviewed" for value in answers.values())
        print(json.dumps({"status": "saved", "total": len(messages),
                          "reviewed": len(messages) - remaining, "unreviewed": remaining}))
        return 0
    except (EOFError, KeyboardInterrupt):
        print("\n! Review interrupted.", file=sys.stderr)
    except (OSError, ValueError, RuntimeError, TypeError):
        print("! Review failed. Check the pin, input format, 0600 permissions and new output.",
              file=sys.stderr)
    return 2
