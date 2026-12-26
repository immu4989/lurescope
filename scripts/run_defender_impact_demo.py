"""Compare one synthetic Defender import before and after two offline reviews.

The third message has neither an EmailEvents match nor a review. Ranges describe
these three messages only. Local pins demonstrate replay, not provenance.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from lurescope import defender, defender_impact, shadow
from lurescope.audit_io import _digest, _encode
from lurescope.local_io import read_regular_file
from lurescope.unrouted_cli import _Once, _path, _PrivateParser

_EVENTS = b"""InternetMessageId,ThreatTypes,DeliveryAction,DeliveryLocation
<payment@example.invalid>,,Delivered,Inbox/Folder
<agenda@example.invalid>,Spam,Junked,Junk folder
"""

_MESSAGES = {
    "payment": b"""From: billing@example.invalid
Reply-To: accounts@other.invalid
Subject: Payment change

Urgent: verify the new wire payment account today.
""",
    "agenda": b"""From: projects@example.invalid
Subject: Tuesday planning agenda

The planning meeting remains Tuesday at 10 AM. Please add agenda items to the project notes.
""",
    "unmatched": b"""From: rooms@example.invalid
Subject: Room booking

The conference room is reserved for Wednesday at noon.
""",
}


def _import_synthetic(bundle: Path) -> dict[str, str]:
    with TemporaryDirectory(dir=bundle.parent) as folder:
        export = Path(folder) / "EmailEvents.csv"
        shadow._write_new(export, _EVENTS)
        messages = []
        for name, content in _MESSAGES.items():
            path = Path(folder) / f"{name}.eml"
            shadow._write_new(path, f"Message-ID: <{name}@example.invalid>\n".encode() + content)
            messages.append(path)
        result = defender.import_defender_shadow(export, messages, bundle, input_format="eml")
    run = result["run"]
    if (run.failed_count or len(run.inbox.items) != len(_MESSAGES)
            or result["import"]["matched_message_count"] != 2):
        raise ValueError("unexpected synthetic import")
    return {Path(item.source).stem: item.case_id for item in run.inbox.items}


def run(output: Path) -> dict:
    output = Path(output)
    if any(parent.is_symlink() for parent in output.parents) or os.getenv("LURESCOPE_POLICY_PATH"):
        raise ValueError("expected a trusted workspace without a deployment policy")
    output.mkdir(mode=0o700)
    bundle = output / "bundle"
    cases = _import_synthetic(bundle)
    imported = read_regular_file(bundle / "defender-import.json", maximum=256 * 1024, private=True)
    import_pin = _digest(imported)
    pending_pin = _digest(b"")
    pending = defender_impact.build_impact(
        bundle, expected_import_sha256=import_pin, expected_labels_sha256=pending_pin,
    )

    # Fixture truth is independent of either detector's decision.
    shadow.append_analyst_label(bundle, cases["payment"], "fraud", "confirmed_external")
    shadow.append_analyst_label(bundle, cases["agenda"], "benign", "known_legitimate")
    labels = read_regular_file(
        bundle / "analyst-labels.jsonl", maximum=shadow.MAX_LABEL_BYTES, private=True,
    )
    reviewed_pin = _digest(labels)
    reviewed = defender_impact.build_impact(
        bundle, expected_import_sha256=import_pin, expected_labels_sha256=reviewed_pin,
    )
    shadow._write_new(output / "pins.json", _encode({
        "import_sha256": import_pin,
        "pending_labels_sha256": pending_pin,
        "reviewed_labels_sha256": reviewed_pin,
    }))
    return {"pending": pending, "reviewed": reviewed}


def main(argv=None) -> int:
    parser = _PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--out", type=_path, action=_Once, required=True, metavar="NEW_DIRECTORY")
    try:
        args = parser.parse_args(argv)
        result = run(args.out)
    except Exception:
        # Never echo private paths, pins or partial results.
        parser.exit(2, "synthetic Defender impact failed; use --out with a new directory\n")
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
