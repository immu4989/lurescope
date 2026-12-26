"""One bounded EmailEvents CSV reader shared by preflight and Shadow import."""

from __future__ import annotations

import csv
import io
from contextlib import contextmanager
from threading import RLock
from typing import Dict, List, Optional, Tuple

MAX_CSV_BYTES = 64 * 1024 * 1024
MAX_CSV_ROWS = 100_000
MAX_CSV_FIELD_BYTES = 256 * 1024
MAX_CSV_COLUMNS = 512
MAX_CSV_RECORD_CHARS = 4 * 1024 * 1024
_CSV_LOCK = RLock()

_ACTION_INTERVENTIONS = {"blocked", "junked", "replaced"}
_LOCATION_INTERVENTIONS = {
    "deleted items",
    "dropped",
    "failed",
    "junk folder",
    "quarantine",
}
_USER_INTERVENTIONS = {
    "blocked sender",
    "delete",
    "deleted",
    "move to junk",
    "moved to junk",
}
_EMPTY_THREATS = {"", "none", "no threats found", "unknown"}


def _line(text: str, quoted: bool) -> tuple[bool, int]:
    """Track quoting across physical lines and count only unquoted commas.

    Outside quotes, only the start of input or a comma, CR or LF can
    precede an opening quote. Inside, doubled quotes consume both marks
    without leaving the field. The cursor only advances: O(n) time and
    O(1) space. The strict CSV reader checks closing quotes and trailing junk.
    """
    cursor = commas = 0
    while (mark := text.find('"', cursor)) != -1:
        if not quoted:
            commas += text.count(",", cursor, mark)
        cursor = mark + 1
        if quoted and text.startswith('"', cursor):
            cursor += 1
            continue
        if not quoted and mark and text[mark - 1] not in ",\r\n":
            raise ValueError("Defender CSV is malformed: quote inside an unquoted field")
        quoted = not quoted
    if not quoted:
        commas += text.count(",", cursor)
    return quoted, commas


def validate_quotes(text: str) -> None:
    """Supplement strict csv parsing with the unquoted-field check."""
    _line(text, False)


def _lines(stream):
    """Bound a record before csv.reader allocates an arbitrary field list."""
    quoted = False
    chars = commas = 0
    while text := stream.readline(MAX_CSV_RECORD_CHARS - chars + 1):
        chars += len(text)
        if chars > MAX_CSV_RECORD_CHARS:
            raise ValueError("Defender CSV record exceeds the character limit")
        quoted, separators = _line(text, quoted)
        commas += separators
        if commas >= MAX_CSV_COLUMNS:
            raise ValueError("Defender CSV record exceeds the column limit")
        yield text
        if not quoted:
            chars = commas = 0


@contextmanager
def _reader(raw, field_bytes):
    # csv.field_size_limit is process-wide. Coordinate all scans using this
    # module, and restore the original even on decoder or callback failure.
    with _CSV_LOCK, io.TextIOWrapper(
        io.BytesIO(raw), encoding="utf-8-sig", newline=""
    ) as stream:
        previous = csv.field_size_limit(field_bytes)
        try:
            yield csv.DictReader(_lines(stream), strict=True)
        except UnicodeDecodeError:
            raise ValueError("Defender CSV must be UTF-8") from None
        except csv.Error as exc:
            raise ValueError(f"Defender CSV is malformed: {exc}") from exc
        finally:
            csv.field_size_limit(previous)


def _identifier(kind: str, value: object) -> Optional[str]:
    if not isinstance(value, str):
        return None
    normalized = value.strip().casefold()
    if not normalized:
        return None
    return f"{kind}:{normalized}"


def _normalized(value: object) -> str:
    return " ".join(str(value or "").strip().casefold().split())


def _event_signals(row: Dict[str, str]) -> Tuple[str, ...]:
    signals: List[str] = []
    threats = _normalized(row.get("ThreatTypes"))
    if threats not in _EMPTY_THREATS:
        signals.append("threat_classified")
    actions = {
        _normalized(row.get("DeliveryAction")),
        _normalized(row.get("LatestDeliveryAction")),
    }
    if actions & _ACTION_INTERVENTIONS:
        signals.append("delivery_action_intervened")
    locations = {
        _normalized(row.get("DeliveryLocation")),
        _normalized(row.get("LatestDeliveryLocation")),
    }
    if locations & _LOCATION_INTERVENTIONS:
        signals.append("delivery_location_intervened")
    if _normalized(row.get("UserLevelAction")) in _USER_INTERVENTIONS:
        signals.append("user_action_intervened")
    return tuple(signals)


def scan(raw: bytes, visit, *, max_rows: int = MAX_CSV_ROWS,
         field_bytes: int = MAX_CSV_FIELD_BYTES) -> tuple[bool, bool]:
    """Visit records as they validate; callers must discard results on failure.

    A malformed later row may fail after earlier visits. Keep visits local,
    without external side effects, and publish only after scan returns.
    """
    if len(raw) > MAX_CSV_BYTES:
        raise ValueError("Defender CSV exceeds the byte limit")
    with _reader(raw, field_bytes) as reader:
        headers = reader.fieldnames
        if not headers or any(not header.strip() for header in headers):
            raise ValueError("Defender CSV has an empty or missing header")
        if any(len(header.encode("utf-8")) > field_bytes for header in headers):
            raise ValueError("Defender CSV header exceeds the field byte limit")
        if len(headers) != len(set(headers)):
            raise ValueError("Defender CSV contains duplicate column names")
        has_network = "NetworkMessageId" in headers
        has_internet = "InternetMessageId" in headers
        if not (has_network or has_internet):
            raise ValueError(
                "Defender CSV needs NetworkMessageId or InternetMessageId for offline pairing"
            )
        if "ThreatTypes" not in headers:
            raise ValueError("Defender CSV is missing the EmailEvents ThreatTypes column")
        if not ({"DeliveryAction", "LatestDeliveryAction"} & set(headers)):
            raise ValueError("Defender CSV needs a delivery-action column")
        if not ({"DeliveryLocation", "LatestDeliveryLocation"} & set(headers)):
            raise ValueError("Defender CSV needs a delivery-location column")

        seen = False
        for row_number, row in enumerate(reader, 2):
            if row_number > max_rows + 1:
                raise ValueError(f"Defender CSV exceeds the {max_rows} row safety limit")
            if None in row:
                raise ValueError(f"Defender CSV row {row_number} has more fields than headers")
            if None in row.values():
                raise ValueError(f"Defender CSV row {row_number} has fewer fields than headers")
            # csv.field_size_limit counts characters; the import limit is bytes.
            if any(len(cell.encode("utf-8")) > field_bytes for cell in row.values()):
                raise ValueError(f"Defender CSV row {row_number} exceeds the field byte limit")
            identifiers = tuple(
                value
                for value in (
                    _identifier("network", row.get("NetworkMessageId")),
                    _identifier("internet", row.get("InternetMessageId")),
                )
                if value is not None
            )
            if not identifiers:
                raise ValueError(f"Defender CSV row {row_number} has no message identifier")
            visit(row_number, row, identifiers)
            seen = True
    if not seen:
        raise ValueError("Defender CSV contains no data rows")
    return has_network, has_internet
