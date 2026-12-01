"""Bounded interpretation of *asserted* Authentication-Results, never trust.

Recognizes version-1 method/result clauses with comments and quoted values.
This conservative subset is not a full RFC validator or an authentication engine.
Unsupported/malformed headers produce an explicit inspection gap, not a pass.
"""

from __future__ import annotations

import re

MAX_HEADER_CHARS = 16 * 1024
MAX_TOTAL_CHARS = 256 * 1024
MAX_HEADERS = 1024
MAX_COMMENT_DEPTH = 32
_KEYWORD = r"[A-Za-z0-9][A-Za-z0-9-]*"
_QUOTED = r'"(?:[^"\\]|\\.)*"'
_TOKEN = r'[^\x00-\x20\x7f-\x9f()<>@,;:\\"/\[\]?=]+'
_BARE_PROPERTY = r'[^\x00-\x20\x7f-\x9f"();=\\]+'
_VALUE = rf"(?:{_QUOTED}|{_TOKEN})"
_PROPERTY_VALUE = rf"(?:{_QUOTED}(?:@{_BARE_PROPERTY})?|{_BARE_PROPERTY})"
_SERVICE = re.compile(rf"{_VALUE}(?:[ \t]+(?P<version>[0-9]+))?\Z")
_METHOD = re.compile(
    rf"(?P<method>{_KEYWORD})[ \t]*(?:/[ \t]*(?P<version>[0-9]+)[ \t]*)?"
    rf"=[ \t]*(?P<result>{_KEYWORD})(?=[ \t]|$)"
)
_PROPERTY = re.compile(
    rf"(?P<name>reason|{_KEYWORD}[ \t]*\.[ \t]*{_KEYWORD})[ \t]*="
    rf"[ \t]*{_PROPERTY_VALUE}(?=[ \t]|$)", re.IGNORECASE | re.ASCII,
)


def _clauses(value):
    """Split only structural semicolons; replace comments with token separation."""
    # A legal folded newline is whitespace. Bare CR/LF and other controls are not.
    value = re.sub(r"\r?\n[ \t]+", " ", value)
    if any((ord(char) < 32 and char != "\t") or 127 <= ord(char) <= 159
           or 0xD800 <= ord(char) <= 0xDFFF for char in value):
        raise ValueError("unsupported authentication header characters")
    clauses, current = [], []
    depth = 0
    quoted = escaped = False
    for char in value:
        if escaped:
            if not depth:
                current.append(char)
            escaped = False
        elif char == "\\" and (depth or quoted):
            if not depth:
                current.append(char)
            escaped = True
        elif depth:
            if char == "(":
                depth += 1
                if depth > MAX_COMMENT_DEPTH:
                    raise ValueError("authentication comment exceeds depth bound")
            elif char == ")":
                depth -= 1
        elif quoted:
            current.append(char)
            if char == '"':
                quoted = False
        elif char == '"':
            current.append(char)
            quoted = True
        elif char == "(":
            current.append(" ")
            depth = 1
        elif char in (")", "\\"):
            raise ValueError("unmatched authentication header delimiter")
        elif char == ";":
            clauses.append("".join(current).strip(" \t"))
            current = []
        else:
            current.append(char)
    if depth or quoted or escaped:
        raise ValueError("unterminated authentication header delimiter")
    clauses.append("".join(current).strip(" \t"))
    return clauses


def _header_failures(value):
    clauses = _clauses(value)
    if len(clauses) < 2:
        raise ValueError("authentication header lacks service or result")
    service = _SERVICE.fullmatch(clauses[0])
    if service is None or service["version"] not in (None, "1"):
        raise ValueError("unsupported authentication service/version syntax")
    if len(clauses) == 2 and clauses[1].lower() == "none":
        return set()
    failures = set()
    for clause in clauses[1:]:
        method = _METHOD.match(clause)
        if method is None or method["version"] not in (None, "1"):
            raise ValueError("unsupported authentication method/result syntax")
        position = method.end()
        properties = 0
        while position < len(clause):
            while position < len(clause) and clause[position] in " \t":
                position += 1
            if position == len(clause):
                break
            item = _PROPERTY.match(clause, position)
            if item is None or (item["name"].lower() == "reason" and properties):
                raise ValueError("unsupported authentication property syntax")
            properties += 1
            position = item.end()
        if (method["method"].lower() in {"spf", "dkim", "dmarc"}
                and method["result"].lower() == "fail"):
            failures.add(method["method"].lower())
    return failures


def reported_failures(values):
    """Return (sorted method assertions, incomplete interpretation flag).

    Never infer gateway trust, authenticate a sender, or treat a pass assertion
    as evidence to lower risk. Failure assertions from a malformed/unsupported
    header are discarded together; separately parsed headers remain independent.
    """
    if not isinstance(values, (list, tuple)) or len(values) > MAX_HEADERS:
        return [], True
    if any(not isinstance(value, str) or len(value) > MAX_HEADER_CHARS for value in values):
        return [], True
    if sum(map(len, values)) > MAX_TOTAL_CHARS:
        return [], True
    failed, incomplete = set(), False
    for value in values:
        try:
            failed.update(_header_failures(value))
        except ValueError:
            incomplete = True
    return sorted(failed), incomplete
