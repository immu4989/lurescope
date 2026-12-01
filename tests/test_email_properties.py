"""Generated synthetic email intake; no detectors, providers or outbound work."""

import json
import socket
from dataclasses import asdict
from unittest.mock import patch

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from lurescope import service  # noqa: E402
from lurescope.triage import (  # noqa: E402
    EmailMalformed,
    EmailTooComplex,
    EmailTooLarge,
    parse_email,
)

if hypothesis.__version__ != "6.170.15":
    pytest.fail("property reference requires hypothesis==6.170.15", pytrace=False)

PROPERTIES = settings(max_examples=600, derandomize=True, database=None, deadline=None)


def _forbidden(*args, **kwargs):
    raise AssertionError("intake attempted scoring or network access")


def _check(raw):
    with (
        patch.object(service, "score", _forbidden),
        patch.object(service, "get_detector", _forbidden),
        patch.object(socket, "socket", _forbidden),
        patch.object(socket, "getaddrinfo", _forbidden),
        patch.object(socket, "create_connection", _forbidden),
    ):
        try:
            parsed = parse_email(raw)
        except (EmailMalformed, EmailTooComplex, EmailTooLarge):
            return
    encoded = json.dumps(asdict(parsed), ensure_ascii=False, allow_nan=False).encode("utf-8")
    assert json.loads(encoded) == asdict(parsed)
    assert len(parsed.inspection_gaps) == len(set(parsed.inspection_gaps))


@PROPERTIES
@given(st.binary(max_size=512))
def test_small_arbitrary_mail_has_controlled_intake(raw):
    _check(raw)


@PROPERTIES
@given(
    st.lists(
        st.sampled_from(
            [
                "<a href>",
                "<a href=''>",
                "<a href='https://example.invalid/'>",
                "</a>",
                "<img alt>",
                "<img src>",
                "<p>",
                "</p>",
                "<script>",
                "</script>",
                "<style>",
                "</style>",
                "<head>",
                "</head>",
                "notes",
                "&amp;",
                "&#0;",
                "<a href='one' href>",
                "<a href href='two'>",
                "<img alt='text' alt>",
            ]
        ),
        min_size=1,
        max_size=25,
    )
)
def test_generated_html_attribute_and_tag_sequences_are_safe(tokens):
    _check(
        b"Subject: Synthetic\nContent-Type: text/html; charset=utf-8\n\n"
        + "".join(tokens).encode("utf-8")
    )


@PROPERTIES
@given(
    st.sampled_from(["Content-Type", "Content-Disposition", "From", "To", "Subject"]),
    st.text(alphabet="abcXYZ012 ()<>@;:=?\"'\\\t", max_size=80),
)
def test_generated_structured_headers_have_controlled_intake(name, value):
    _check((name + ": " + value + "\n\nSynthetic notes").encode("ascii"))
