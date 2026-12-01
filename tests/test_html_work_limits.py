"""All-or-error cumulative HTML work limits, before any scoring or proof."""

from email.message import EmailMessage

import pytest

from lurescope import service, triage


def email(html):
    return b"Subject: Synthetic\nContent-Type: text/html; charset=utf-8\n\n" + html.encode()


def multipart(bodies, *, attachment=False):
    message = EmailMessage()
    message["Subject"] = "Synthetic"
    message.make_mixed()
    for body in bodies:
        part = EmailMessage()
        part.set_content(body, subtype="html", charset="utf-8", cte="8bit")
        if attachment:
            part.add_header("Content-Disposition", "attachment", filename="synthetic.html")
        message.attach(part)
    return message.as_bytes()


def test_html_input_budget_stops_before_parser_feed(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_CHARS", 10, raising=False)
    monkeypatch.setattr(triage._HTMLText, "feed", lambda *a: pytest.fail("parser feed reached"))
    with pytest.raises(triage.EmailTooComplex, match="HTML input"):
        triage.parse_email(email("x" * 11))


def test_html_character_budget_counts_decoded_characters_not_encoded_bytes(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_CHARS", 5, raising=False)
    assert triage.parse_email(email("東京東京東")).body == "東京東京東"
    with pytest.raises(triage.EmailTooComplex, match="HTML input"):
        triage.parse_email(email("東京東京東京"))


def test_html_budget_is_shared_across_mime_parts(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_CHARS", 10, raising=False)
    # set_content appends one decoded newline to each body: six chars apiece.
    with pytest.raises(triage.EmailTooComplex, match="HTML input"):
        triage.parse_email(multipart(["12345", "67890"]))


@pytest.mark.parametrize("body", ["<p>notes</p>", "<!--comment--><p>notes</p>", "<p/>notes"])
def test_html_callback_budget_is_enforced(monkeypatch, body):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_EVENTS", 2, raising=False)
    with pytest.raises(triage.EmailTooComplex, match="HTML event"):
        triage.parse_email(email(body))


def test_html_attribute_budget_counts_duplicates_and_spans_tags(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_ATTRIBUTES", 3, raising=False)
    with pytest.raises(triage.EmailTooComplex, match="HTML attribute"):
        triage.parse_email(email("<a x x><img alt y>notes"))


def test_html_url_budget_counts_before_deduplication_and_across_parts(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_URLS", 1, raising=False)
    link = "<a href='https://example.invalid/'>notes</a>"
    with pytest.raises(triage.EmailTooComplex, match="HTML URL"):
        triage.parse_email(multipart([link, link]))


def test_uninspected_attachment_is_not_parsed_as_html_body(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_CHARS", 5, raising=False)
    parsed = triage.parse_email(multipart(["x" * 50], attachment=True))
    assert parsed.attachments == ["synthetic.html"]
    assert parsed.body == ""


def test_over_budget_html_stops_before_scoring_and_does_not_poison_next_call(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_EVENTS", 3, raising=False)
    monkeypatch.setattr(service, "score", lambda *a, **k: pytest.fail("scoring reached"))
    with pytest.raises(triage.EmailTooComplex, match="HTML event"):
        triage.triage_email(email("<p>notes</p><img>"), "heuristic-v0")
    assert triage.parse_email(email("<p>notes</p>")).body == "notes"


def test_documented_html_limits_are_finite_and_explicit():
    assert triage.MAX_EMAIL_HTML_CHARS == 262144
    assert triage.MAX_EMAIL_HTML_EVENTS == 8192
    assert triage.MAX_EMAIL_HTML_ATTRIBUTES == 16384
    assert triage.MAX_EMAIL_HTML_URLS == 1024


@pytest.mark.parametrize("kind", ["input", "event", "attribute", "URL"])
def test_real_limit_boundary_and_first_excess(kind):
    limit = {"input": triage.MAX_EMAIL_HTML_CHARS, "event": triage.MAX_EMAIL_HTML_EVENTS,
             "attribute": triage.MAX_EMAIL_HTML_ATTRIBUTES, "URL": triage.MAX_EMAIL_HTML_URLS}[kind]

    def render(count):
        if kind == "input":
            return "x" * count
        if kind == "event":
            return "<!--x-->" * count
        if kind == "attribute":
            return "<div" + " x" * count + ">notes"
        return "<a href='https://example.invalid/'>x</a>" * count

    triage.parse_email(email(render(limit)))
    with pytest.raises(triage.EmailTooComplex, match="HTML " + kind):
        triage.parse_email(email(render(limit + 1)))


@pytest.mark.parametrize("markup", [
    "<!--x-->", "<!DOCTYPE html>", "<?synthetic?>", "<![CDATA[x]]>",
])
def test_non_text_markup_still_consumes_event_budget(markup, monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_EVENTS", 1)
    with pytest.raises(triage.EmailTooComplex, match="HTML event"):
        triage.parse_email(email(markup + "notes"))


def test_attribute_budget_is_shared_across_html_parts(monkeypatch):
    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_ATTRIBUTES", 3)
    with pytest.raises(triage.EmailTooComplex, match="HTML attribute"):
        triage.parse_email(multipart(["<p a b>notes</p>"] * 2))


def test_budget_is_per_message_even_after_failure_in_parallel(monkeypatch):
    from concurrent.futures import ThreadPoolExecutor

    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_EVENTS", 3)

    def parse_pair(_index):
        with pytest.raises(triage.EmailTooComplex):
            triage.parse_email(email("<p>notes</p><img>"))
        return triage.parse_email(email("<p>notes</p>")).body

    with ThreadPoolExecutor(max_workers=4) as executor:
        assert list(executor.map(parse_pair, range(12))) == ["notes"] * 12


@pytest.mark.parametrize("endpoint", ["/triage/email", "/proof/email"])
def test_budget_failure_returns_no_partial_api_decision(endpoint, monkeypatch):
    from fastapi.testclient import TestClient

    from lurescope.app import app

    monkeypatch.setattr(triage, "MAX_EMAIL_HTML_EVENTS", 2)
    monkeypatch.setattr(service, "score", lambda *a, **k: pytest.fail("scoring reached"))
    with TestClient(app) as client:
        response = client.post(endpoint, json={
            "raw_email": email("<p>synthetic-private-marker</p>").decode(),
            "detector": "heuristic-v0",
        })
    assert response.status_code == 400
    assert set(response.json()) == {"detail"}
    assert "synthetic-private-marker" not in response.text
