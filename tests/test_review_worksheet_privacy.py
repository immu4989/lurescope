"""Static privacy and accessibility checks for the offline staffing worksheet."""

import re
from pathlib import Path

import pytest
from test_referral_worksheet_privacy import ATTRS, Worksheet

SHEET = Path(__file__).resolve().parents[1] / "lurescope/static/review.html"


class ReviewWorksheet(Worksheet):
    """Keep the referral worksheet's passive markup rules, plus a paste field."""

    def handle_starttag(self, tag, attrs):
        if tag != "textarea":
            return super().handle_starttag(tag, attrs)
        allowed = ATTRS | {
            "rows", "cols", "wrap", "maxlength", "required", "placeholder", "name",
            "autocomplete", "autocapitalize", "autocorrect", "spellcheck",
        }
        assert len(dict(attrs)) == len(attrs)
        for name, _ in attrs:
            assert name in allowed or name.startswith("aria-"), name
        self.tree.start(tag, dict(attrs))


@pytest.fixture(scope="module")
def page():
    parser = ReviewWorksheet()
    parser.feed(SHEET.read_text(encoding="utf-8"))
    parser.close()
    return parser.tree.close()


def test_in_document_policies_apply_before_content(page):
    head = page.find("head")
    assert list(page.iter("meta")) == head.findall("meta")
    policy, = head.findall("meta[@http-equiv]")
    assert policy.get("http-equiv").lower() == "content-security-policy"
    assert "name" not in policy.attrib
    assert [m.get("content") for m in head if m.get("name", "").lower() == "referrer"] == [
        "no-referrer"
    ]
    for el in page.iter():
        if el is policy:
            break
        assert el.tag not in {"style", "script", "body"}

    directives = [d.split() for d in policy.get("content").lower().split(";") if d.strip()]
    assert sorted(directives) == sorted([
        [name, "'none'"] for name in ("default-src", "connect-src", "form-action", "base-uri")
    ] + [[name, "'unsafe-inline'"] for name in ("script-src", "style-src")])


def test_no_external_assets_network_or_persistent_state(page):
    for style in page.iter("style"):
        css = re.sub(r"/\*.*?\*/", "", style.text or "", flags=re.S)
        assert not re.search(r"\\|@import|(?:url|src|image|image-set|expression)\s*\(", css, re.I)
    urls = r"\b(?:https?|wss?|data|mailto|javascript|blob|file):"
    assert not re.search(urls, " ".join(page.itertext()), re.I)
    assert [s.get("id") for s in page.iter("script")] == ["reviewCore", "reviewUI"]
    forbidden = (
        r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|navigator|Worker|"
        r"SharedWorker|RTCPeerConnection|WebTransport|postMessage|BroadcastChannel|Image|Audio|"
        r"URL|location|history|open|localStorage|sessionStorage|indexedDB|cookie|cookieStore|"
        r"caches|openDatabase|clipboard|Blob|FileReader|FormData|show\w*Picker|console|"
        r"alert|prompt|import|require|eval|Function|WebAssembly)\b"
    )
    for script in page.iter("script"):
        assert not re.findall(forbidden, script.text)
        # Unlike the pagehide listener, window.name can persist across loads.
        assert not re.search(r"\b(?:window|globalThis|self)\s*\.\s*name\b", script.text)


def test_only_ui_accesses_dom_and_renders_text(page):
    core, ui = page.iter("script")
    assert not re.search(r"\b(?:document|window)\s*(?:\.\s*\w|\[)", core.text)
    assert re.search(r"\b(?:textContent|createTextNode|innerText)\b", ui.text)
    unsafe = (
        r"\b(?:innerHTML|outerHTML|insertAdjacentHTML|setHTML|setHTMLUnsafe|DOMParser|"
        r"createContextualFragment|setAttribute(?:NS)?|createElementNS|srcdoc|"
        r"setTimeout|setInterval)\b|\.\s*(?:write|writeln|src|href|action)\b"
    )
    for script in (core, ui):
        assert not re.findall(unsafe, script.text)
        assert not re.search(
            r"""\bcreateElement\s*\(\s*["'`](?:script|style|iframe|img|link|form|input)\b""",
            script.text, re.I,
        )


def _text(el):
    return "".join(el.itertext()).strip() if el is not None else ""


def test_controls_have_labels_and_disable_autofill(page):
    assert page.tag == "html" and page.get("lang") == "en"
    assert _text(page.find("head/title")) and _text(page.find(".//h1"))
    ids = [el.get("id") for el in page.iter() if "id" in el.attrib]
    assert all(ids) and len(ids) == len(set(ids))
    assert [el.get("id") for el in page.iter("textarea")] == ["counts"]
    assert {el.get("id") for el in page.iter("input")} == {"within", "extra"}
    assert {el.get("id") for el in page.iter("button")} == {"calculate", "example", "clear"}
    for field in [*page.iter("input"), *page.iter("textarea")]:
        labels = [
            label for label in page.iter("label")
            if label.get("for") == field.get("id")
            or ("for" not in label.attrib and field in label.iter())
        ]
        assert any(_text(label) for label in labels), field.get("id")
        assert field.get("autocomplete") == "off"
        assert field.get("spellcheck") == "false"
        if field.tag == "input":
            assert field.get("type", "text") == "text" and field.get("inputmode") == "numeric"
            assert re.fullmatch(r"[0-9]*", field.get("value", ""))
        else:
            assert re.fullmatch(r"[0-9, \t\r\n]*", field.text or "")
    for button in page.iter("button"):
        assert _text(button) or button.get("aria-label", "").strip()


def test_keyboard_access_live_regions_and_schedule(page):
    by_id = {el.get("id"): el for el in page.iter() if "id" in el.attrib}
    for key, role in (("status", "status"), ("error", "alert")):
        assert by_id[key].get("role") == role
        assert by_id[key].get("aria-live") != "off"
    for el in page.iter():
        for name in ("aria-describedby", "aria-labelledby"):
            for target in el.get(name, "").split():
                assert target in by_id and _text(by_id[target]), target
        if el.tag in {"input", "textarea", "button"}:
            assert el.get("tabindex", "0") == "0"
        if "hidden" in el.attrib or el.get("aria-hidden") == "true":
            for child in el.iter():
                assert child.tag not in {"input", "textarea", "button"}
                assert child.get("id") not in {"status", "error"}

    table, = [t for t in page.iter("table") if by_id["schedule"] in t.iter("tbody")]
    assert _text(table.find("caption"))
    headers = table.findall("thead//th")
    assert headers and all(_text(h) and h.get("scope") == "col" for h in headers)
