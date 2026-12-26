"""Offline privacy boundary of the standalone referral worksheet."""

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from test_response_guide_cli import BOOTSTRAP, _unique_fields
from test_response_guide_structure import GuideTree

ROOT = Path(__file__).resolve().parents[1]
SHEET = ROOT / "lurescope/static/referrals.html"
FIELDS = ("population", "sample", "confirmed", "unresolved", "routed_fraud",
          "routed_benign", "routed_unresolved", "confidence_bps")
TAGS = set("""
    html head meta title style body header main section article aside footer div
    h1 h2 h3 h4 h5 h6 p ul ol li dl dt dd span strong em b i small abbr br hr code
    mark sup sub kbd figure figcaption table caption thead tbody tfoot tr th td
    details summary fieldset legend label input button output noscript script
""".split())
ATTRS = set("id class lang dir title role hidden tabindex".split())
EXTRA = {
    "meta": {"charset", "name", "http-equiv", "content"},
    "input": {"type", "inputmode", "autocomplete", "spellcheck", "pattern", "maxlength",
              "required", "placeholder", "size", "autocapitalize", "autocorrect", "name", "value"},
    "label": {"for"}, "output": {"for"}, "button": {"type"},
    "th": {"scope", "colspan", "rowspan"}, "td": {"colspan", "rowspan"},
}


class Worksheet(GuideTree):
    """Like the guide, except input is also a void element."""

    def handle_starttag(self, tag, attrs):
        assert tag in TAGS, tag
        a = dict(attrs)
        assert len(a) == len(attrs), tag
        for name in a:
            assert name.startswith("aria-") or name in ATTRS | EXTRA.get(tag, set()), (tag, name)
        assert a.get("lang", "en") == "en"
        super().handle_starttag(tag, attrs)
        if tag == "input":
            self.tree.end(tag)

    def handle_startendtag(self, tag, attrs):
        assert tag in {"meta", "br", "hr", "input"}
        self.handle_starttag(tag, attrs)


@pytest.fixture(scope="module")
def page():
    parser = Worksheet()
    parser.feed(SHEET.read_text(encoding="utf-8"))
    parser.close()
    root = parser.tree.close()
    assert [s.attrib for s in root.iter("script")] == [{"id": "referralCore"}, {"id": "referralUI"}]
    return root


def test_english_numeric_controls_and_natural_tab_order(page):
    assert page.tag == "html" and page.get("lang") == "en"
    ids = [el.get("id") for el in page.iter() if "id" in el.attrib]
    assert all(ids) and len(ids) == len(set(ids))
    assert {el.get("id") for el in page.iter("input")} == set(FIELDS)
    assert {el.get("id") for el in page.iter("button")} == {"calculate", "example", "clear"}
    labels = {el.get("for") for el in page.iter("label")}
    labels.update(el.get("id") for el in page.findall(".//label//input"))
    assert labels >= set(FIELDS)
    for el in page.iter("input"):
        assert el.get("type", "text") == "text" and el.get("inputmode") == "numeric"
        assert el.get("autocomplete") == "off"
        assert re.fullmatch(r"(?:0|[1-9][0-9]*)?", el.get("value", ""))
    for el in page.iter("th"):
        assert el.get("scope") in {"col", "row", "colgroup", "rowgroup"}
    for el in page.iter():
        if el.get("id") == "heading":
            assert el.tag == "h2" and el.get("tabindex") == "-1"
        else:
            assert el.get("tabindex", "0") == "0"
        if "hidden" in el.attrib:
            assert not any(child.tag in {"button", "input"} for child in el.iter())


def test_policies_precede_inline_code_and_no_asset_or_navigation_urls(page):
    head = page.find("head")
    assert list(page.iter("meta")) == head.findall("meta")
    policy, = head.findall("meta[@http-equiv]")
    assert policy.get("http-equiv").lower() == "content-security-policy"
    assert "name" not in policy.attrib
    assert [m.get("content") for m in head if m.get("name", "").lower() == "referrer"] == [
        "no-referrer"
    ]
    directives = [part.split() for part in policy.get("content").split(";") if part.strip()]
    assert sorted(directives) == sorted([
        [name, "'none'"] for name in ("default-src", "base-uri", "form-action", "connect-src")
    ] + [[name, "'unsafe-inline'"] for name in ("style-src", "script-src")])
    elements = list(page.iter())
    assert elements.index(policy) < min(i for i, el in enumerate(elements)
                                        if el.tag in {"style", "script", "body"})
    css = re.sub(r"/\*.*?\*/", "", head.findtext("style", ""), flags=re.S)
    assert css.strip() and len(list(page.iter("style"))) == 1
    assert not re.search(r"\\|@import|(?:url|src|image|image-set|expression)\s*\(", css, re.I)
    text = " ".join(page.itertext())
    assert not re.search(r"\b(?:https?|data|mailto|javascript|blob|file):", text, re.I)


def test_only_the_ui_can_access_the_page_and_neither_script_can_send_or_save(page):
    core, ui = page.iter("script")
    for script in (core, ui):
        source = re.sub(r"//[^\n]*|/\*.*?\*/", "", script.text, flags=re.S)
        assert re.match(r"""\s*["']use strict["']""", source)
    assert not re.search(r"\bdocument\b", core.text)
    assert not re.search(r"\bdocument\b(?!\s*\.\s*getElementById\s*\()", ui.text)
    forbidden = (
        r"\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|navigator|Worker|"
        r"SharedWorker|RTCPeerConnection|WebTransport|postMessage|BroadcastChannel|Image|Audio|URL|"
        r"window|location|history|open|localStorage|sessionStorage|indexedDB|cookie|caches|"
        r"openDatabase|clipboard|Blob|FileReader|FormData|showSaveFilePicker|console|alert|prompt|"
        r"innerHTML|outerHTML|insertAdjacentHTML|setHTMLUnsafe|DOMParser|setAttribute|"
        r"eval|Function|setTimeout|setInterval|import|require|WebAssembly)\b"
    )
    assert not re.findall(forbidden, core.text + "\n" + ui.text)


@pytest.mark.skipif(not shutil.which("node"), reason="Node is optional outside browser CI")
def test_rejected_input_is_never_rendered_even_temporarily(page):
    # Execute only the two trusted, bundled scripts. Values enter via the DOM double.
    probe = """
const assert = require("node:assert/strict"), vm = require("node:vm");
const {scripts, ids, fields} = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const writes = [];
const nodes = new Map(ids.map(id => [id, {
  value: "", hidden: id === "results", focus() {}, listeners: {},
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); },
  fire(type) { for (const fn of this.listeners[type]) fn.call(this, {type, target: this}); },
  set textContent(value) { writes.push(this.text = String(value)); },
  get textContent() { return this.text ?? ""; }
}]));
const get = id => { assert.ok(nodes.has(id), id); return nodes.get(id); };
const ctx = vm.createContext({document: {getElementById: get}},
                             {codeGeneration: {strings: false, wasm: false}});
for (const source of scripts) vm.runInContext(source, ctx);
for (const field of fields) for (const invalid of ["<private-marker>", "8734"]) {
  if (invalid === "8734" && field === "confidence_bps") continue;
  get("example").fire("click");
  assert.equal(get("results").hidden, false);
  get(field).value = invalid;
  get(field).fire("input");
  get(field).fire("change");
  get("calculate").fire("click");
  assert.ok(get("error").textContent.trim());
  assert.equal(get("results").hidden, true);
  get("clear").fire("click");
  assert.ok(fields.every(id => get(id).value === ""));
}
for (const text of writes) assert.doesNotMatch(text, /private-marker|8734/);
"""
    data = {"scripts": [el.text for el in page.iter("script")], "fields": FIELDS,
            "ids": [el.get("id") for el in page.findall(".//body//*[@id]") if el.tag != "script"]}
    result = subprocess.run([shutil.which("node"), "-e", probe], input=json.dumps(data),
                            capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, result.stderr
    assert not result.stdout and not result.stderr


def test_offline_copy_discloses_only_the_english_receipt(tmp_path):
    output = tmp_path / "private-name.html"
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", BOOTSTRAP, ROOT,
         "referral-worksheet", "--out", output.name],
        cwd=tmp_path, env={}, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert not result.stderr and list(tmp_path.iterdir()) == [output]
    raw = SHEET.read_bytes()
    assert output.read_bytes() == raw
    receipt = json.loads(result.stdout, object_pairs_hook=_unique_fields)
    assert receipt == {
        "schema": "lurescope-referral-worksheet-v1", "languages": ["en"],
        "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
    }
    assert type(receipt["bytes"]) is int
