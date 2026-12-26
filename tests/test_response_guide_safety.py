"""The bundled response guide must remain a passive, standalone document."""

import re
from html.parser import HTMLParser
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[1] / "lurescope/static/response.html"
OUTGOING = {
    "https://consumer.ftc.gov/articles/what-do-if-you-were-scammed",
    "https://consumidor.ftc.gov/articulos/que-hacer-si-lo-estafaron",
    "https://reportfraud.ftc.gov/",
    "https://reportefraude.ftc.gov/",
    "https://www.identitytheft.gov/",
    "https://www.robodeidentidad.gov/",
    "https://www.ic3.gov/",
    "https://www.ic3.gov/CrimeInfo/BEC",
}
TAGS = set("""
    html head title meta style body header nav main section article aside footer div
    h1 h2 h3 h4 h5 h6 p ul ol li dl dt dd a span strong em b i small time abbr br hr
    blockquote code mark address table caption thead tbody tr th td
""".split())
ATTRS = {"id", "class", "lang", "dir", "title", "role", "aria-label", "aria-labelledby"}
EXTRA = {
    "meta": {"charset", "name", "http-equiv", "content"},
    "a": {"href", "rel", "hreflang", "target"},
    "time": {"datetime"},
    "ol": {"start"},
    "th": {"scope"},
}


class GuideParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.ids = set()
        self.fragments = set()
        self.outgoing = set()
        self.policies = {}

    def handle_starttag(self, tag, attrs):
        assert tag in TAGS, tag
        a = dict(attrs)
        assert len(attrs) == len(a), f"duplicate attribute on {tag}"
        assert a.keys() <= ATTRS | EXTRA.get(tag, set()), (tag, a)
        if "id" in a:
            assert a["id"] and a["id"] not in self.ids
            self.ids.add(a["id"])
        if tag in {"meta", "style"}:
            assert self.stack == ["html", "head"]
        if tag == "meta" and "http-equiv" in a:
            assert a["http-equiv"].lower() == "content-security-policy"
            assert "name" not in a and "csp" not in self.policies
            self.policies["csp"] = a["content"]
        if tag == "meta" and a.get("name", "").lower() == "referrer":
            assert "referrer" not in self.policies
            self.policies["referrer"] = a["content"]
        if tag == "a":
            href = a["href"]
            assert "?" not in href
            if href.startswith("#"):
                self.fragments.add(href[1:])
            else:
                assert href in OUTGOING
                assert a["rel"] == "noopener noreferrer"
                self.outgoing.add(href)
        if tag not in {"meta", "br", "hr"}:
            self.stack.append(tag)

    def handle_startendtag(self, tag, attrs):
        assert tag in {"meta", "br", "hr"}
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        assert self.stack.pop() == tag

    def handle_data(self, data):
        if self.stack and self.stack[-1] == "style":
            css = re.sub(r"/\*.*?\*/", "", data, flags=re.S)
            unsafe = r"\\|@import|https?:|data:|(?:url|src|image|image-set|expression)\s*\("
            assert not re.search(unsafe, css, re.I)


def test_response_guide_is_passive_and_links_only_to_approved_destinations():
    guide = GuideParser()
    guide.feed(GUIDE.read_text(encoding="utf-8"))
    guide.close()
    assert not guide.stack
    assert {"english", "espanol"} <= guide.fragments <= guide.ids
    assert guide.outgoing == OUTGOING
    assert guide.policies["referrer"] == "no-referrer"
    directives = {}
    for part in guide.policies["csp"].lower().split(";"):
        if part.strip():
            name, *sources = part.split()
            assert name not in directives
            directives[name] = sources
            assert sources == (["'unsafe-inline'"] if name == "style-src" else ["'none'"])
    assert {"default-src", "style-src"} <= directives.keys()
