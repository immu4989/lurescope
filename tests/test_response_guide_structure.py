"""Offline checks for the bilingual guide's navigation, outline and printed handout."""

import re
from html.parser import HTMLParser
from pathlib import Path
from xml.etree.ElementTree import TreeBuilder

import pytest

GUIDE = Path(__file__).resolve().parents[1] / "lurescope/static/response.html"
LANGUAGES = {"english": "en", "espanol": "es"}


class GuideTree(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tree = TreeBuilder()

    def handle_starttag(self, tag, attrs):
        self.tree.start(tag, dict(attrs))
        if tag in {"meta", "br", "hr"}:
            self.tree.end(tag)

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        self.tree.end(tag)

    def handle_data(self, data):
        self.tree.data(data)


@pytest.fixture(scope="module")
def guide():
    parser = GuideTree()
    parser.feed(GUIDE.read_text(encoding="utf-8"))
    parser.close()
    return parser.tree.close()


def _text(node):
    return " ".join("".join(node.itertext()).split()).casefold()


def test_language_navigation_and_fragment_targets(guide):
    assert guide.tag == "html" and guide.get("lang") == "en"
    nav = guide.find(".//nav")
    assert nav is not None and nav.get("aria-label", "").strip()
    assert {a.get("href") for a in nav.iter("a")} >= {"#english", "#espanol"}
    ids = [node.get("id") for node in guide.iter() if node.get("id")]
    for link in guide.iter("a"):
        href = link.get("href", "")
        if href.startswith("#"):
            target = href[1:]
            assert ids.count(target) == 1, href
            assert _text(link), href
            if target in LANGUAGES:
                assert link.get("lang") == LANGUAGES[target]


@pytest.mark.parametrize(
    "anchor, payment, actions, reports",
    [
        (
            "english",
            "money",
            {"password", "personal", "remote", "work"},
            {"scams", "identity", "internet"},
        ),
        (
            "espanol",
            "dinero",
            {"contraseña", "personal", "remoto", "trabajo"},
            {"estafas", "identidad", "internet"},
        ),
    ],
)
def test_language_outline_and_topics(guide, anchor, payment, actions, reports):
    article = guide.find(f".//main/article[@id='{anchor}']")
    assert article is not None and article.get("lang") == LANGUAGES[anchor]
    headings = [node for node in article.iter() if re.fullmatch("h[1-6]", node.tag)]
    assert [node.tag for node in headings] == ["h1"] + ["h2"] * 6
    assert all(_text(node) for node in headings)
    title_id = headings[0].get("id")
    assert title_id and article.get("aria-labelledby") == title_id
    assert len(guide.findall(f".//*[@id='{title_id}']")) == 1

    urgent = article.find("section[@class='urgent']")
    cards = article.findall("div[@class='actions']/section")
    help_section = article.find("section[@class='links']")
    assert urgent is not None and help_section is not None
    assert len(cards) == 4
    for section in [urgent, *cards, help_section]:
        assert len(section.findall("h2")) == 1
        assert any(_text(p) for p in section.findall("p"))
    assert payment in _text(urgent.find("h2"))
    _assert_topics([card.find("h2") for card in cards], actions)

    entries = help_section.findall("dl/*")
    assert [node.tag for node in entries] == ["dt", "dd"] * 3
    assert all(_text(node) for node in entries)
    _assert_topics(entries[::2], reports)


def _assert_topics(labels, topics):
    # Match one localized keyword per topic without pinning copy or card order.
    seen = set()
    for label in labels:
        matches = topics.intersection(re.findall(r"\w+", _text(label)))
        assert len(matches) == 1, _text(label)
        seen.update(matches)
    assert seen == topics


def test_print_separates_languages_keeps_sections_and_shows_destinations(guide):
    css = re.sub(r"/\*.*?\*/", "", guide.findtext("head/style", ""), flags=re.S)
    # Include nested rules such as @page, but not declarations outside @media print.
    block = re.search(r"@media\s+print\s*\{((?:[^{}]|\{[^{}]*\})*)\}", css)
    assert block
    rules = re.sub(r"\s+", "", block[1])
    assert re.search(r"article\+article\{[^}]*break-before:page\b", rules)
    assert re.search(r"section\{[^}]*break-inside:avoid\b", rules)
    assert re.search(r"::after\{[^}]*content:[^;}]*attr\(href\)", rules)
