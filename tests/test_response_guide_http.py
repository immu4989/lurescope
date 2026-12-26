"""The response guide is a passive, revalidating workbench asset."""

from html.parser import HTMLParser
from importlib.resources import files

import pytest
from fastapi.testclient import TestClient

from lurescope import service
from lurescope.app import app

GUIDE = "static/response.html"


class _GuideLink(HTMLParser):
    found = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = (dict(attrs).get("href") or "").removeprefix("./")
            if href in (GUIDE, GUIDE + "#english", GUIDE + "#espanol"):
                self.found = True


def test_response_guide_is_linked_and_served_without_detector_or_state(monkeypatch, tmp_path):
    def forbid_detector(*args, **kwargs):
        pytest.fail("static requests must not load a detector")

    monkeypatch.setattr(service, "_detector", forbid_detector)
    monkeypatch.setattr(app, "state", object())  # No application state to read or populate.
    monkeypatch.chdir(tmp_path)
    with TestClient(app, follow_redirects=False) as client:
        index = client.get("/")
        assert index.status_code == 200
        link = _GuideLink()
        link.feed(index.text)
        assert link.found, "expected a relative guide link on the workbench"

        guide = client.get("/" + GUIDE)
        assert guide.status_code == 200
        assert guide.headers["content-type"].split(";")[0] == "text/html"
        assert guide.content == files("lurescope").joinpath(GUIDE).read_bytes()
        assert guide.headers["cache-control"] == "no-cache"
        cached = client.get("/" + GUIDE, headers={"If-None-Match": guide.headers["etag"]})
        assert cached.status_code == 304
        assert cached.content == b""
        assert cached.headers["cache-control"] == "no-cache"
        assert all("set-cookie" not in r.headers for r in (index, guide, cached))

    assert not list(tmp_path.iterdir())
