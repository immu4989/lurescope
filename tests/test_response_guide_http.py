"""Standalone guides and worksheets are revalidating workbench assets."""

from html.parser import HTMLParser
from importlib.resources import files

import pytest
from fastapi.testclient import TestClient

from lurescope import service
from lurescope.app import app

GUIDE = "static/response.html"


class _GuideLink(HTMLParser):
    def __init__(self, asset):
        super().__init__()
        self.asset = asset
        self.found = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            href = (dict(attrs).get("href") or "").removeprefix("./")
            if href == self.asset or (self.asset == GUIDE and href in (
                GUIDE + "#english", GUIDE + "#espanol"
            )):
                self.found = True


@pytest.mark.parametrize("asset", [GUIDE, "static/referrals.html", "static/review.html"])
def test_response_guide_is_linked_and_served_without_detector_or_state(
    monkeypatch, tmp_path, asset,
):
    def forbid_detector(*args, **kwargs):
        pytest.fail("static requests must not load a detector")

    monkeypatch.setattr(service, "_detector", forbid_detector)
    monkeypatch.setattr(app, "state", object())  # No application state to read or populate.
    monkeypatch.chdir(tmp_path)
    with TestClient(app, follow_redirects=False) as client:
        index = client.get("/")
        assert index.status_code == 200
        link = _GuideLink(asset)
        link.feed(index.text)
        assert link.found, "expected a relative guide link on the workbench"

        guide = client.get("/" + asset)
        assert guide.status_code == 200
        assert guide.headers["content-type"].split(";")[0] == "text/html"
        assert guide.content == files("lurescope").joinpath(asset).read_bytes()
        assert guide.headers["cache-control"] == "no-cache"
        cached = client.get("/" + asset, headers={"If-None-Match": guide.headers["etag"]})
        assert cached.status_code == 304
        assert cached.content == b""
        assert cached.headers["cache-control"] == "no-cache"
        assert all("set-cookie" not in r.headers for r in (index, guide, cached))

    assert not list(tmp_path.iterdir())
