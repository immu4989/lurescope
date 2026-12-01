"""No real browser, network, credentials or provider calls are needed."""

import asyncio
import json
import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from lurescope.browser_boundary import BrowserRequestBoundary, configured_browser_boundary


async def exercise(headers, *, method="POST", scheme="http", path="/score", **settings):
    output, entered = [], []

    async def receive():
        pytest.fail("browser admission must not consume a rejected upload")

    async def send(message):
        output.append(message)

    async def downstream(scope, receive, send):
        entered.append(scope)
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"Cache-Control", b"public, max-age=3600"),
                    (b"cache-control", b"private"),
                    (b"Expires", b"future"),
                    (b"pragma", b"cache"),
                    (b"x-content-type-options", b"unsafe"),
                    (b"referrer-policy", b"unsafe-url"),
                    (b"vary", b"Accept"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"synthetic"})

    app = BrowserRequestBoundary(downstream, **settings)
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "scheme": scheme,
        "path": path,
        "headers": headers,
    }
    await app(scope, receive, send)
    return output, entered


@pytest.mark.parametrize(
    "host",
    [
        b"localhost",
        b"LOCALHOST:8000",
        b"127.0.0.1:8000",
        b"[::1]",
        b"[0:0:0:0:0:0:0:1]:8000",
    ],
)
def test_loopback_authorities_work_without_browser_metadata(host):
    output, entered = asyncio.run(exercise([(b"host", host)]))
    assert output[0]["status"] == 200 and entered


@pytest.mark.parametrize(
    "headers",
    [
        [],
        [(b"host", b"unconfigured.example.invalid")],
        [(b"host", b"localhost.evil.invalid")],
        [(b"host", b"notlocalhost")],
        [(b"host", b"localhost"), (b"Host", b"localhost")],
        [(b"host", b"unconfigured.invalid"), (b"x-forwarded-host", b"localhost")],
        [(b"host", b"localhost@unconfigured.invalid")],
        [(b"host", b"localhost:0")],
        [(b"host", b"localhost:65536")],
        [(b"host", b"localhost:")],
        [(b"host", b"localhost/path")],
        [(b"host", b"localhost.")],
        [(b"host", b"localhost\\evil")],
        [(b"host", b"localhost,localhost")],
        [(b"host", b" localhost")],
        [(b"host", b"localhost\r\n")],
        [(b"host", b"localhost\xff")],
        [(b"host", b"localhost%00")],
        [(b"host", b"::1")],
        [(b"host", b"[::1%lo0]")],
        [(b"host", b"[::1]junk")],
        [(b"host", b"[::1")],
        [(b"host", b"l" * 301)],
    ],
)
def test_host_rejection_precedes_body_and_route(headers):
    output, entered = asyncio.run(exercise(headers))
    assert output[0]["status"] == 400 and not entered
    assert dict(output[0]["headers"])[b"cache-control"] == b"no-store"
    assert json.loads(output[1]["body"]) == {"detail": "request host is not allowed"}


@pytest.mark.parametrize(
    "origin,host,scheme",
    [
        (b"http://localhost", b"localhost:80", "http"),
        (b"http://localhost:8000", b"LOCALHOST:8000", "http"),
        (b"https://localhost:443", b"localhost", "https"),
        (b"http://[::1]:8000", b"[0:0:0:0:0:0:0:1]:8000", "http"),
    ],
)
def test_same_origin_uses_scheme_normalized_host_and_effective_port(origin, host, scheme):
    output, entered = asyncio.run(exercise([(b"host", host), (b"origin", origin)], scheme=scheme))
    assert output[0]["status"] == 200 and entered


@pytest.mark.parametrize(
    "origin",
    [
        b"https://untrusted.example.invalid",
        b"null",
        b"http://localhost:8001",
        b"https://localhost:8000",
        b"http://127.0.0.1:8000",
        b"http://localhost:8000/",
        b"http://localhost:8000?query=private",
        b"http://localhost:8000#fragment",
        b"http://user@localhost:8000",
        b"http://localhost:8000 http://evil.invalid",
        b"http://localhost:8000\xff",
        b"file://localhost:8000",
        b"",
        b"http://*.localhost:8000",
    ],
)
def test_unsafe_origin_rejection_is_exact_not_prefix_or_same_site(origin):
    output, entered = asyncio.run(exercise([(b"host", b"localhost:8000"), (b"origin", origin)]))
    assert output[0]["status"] == 403 and not entered
    assert json.loads(output[1]["body"]) == {"detail": "request origin is not allowed"}


@pytest.mark.parametrize("header", [b"origin", b"sec-fetch-site"])
def test_duplicate_browser_headers_fail_closed(header):
    output, entered = asyncio.run(
        exercise([(b"host", b"localhost"), (header, b"a"), (header, b"b")])
    )
    assert output[0]["status"] == 400 and not entered


@pytest.mark.parametrize(
    "site", [b"same-site", b"cross-site", b"unknown", b"", b"same-origin,none"]
)
def test_fetch_metadata_blocks_untrusted_browser_requests_without_origin(site):
    output, entered = asyncio.run(exercise([(b"host", b"localhost"), (b"sec-fetch-site", site)]))
    assert output[0]["status"] == 403 and not entered


def test_explicit_cross_origin_permission_is_not_cors_or_authentication():
    headers = [
        (b"host", b"api.example.invalid"),
        (b"origin", b"https://ui.example.invalid"),
        (b"sec-fetch-site", b"cross-site"),
    ]
    output, entered = asyncio.run(
        exercise(
            headers,
            scheme="https",
            allowed_hosts=("api.example.invalid",),
            trusted_origins=("https://ui.example.invalid",),
        )
    )
    assert output[0]["status"] == 200 and entered
    assert b"access-control-allow-origin" not in dict(output[0]["headers"])
    headers[1] = (b"origin", b"https://ui.example.invalid.attacker.invalid")
    output, entered = asyncio.run(
        exercise(
            headers,
            scheme="https",
            allowed_hosts=("api.example.invalid",),
            trusted_origins=("https://ui.example.invalid",),
        )
    )
    assert output[0]["status"] == 403 and not entered


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS"])
def test_safe_requests_remain_subject_to_host_admission(method):
    headers = [(b"host", b"localhost"), (b"origin", b"https://elsewhere.invalid")]
    output, entered = asyncio.run(exercise(headers, method=method))
    assert output[0]["status"] == 200 and entered
    headers[0] = (b"host", b"elsewhere.invalid")
    output, entered = asyncio.run(exercise(headers, method=method))
    assert output[0]["status"] == 400 and not entered


def test_api_response_policy_overrides_conflicting_cache_headers_without_losing_vary():
    output, _ = asyncio.run(exercise([(b"host", b"localhost")]))
    headers = output[0]["headers"]
    assert [value for key, value in headers if key.lower() == b"cache-control"] == [b"no-store"]
    assert not any(key.lower() in {b"expires", b"pragma"} for key, _ in headers)
    assert dict(headers)[b"x-content-type-options"] == b"nosniff"
    assert dict(headers)[b"referrer-policy"] == b"no-referrer"
    assert dict(headers)[b"vary"] == b"Accept"


@pytest.mark.parametrize("path", ["/", "/static/browser-engine.js"])
def test_public_static_content_keeps_its_existing_cache_policy(path):
    output, _ = asyncio.run(exercise([(b"host", b"localhost")], method="GET", path=path))
    assert (b"Cache-Control", b"public, max-age=3600") in output[0]["headers"]


@pytest.mark.parametrize(
    "name,value",
    [
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", "*"),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", "*.example.invalid"),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", "localhost:8000"),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", ""),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", "localhost,LOCALHOST"),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", ",localhost"),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", "x" * 8193),
        ("LURESCOPE_HTTP_ALLOWED_HOSTS", ",".join(f"host{i}.invalid" for i in range(33))),
        ("LURESCOPE_HTTP_TRUSTED_ORIGINS", "https://ui.invalid/path"),
        ("LURESCOPE_HTTP_TRUSTED_ORIGINS", "null"),
        ("LURESCOPE_HTTP_TRUSTED_ORIGINS", "https://ui.invalid,https://ui.invalid:443"),
    ],
)
def test_invalid_config_fails_without_echoing_its_values(monkeypatch, name, value):
    monkeypatch.delenv("LURESCOPE_HTTP_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("LURESCOPE_HTTP_TRUSTED_ORIGINS", raising=False)
    monkeypatch.setenv(name, value)
    with pytest.raises(ValueError) as error:
        configured_browser_boundary()
    assert str(error.value) == "invalid HTTP browser-boundary configuration"


def test_default_and_explicit_configuration_is_captured_once(monkeypatch):
    monkeypatch.delenv("LURESCOPE_HTTP_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("LURESCOPE_HTTP_TRUSTED_ORIGINS", raising=False)
    assert configured_browser_boundary() == {
        "allowed_hosts": ("localhost", "127.0.0.1", "[::1]"),
        "trusted_origins": (),
    }
    monkeypatch.setenv("LURESCOPE_HTTP_ALLOWED_HOSTS", "api.example.invalid, [::1]")
    monkeypatch.setenv("LURESCOPE_HTTP_TRUSTED_ORIGINS", "https://ui.example.invalid")
    before = configured_browser_boundary()
    monkeypatch.setenv("LURESCOPE_HTTP_ALLOWED_HOSTS", "*")
    assert before["allowed_hosts"] == ("api.example.invalid", "[::1]")


def test_lifespan_is_passed_through():
    seen = []

    async def downstream(scope, receive, send):
        seen.append(scope)

    asyncio.run(BrowserRequestBoundary(downstream)({"type": "lifespan"}, None, None))
    assert seen == [{"type": "lifespan"}]


def test_integrated_app_blocks_host_origin_before_scoring_and_sets_cache_policy(monkeypatch):
    from lurescope import service
    from lurescope.app import app

    monkeypatch.setattr(service, "score", lambda *a, **k: pytest.fail("scorer must not execute"))
    with TestClient(app) as client:
        payload = {"text": "synthetic-only", "detector": "heuristic-v0"}
        for headers, status in (
            ({"Host": "untrusted.example.invalid"}, 400),
            ({"Origin": "https://untrusted.example.invalid"}, 403),
        ):
            response = client.post("/score", json=payload, headers=headers)
            assert response.status_code == status
            assert response.headers["cache-control"] == "no-store"
            assert "synthetic-only" not in response.text
        response = client.post("/score", json={"unknown": "private-example"})
        assert response.status_code == 422
        assert response.headers["cache-control"] == "no-store"
        assert "private-example" not in response.text


def test_unexpected_error_response_is_redacted_and_not_cacheable(monkeypatch):
    import lurescope.app as app_module

    def failure():
        raise RuntimeError("PRIVATE_INTERNAL_DIAGNOSTIC")

    monkeypatch.setattr(app_module, "security_status", failure)
    with TestClient(app_module.app, raise_server_exceptions=False) as client:
        response = client.get("/health")
        assert response.status_code == 500
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert "PRIVATE_INTERNAL_DIAGNOSTIC" not in response.text


@pytest.mark.parametrize(
    "header,maximum", [(b"host", 300), (b"origin", 310), (b"sec-fetch-site", 16)]
)
def test_oversized_header_is_rejected_before_text_allocation(header, maximum):
    class TooLarge(bytes):
        def decode(self, *args, **kwargs):
            pytest.fail("oversized header was decoded")

    headers = [(b"host", b"localhost")] if header != b"host" else []
    headers.append((header, TooLarge(b"x" * (maximum + 1))))
    output, entered = asyncio.run(exercise(headers))
    assert output[0]["status"] == (400 if header == b"host" else 403)
    assert not entered


@pytest.mark.parametrize("name", ["LURESCOPE_HTTP_ALLOWED_HOSTS", "LURESCOPE_HTTP_TRUSTED_ORIGINS"])
def test_invalid_browser_config_prevents_actual_application_construction(name):
    environment = dict(os.environ)
    environment.update(
        LURESCOPE_HTTP_ALLOWED_HOSTS="localhost",
        LURESCOPE_HTTP_TRUSTED_ORIGINS="https://ui.example.invalid",
    )
    environment[name] = "PRIVATE_INVALID_CONFIG/path"
    result = subprocess.run(
        [sys.executable, "-c", "from lurescope.app import app"],
        env=environment,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode != 0
    assert "invalid HTTP browser-boundary configuration" in result.stderr
    assert "PRIVATE_INVALID_CONFIG" not in result.stdout + result.stderr
