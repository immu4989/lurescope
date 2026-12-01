"""Private fixed-cardinality telemetry and exact ASGI outcome accounting."""

import asyncio
import concurrent.futures
import json
import re
from types import SimpleNamespace

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from lurescope import http_metrics as metrics
from lurescope.browser_boundary import BrowserRequestBoundary
from lurescope.security import ApiKeyVerifier, create_api_key_verifier

KEY = "synthetic-monitoring-credential-" + "x" * 32


@pytest.fixture(scope="module")
def verifier():
    return ApiKeyVerifier.parse(create_api_key_verifier(KEY, salt=b"m" * 16))


@pytest.fixture
def registry(verifier):
    return metrics.HttpMetrics(metrics.MetricsSettings(True, verifier))


def count(registry, route="score", status="2xx", outcome="complete"):
    return registry._totals[route, status, outcome]


def exercise(registry, *, status=200, chunks=(False,), error=None, send_error=False,
             path="/score", kind="http"):
    seen = []
    async def app(scope, receive, send):
        if status is not None:
            await send({"type": "http.response.start", "status": status, "headers": []})
        for more in chunks:
            await send({"type": "http.response.body", "body": b"private body", "more_body": more})
        if error is not None:
            raise error
    async def send(message):
        seen.append(message)
        if send_error:
            raise OSError("private transport diagnostic")
    async def receive():
        pytest.fail("metrics consumed request content")
    asyncio.run(metrics.HttpMetricsBoundary(app, metrics=registry)(
        {"type": kind, "path": path, "query_string": b"secret=private", "headers": []},
        receive, send,
    ))
    return seen


@pytest.mark.parametrize("status,label", [(200, "2xx"), (302, "3xx"), (401, "4xx"),
                                          (413, "4xx"), (429, "4xx"), (502, "5xx")])
def test_completed_statuses_are_not_conflated(registry, status, label):
    exercise(registry, status=status)
    assert count(registry, status=label) == 1
    assert sum(registry._totals.values()) == 1
    assert not any(registry._active.values())


@pytest.mark.parametrize("chunks,outcome", [((), "incomplete"), ((True,), "incomplete"),
                                          ((True, True, False), "complete")])
def test_streams_count_once_and_require_final_body(registry, chunks, outcome):
    exercise(registry, chunks=chunks)
    assert count(registry, outcome=outcome) == 1
    assert registry._durations["score"][-1] == 1


@pytest.mark.parametrize("error", [RuntimeError("private failure"), asyncio.CancelledError()])
@pytest.mark.parametrize("status,chunks", [(None, ()), (200, (True,)), (200, (False,))])
def test_errors_and_cancellation_propagate_and_release_gauge(registry, error, status, chunks):
    with pytest.raises(type(error)):
        exercise(registry, status=status, chunks=chunks, error=error)
    assert count(registry, status="none" if status is None else "2xx", outcome="error") == 1
    assert not any(registry._active.values())
    assert "private failure" not in registry.render()


def test_send_failure_does_not_claim_response_start_or_completion(registry):
    with pytest.raises(OSError):
        exercise(registry, send_error=True)
    assert count(registry, status="none", outcome="error") == 1


@pytest.mark.parametrize("kind,path", [("http", "/metrics"), ("websocket", "/score"),
                                      ("lifespan", "/")])
def test_non_http_and_scrape_paths_are_not_counted(registry, kind, path):
    exercise(registry, kind=kind, path=path)
    assert sum(registry._totals.values()) == 0


def test_disabled_is_passthrough():
    registry = metrics.HttpMetrics(metrics.MetricsSettings())
    exercise(registry)
    assert sum(registry._totals.values()) == 0


def test_unknown_paths_have_constant_cardinality_and_no_private_labels(registry):
    before = set(registry._totals)
    for i in range(200):
        exercise(registry, path=f'/private/{i}/email@example.invalid?secret="\\\n')
    assert set(registry._totals) == before
    assert count(registry, route="other") == 200
    raw = registry.render()
    assert "private" not in raw and "example.invalid" not in raw and "secret" not in raw
    assert KEY not in raw


def test_histogram_uses_seconds_and_cumulative_buckets(registry):
    route = registry.enter("/score")
    registry.finish(route, "2xx", "complete", .025)
    assert registry._durations[route] == [int(.025 <= bound) for bound in metrics.BUCKETS] + [1]
    assert registry._sums[route] == .025
    assert registry.render().endswith("\n")
    assert 'le="+Inf"} 1' in registry.render()


def test_middleware_records_elapsed_monotonic_time(registry):
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "body": b""})
    async def send(message):
        pass
    async def receive():
        pytest.fail("unnecessary body read")
    boundary = metrics.HttpMetricsBoundary(app, metrics=registry)
    readings = iter((100., 100.25))
    boundary._clock = lambda: next(readings)
    asyncio.run(boundary({"type": "http", "path": "/score"}, receive, send))
    assert registry._sums["score"] == .25
    assert registry._durations["score"] == [int(.25 <= b) for b in metrics.BUCKETS] + [1]


def test_concurrent_updates_keep_exact_counts_and_nonnegative_gauges(registry):
    def update(_):
        route = registry.enter("/score")
        registry.finish(route, "2xx", "complete", .25)
        return registry.render()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        snapshots = list(pool.map(update, range(200)))
    assert count(registry) == 200
    assert registry._durations["score"][-1] == 200
    assert registry._sums["score"] == 50.
    assert not any(registry._active.values())
    assert all(not re.search(r"in_progress\{[^\n]+ -", snapshot) for snapshot in snapshots)


@pytest.mark.parametrize("enabled", ["", "true", "yes", "2", " 1", "private"])
def test_configuration_rejects_ambiguous_enablement(monkeypatch, enabled):
    monkeypatch.setenv("LURESCOPE_HTTP_METRICS", enabled)
    with pytest.raises(ValueError, match="must be 0 or 1"):
        metrics.configured_metrics()


@pytest.mark.parametrize("raw", ["", "private secret", "a" * 257])
def test_enabled_requires_bounded_dedicated_verifier(monkeypatch, raw):
    monkeypatch.setenv("LURESCOPE_HTTP_METRICS", "1")
    monkeypatch.setenv("LURESCOPE_METRICS_KEY_SCRYPT", raw)
    with pytest.raises(ValueError, match="one valid dedicated") as caught:
        metrics.configured_metrics()
    assert "private secret" not in str(caught.value)


def app_with_metrics(monkeypatch, verifier=None):
    monkeypatch.setenv("LURESCOPE_HTTP_METRICS", "1" if verifier else "0")
    if verifier:
        monkeypatch.setenv("LURESCOPE_METRICS_KEY_SCRYPT", verifier.serialize())
    app = FastAPI()
    app.add_middleware(BrowserRequestBoundary, allowed_hosts=("testserver",), trusted_origins=())
    registry = metrics.install_http_metrics(app)
    @app.get("/score")
    def score():
        return {"message": "private synthetic output"}
    return app, registry


def test_scrape_disabled_is_404_and_not_in_openapi(monkeypatch):
    app, _ = app_with_metrics(monkeypatch)
    with TestClient(app) as client:
        response = client.get("/metrics")
        assert response.status_code == 404
        assert response.headers["cache-control"] == "no-store"
        assert "/metrics" not in client.get("/openapi.json").json()["paths"]


@pytest.mark.parametrize("headers", [None, {"Authorization": "Bearer wrong"},
    {"Authorization": "Bearer " + "x" * 43},
    [("Authorization", "Bearer " + KEY), ("Authorization", "Bearer " + KEY)],
    {"Authorization": "Bearer " + KEY, "X-API-Key": "x" * 43},
])
def test_scrape_requires_unambiguous_dedicated_key(monkeypatch, verifier, headers):
    app, registry = app_with_metrics(monkeypatch, verifier)
    with TestClient(app) as client:
        response = client.get("/metrics", headers=headers)
    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert "lurescope_http_requests_total" not in response.text
    assert sum(registry._totals.values()) == 0


def test_authorized_export_has_fixed_labels_headers_and_observes_admission(monkeypatch, verifier):
    app, registry = app_with_metrics(monkeypatch, verifier)
    with TestClient(app) as client:
        assert client.get("/score").status_code == 200
        assert client.get("/score", headers={"Host": "bad.invalid"}).status_code == 400
        response = client.get("/metrics", headers={"Authorization": "Bearer " + KEY})
    assert response.status_code == 200
    assert response.headers["content-type"] == metrics.CONTENT_TYPE
    assert response.headers["cache-control"] == "no-store"
    assert count(registry) == 1 and count(registry, status="4xx") == 1
    assert "private synthetic output" not in response.text
    assert KEY not in response.text and "bad.invalid" not in response.text


@pytest.mark.parametrize("failure", [ValueError("secret"), MemoryError(), OSError("secret"),
                                    HTTPException(503, "secret", headers={"Retry-After": "1"})])
def test_authentication_failures_are_closed_and_redacted(monkeypatch, verifier, failure):
    app, _ = app_with_metrics(monkeypatch, verifier)
    def fail(*args):
        raise failure
    monkeypatch.setattr(metrics, "_credential_identity", fail)
    with TestClient(app) as client:
        response = client.get("/metrics", headers={"Authorization": "Bearer " + KEY})
    assert response.status_code == 503
    assert "secret" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_scrape_rate_limit_stays_out_of_measurements(monkeypatch, verifier):
    app, registry = app_with_metrics(monkeypatch, verifier)
    monkeypatch.setattr(registry.limiter, "check", lambda *args: SimpleNamespace(
        allowed=False, retry_after=7))
    with TestClient(app) as client:
        response = client.get("/metrics", headers={"Authorization": "Bearer " + KEY})
    assert response.status_code == 429 and response.headers["retry-after"] == "7"
    assert sum(registry._totals.values()) == 0


def test_default_application_hides_metrics(monkeypatch):
    from lurescope.app import app
    with TestClient(app) as client:
        assert client.get("/metrics").status_code == 404
    assert "LURESCOPE_METRICS_KEY_SCRYPT" not in json.dumps(app.openapi())
