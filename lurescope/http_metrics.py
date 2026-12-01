"""Opt-in, bounded process-local HTTP telemetry without content-derived labels.

This is operational telemetry, not fraud accuracy, an audit log or evidence of
successful client receipt. No external client, backend or model is constructed.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass

from fastapi import HTTPException, Request, Response

from .security import (
    MAX_VERIFIER_CHARS,
    ApiKeyVerifier,
    SlidingWindowLimiter,
    _credential_identity,
    _presented_key,
)

_PATHS = {
    "/score": "score", "/attack": "attack", "/triage/email": "triage",
    "/proof/email": "proof", "/proof/verify": "proof_verify", "/health": "health",
    "/capabilities": "capabilities", "/policy": "policy", "/security": "security",
    "/policy/readiness": "readiness", "/": "static",
}
ROUTES = tuple(sorted({*_PATHS.values(), "static", "other"}))
STATUSES = ("1xx", "2xx", "3xx", "4xx", "5xx", "none")
OUTCOMES = ("complete", "incomplete", "error")
BUCKETS = (.005, .01, .025, .05, .1, .25, .5, 1., 2.5, 5., 10., 30., 60.)
CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


@dataclass(frozen=True)
class MetricsSettings:
    enabled: bool = False
    verifier: ApiKeyVerifier | None = None


def configured_metrics():
    enabled = os.environ.get("LURESCOPE_HTTP_METRICS", "0")
    if enabled not in ("0", "1"):
        raise ValueError("LURESCOPE_HTTP_METRICS must be 0 or 1")
    if enabled == "0":
        return MetricsSettings()
    raw = os.environ.get("LURESCOPE_METRICS_KEY_SCRYPT", "")
    try:
        if not raw or len(raw) > MAX_VERIFIER_CHARS:
            raise ValueError
        verifier = ApiKeyVerifier.parse(raw)
    except ValueError:
        raise ValueError("metrics require one valid dedicated scrypt verifier") from None
    return MetricsSettings(True, verifier)


def _route(path):
    if path.startswith("/static/"):
        return "static"
    return _PATHS.get(path, "other")


class HttpMetrics:
    def __init__(self, settings: MetricsSettings):
        if type(settings.enabled) is not bool or (
            settings.enabled and not isinstance(settings.verifier, ApiKeyVerifier)
        ):
            raise ValueError("enabled metrics require a verifier")
        self.settings = settings
        self.limiter = SlidingWindowLimiter()
        self._lock = threading.Lock()
        # All keys are fixed at construction; attacker-controlled values never
        # become dictionary keys, label values or metric names.
        self._totals = {(r, s, o): 0 for r in ROUTES for s in STATUSES for o in OUTCOMES}
        self._active = dict.fromkeys(ROUTES, 0)
        self._durations = {r: [0] * (len(BUCKETS) + 1) for r in ROUTES}
        self._sums = dict.fromkeys(ROUTES, 0.)

    def enter(self, path):
        route = _route(path)
        with self._lock:
            self._active[route] += 1
        return route

    def finish(self, route, status, outcome, duration):
        with self._lock:
            self._active[route] -= 1
            self._totals[route, status, outcome] += 1
            self._sums[route] += duration
            for index, bound in enumerate(BUCKETS):
                self._durations[route][index] += int(duration <= bound)
            self._durations[route][-1] += 1

    def render(self):
        with self._lock:
            totals, active, sums = dict(self._totals), dict(self._active), dict(self._sums)
            durations = {key: list(value) for key, value in self._durations.items()}
        lines = [
            "# HELP lurescope_http_requests_total Ended ASGI HTTP calls by route and outcome.",
            "# TYPE lurescope_http_requests_total counter",
        ]
        for (route, status, outcome), value in totals.items():
            lines.append('lurescope_http_requests_total{route="' + route + '",status_class="'
                         + status + '",outcome="' + outcome + '"} ' + str(value))
        lines.extend(("# HELP lurescope_http_in_progress Active ASGI HTTP calls.",
                      "# TYPE lurescope_http_in_progress gauge"))
        for route, value in active.items():
            lines.append(f'lurescope_http_in_progress{{route="{route}"}} {value}')
        lines.extend(("# HELP lurescope_http_duration_seconds ASGI call duration in seconds.",
                      "# TYPE lurescope_http_duration_seconds histogram"))
        for route, counts in durations.items():
            for bound, value in zip((*BUCKETS, "+Inf"), counts, strict=True):
                lines.append(f'lurescope_http_duration_seconds_bucket{{route="{route}",'
                             f'le="{bound}"}} {value}')
            lines.append(f'lurescope_http_duration_seconds_sum{{route="{route}"}} {sums[route]}')
            lines.append(f'lurescope_http_duration_seconds_count{{route="{route}"}} {counts[-1]}')
        return "\n".join(lines) + "\n"

    def scrape(self, request: Request):
        headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer"}
        if not self.settings.enabled:
            raise HTTPException(404, "not found", headers=headers)
        token = _presented_key(request)
        try:
            identity = (_credential_identity(token, (self.settings.verifier,)) if token else None)
        except HTTPException as exc:
            raise HTTPException(exc.status_code, "metrics authentication unavailable",
                                headers={**headers, **(exc.headers or {})}) from None
        except (ValueError, MemoryError, OSError):
            raise HTTPException(
                503, "metrics authentication unavailable", headers=headers
            ) from None
        if identity is None:
            raise HTTPException(401, "a valid metrics key is required",
                                headers={**headers, "WWW-Authenticate": "Bearer"})
        decision = self.limiter.check("metrics", 60)
        if not decision.allowed:
            raise HTTPException(429, "metrics rate limit exceeded",
                                headers={**headers, "Retry-After": str(decision.retry_after)})
        return Response(self.render(), headers={**headers, "Content-Type": CONTENT_TYPE})


class HttpMetricsBoundary:
    def __init__(self, app, *, metrics: HttpMetrics):
        self.app, self.metrics = app, metrics
        self._clock = time.monotonic

    async def __call__(self, scope, receive, send):
        if (not self.metrics.settings.enabled or scope["type"] != "http"
                or scope.get("path") == "/metrics"):
            await self.app(scope, receive, send)
            return
        route = self.metrics.enter(scope.get("path", ""))
        started = self._clock()
        status, complete, failed = "none", False, False

        async def observed_send(message):
            nonlocal status, complete
            await send(message)
            if message["type"] == "http.response.start":
                code = message.get("status")
                if type(code) is int and 100 <= code <= 599:
                    status = f"{code // 100}xx"
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                complete = True

        try:
            await self.app(scope, receive, observed_send)
        except BaseException:
            failed = True
            raise
        finally:
            duration = max(0., self._clock() - started)
            outcome = "error" if failed else "complete" if complete else "incomplete"
            self.metrics.finish(route, status, outcome, duration)


def install_http_metrics(app):
    metrics = HttpMetrics(configured_metrics())
    # Install after admission middleware, so its rejections are observed too.
    app.add_middleware(HttpMetricsBoundary, metrics=metrics)
    app.add_api_route("/metrics", metrics.scrape, methods=["GET"], include_in_schema=False)
    return metrics
