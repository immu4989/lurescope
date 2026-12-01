"""Independently parse all telemetry series with prometheus-client 0.26.0.

Reference-only dependency, no server, provider, model, credential, or file writes.
Run with the project environment and the pinned reference parser available.
"""

from importlib.metadata import version

from prometheus_client.parser import text_string_to_metric_families

from lurescope.http_metrics import BUCKETS, ROUTES, HttpMetrics, MetricsSettings
from lurescope.security import ApiKeyVerifier


def main():
    if version("prometheus-client") != "0.26.0":
        raise ValueError("reference parser must be prometheus-client 0.26.0")
    registry = HttpMetrics(MetricsSettings(True, ApiKeyVerifier(
        n=16384, r=8, p=1, salt=b"m" * 16, digest=b"x" * 32)))
    # Fixed internal routes, not message/credential data. Independent expected
    # series below must match the parser's interpretation of the exported text.
    for route in ROUTES:
        registry._active[route] = 2
        registry.finish(route, "2xx", "complete", .025)
        registry.finish(route, "5xx", "error", 30.)
    raw = registry.render()
    if len(raw.encode()) > 48 * 1024 or not raw.endswith("\n"):
        raise ValueError("metrics exceeded the reviewed finite exposition boundary")
    families = list(text_string_to_metric_families(raw))
    if [(f.name, f.type) for f in families] != [
        ("lurescope_http_requests", "counter"), ("lurescope_http_in_progress", "gauge"),
        ("lurescope_http_duration_seconds", "histogram"),
    ]:
        raise ValueError("reference parser disagrees with metric family declarations")
    seen = {}
    for family in families:
        for sample in family.samples:
            key = sample.name, tuple(sorted(sample.labels.items()))
            if key in seen:
                raise ValueError("duplicate metric series")
            seen[key] = sample.value
    expected = {}
    for route in ROUTES:
        for status in ("1xx", "2xx", "3xx", "4xx", "5xx", "none"):
            for outcome in ("complete", "incomplete", "error"):
                labels = tuple(sorted(dict(
                    route=route, status_class=status, outcome=outcome).items()))
                expected["lurescope_http_requests_total", labels] = int(
                    (status, outcome) in (("2xx", "complete"), ("5xx", "error")))
        expected["lurescope_http_in_progress", (("route", route),)] = 0
        for bound in (*BUCKETS, "+Inf"):
            labels = tuple(sorted(dict(route=route, le=str(bound)).items()))
            expected["lurescope_http_duration_seconds_bucket", labels] = (
                2 if bound == "+Inf" else int(.025 <= bound) + int(30. <= bound))
        expected["lurescope_http_duration_seconds_count", (("route", route),)] = 2
        expected["lurescope_http_duration_seconds_sum", (("route", route),)] = 30.025
    if seen != expected:
        raise ValueError("reference parser disagrees with metric series semantics")
    print(f"verified {len(seen)} fixed telemetry series with prometheus-client 0.26.0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
