# Private operational HTTP metrics

Unreleased source-branch capability. It is **off by default**, has no remote
exporter and uses no new runtime dependency. An authenticated monitoring system
can pull a fixed Prometheus text 0.0.4 exposition from `GET /metrics`.

This answers an operational question: *is the service responding, rejecting
requests, failing, or getting slower?* It does not answer whether fraud decisions
are correct, useful, fair, or safe. Continue using held-out evaluation and the
human-reviewed [pilot workflow](AGENCY_EVALUATION.md).

## Configure a private, single-worker deployment

1. Generate a **separate** high-entropy monitoring key with
   `lurescope api-key --out monitoring-key.json`, using a new private output file.
   Follow the [public-deployment credential handling](PUBLIC_DEPLOYMENT.md)
   instructions; never commit keys or expose them in shell history, screenshots,
   command arguments, issue reports or browser URLs.
2. Set `LURESCOPE_HTTP_METRICS=1` and put its one scrypt verifier in
   `LURESCOPE_METRICS_KEY_SCRYPT` through your secret manager. Only exact `0`/`1`
   enablement is supported; an enabled missing/malformed verifier prevents startup.
   The verifier uses the existing bounded API-key verification implementation.
3. Restart the worker. Settings and verifier are captured at app construction;
   rotation needs a restart. The normal API key does **not** authorize scraping
   unless an operator deliberately reused the same underlying key, which is not
   recommended. The metrics key is not added to the API's scoring verifier set;
   a local unrestricted API remains unrestricted independently of metrics.
4. Configure the scraper's Bearer authorization through its credential-file or
   secret mechanism. Use the same approved exact Host and TLS ingress settings
   as other endpoints. Restrict access to operators; this is not a public dashboard.
   Do not send secrets over an untrusted cleartext connection.
5. Scrape each **single-worker instance directly**. Multiple workers behind one
   load-balanced scrape target are unsupported: each has separate counters, so
   requests can appear to move backwards or disappear. Counters reset on restart.
   Use one worker per separately scraped container/instance and aggregate in your
   monitoring backend. No multiprocess shared store or durable history is provided.

Disabled export returns 404. Missing, wrong or ambiguous/duplicate credentials
return 401; bounded verification capacity can return 503. Successful authentication
is limited to 60 scrapes/minute per process, otherwise 429 with `Retry-After`.
This does not replace gateway connection and unauthenticated-attempt rate limits.
Scrapes do not reserve provider quota and never construct detectors.
All export responses carry `Cache-Control: no-store`.

## Meaning and boundedness

| Metric | Meaning |
|---|---|
| `lurescope_http_requests_total{route,status_class,outcome}` | Count when an observed ASGI call ends, not when a connection arrives |
| `lurescope_http_in_progress{route}` | Calls currently executing, including upload and background work |
| `lurescope_http_duration_seconds{route}` | Classic cumulative histogram, sum and count of whole-call wall duration measured with a monotonic clock |

Route labels come from 12 fixed groups. Arbitrary paths become `other`, static
assets become `static`; raw paths, query parameters, addresses, methods, API keys,
credential identities, request IDs, model names, policy IDs, messages, scores and
exception text never become labels. All **420** series are predeclared and emitted,
including zero values. An official pinned reference parser independently checks
every series' type, labels, buckets, sum and count.

`status_class` is `1xx` through `5xx`, or `none` if no valid response-start message
was successfully handed to the server. `outcome` is:

- `complete`: the call ended normally after handing off a final response body.
  A complete **502 or 403 is still a failure/rejection**, not a successful score.
- `incomplete`: the call returned without a final response body.
- `error`: an exception/cancellation escaped, including transport-send failure or
  background-task failure after a response. It is re-raised unchanged.

Thus a started 200 response can have outcome `error`. An outer server exception
handler may later send 500 after this boundary recorded `none,error`. These are
observations at the ASGI boundary, not proof of what the client received. Whole-call
duration includes background work, not merely time to first byte. Buckets in seconds
are 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60 and +Inf.

Host/origin, body-admission and authentication rejections reaching this middleware
are included. Connections rejected by the proxy/server before ASGI, startup errors,
WebSockets, and every exact `/metrics` request are excluded. Scrape failures therefore
need scraper/gateway monitoring. A scrape takes a lock-consistent process snapshot;
it is not an atomic cross-instance snapshot or signed audit record.

## Example queries and cautions

For a separately scraped instance, inspect server errors and unfinished calls:

```promql
sum(rate(lurescope_http_requests_total{status_class="5xx"}[5m]))
sum(rate(lurescope_http_requests_total{outcome=~"error|incomplete"}[5m]))
sum(lurescope_http_in_progress)
histogram_quantile(0.95, sum by (le) (
  rate(lurescope_http_duration_seconds_bucket{route="score"}[5m])
))
```

Do not add the first two lines into a total failure count: some events overlap.
Do not interpret no traffic, a missing scrape, an empty rate window or a histogram
quantile as a passing SLO. Choose alert thresholds with the mission owner and
validate them under expected traffic and outages; this milestone has not measured
production overhead or established an availability target.

No request content is intentionally retained by these counters, but aggregates
can reveal activity patterns, especially at low volume. This is not differential
privacy or anonymization. Existing web-server, gateway and provider logs are
separate surfaces and may still contain sensitive data; configure their access,
redaction and retention independently. TLS, key management, monitoring retention,
operator authorization and external audit collection remain deployment duties.

## Research and independent reference

[NIST AI 800-4](https://www.nist.gov/publications/challenges-monitoring-deployed-ai-systems-center-ai-standards-and-innovation)
describes challenges in monitoring deployed AI beyond controlled predeployment
testing. Our inference is to expose narrow operational observations while keeping
model-quality and mission-outcome claims separate. This does not implement the
whole report, establish conformance, or imply NIST endorsement.

[Prometheus instrumentation guidance](https://prometheus.io/docs/practices/instrumentation/)
motivates completion-based counts, errors, latency and in-progress observations.
The [text exposition specification](https://prometheus.io/docs/instrumenting/exposition_formats/)
defines the wire format. The optional development reference is
[`prometheus-client` 0.26.0](https://pypi.org/project/prometheus-client/0.26.0/), not a
runtime requirement:

```sh
uv run --frozen --with prometheus-client==0.26.0 python scripts/check_metrics_exposition.py
```
