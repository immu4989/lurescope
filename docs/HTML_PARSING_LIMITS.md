# Bounded HTML email extraction (unreleased)

The email parser is an offline text/context extractor, not a browser renderer or
malware sandbox. It never fetches a link or opens an attachment. A successfully
parsed message can still contain uninspected content or unsafe links.

## Cumulative all-or-error limits

Every `parse_email` call creates a new budget shared by all inspected HTML body
parts, including alternatives. It is not reset for each part or reused across
messages/threads.

| Work | Maximum per message | Counting rule |
|---|---:|---|
| Decoded HTML input | 262,144 characters | Sum before each part is passed to `HTMLParser`; includes hidden text and markup |
| Parser callbacks | 8,192 | Start/end tags, data, comments, declarations and processing instructions; a self-closing tag invokes start and end |
| Attributes | 16,384 | All attributes supplied to start-tag callbacks, including duplicates and ignored names |
| Extracted HTML links | 1,024 | HTTP(S) anchor hrefs before deduplication, including repeated links across parts |

The first exceeded limit raises `EmailTooComplex`. There is **no truncation,
partial success, sampled link list or risk/proof output**. API input rejection
returns a fixed 400 response; batch workflows can record the failure and continue
with other messages. Do not count rejected messages as benign or fully inspected.
The existing total-email, MIME depth/part/header and scored-text limits still apply.

Budgets apply to inspected HTML bodies, not to attachment contents: an HTML
attachment remains uninspected, subject to the outer MIME limits and existing
review cues. Decoded characters are not bytes; base64/charset decoding happens
before the HTML character check. The byte-limited email parser still allocates
the MIME structure and decoded string. Python constructs a start tag's attribute
list before the callback attribute check; the input-character budget bounds that
source but does not interrupt an individual library operation.

These are conservative implementation limits, **not OS-enforced memory/CPU/time
quotas**, browser-equivalence evidence or a throughput benchmark. Service-level
admission controls and separately tested process resource limits remain necessary.
Some previously accepted large legitimate messages now reject; inspect those in
a separately approved workflow rather than silently increasing production limits.

## Interpreting malformed HTML

Valueless attributes are empty strings, not invented `None` text. Repeated
attributes keep their first value and add `ambiguous_html_attributes`, which
routes to human review and survives minimized proof export. Buffered text is
finished at EOF. This follows a narrow attribute-token rule; Python's tolerant
parser is not the HTML browser tree-construction algorithm. See
[generated-input findings and primary references](GENERATED_INPUT_TESTS.md).

Fixed regression tests cover every actual boundary, cumulative multipart work,
Unicode character counts, markup callbacks, attachment exclusion, recovery after
failure and concurrency. Generated malformed-input tests run separately with
pinned optional tooling. Neither class of tests proves that every adversarial
message is safe or that a detection result is accurate.
