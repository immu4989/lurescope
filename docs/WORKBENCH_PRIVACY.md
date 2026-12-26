# Workbench privacy

Check the processing note before pasting text or choosing a file. These controls
describe the unreleased workbench. If the mode or destination is unclear, use
synthetic samples only. A startup failure does not switch modes.

## Where your data goes

**Standalone (browser).** The page can fetch scripts and model files, but
scoring, sample analysis and attack checks run in the tab. Choosing an `.eml`
immediately reads it for a limited UTF-8 preview. The proof link opens
instructions; it does not upload the file or create a proof.

**API.** Check the displayed origin (scheme, host and port). The page requests
capabilities on load but sends content only when you click an action below.
Typing, choosing a sample and changing detectors do not trigger analysis.
Choosing an `.eml` only stages it: the workbench does not read or upload its
contents until you click **Send file for triage**.

| API action | What the browser sends |
| --- | --- |
| Send for analysis | Message text and detector to `/score` |
| Send for stress test | Message text and selected settings to `/attack` |
| Send file for triage | Original file bytes and detector to `/triage/email` |
| Resend file & download proof | **The same original bytes again** and proof settings to `/proof/email` |

Both uploads include headers, addresses, body and attachments. Base64 is not
redaction or encryption. The [proof](LUREPROOF.md#privacy-profiles) minimizes
the **output**, not the upload. Its neutral download name omits the source
filename. Failed triage does not automatically retry; the previous request
may already have reached the server.

These requests stay on the page's origin, reject redirects, omit the referrer
and request no caching. **Same-origin does not mean local.** A remote service
receives the input even with a local detector. Provider-backed tests can
forward text to a third party. The browser [rejects redirects before following
them](https://developer.mozilla.org/en-US/docs/Web/API/Response/redirected);
this does not restrict what the API does after receipt. Confirm [how the service handles
data](PUBLIC_DEPLOYMENT.md) before submitting anything private. Operators:
disable unneeded providers and keep request bodies out of proxy and server logs.

## Sensitive reports and cleanup

Avoid uploads. Use an approved offline installation with a local detector:

```sh
lurescope triage report.eml --detector heuristic-v0
lurescope proof report.eml --detector heuristic-v0 -o case.lureproof.json
```

In either mode, [Evidence Explorer](EVIDENCE_EXPLORER.md) reads selected JSON
in the tab without uploading it. Use a trusted local build for sensitive reports.

**Clear message & files** resets the message, file selections, score, attack,
triage, proof status and evidence display. Late results cannot restore them.
Clear cannot recall requests, erase server or provider records, or guarantee
memory erasure. Manage source files, downloads, clipboard, browser and shell
history, terminal output, logs and backups separately under your retention policy.
