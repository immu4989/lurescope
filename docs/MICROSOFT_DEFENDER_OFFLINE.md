# Offline Microsoft Defender EmailEvents comparison

LureScope can compare its Shadow Inbox routing with Microsoft Defender for Office
365 signals without tenant API access and without copying tenant identifiers into
the comparison report. It joins an exported `EmailEvents` table to exported `.eml`
evidence in memory, replaces message identifiers with random Shadow Inbox case
IDs, and retains only four fixed native-attention signals.

This is an offline evaluation workflow. It does not connect to Microsoft 365,
change a message, rerun Defender, or claim that the exported sample represents
future traffic.

## 1. Pre-register the pilot

Create the Pilot Gate plan before exporting or scoring the cohort. Use sample
sizes and operating limits approved for your environment; the tiny values below
are only a workflow example.

```bash
lurescope shadow plan --out ./pilot-plan.json --plan-id defender-comparison \
  --min-processed 100 --min-fraud-labels 25 --min-benign-labels 75 \
  --max-uncertain-rate 0.02 --max-failure-rate 0.01 \
  --min-recall-lower 0.85 --max-fpr-upper 0.02 \
  --max-routed-rate 0.25 --max-routed-count 25
```

## 2. Export the bounded evidence

In Microsoft Defender, run a bounded Advanced Hunting query over `EmailEvents`:

```kusto
EmailEvents
| where Timestamp between (datetime(2026-08-01) .. datetime(2026-08-08))
| project Timestamp, NetworkMessageId, InternetMessageId,
          ThreatTypes, OriginalThreatTypes, DeliveryAction, DeliveryLocation,
          LatestDeliveryAction, LatestDeliveryLocation, UserLevelAction
```

Microsoft documents the current
[`EmailEvents` columns](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)
and the portal's
[query-result export workflow](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-results).
Guided mode currently exports CSV; advanced table view may export an Excel
workbook. If necessary, save only the result sheet as UTF-8 CSV through your
approved local process. Do not add columns merely for LureScope—the importer
ignores addresses and subjects even when present.

### Check the export before opening mail (unreleased)

Run this in a private local terminal. It reads the CSV only, needs no
detector or mailbox, and writes no report files:

```sh
lurescope defender preflight ./EmailEvents.csv
```

Use UTF-8 CSV with unique headers. Every row needs a nonempty
`NetworkMessageId` or `InternetMessageId`. Include `ThreatTypes`,
`DeliveryAction` or `LatestDeliveryAction`, and `DeliveryLocation` or
`LatestDeliveryLocation`. Limits: 64 MiB per file, 100,000 data rows,
256 KiB per field, 512 columns and 4,194,304 characters per logical
record, including quoting, delimiters and line endings. Quoted multiline
fields remain part of one record. The reader retains the approved bytes
but decodes records incrementally. Import also retains pairing information.
Exit 2 is a generic failure to keep private details
out of diagnostics. Check the file type, permissions, columns, quoting
and limits locally. A successful parse (exit 0) does not establish
that the evidence is suitable for a comparison.

The output concerns **event rows, not unique messages**. Multiple rows
with the same message identifier count multiple times. Review the following
before collecting more data:

- `attention_v1` counts rows meeting the existing retrospective signal.
  `latest_dependent` counts those losing that signal if both latest delivery
  fields are removed. Other fields (including `ThreatTypes` and
  `UserLevelAction`) remain in that calculation. Zero does **not** prove
  that every signal was available at delivery.
- `junk_extra` counts otherwise unflagged rows containing the location
  `Junk` in either delivery-location column. Microsoft documents `Junk`,
  but historical v1 uses `Junk folder`. Review this mismatch before relying
  on the comparison. No v1 classification is silently changed.
- `original_fields_present` means the export has headers for
  `OriginalThreatTypes`, `DeliveryAction` and `DeliveryLocation`. If any is
  absent the entire original-fields comparison is unknown. If the tenant
  cannot export `OriginalThreatTypes`, omit that column from the query;
  do not substitute the current verdict or fill missing values with "None".

The **original-fields proxy** uses only those three columns. A substantive
threat value, intervention action or intervention location (including
`Junk`) makes it positive. A negative requires an explicit `None` or
`No threats found`, action `Delivered` and location `Inbox`, `Inbox/Folder`
or `On-premises/External`. Otherwise it is unknown. A blank or `Unknown`
threat value by itself is not proof of a clean decision. Values are
case-insensitive with normalized whitespace.

`original_comparison` partitions all rows into `both` positive,
`original_only`, `v1_only`, `neither` positive, or `unknown` for the
proxy. An unknown proxy can still have positive v1 attention. Other
counters can overlap. A disagreement is a prompt to inspect
field definitions, **not** a finding that either system made a mistake.
There is no reconstruction of event order, real-time decisions or
effectiveness. See [Microsoft's EmailEvents field definitions](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table)
and [GAO's data reliability considerations](https://www.gao.gov/products/gao-20-283g).

Keep the JSON private. Counts and the exact `source_csv_sha256` digest
can be sensitive. Record that digest independently with your approval.
To require those exact bytes on import, set `CSV_PIN` to the approved
lowercase hex value and add `--expected-csv-sha256 "$CSV_PIN"` to the
import command below. The optional check occurs before discovering or
scoring mail. It is not a signature or proof that the export is complete.

Export the same bounded messages as `.eml` through your organization's approved
evidence or eDiscovery process. LureScope can pair on standard `Message-ID` /
`InternetMessageId` or the Exchange
`X-MS-Exchange-Organization-Network-Message-Id` header. Messages without a match
remain visible as unmatched aggregate counts and are excluded from paired
performance denominators.

Keep both source exports in an access-controlled working directory. They contain
sensitive tenant evidence and are not shareable LureScope artifacts.

## 3. Import without a tenant connection

```bash
lurescope defender import ./EmailEvents.csv ./exported-eml \
  --expected-csv-sha256 "$CSV_PIN" \
  --recursive --threshold 0.5 --out ./defender-shadow-pilot
```

The pin flag is optional and unreleased. For the original 0.11.0 import
syntax omit that line; it will not check the preflight digest.

The command checks file, row, field, and message limits before materialization;
rejects symbolic links and ambiguous identifier matches; then runs the normal
private Shadow Inbox workflow. The output adds:

- `defender-import.json`: private byte bindings and aggregate match counts;
- `defender-cases.jsonl`: random case ID, processing/match state, and fixed
  native-attention signals only;
- `defender-report.json` and `.md`: aggregate paired comparison.

Identifiers are used only in memory. The persisted integration artifacts exclude
paths, subjects, sender/recipient addresses, Internet and Network message IDs,
tenant IDs, URLs, attachment names, and content. Tests scan every persisted file
for those values.

## 4. Adjudicate and compare

Plan the private evidence linkage **before importing**. The CLI does not
save or print the source-to-case mapping. An approved local integration
using `import_defender_shadow` can access `result["run"].inbox.items`
in memory, pairing each item's `source` and `case_id`. Keep that linkage
separate from the bundle and out of logs. Never infer it from row order.
If you cannot verify a case against its source, leave it unresolved.

Use the fixed-vocabulary review command for each verified case:

```bash
lurescope shadow label ./defender-shadow-pilot case-0123456789abcdef fraud \
  --reason confirmed_external
```

Each label revision atomically refreshes the Shadow, Defender, and—when
registered—Pilot Gate reports. You can also rebuild explicitly:

```bash
lurescope defender report ./defender-shadow-pilot --confidence 0.95
lurescope shadow gate ./defender-shadow-pilot --plan ./pilot-plan.json
```

The paired report includes exact one-sided Clopper–Pearson recall lower bounds and
false-positive-rate upper bounds for both controls over exactly the same matched,
processed, fraud/benign-labeled messages. Uncertain, unlabeled, unmatched, and
failed cases do not enter those denominators. Confidence applies to each
metric separately, not simultaneously to all reported bounds.

## 5. Check the effect of missing decisions (unreleased)

The matched report and the **full-cohort comparison** answer different
questions. A matched, adjudicated subset can look favorable even if many
messages have no pair, could not be processed, or are still waiting for
review. Use the second view to see what is still possible for **every
unique message** in this import. It does not add unmatched CSV rows to
the message population.

Try the synthetic pilot first in a reviewed source environment. Use a new
output directory under a trusted parent. This exercises the bundled local
detector, not a live Microsoft tenant or a hosted model:

```sh
PYTHONPATH=.:../lurebench .venv/bin/python scripts/run_defender_impact_demo.py --out ./defender-demo
```

There are three messages. Two have matching events; one does not. Compare
`pending` with `reviewed`. The number of fully observed messages rises
from zero to two, but the unmatched case does **not** disappear. The
detector's exact decisions may change across builds. The demo's local
digests illustrate replay; they do not establish independent custody.

For an approved pilot, record the SHA-256 of `defender-import.json` at
intake and the SHA-256 of the exact `analyst-labels.jsonl` at review
close, even if empty. Retain both independently in a protected register.
Check that these belong to the intended run and review cutoff. Populate
the two variables from that register, **not** by trusting whatever files
happen to be in the folder now:

```sh
lurescope defender impact ./defender-shadow-pilot \
  --expected-import-sha256 "$IMPORT_PIN" --expected-labels-sha256 "$LABELS_PIN"
```

This read-only command prints JSON; it does not refresh the saved matched
report. It requires owner-only inputs under a trusted parent. It rechecks
the import, cases, run, summary, manifest and label log, including their
matching counts and observed bytes. The import binds the cases and manifest.
Digests are not signatures or proof of source completeness, correct matches
or label accuracy. Rereading is not an atomic snapshot. Do not edit an
active bundle during replay. The original CSV and message files are not
needed at this step.

| Field | Interpretation |
| --- | --- |
| `cohort.unmatched` | No paired EmailEvents record. Native attention is unknown, not negative. |
| `cohort.failed` | Shadow processing failed. LureScope routing is unknown, not low. |
| `cohort.unresolved` | No decision or the latest decision is uncertain. Both labels remain possible. |
| `cohort.fully_observed` | Both decisions and a resolved label are present. The three gap counts can overlap. |
| `changed` | How many messages would receive different binary routing decisions. |
| `delta` | LureScope high/review minus native attention, for total, fraud and legitimate referrals and missed fraud. |

Each range enumerates the possible binary values of unknowns per message
and sums the minima and maxima. They are **logical bounds**, not confidence
intervals. Each endpoint can occur considered separately; different metrics
need not reach their worst endpoints in the same completion. A range spanning
zero does not establish a winner. No sampling model is needed. Results
assume known decisions and final labels are correct and do not measure
prevention, financial losses, elapsed workload or causality. Even identifier-free
totals can disclose private facts in small groups or across repeated releases.
Keep results in the authorized review environment.

### Compatibility and input quality

This branch rejects truncated CSV rows, malformed quoting, overlong UTF-8
fields, duplicate JSON keys, blank case records, inconsistent types and
totals, and mismatched case statuses or run times. Both report paths
recheck the six evidence files after computing their results. Normal
double-quoted cells can include escaped quotes and embedded line breaks.
An intentionally empty CSV cell is different
from a missing column. Re-export from the approved system if these checks
fail; do not silently fill missing decisions. The existing matched report
format and native-attention rule are unchanged.

## Native-attention decision rule

`defender_attention_v1` is true when any matched `EmailEvents` row has at least
one of:

- a `ThreatTypes` value other than blank, `None`, `No threats found` or `Unknown`;
- `Blocked`, `Junked`, or `Replaced` delivery action;
- Junk Folder, Quarantine, Failed, Dropped, or Deleted Items delivery location; or
- a fixed blocking/deleting/move-to-junk user action.

This is a transparent evaluation boundary, not a reconstruction of every
Microsoft Defender policy decision. Microsoft can change export values; verify
the current schema before each pilot and retain the source export under your
normal evidence controls.

This comparison is retrospective. Microsoft distinguishes delivery fields
from [latest actions and locations](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table),
which can reflect later remediation. Do not interpret the signal as the
original point-in-time decision or assume it was available to a live model.
