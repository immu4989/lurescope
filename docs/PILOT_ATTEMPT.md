# Record one offline pilot attempt (unreleased)

How many planned runs of the [synthetic operational pilot](OPERATIONAL_PILOT.md)
verified within 60 seconds? An evaluator uses `lurescope pilot-attempt` to
report one assigned slot, even if setup failed before the pilot could run.

This example plans **three slots**: one verified at the deadline, one setup
failure and one nonresponse. Only the first runs a pilot. The time and
failure are examples, not measurements.

## Prepare the replication plan

Run the blocks in order in a fresh POSIX shell from the LureScope checkout.
Use an already provisioned `.venv`, the utilities `realpath` and `shasum`,
and a reviewed sibling `../lurebench`. The `scope` shortcut selects paired
sources. First check the three APIs used across the pilot examples:

```sh
PYTHONPATH=../lurebench .venv/bin/python -B -m lurescope.compatibility --pilot
```

Expect three `supported` checks. If not, see
[pilot preflight](PRODUCER_COMPATIBILITY.md#pilot-preflight-opt-in-unreleased).
This does not test the locked dependency. A setup failure can still be
recorded [without LureBench](#slot-2-record-a-failure-leave-slot-3-missing).

No network, mailbox, credentials or enforcement are involved. Use a private
terminal with shell tracing off. Stop on any unexpected error. The examples
discard routine output so paths and digests stay off screen.

```sh
umask 077
work=$(mktemp -d)
work=$(realpath "${work:?}")
plan="${work:?}/plan.json"
pilot_sha() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
scope() { PYTHONPATH=../lurebench .venv/bin/python -B -m lurescope.cli "$@"; }

printf '%s\n' '{"schema":"lure-pilot-replication-plan-v1","study_id":"0123456789abcdef0123456789abcdef","slots":3,"target_seconds":60}' > "$plan"
plan_pin=$(pilot_sha "$plan")
```

This is the **roster**, not the bundle's internal `pilot-plan.json`. Use one
strict UTF-8 JSON object (at most 4096 bytes) with exactly the schema shown,
a fresh random study ID of 32 lowercase hex characters, 1–200 slots and a
target of 1–86400 whole seconds. Assign slots from 1 through `slots` before
starting. Keep the assignment list separate.

The local hashes here are for rehearsal only. For a coordinated study, agree
on consent, software revisions, start/stop rules, retries and reporting cutoff
in advance. Obtain the approved plan and its SHA-256 independently. Likewise
retain approved receipt and attempt pins through a separate trusted channel.
Pins cover exact bytes, including line endings, as 64 lowercase hex characters.
Never resolve a mismatch by rehashing the file you just received.

## Slot 1: verify a fresh bundle

```sh
scope pilot run --out "$work/pilot" > /dev/null
scope pilot verify "$work/pilot" > /dev/null
receipt_pin=$(pilot_sha "$work/pilot/operational-pilot-receipt.json")
scope pilot-attempt "$plan" --expected-sha256 "$plan_pin" --slot 1 \
  --bundle "$work/pilot" --receipt-sha256 "$receipt_pin" \
  --elapsed-seconds 60 --out "$work/attempt-1.json" > /dev/null
```

Expect exit **0** at each step and a `verified` attempt (six packaged messages,
five unique). The command checks the pinned receipt, requires the current
reviewed detector digest in the receipt and reverifies
the complete bundle without rescoring. It does not establish when the work
happened relative to roster approval or who ran it. It binds
the digest of `manifest.jsonl` to the attempt, not the receipt digest.
You cannot set `--outcome verified`.

For either kind of attempt, exit **0** means a file was written. Stdout
contains only `outcome` and `attempt_sha256`, the digest of that new file.
The private `lure-pilot-attempt-v1` file contains exactly `schema`,
`plan_sha256`, `slot`, `outcome`, `elapsed_seconds` and `manifest_sha256`.
Time is self-reported, not measured by the CLI. Use 1–604800 whole seconds
without signs or leading zeros, or omit the option for unknown (`null`).

## Slot 2: record a failure; leave slot 3 missing

If setup itself failed, this step needs only the reviewed LureScope checkout
and Python 3.11+, not the dev environment or a LureBench installation:

```sh
python3 -B -E -S -m lurescope.cli pilot-attempt "$plan" --expected-sha256 "$plan_pin" --slot 2 \
  --outcome setup_failed --out "$work/attempt-2.json" > /dev/null
```

Expect exit **0** and a `setup_failed` attempt. Both time and manifest are
`null` here. Report `setup_failed`, `run_failed`,
`verification_failed` or `stopped` without a bundle or receipt pin.
A command error does not record a failure automatically. Do not replace
a failure with a successful retry. For no response, create **no file**:
`missing` is not an outcome.

## Hand off to LureBench

Give the authorized coordinator the exact attempt file and its separately
approved **attempt** pin for each return. Keep the bundle, manifest and
receipt local. The coordinator runs `lurebench pilot-replication` with the
original plan and its pin. Only for this rehearsal, recompute the two
`attempt_sha256` values locally.

Save the summary and coordinator-only follow-up separately, then check both
against the same returns. The shell's `set -C` protects the new summary from
overwrite. Bench refuses to overwrite the follow-up. Never redirect replay
over either file.

```sh
first_pin=$(pilot_sha "$work/attempt-1.json")
second_pin=$(pilot_sha "$work/attempt-2.json")
collect() {
  PYTHONPATH=../lurebench .venv/bin/python -B -m lurebench.cli pilot-replication \
    "$plan" --expected-sha256 "$plan_pin" \
    --attempt "$work/attempt-1.json" "$first_pin" "$@"
}
summary="$work/summary.json"
followup="$work/followup.json"
(
  set -C
  collect --attempt "$work/attempt-2.json" "$second_pin" \
    --followup-out "$followup" > "$summary"
) &&
collect --attempt "$work/attempt-2.json" "$second_pin" \
  --verify "$summary" --verify-followup "$followup" > /dev/null
```

Expect exit **0**. With or without follow-up, stdout is the byte-identical
`lure-pilot-replication-v1` summary, never a slot list. Here the summary
records `reported: 2`, `missing: 1`, one `verified` and one `setup_failed`.
Exactly 60 seconds counts as on time. Only slot 3 could add another success:
both `possible_verified` and `possible_within_target` span **1–2 of 3**.
These are roster bounds, not confidence intervals. An untimed verification
would count as verified but leave timeliness unknown.

### Who needs follow-up?

`--followup-out NEW.json` creates a private file; `--verify-followup PRIVATE.json`
recomputes and checks its exact bytes without writing. Choose at most one.
Either can accompany `--verify SUMMARY.json`, which checks the summary bytes.
Both follow-up options require a printable local POSIX path ending in lowercase
`.json`, with no symlinks, `..` components, leading `//`, colons or backslashes.
The immediate parent must be `0700` and the file a single-link regular file
with mode `0600`. Bench enforces these modes for follow-up, not globally.

The file is compact, sorted-key JSON plus LF (at most 4096 bytes). It contains
only `schema` = `lure-pilot-followup-v1`, the summary's `plan_sha256` and
`evidence_sha256`, and two exhaustive, disjoint lists in numeric ascending order:

- `missing_slots` is `[3]` here. Check the separate assignment and collection
  records privately for a return.
- `untimed_verified_slots` is `[]` here. For a verified return without a time,
  ask for the original duration if permitted; otherwise leave it unknown.
  Slot 2 has no time but is a reported failure, not a request to retry.

Keep this file with the authorized coordinator. Never print it, log it or
attach it to the summary. Bench runs no follow-up hooks, calls no providers
and contacts no one.

### Add a late report

Suppose the **original** slot 3 return arrives after the summary was saved.
Keep all the original files and their approvals. In this synthetic example
only, compute the summary pin locally *before* adding the late failure:

```sh
cutoff_pin=$(pilot_sha "$summary")
python3 -B -E -S -m lurescope.cli pilot-attempt "$plan" --expected-sha256 "$plan_pin" --slot 3 \
  --outcome run_failed --out "$work/late.json" > /dev/null
late_pin=$(pilot_sha "$work/late.json")
amend() {
  collect --attempt "$work/attempt-2.json" "$second_pin" \
    --cutoff "$summary" "$cutoff_pin" --supplement "$work/late.json" "$late_pin" "$@"
}
(set -C; amend > "$work/addendum.json") &&
amend --verify "$work/addendum.json" > /dev/null
```

Expect exit **0**. In the addendum, `cutoff` still shows 1–2 possible
verifications. Under `supplemented`, both ranges narrow to **1 of 3**.
`late_returns` is 1 and `times_supplied` is 0. The saved failure remains
a failure. Use independently retained pins in a real review; do not accept
a replacement cutoff supplied with the update.

For a previously untimed verification, reissue the attempt to a **new** file
with the original slot, bundle, approved receipt pin and recovered duration.
Do not rerun the pilot. Use the new file as a supplement alongside the
original attempt. For multiple additions, repeat `--supplement FILE PIN`
against the same original cutoff, once per affected slot. Check the private
follow-up separately; its options cannot be mixed with addendum mode.

### Let a second reviewer replay the accounting

Use a reviewed LureBench with `pilot-review` (unreleased). The three
in-memory checks above do **not** test this optional export. From the same
shell, create a **private** copy of the original reports, cutoff and update:

```sh
amend --verify "$work/addendum.json" --review-out "$work/review.json" > /dev/null
```

Keep this file restricted to authorized reviewers. It includes individual
outcomes, slots, timings and manifest digests, not the mail, pilot bundles
or private follow-up list. Approve its SHA-256 separately. For rehearsal
only, compute it here, then rename the file into a fresh private directory:

```sh
review_pin=$(pilot_sha "$work/review.json")
mkdir -m 700 "$work/recipient"
mv "$work/review.json" "$work/recipient/study.json"
PYTHONPATH=../lurebench .venv/bin/python -B -m lurebench.cli pilot-review \
  "$work/recipient/study.json" --expected-sha256 "$review_pin"
```

Expect the same addendum: one verification, one setup failure and one run
failure after follow-up. A recipient needs only the restricted file and the
independently trusted pin. Replaying these records cannot verify the original
bundles, operator identities or the truth of the reported durations.

### Replay without the failure (negative control)

Retain both originals independently. Deliberately omit the setup failure
and check each saved file separately:

```sh
collect --verify "$summary" > /dev/null
collect --verify-followup "$followup" > /dev/null
```

Each command should exit **2** with a diagnostic on stderr and no stdout.
Invalid, repeated (except `--attempt` and `--supplement`) or conflicting options, duplicate
slots, reused verified manifests and changed or mismatched evidence also
fail this way. A return withheld **before** collection looks like another
nonresponse: both ranges widen to **1–3 of 3**. Replay cannot detect that
initial omission or replacement of all inputs and references.

## Check rejection and protect the evidence

This deliberate error uses the plan pin where the receipt pin belongs:

```sh
scope pilot-attempt "$plan" --expected-sha256 "$plan_pin" --slot 1 \
  --bundle "$work/pilot" --receipt-sha256 "$plan_pin" --out "$work/rejected.json" > /dev/null
```

Expect exit **2**, a diagnostic on stderr, no success JSON and no file for
this mismatch. On any error stop and investigate privately. A late write
error can leave a file; never submit it or reuse the output path.

- Use trusted local directories (`0700`) with no concurrent writers and
  single-link regular files (`0600`). Avoid symlinks and `..`. Write each new
  attempt outside the bundle. Keep the temporary directory private and
  dispose of it under the agreed retention policy.
- Bench checks reports, not bundles. Hashes and the pilot's bundled ephemeral
  key cannot prove who ran it, independence, trusted time or roster completeness.
  Approve participants, software provenance, trust roots, recipients and
  retention separately. A replay is not a new trial.
- Do not post plans, attempts, bundles, follow-up files, pins, paths, logs,
  terminal output or participant details. Slots, times, digests and small
  counts can identify or link teams.
  Public troubleshooting should use a fresh synthetic example, versions,
  expected versus observed behavior and exit code only. Report security
  concerns [privately](../SECURITY.md). Obtain consent and disclosure review
  before releasing even aggregates.

This exercises a software workflow, not field effectiveness, adoption,
government endorsement, compliance or authorization to deploy. Any use of
real data needs a [separate approved evaluation](AGENCY_EVALUATION.md).
