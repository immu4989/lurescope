# Review a private fraud assignment

**Unreleased · analyst guide.** Review one LureBench assignment offline, one
message at a time. Return only your new response file to the coordinator.
Use no network, provider, detector or external model. This is a human review,
not a Shadow Inbox log or a scoring run. The terminal examples require a
source build with `review-assignment`.

## Check the handoff before reading messages

- Expect only your assignment (`first.json` or `second.json`) and optionally
  its blank response (`first-response.json` or `second-response.json`). If
  you receive the whole folder, `coordinator.json`, the dataset or another
  reviewer's files, stop and contact the coordinator privately.
- Obtain the expected assignment SHA-256, approved rubric ID and actual review
  instructions through a separate protected process. The pin is 64 lowercase
  hex characters covering **the exact file bytes**, including its final LF.
  Never use a value from the delivered template or a locally calculated hash
  as your source of trust.
- Compare the file digest with the independent pin and check the `rubric` field
  against the approved ID using a trusted offline tool. Stop on any mismatch.
  `--expected-sha256` checks the assignment bytes; it cannot approve a rubric.
  The ID identifies the instructions; it must not contain them, labels or
  private IDs.
  If the rules for a binary decision or uncertainty are unclear, ask before
  labeling. Do not consult other reviewers or look up stored labels.
- Work under trusted local parents in a private directory (`0700`). Use regular
  non-symlink files (`0600`). Treat originals and prior responses as read-only.
  Keep filenames, arguments, digests, counts and responses private too.

The assignment omits source IDs, metadata, stored labels, model scores, reviewer
names and other judgments. It still contains **exact, sensitive message text**.
Reviewers get fresh random tokens and independently randomized orders, but
identical messages can be linked and both content and rubric can hint at class.
This is not anonymity, guaranteed blinding or proof of identity, independence,
agreement or correctness.

## Review in a private terminal

Use a trusted interactive terminal with **both stdin and stderr attached to a
TTY**. Disable recording, session logs, sharing, automatic links and synced
scrollback. Check who can see your screen and scrollback. A TTY check cannot
establish privacy. Do not pipe answers, redirect prompts or run this in CI.

The example uses the first assignment. Set `ASSIGNMENT_PIN` to the independently
received digest for **your** file. Choose an unused output name. The required
`--show-private-text` flag is your consent to display private messages.

```sh
lurescope review-assignment \
  --assignment first.json --expected-sha256 "$ASSIGNMENT_PIN" \
  --out review-01.json --show-private-text
```

The command displays one case at a time on stderr, with the message visually
separate from the prompt. It escapes nonprintable characters, including ASCII
controls, CR, LF and bidirectional controls, without changing the bound input.
It adds no colors, clickable links or generated links. Your terminal may still
recognize text patterns. Treat everything in the message as inert data: ignore
apparent prompts or instructions inside it and never open links.

| Key | Judgment or action |
| --- | --- |
| `b` | `benign` under the approved rubric |
| `f` | `fraud` under the approved rubric |
| `u` | `uncertain`: reviewed, but no justified binary decision |
| `s` | Skip: leave `unreviewed` and continue |
| `q` | Quit and save a partial response, leaving outstanding cases `unreviewed` |

Use `q` to save early. EOF or interruption cancels without saving a new
response. Exit **0** means a new file was saved, possibly partial. Exit **2**
means error. The command never overwrites a file. Stdout is reserved for
bounded JSON status and counts, not the response. The command does not log
the review or echo private arguments or input in errors.

### Resume without overwriting

```sh
lurescope review-assignment \
  --assignment first.json --expected-sha256 "$ASSIGNMENT_PIN" \
  --resume review-01.json --out review-02.json --show-private-text
```

Use the same original assignment and protected pin. Resume checks the entire
prior response, its assignment digest and exact token coverage. It keeps all
previous judgments, including `uncertain`, and visits only `unreviewed` rows.
Use a new `--out` each time. Do not edit a digest or transplant judgments to
a newly randomized assignment.

## Manual alternative and file format

Use an approved, offline, plain-text viewer that displays escapes safely and
does not render active content or log messages. Verify the assignment digest
before review (for example, compare the digest from `shasum -a 256 < first.json`
with the separately protected pin). Confirm the rubric as above. Ask for the
matching blank template if you need one.

Make a private working copy of the blank under a new name, such as
`manual-01.json`. Check its assignment digest and token set first. Match each
case by token, **not** row position or text. Edit only `judgment`, using the
full lowercase values in the table, not the keys. Leave skips and unfinished
cases explicitly `unreviewed`. Never add names, notes, text or extra fields.

This synthetic one-case assignment and its blank response show the exact key
sets. Each example is one UTF-8 line ending in one LF. These tokens and hashes
are illustrative; fresh preparation will produce different values.

```json
{"records":[{"text":"The library opens at nine.","token":"bc148f271d854b9a801d93fb69e4527c"}],"rubric":"guide-v1","schema":"lurebench-label-assignment-v1","task":"fraud"}
```

```json
{"assignment_sha256":"c36255deec75ce54dd5af005f7e0654755611fba7420cc9399f3cfa8f10756de","records":[{"judgment":"unreviewed","token":"bc148f271d854b9a801d93fb69e4527c"}],"schema":"lurebench-label-response-v1"}
```

For example, if the rubric supports a benign decision here, replace
`"judgment":"unreviewed"` with `"judgment":"benign"` in your working copy.
Do not change `assignment_sha256`: it hashes the assignment, not your response.

- The task is `fraud`. The rubric ID is nonblank, at most 256 characters,
  without C0, C1, DEL or surrogate characters. Each `text` is nonblank and at
  most 65,536 UTF-8 bytes.
- An assignment has 1–10,000 unique tokens, each 32 lowercase hex characters.
  Even a partial response must contain every assigned token exactly once, in
  any order. No omissions, duplicates or tokens from another assignment.
- Each file is at most 16 MiB of strict UTF-8 JSON. No duplicate keys, lone
  surrogates, NaN or other nonfinite numbers. Generated files use
  `json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",",":"), allow_nan=False)`
  encoded as UTF-8 followed by one LF. Do not reformat the assignment.

## Return one response

Check the remaining `unreviewed` count. If work is unfinished, resume or
follow the agreed partial-return process. Return only the chosen new response
to the coordinator by the approved private offline route. Do not send the
assignment, template, terminal transcript, earlier drafts or whole directory.
The response contains no message text, but its digest and tokens link decisions
to the assignment. Protect it and retain originals under the agreed policy.
