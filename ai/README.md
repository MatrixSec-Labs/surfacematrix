# SurfaceMatrix AI triage

The layer that sits after discovery and ranking: denoise engine output, judge
false-positive confidence, guess ownership, draft remediation.

```bash
surfacematrix scan example.com --json | surfacematrix-triage > triaged.json
```

## What this layer will not do

- **It will not talk to a model vendor.** Every model call goes through the
  Matrix AI Gateway (`/v1/ai`, ai-gateway v0.1.0). This package has no
  dependency that could reach a vendor, and the gateway is reached through a
  protocol declared here so the one place a model call happens stays a single,
  reviewable seam.
- **It will not work around data sovereignty.** The gateway refuses a public
  provider unless the operator enabled it. There is no retry, rewrite or
  downgrade path for that refusal; it is reported.
- **It will not remove findings.** Annotation is additive. Denoising says what
  it believes about a finding; it does not decide on the operator's behalf
  that they should not see it.
- **It will not make itself mandatory.** With no gateway configured the
  document passes through unchanged apart from a note, and the exit code stays
  0. A pipeline that broke when the optional AI was absent would make the AI
  required in practice.

## Configuration

| Variable | Meaning |
|---|---|
| `MATRIX_AI_URL` | Self-hosted matrixd exposing `/v1/ai` |
| `MATRIX_AI_PROVIDER` | BYO-model provider name, e.g. `local` |
| `MATRIX_AI_MODEL` | Model name, e.g. `llama3.1` |
| `MATRIX_AI_TOKEN` | Bearer token, read from the environment only |
| `MATRIX_AI_ALLOW_PUBLIC` | Explicit opt-in to public providers; anything but a clear affirmative leaves the local-only default |

What leaves the process when triage runs: the finding fields declared on
`triage.Finding` — including `asset_value` and `matched_at`, which name your
hosts. The gateway is responsible for redaction on outbound; this layer's job
is to keep that field list narrow and visible in one place.

Nothing set means triage skips and says so. That is the supported default, not
an error state.

`--require-model` inverts it for pipelines that would rather stop than ship
un-triaged results: the document is still written, but the exit code is 2.

## Denoising

With a gateway configured, findings are judged in batches: each gets a
false-positive confidence and a duplicate flag, carrying the model, the prompt
version and the gateway's `replay_id` so the verdict can be reviewed later.

The verdict is annotation. Hiding a finding is a separate, explicit step:

```bash
surfacematrix scan example.com --json \
  | surfacematrix-triage --min-confidence 0.8 > triaged.json
```

Even then findings are **moved**, not deleted: they land in a `suppressed`
list in the same document, so a wrong verdict costs a reader one extra look
rather than an exposure nobody saw.

Three guards worth knowing about:

- A verdict for a `dedup_key` that was not in the batch is dropped — the model
  cannot introduce judgements about findings it was never shown.
- A malformed reply produces no verdicts for that batch, never invented ones.
- A public provider is refused *before* anything is sent unless
  `MATRIX_AI_ALLOW_PUBLIC` is set, and a gateway refusal is passed through
  rather than retried or routed to another provider.

## Ownership and remediation

With a gateway configured, triage also guesses who owns each asset and drafts
remediation for the highest-ranked exposures:

```bash
surfacematrix scan example.com --json | surfacematrix-triage --drafts 10
```

- **Ownership** is guessed per asset, once per scan, and attached to every
  finding on it. The prompt asks for a *team or function*, never a named
  person: this is inventory attribution, not identification of individuals.
  A guess for an asset that was not sent is dropped.
- **Drafts** are written only for the top N exposures (`--drafts 0` turns
  drafting off), because a draft for every finding costs tokens nobody reads.
- **Remediation only.** The prompt forbids exploitation steps, payloads and
  proof-of-concept code, and a draft that reads like exploitation is dropped
  rather than shown. That check is shallow by design — the model and the
  gateway are where content policy belongs — but a defensive tool should not
  be the thing that hands someone an exploit.

The two stages are chained and their verdicts merged per finding, so one
being unavailable does not erase the other: denoising can be down while
drafting works, and the output says it was partial.

`ownership_confidence` is reported but has no home in data-model v0.1.0 or
v0.2.0 (TriageResult has `ownership_guess` and nothing for its confidence).
It is raised with Root alongside the other contract gaps rather than smuggled
into a field that means something else.

## Measuring denoising

`surfacematrix_triage.metrics` measures verdicts against findings whose truth
is known. A denoise rate on its own is gameable — suppress everything and
"noise" goes to zero — so the measurement always reports
**`missed_exposure_rate`**: the share of real exposures the threshold would
have hidden. Denoising that hides a real exposure is worse than no denoising,
so that number belongs beside any claim about noise removed.

`tests/testdata/labelled_findings.json` is a **synthetic** labelled set: the
shape mirrors nuclei output, the labels are ours. It exists to pin the
measurement code and to serve as a regression baseline. Real numbers need
range-verified or human-labelled data, which is not something this repository
can produce by itself.

## Conformance and sovereignty invariants

`tests/test_conformance.py` replays the handbook's ai-gateway vectors
(`contracts/ai-gateway/conformance.json`, vendored verbatim, pinned to
v0.1.0) through the seam this repository owns: the real SDK client and this
layer's adapter, against a stub gateway built from the fixture's own
`test_config`. That catches an adapter that maps an error code wrongly, loses
a `replay_id`, or turns a refusal into something else.

The sovereignty tests are stricter than the vectors. They assert not only that
a refusal is reported but that **nothing was sent** — for data leaving an
operator's network, "refused" and "never attempted" are different guarantees,
and this layer promises the second. Two more invariants are enforced
statically: no module may import a model vendor SDK or its own HTTP client,
and only `client.py` may import the Matrix SDK, so the one place a model call
can happen stays one reviewable file.

Writing that suite found two real defects, which is the argument for having
it: remediation drafting was not behind the public-provider guard, and a
gateway refusal was re-attempted by the next stage in the chain.

```bash
pytest tests/test_conformance.py -v
```

## Status

M4 is complete: #19 (scaffolding, degradation), #20 (denoising,
false-positive confidence, metrics), #21 (ownership, remediation drafts) and
#22 (conformance, sovereignty invariants).

## Development

```bash
cd ai
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"   # pulls matrix-sdk from its pinned git reference
ruff check . && ruff format --check . && mypy && pytest
```

> **Do not `pip install matrix-sdk` by name.** PyPI carries an unrelated
> package under that name by a different author. The dependency here is a
> pinned git reference, and the import is verified at run time.

The test fixture `tests/testdata/scan.json` is produced by the Go pipeline
rather than written by hand, so the two sides of the document seam cannot
drift apart unnoticed.
