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

Nothing set means triage skips and says so. That is the supported default, not
an error state.

`--require-model` inverts it for pipelines that would rather stop than ship
un-triaged results: the document is still written, but the exit code is 2.

## Status

This is the scaffolding (M4 #19): configuration, the gateway protocol, the
triage contract, the document seam, and the degraded path — with tests. No
model call happens yet. Gateway-backed denoising and false-positive confidence
land with #20; ownership guessing and remediation drafting with #21.

## Development

```bash
cd ai
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

The test fixture `tests/testdata/scan.json` is produced by the Go pipeline
rather than written by hand, so the two sides of the document seam cannot
drift apart unnoticed.
