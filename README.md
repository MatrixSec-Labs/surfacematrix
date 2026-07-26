<p align="center">
  <img src="assets/logo.png" alt="MatrixSec Labs" width="180">
</p>

<h1 align="center">SurfaceMatrix ｜ 暴露矩阵</h1>

<p align="center">
  <b>Open-source Continuous Threat Exposure Management (CTEM).</b><br>
  See your real attack surface. Fix what an attacker would actually reach — not what a scanner counted.
</p>

<p align="center">
  <i>Self-hosted · Data stays yours · No per-asset licensing</i><br>
  A <a href="https://github.com/MatrixSec-Labs">MatrixSec Labs</a> project
</p>

---

> **中文速览**：SurfaceMatrix 是 MatrixSec Labs 的旗舰开源产品——一个持续威胁暴露管理(CTEM)平台。它不重复造扫描器,而是**编排成熟开源引擎 + 统一暴露图谱 + 按真实可利用性排序 + 整改闭环 + AI 降噪研判**,帮你把"一堆漏洞"变成"少数真正该先修的暴露"。可完全自托管,数据不出本地,不按资产数收费。

## Why SurfaceMatrix?

Vulnerability management has hit a wall. Scanners emit thousands of findings ranked by CVSS; teams drown while the exposures an attacker would *actually* chain go unfixed. Gartner's answer is **CTEM** — scope, discover, prioritize, **validate**, mobilize — and organizations that run it are meaningfully less likely to be breached.

Most CTEM/ASM platforms that do this well are **closed SaaS, priced per asset, and want to hold your data.** SurfaceMatrix takes the opposite position:

- **Open-source core** — the discovery, graph, prioritization and remediation workflow are open. No security capability sits behind a paywall.
- **Self-hosted, data-sovereign** — runs in your environment; findings and asset data never leave it. Bring your own LLM endpoint.
- **No per-asset tax** — scan 100 or 100,000 assets; the software doesn't meter you.
- **Stands on proven engines** — we don't reinvent scanners. We orchestrate the best OSS and add the layer that's actually hard.

## What it does

| Stage (CTEM) | SurfaceMatrix |
|---|---|
| **Discover** | Subdomains, IPs, ASNs, certs, ports, services, web/API fingerprints, shadow assets — via a curated engine stack |
| **Scope** | Group assets by ownership, business criticality, environment; confirm what's really yours |
| **Prioritize** | Fuse exposure + exploitability + threat intel + **attack paths** + business context → a short, ranked "fix this first" list |
| **Validate** | Lightweight exploitability tagging / PoC confirmation (no C2, no post-exploitation) |
| **Mobilize** | Remediation tickets, exceptions, risk acceptance, trend reporting — the loop that actually closes |

**The differentiator (our moat):** a **unified exposure graph** (assets → services → exposures → attack paths → owners) plus **agentic triage** that denoises raw scanner output, de-duplicates, attributes ownership, and drafts remediation guidance. The graph compounds in value the longer you run it; the community content (fingerprints, templates, rules) compounds with contributors.

## Engines we orchestrate (not rebuild)

Discovery & scanning lean on the mature open-source ecosystem — e.g. the ProjectDiscovery stack (`subfinder`, `dnsx`, `naabu`, `httpx`, `katana`, `nuclei`), `amass`, and secret/leak detectors. SurfaceMatrix wraps these in a unified data model, scheduling, graph, prioritization and reporting layer.

## Architecture (at a glance)

```
                ┌─────────────────────────────────────────┐
                │            SurfaceMatrix (CTEM)           │
                │  discover → scope → prioritize → validate │
                │            → mobilize  + agentic triage   │
                └───────────────────┬─────────────────────┘
                                    │ built on
                ┌───────────────────▼─────────────────────┐
                │            Matrix Runtime                 │
                │ auth · RBAC · storage · scheduling ·      │
                │ audit · open API · plugin SDK · agent RT  │
                └───────────────────────────────────────────┘
   (optional, later) ─── MatrixFabric: federate multiple MatrixSec products
```

SurfaceMatrix runs fully standalone. When you later adopt other MatrixSec Labs products, the optional **MatrixFabric** layer federates identity, graph and workflow across them — but it is never a required dependency.

## Status

🚧 **Pre-alpha / building in public.** The near-term milestone is a usable MVP: one command → asset inventory + business-context-ranked exposures + actionable remediation. Follow along and early feedback is welcome.

## Quick start

Works today — the scan pipeline orchestrates the ProjectDiscovery engines end to end, merges what they report into one exposure graph (same exposure from two engines = one finding, with both engines named), and prints it:

```bash
go build ./cmd/surfacematrix

# Install the engines you want; each missing binary degrades the scan
# (its stage is skipped and reported) instead of failing it.
#   subfinder → dnsx → naabu → httpx → nuclei

./surfacematrix scan example.com                          # human-readable tables
./surfacematrix scan example.com --json                   # same data as JSON
./surfacematrix scan example.com --exclude exclusions.txt # never-scan list

# Rescan: compare against a previous scan's JSON output
./surfacematrix scan example.com --json > scan.json
./surfacematrix scan example.com --baseline scan.json     # new / regression / fixed
```

Exit codes: `0` scan completed (possibly degraded) · `1` invalid input (unparsable target, unusable exclusion file, everything excluded) · `2` scan aborted or no engine available.

Exploitability data (CISA KEV + FIRST EPSS) lives in a local cache:

```bash
./surfacematrix feeds status                        # what's installed, how old
./surfacematrix feeds update                        # the ONLY outbound command
./surfacematrix feeds update --kev-url https://mirror.internal/kev.json  # or your mirror
```

Scanning never fetches feed data — it reads the local cache and ranks without it when none is installed. `feeds update` prints every endpoint it contacts before contacting it, and discards a download that fails to parse rather than replacing a working copy.

### How findings are ranked

Hard rules pick the tier, so what an attacker can reach outranks what a scanner rated highest — structurally, not by weight tuning:

| Tier | Rule |
|---|---|
| **P0** | Known exploited (CISA KEV) **and** reachable |
| **P1** | Known exploited but unreachable, or EPSS ≥ 0.5 and reachable |
| **P2** | EPSS ≥ 0.1, or a reachable high/critical exposure |
| **P3** | Everything else |

Inside a tier, `score = 100 × (0.50·exploitability + 0.30·exposure + 0.15·business + 0.05·attack_path)` orders the list. Reachability is what the scan *observed* (an open port, a probed URL), not what a CVE record claims. Business criticality and attack path have no data source yet; they use documented neutral values and are marked unavailable rather than faked.

### Rescan lifecycle

Every exposure gets a state: **new**, **open**, **regression** (fixed, then back), or **fixed**. Alignment is by the contract `dedup_key`, so a finding whose port or template changed is honestly reported as one exposure gone and a different one appearing, not as the same thing drifting. Exposures that stay fixed are remembered rather than deleted — that memory is the only thing that lets a later scan call a return a regression instead of announcing it as new all over again.

History lives in the store, not in a file: the scan writes assets, services, edges and findings through a `store.Store` and reads its baseline back from it. The default backend is in-memory (so a single run needs no setup), which is why `--baseline previous.json` exists — it seeds that backend with what a persistent one would already hold.

Point the scan at a self-hosted Matrix Runtime and the history is simply there:

```bash
export MATRIX_RUNTIME_URL=http://127.0.0.1:8080
export MATRIX_RUNTIME_TOKEN=…                     # token is read from the environment only
./surfacematrix scan example.com                  # persists, and compares against what's stored
```

Nothing else changes: the pipeline, the ranking and the output cannot tell which backend they were given, and both backends are held to the same behavioural contract suite — plus the handbook's data-model conformance vectors, replayed against each of them in CI. Without `MATRIX_RUNTIME_URL` the scan stays entirely in memory, so SurfaceMatrix remains self-hostable with nothing else running.

### Why a finding ranks where it does

Every finding says why it ranks where it does, generated from its factors — no model involved, so the rationale survives running without any AI or feed:

```
WHY THESE RANK FIRST (2)
  1. P0 · 87.5 — known exploited in the wild, and reachable
     api.example.com:443  Apache Log4j2 RCE  [CVE-2021-44228]
       exploitability        +50.0  listed in the CISA known-exploited catalog, added 2021-12-10, with known ransomware campaign use
       exposure              +30.0  reachable over the web on api.example.com:443/tcp (HTTP 200)
       business criticality   +7.5  no business context yet: scored at the neutral default 0.50
       attack path            +0.0  no attack-path analysis yet: contributes nothing to the score
```

Targets in `--exclude` are never handed to an engine — including subdomains and hosts discovered mid-scan.

### The whole stack, self-hosted

`deploy/` brings up SurfaceMatrix, Matrix Runtime and PostgreSQL together, with
the engines already in the image. Clone `matrix-runtime` beside this repository
first, then:

```bash
cd deploy
docker compose up -d                                    # runtime + database
docker compose run --rm surfacematrix feeds update      # KEV/EPSS, once
docker compose run --rm surfacematrix scan example.com  # persists through the runtime

# what the runtime actually stored, ranked by exploitability:
curl -s 'localhost:8080/v1/data/findings?sort=score_desc' | jq '.items[0]'
```

Nothing leaves the host by default: bearer auth is off (set `MATRIX_AUTH_TOKENS`
before the stack is reachable by anything you do not control), no model is
configured so triage degrades to skipped, and public model providers stay
refused. See [`deploy/README.md`](deploy/README.md).

### AI triage (optional)

With a self-hosted Matrix AI Gateway configured, the scan also denoises engine
output, judges false-positive confidence, guesses asset ownership and drafts
remediation for the top exposures:

```bash
export MATRIX_AI_URL=http://127.0.0.1:8080
export MATRIX_AI_PROVIDER=local       # your BYO model, through the gateway
export MATRIX_AI_MODEL=llama3.1
export MATRIX_AI_TOKEN=…              # read from the environment only
./surfacematrix scan example.com --drafts 10
```

Four rules the layer keeps:

- **Never a vendor.** Every model call goes through the gateway, from one
  adapter file. A test enforces that no other file imports the SDK and that
  none reaches the network directly.
- **Never without permission.** A public provider is refused *before* anything
  is sent unless `MATRIX_AI_ALLOW_PUBLIC` is explicitly set, and a gateway
  refusal is passed through — not retried, not routed to another provider.
- **Never silently.** A verdict carries the model, the prompt version and the
  gateway's `replay_id`; one that cannot be audited is not shown. A skip is
  reported in the summary, so "the AI flagged nothing" and "the AI never ran"
  never look alike.
- **Never destructive.** Verdicts are annotation. `--min-confidence` is the
  only thing that hides a finding, and even then it is moved to a `suppressed`
  list rather than deleted — a model that is wrong about a real exposure must
  not be able to remove it from your report.

Without the gateway environment the scan is unchanged and says triage was
skipped. It stays one binary either way.

## License

Core: **Apache-2.0** · SDK / connectors / client libraries: **Apache-2.0**.
Enterprise Edition (EE) add-ons are **source-available** under a separate license (see the governance pack).
Core security capabilities — discovery, exposure graph, prioritization, validation and the remediation loop — are always Apache-2.0 and never gated behind the EE wall. The permissive core keeps the platform truly open and self-hostable; the source-available EE funds sustained development without closing the source.

## Responsible use

SurfaceMatrix performs active reconnaissance and scanning. **Only scan assets you own or are explicitly authorized to test.** You are responsible for complying with all applicable laws and authorizations. See `SECURITY.md` and the responsible-use policy (in the governance pack).

## The bigger picture

SurfaceMatrix is the entry point to **MatrixSec Labs** — an open, modular, self-hostable security product family connected by a unified security graph (exposure → detection → response → governance). We're launching one strong product first; the family grows as each piece earns its place.

---

<p align="center"><sub>MatrixSec Labs · Discover · Defend · Validate · Respond · Govern</sub></p>
