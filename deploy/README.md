# Self-hosted CTEM bundle

SurfaceMatrix, its browser console, Matrix Runtime, and PostgreSQL run as one
single-host product. Add a target in the console and the long-running scanner
picks up the job, performs the scan, and writes the results back for the
console to display. There is no central service to register with and no hosted
component: every service-to-service URL is a Compose service name.

## Before you start

`matrixd` is built from a sibling checkout of the runtime. The `console`
profile is also built from a sibling checkout of matrix-console:

```
your-code/
├── surfacematrix/
├── matrix-runtime/
└── matrix-console/
```

Override `MATRIX_RUNTIME_PATH` or `MATRIX_CONSOLE_PATH` if either checkout
lives somewhere else. The matrix-console checkout must contain its Dockerfile;
that file is being added in the console repository separately. Until it is
available, omit `--profile console`: the database, runtime, and scanner still
start without trying to build the console.

## Bring up the product

```sh
cd deploy
cp .env.example .env                       # optional, but read it
docker compose --profile console up -d
```

Open <http://localhost:8081>, add a target, and the `scanner` service picks up
the pending job. Its status and results appear in the console. Set
`CONSOLE_PORT` if port 8081 is already in use.

Without the console prerequisite, bring up the headless bundle with
`docker compose up -d`; it starts PostgreSQL, Matrix Runtime, and the scanner
worker.

Podman works too: `podman-compose --profile console up -d`, or
`podman compose --profile console up -d`.

## Services

| Compose service | Role |
|---|---|
| `postgres` | Stores the runtime's durable data. |
| `matrixd` | Owns the data model and scan-job queue. It has no published host port. |
| `scanner` | Runs `surfacematrix serve`, claims queued jobs, scans them, and persists their results. |
| `console` | Serves the browser UI on port 8081 and proxies `/v1` to `matrixd`; enabled by the `console` profile. |
| `surfacematrix` | Preserves the one-shot CLI workflow under the `cli` profile. |

## Network boundary

The `backend` network is internal. PostgreSQL, Matrix Runtime, the console, and
both scanner services use it for bundle-local traffic. The `edge` network is a
normal bridge joined only by the console and the two scanner services: the
console needs to serve the browser, while scans and `feeds update` need
outbound internet access.

Matrix Runtime is intentionally not published. It sends no CORS headers and
the console is designed for same-origin deployment, so the browser talks only
to the console origin and the console proxies `/v1` to
`http://matrixd:8080`. Publishing the runtime would require changing CORS and
the security assumptions of an internal read-only console merely for
packaging. Keeping it private also preserves the standalone boundary: all
internal addresses (`postgres`, `matrixd`) resolve inside this Compose bundle.

## Standalone CLI scans

The original one-shot scanner remains behind its `cli` profile and works as
before:

```sh
# Rank by real exploitability: fetch KEV/EPSS once into the shared volume.
docker compose run --rm surfacematrix feeds update

# Scan something you are authorised to scan. Results persist through the
# runtime, so the next scan compares against them with no file in between.
docker compose run --rm surfacematrix scan example.com --json > scan.json
```

The one-shot service and daemon share the `feeds` volume. Matrix Runtime is
only reachable from inside the bundle; use the console to inspect stored
results.

## What is on by default, and what is not

| Setting | Default | Why |
|---|---|---|
| `MATRIX_AUTH_TOKENS` | empty | Bearer auth **off**. Fine on an isolated host, wrong anywhere else — set it before this stack is reachable by anything you do not control. |
| `MATRIX_AI_BASEURL` / `MATRIX_AI_URL` | empty | No model configured, so AI triage degrades to skipped and the scan says so. |
| `MATRIX_AI_ALLOW_PUBLIC` | `false` | Public model providers are refused. Findings do not leave your network unless you decide they may. |
| `POSTGRES_PASSWORD` | `matrix` | A throwaway default. Override it anywhere real. |
| `WITH_ENGINES` | `true` | The ProjectDiscovery engines are built into the scanner image. `false` builds a smaller image whose discovery stages all report `skipped-missing-binary`. |

These authentication and AI defaults are unchanged by the console bundle.
With no AI gateway configured, triage is skipped and scanning continues. With
the public-provider flag left false, the runtime refuses public model
providers. Nothing in this topology calls a central SurfaceMatrix service.

## SELinux hosts

The migrations bind mount carries `:z` so the container can read it on
Fedora/RHEL, where an unlabelled mount from a home directory fails with
`Permission denied` before PostgreSQL finishes initialising. The relabel is
shared rather than private because the runtime's own stack mounts the same
directory.

## Rootless Podman

`podman compose` delegates to the Docker Compose plugin, which needs the
Podman API socket:

```sh
systemctl --user start podman.socket
export DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock
```

## Only scan what you are allowed to scan

This stack performs active reconnaissance. Point it at assets you own or are
explicitly authorised to test, and use `--exclude` for anything inside that
scope which must never be touched. Excluded targets are never handed to an
engine, including ones discovered mid-scan.
