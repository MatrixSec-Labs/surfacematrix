# Self-hosted stack

SurfaceMatrix, Matrix Runtime and PostgreSQL, in one command. Everything runs
locally and nothing leaves the host unless you configure it to.

## Before you start

`matrixd` is built from a sibling checkout of the runtime, so clone it next to
this repository:

```
your-code/
├── surfacematrix/
└── matrix-runtime/
```

Override `MATRIX_RUNTIME_PATH` if it lives somewhere else.

## Bring the stack up

```sh
cd deploy
cp .env.example .env          # optional, but read it
docker compose up -d          # matrixd + postgres
docker compose ps             # both healthy
curl -s localhost:8080/healthz
```

Podman works too: `podman-compose up -d`, or `podman compose up -d`.

## Scan

The scanner is a command, not a daemon, so it is behind a profile and run on
demand rather than kept alive by a fake health check:

```sh
# Rank by real exploitability: fetch KEV/EPSS once into the shared volume.
docker compose run --rm surfacematrix feeds update

# Scan something you are authorised to scan. Results persist through the
# runtime, so the next scan compares against them with no file in between.
docker compose run --rm surfacematrix scan example.com --json > scan.json

# What the runtime actually stored, ranked by exploitability:
curl -s 'localhost:8080/v1/data/findings?sort=score_desc' | jq '.items[0]'
```

## What is on by default, and what is not

| Setting | Default | Why |
|---|---|---|
| `MATRIX_AUTH_TOKENS` | empty | Bearer auth **off**. Fine on an isolated host, wrong anywhere else — set it before this stack is reachable by anything you do not control. |
| `MATRIX_AI_BASEURL` / `MATRIX_AI_URL` | empty | No model configured, so AI triage degrades to skipped and the scan says so. |
| `MATRIX_AI_ALLOW_PUBLIC` | `false` | Public model providers are refused. Findings do not leave your network unless you decide they may. |
| `POSTGRES_PASSWORD` | `matrix` | A throwaway default. Override it anywhere real. |
| `WITH_ENGINES` | `true` | The ProjectDiscovery engines are built into the scanner image. `false` builds a smaller image whose discovery stages all report `skipped-missing-binary`. |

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
