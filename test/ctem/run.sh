#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Runs the CTEM loop end to end on a live stack: scan, sign a verification
# back through the contract's write path, rescan, and assert the ranking moved
# because of the evidence.
#
# The verifier is a stub with a test key (test/ctem/verifierkey). The stack is
# started trusting exactly that key and nothing else, which is also what makes
# the refusal assertions meaningful.

set -euo pipefail

cd "$(dirname "$0")/../.."

KEEP=false
VERBOSE=""
EXTERNAL=false
RANGE=false
REBUILD=false

for argument in "$@"; do
    case "$argument" in
        --keep) KEEP=true ;;
        --verbose) VERBOSE="-v" ;;
        --external) EXTERNAL=true ;;
        --range) RANGE=true ;;
        --rebuild) REBUILD=true ;;
        --help|-h)
            cat <<'USAGE'
usage: test/ctem/run.sh [--range] [--keep] [--verbose] [--external]

  --range     scan a rangematrix scenario instead of the stack itself, so the
              loop runs on exposures with published ground truth. Requires
              RANGE_ISOLATION_ACK=1 and a rangematrix checkout.
  --rebuild   rebuild the runtime image first; needed after matrix-runtime
              moves, and it pulls base images, so it is not the default
  --keep      leave the stack (and range) up afterwards
  --verbose   pass -v to go test
  --external  do not manage the stack; assume one is already reachable and
              already trusts the harness key

Environment: see test/ctem/README.md
USAGE
            exit 0
            ;;
        *)
            echo "error: unknown argument $argument (try --help)" >&2
            exit 2
            ;;
    esac
done

PROJECT="${CTEM_PROJECT:-surfacematrix}"
COMPOSE_FILE="deploy/docker-compose.yml"
RUNTIME_URL="${CTEM_RUNTIME_URL:-http://127.0.0.1:8080}"
SCENARIO="${RANGE_SCENARIO:-acme-perimeter-01}"
RANGEMATRIX="${RANGEMATRIX_PATH:-$(cd .. && pwd)/rangematrix}"
SCENARIO_DIR="$RANGEMATRIX/scenarios/$SCENARIO"

compose() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
    else
        podman-compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
    fi
}

teardown() {
    if [[ "$KEEP" == true ]]; then
        echo "==> leaving everything up (--keep)"

        return
    fi
    if [[ "$RANGE" == true && -x "$SCENARIO_DIR/teardown.sh" ]]; then
        echo "==> tearing $SCENARIO down"
        "$SCENARIO_DIR/teardown.sh" >/dev/null 2>&1 || true
    fi
    if [[ "$EXTERNAL" != true ]]; then
        echo "==> tearing the stack down"
        compose down -v >/dev/null 2>&1 || true
    fi
}

echo "==> building the scanner"
mkdir -p bin
go build -o bin/surfacematrix ./cmd/surfacematrix

# The stack has to trust the harness key before it starts: the keyring is read
# once at boot.
KEYRING="$(go run ./test/ctem/keyring)"
export MATRIX_VERIFIER_KEYRING="$KEYRING"

trap teardown EXIT

if [[ "$EXTERNAL" != true ]]; then
    RUNTIME_PATH="${MATRIX_RUNTIME_PATH:-$(cd .. && pwd)/matrix-runtime}"
    if [[ ! -d "$RUNTIME_PATH/migrations" ]]; then
        echo "error: matrix-runtime migrations not found at $RUNTIME_PATH/migrations" >&2
        exit 1
    fi
    export MATRIX_RUNTIME_PATH="$RUNTIME_PATH"

    echo "==> bringing the stack up, trusting only the harness verifier key"
    build=()
    if [[ "$REBUILD" == true ]]; then
        # Only on request: a rebuild pulls base images, and a registry timeout
        # is a bad reason to lose a twenty-minute run. The check below says
        # plainly when a rebuild is what is missing.
        build=(--build)
    fi
    if ! compose up -d "${build[@]}" postgres matrixd; then
        echo "==> bring-up failed, retrying once"
        sleep 5
        compose up -d "${build[@]}" postgres matrixd
    fi
fi

echo "==> waiting for the runtime at $RUNTIME_URL"
for attempt in $(seq 1 60); do
    if curl -fsS "$RUNTIME_URL/healthz" >/dev/null 2>&1; then
        break
    fi
    if [[ "$attempt" == 60 ]]; then
        echo "error: the runtime never became healthy" >&2
        compose logs --tail 40 matrixd >&2 || true
        exit 1
    fi
    sleep 2
done

# The loop needs findings, so the scan runs from the shipped image with its
# engines. Host mode is left available for a developer who has the engines
# installed, but it is not the default: a scan with no engine finds nothing,
# and a loop with nothing to verify proves nothing.
# The verification write path is recent. A runtime image that predates it
# routes the request to the finding handler and answers "method not allowed",
# which reads like a harness bug; say what it actually is.
probe_status="$(curl -s -o /dev/null -w '%{http_code}' -X POST \
    -H 'Content-Type: application/json' -d '{}' \
    "$RUNTIME_URL/v1/data/findings/does-not-exist/verification" || echo 000)"
if [[ "$probe_status" == "405" ]]; then
    echo "error: this runtime image has no verification write path (HTTP 405)." >&2
    echo "re-run with --rebuild to build matrixd from $MATRIX_RUNTIME_PATH" >&2
    exit 1
fi

SCAN_MODE="${CTEM_SCAN:-container}"
TARGET="${CTEM_TARGET:-}"
NETWORK=""
STACK_NETWORK=""
RESOLVER=""
FEEDS=""

if [[ "$SCAN_MODE" == "container" && "$RANGE" != true ]]; then
    echo "==> building the scanner image"
    compose --profile cli build surfacematrix

    STACK_NETWORK="${PROJECT}_default"
    NETWORK="$STACK_NETWORK"
    if [[ -z "$TARGET" ]]; then
        inspect="$(command -v docker || command -v podman)"
        matrixd="$("$inspect" ps --filter "name=matrixd" --format '{{.Names}}' | head -1)"
        TARGET="$("$inspect" inspect -f \
            '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$matrixd" \
            | awk '{print $1}')"
    fi
    # One network is enough here: the target is the stack's own runtime.
    STACK_NETWORK=""
fi

TARGET="${TARGET:-127.0.0.1}"

if [[ "$RANGE" == true ]]; then
    if [[ ! -f "$SCENARIO_DIR/manifest.json" ]]; then
        echo "error: no scenario at $SCENARIO_DIR" >&2
        exit 1
    fi
    if [[ "${RANGE_ISOLATION_ACK:-}" != "1" ]]; then
        echo "refusing: --range runs real exploitable services." >&2
        echo "re-run with RANGE_ISOLATION_ACK=1 on an isolated host." >&2
        exit 1
    fi

    echo "==> building the scanner image"
    compose --profile cli build surfacematrix

    # Feeds are fetched before the scanner joins a network with no egress.
    FEEDS="${CTEM_FEEDS_DIR:-$PWD/bin/range-feeds}"
    mkdir -p "$FEEDS"
    if ! ./bin/surfacematrix feeds update --dir "$FEEDS" >/dev/null 2>&1; then
        # A refresh that fails is only fatal when there is nothing cached:
        # ranking a KEV finding needs the catalogue, but yesterday's copy of
        # it is fine, and losing a long run to a flaky download is not.
        if ! ./bin/surfacematrix feeds status --dir "$FEEDS" 2>/dev/null | grep -q "available"; then
            echo "error: no exploitability feed available; the loop cannot rank on KEV" >&2
            exit 1
        fi
        echo "==> feed refresh failed; using the cached copy"
    fi

    echo "==> bringing $SCENARIO up (with the in-range OOB collaborator)"
    if grep -q -- "--with-oob" "$SCENARIO_DIR/up.sh" 2>/dev/null; then
        RANGE_ISOLATION_ACK=1 "$SCENARIO_DIR/up.sh" --with-oob >/dev/null
        RANGE_OOB_COLLABORATOR="${RANGE_OOB_COLLABORATOR:-oob.acme.range}"
        export RANGE_OOB_COLLABORATOR
    else
        RANGE_ISOLATION_ACK=1 "$SCENARIO_DIR/up.sh" >/dev/null
    fi

    # Wait for what the scan actually depends on, which is more than the web
    # tier: discovery starts at the zone, so the range's DNS has to be
    # authoritative before the first query. A scan that starts early finds
    # nothing, and a loop with nothing to verify skips itself — which reads
    # like the product failing rather than the harness being early.
    echo "==> waiting for $SCENARIO to answer DNS and HTTP"
    ready=false
    for attempt in $(seq 1 60); do
        resolved=false
        # Hosts go to dnsx on stdin: -d is its bruteforce entry point and
        # refuses to run without a wordlist.
        if printf '%s\n' "${CTEM_RANGE_VHOST:-dev.acme.range}" | docker run --rm -i \
            --network "${SCENARIO}_dmz" -e HOME=/home/surfacematrix \
            --entrypoint dnsx "${CTEM_IMAGE:-surfacematrix-surfacematrix}" \
            -silent -a -r "${CTEM_RESOLVER:-10.10.0.53}" 2>/dev/null | grep -q .; then
            resolved=true
        fi
        # By address and Host header: this half is about the web tier being
        # up, not about DNS, which the check above already covered.
        if [[ "$resolved" == true ]] && docker run --rm --network "${SCENARIO}_dmz" \
            alpine/curl:latest -sf -o /dev/null --max-time 5 \
            -H "Host: ${CTEM_RANGE_VHOST:-dev.acme.range}" \
            "http://${CTEM_RANGE_EDGE:-10.10.0.10}/" 2>/dev/null; then
            ready=true
            break
        fi
        sleep 5
    done
    if [[ "$ready" != true ]]; then
        echo "error: $SCENARIO never became ready (DNS and HTTP)" >&2
        exit 1
    fi

    SCAN_MODE=container
    NETWORK="${SCENARIO}_dmz"
    RESOLVER="${CTEM_RESOLVER:-10.10.0.53}"
    TARGET="${CTEM_TARGET:-acme.range}"

    # The scanner joins the range's DMZ and the stack's network at once: one
    # process has to both scan the range and persist through the runtime.
    # It does not route between them — a container does not forward by
    # default, and the range's own networks stay `internal` — and the suite
    # asserts that rather than assuming it.
    STACK_NETWORK="${PROJECT}_default"

    # Inside the range the scanner is told to use the range's own resolver,
    # which has never heard of "matrixd". The runtime is addressed by its
    # address on the stack network instead of by name.
    inspect="$(command -v docker || command -v podman)"
    matrixd="$("$inspect" ps --filter "name=matrixd" --format '{{.Names}}' | head -1)"
    matrixd_ip="$("$inspect" inspect -f \
        '{{range $name, $net := .NetworkSettings.Networks}}{{if eq $name "'"$STACK_NETWORK"'"}}{{$net.IPAddress}}{{end}}{{end}}' \
        "$matrixd")"
    if [[ -z "$matrixd_ip" ]]; then
        matrixd_ip="$("$inspect" inspect -f \
            '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$matrixd" | awk '{print $1}')"
    fi
    export CTEM_RUNTIME_URL_IN_NETWORK="http://${matrixd_ip}:8080"
    echo "==> the scanner will persist through ${CTEM_RUNTIME_URL_IN_NETWORK}"
fi

echo "==> running the loop against $TARGET (scan mode: $SCAN_MODE)"
CTEM_RUNTIME_URL="$RUNTIME_URL" \
CTEM_BINARY="$(pwd)/bin/surfacematrix" \
CTEM_TARGET="$TARGET" \
CTEM_SCAN="$SCAN_MODE" \
CTEM_NETWORK="$NETWORK" \
CTEM_STACK_NETWORK="${STACK_NETWORK:-}" \
CTEM_RANGE_CONTAINER="${CTEM_RANGE_CONTAINER:-acme-edge}" \
RANGE_OOB_COLLABORATOR="${RANGE_OOB_COLLABORATOR:-}" \
CTEM_RESOLVER="$RESOLVER" \
CTEM_RUNTIME_URL_IN_NETWORK="${CTEM_RUNTIME_URL_IN_NETWORK:-http://matrixd:8080}" \
CTEM_FEEDS_DIR="$FEEDS" \
CTEM_SCENARIO_DIR="$([[ "$RANGE" == true ]] && echo "$SCENARIO_DIR" || echo "")" \
    go test -tags ctem -count=1 -timeout 40m $VERBOSE ./test/ctem/
