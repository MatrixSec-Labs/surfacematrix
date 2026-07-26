#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Brings the deploy bundle up, runs the E2E suite against it, and tears it
# down. The suite itself is Go (test/e2e/e2e_test.go) so this repository keeps
# one toolchain; the shape follows matrix-runtime's e2e/run.sh.

set -euo pipefail

cd "$(dirname "$0")/../.."

KEEP=false
VERBOSE=""
EXTERNAL="${SURFACEMATRIX_E2E_STACK:-managed}"

SCAN_MODE="${SURFACEMATRIX_E2E_SCAN:-host}"

for argument in "$@"; do
    case "$argument" in
        --keep) KEEP=true ;;
        --verbose) VERBOSE="-v" ;;
        --external) EXTERNAL="external" ;;
        --container) SCAN_MODE="container" ;;
        --help|-h)
            cat <<'USAGE'
usage: test/e2e/run.sh [--keep] [--verbose] [--external] [--container]

  --keep       leave the stack running afterwards (for debugging)
  --verbose    pass -v to go test
  --external   do not manage the stack; assume one is already reachable at
               SURFACEMATRIX_E2E_RUNTIME_URL
  --container  scan from the shipped image, with the engines it carries,
               against the stack's own runtime container. Slower, and the
               only mode that proves the discovery half of the chain.

Environment: see test/e2e/README.md
USAGE
            exit 0
            ;;
        *)
            echo "error: unknown argument $argument (try --help)" >&2
            exit 2
            ;;
    esac
done

COMPOSE_FILE="deploy/docker-compose.yml"
# Pinned so the suite always talks to one stack, whatever directory it is run
# from and whichever compose implementation is installed.
PROJECT="${SURFACEMATRIX_E2E_PROJECT:-surfacematrix}"
RUNTIME_URL="${SURFACEMATRIX_E2E_RUNTIME_URL:-http://127.0.0.1:8080}"

# The suite scans for real. Default to the stack itself, which the operator
# running this script owns by definition; anything else has to be named
# deliberately.
#
# In container mode the target is the runtime's address on the compose
# network, resolved after the stack is up. It cannot be the service name:
# "matrixd" is a single label, which is not a valid public domain, and the
# scanner is right to refuse it.
TARGET="${SURFACEMATRIX_E2E_TARGET:-}"
if [[ -z "$TARGET" && "$SCAN_MODE" != "container" ]]; then
    TARGET="127.0.0.1"
fi

compose() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
    elif command -v podman-compose >/dev/null 2>&1; then
        podman-compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
    else
        echo "error: neither 'docker compose' nor 'podman-compose' is available" >&2
        echo "podman users: start the socket and export DOCKER_HOST, see test/e2e/README.md" >&2
        exit 1
    fi
}

teardown() {
    if [[ "$EXTERNAL" == "external" || "$KEEP" == true ]]; then
        return
    fi
    echo "==> tearing the stack down"
    compose down -v >/dev/null 2>&1 || true
}

echo "==> building the scanner"
mkdir -p bin
go build -o bin/surfacematrix ./cmd/surfacematrix

if [[ "$EXTERNAL" != "external" ]]; then
    RUNTIME_PATH="${MATRIX_RUNTIME_PATH:-$(cd .. && pwd)/matrix-runtime}"
    if [[ ! -d "$RUNTIME_PATH/migrations" ]]; then
        echo "error: matrix-runtime migrations not found at $RUNTIME_PATH/migrations" >&2
        echo "set MATRIX_RUNTIME_PATH or check out matrix-runtime beside surfacematrix" >&2
        exit 1
    fi
    export MATRIX_RUNTIME_PATH="$RUNTIME_PATH"

    trap teardown EXIT
    echo "==> bringing the stack up"
    compose up -d postgres matrixd
fi

echo "==> waiting for the runtime at $RUNTIME_URL"
for attempt in $(seq 1 60); do
    if curl -fsS "$RUNTIME_URL/healthz" >/dev/null 2>&1; then
        break
    fi
    if [[ "$attempt" == 60 ]]; then
        echo "error: the runtime never became healthy" >&2
        [[ "$EXTERNAL" != "external" ]] && compose logs --tail 40 matrixd >&2
        exit 1
    fi
    sleep 2
done

if [[ "$SCAN_MODE" == "container" ]]; then
    # Built here rather than inside go test, so a first build reads as a build
    # rather than as a test that hangs.
    echo "==> building the scanner image (engines included; this takes a while)"
    compose --profile cli build surfacematrix

    if [[ -z "$TARGET" ]]; then
        inspect="$(command -v docker || command -v podman)"
        TARGET="$("$inspect" inspect -f \
            '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' \
            "${PROJECT}-matrixd-1" 2>/dev/null | awk '{print $1}')"
        if [[ -z "$TARGET" ]]; then
            echo "error: could not resolve the runtime container's address on the compose network" >&2
            echo "set SURFACEMATRIX_E2E_TARGET to an address you are authorised to scan" >&2
            exit 1
        fi
    fi
fi

echo "==> running the suite against $TARGET (scan mode: $SCAN_MODE)"
SURFACEMATRIX_E2E_RUNTIME_URL="$RUNTIME_URL" \
SURFACEMATRIX_E2E_BINARY="$(pwd)/bin/surfacematrix" \
SURFACEMATRIX_E2E_TARGET="$TARGET" \
SURFACEMATRIX_E2E_SCAN="$SCAN_MODE" \
SURFACEMATRIX_E2E_PROJECT="$PROJECT" \
    go test -tags e2e -count=1 -timeout 30m $VERBOSE ./test/e2e/
