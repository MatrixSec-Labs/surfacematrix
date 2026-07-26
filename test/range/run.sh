#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Grades SurfaceMatrix against a rangematrix scenario's ground truth.
#
# The range runs real, exploitable services. It is brought up by rangematrix's
# own up.sh, which enforces the isolation rules (internal networks, no
# published ports, explicit acknowledgement) — this script does not
# reimplement them, it refuses to run without them.
#
# The scan runs from inside the range's DMZ network, which is the vantage
# point the scenario's ground truth assumes. Nothing is published to the host
# and the range keeps its zero egress.

set -euo pipefail

cd "$(dirname "$0")/../.."

SCENARIO="${RANGE_SCENARIO:-acme-perimeter-01}"
RANGEMATRIX="${RANGEMATRIX_PATH:-$(cd .. && pwd)/rangematrix}"
KEEP=false
EXTERNAL=false
VERBOSE=""

for argument in "$@"; do
    case "$argument" in
        --keep) KEEP=true ;;
        --external) EXTERNAL=true ;;
        --verbose) VERBOSE="-v" ;;
        --help|-h)
            cat <<'USAGE'
usage: RANGE_ISOLATION_ACK=1 test/range/run.sh [--keep] [--verbose]

Brings a rangematrix scenario up, scans it from inside its DMZ, grades the
result against the scenario's manifest.json, and tears the range down.

  --keep      leave the range running afterwards (for investigation)
  --external  grade a range that is already up; do not start or tear it down
  --verbose   pass -v to go test

Environment:
  RANGE_ISOLATION_ACK   must be 1; you are asserting this host is isolated
  RANGEMATRIX_PATH      rangematrix checkout (default: ../rangematrix)
  RANGE_SCENARIO        scenario id (default: acme-perimeter-01)
USAGE
            exit 0
            ;;
        *)
            echo "error: unknown argument $argument (try --help)" >&2
            exit 2
            ;;
    esac
done

SCENARIO_DIR="$RANGEMATRIX/scenarios/$SCENARIO"
if [[ ! -f "$SCENARIO_DIR/manifest.json" ]]; then
    echo "error: no scenario at $SCENARIO_DIR" >&2
    echo "check out rangematrix beside surfacematrix, or set RANGEMATRIX_PATH" >&2
    exit 1
fi

# The range's own gate, checked here too so the failure arrives before
# anything is built rather than three minutes in.
if [[ "${RANGE_ISOLATION_ACK:-}" != "1" ]]; then
    cat >&2 <<'WARN'
refusing to start: this runs real exploitable services (Log4Shell among them).

  - run it only on an isolated host
  - the range publishes no ports and its networks have no egress; leave both alone
  - it is torn down when this script exits

re-run with: RANGE_ISOLATION_ACK=1 test/range/run.sh
WARN
    exit 1
fi

compose() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        docker compose "$@"
    else
        podman-compose "$@"
    fi
}

teardown() {
    if [[ "$KEEP" == true || "$EXTERNAL" == true ]]; then
        echo "==> leaving $SCENARIO up (--keep); tear it down with $SCENARIO_DIR/teardown.sh"

        return
    fi
    echo "==> tearing $SCENARIO down"
    "$SCENARIO_DIR/teardown.sh" >/dev/null 2>&1 || true
}

echo "==> building the scanner image"
compose -p surfacematrix -f deploy/docker-compose.yml --profile cli build surfacematrix

# Feeds are fetched here, on the host, before the scanner joins a network with
# no egress. Ranking a KEV finding as P0 depends on the KEV catalogue being
# present, so a range run without feeds would grade the ranking claim against
# a scanner that had no way to make it.
FEEDS="${RANGE_FEEDS_DIR:-$PWD/bin/range-feeds}"
mkdir -p "$FEEDS"
echo "==> refreshing exploitability feeds into $FEEDS"
go build -o bin/surfacematrix ./cmd/surfacematrix
if ! ./bin/surfacematrix feeds update --dir "$FEEDS"; then
    echo "error: could not refresh KEV/EPSS; a range run without them cannot grade ranking" >&2
    exit 1
fi

trap teardown EXIT
if [[ "$EXTERNAL" == true ]]; then
    echo "==> using the range that is already up"
else
    echo "==> bringing $SCENARIO up"
    RANGE_ISOLATION_ACK=1 "$SCENARIO_DIR/up.sh"
fi

# The scenario's compose project name is the scenario id, so its DMZ network
# is <scenario>_dmz. The scan joins that network and uses the range's own DNS,
# which is what makes the shadow subdomain discoverable.
NETWORK="${SCENARIO}_dmz"
echo "==> grading a scan run from inside $NETWORK"

RANGE_SCENARIO_DIR="$SCENARIO_DIR" \
RANGE_NETWORK="$NETWORK" \
RANGE_FEEDS_DIR="$FEEDS" \
    go test -tags range -count=1 -timeout 30m $VERBOSE ./test/range/
