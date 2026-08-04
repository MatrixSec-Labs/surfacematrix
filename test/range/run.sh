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
if ! ./bin/surfacematrix feeds update --dir "$FEEDS" >/dev/null 2>&1; then
    # Only fatal when there is nothing cached: ranking a KEV finding needs the
    # catalogue, but yesterday's copy of it is fine, and losing a long run to a
    # flaky download is not.
    if ! ./bin/surfacematrix feeds status --dir "$FEEDS" 2>/dev/null | grep -q "available"; then
        echo "error: no exploitability feed available; the run cannot grade ranking" >&2
        exit 1
    fi
    echo "==> feed refresh failed; using the cached copy"
fi

trap teardown EXIT
if [[ "$EXTERNAL" == true ]]; then
    echo "==> using the range that is already up"
else
    # With the in-range collaborator: the checks a target confirms by calling
    # back are the ones this range exists to plant, and the public
    # collaborators nuclei defaults to are both unreachable from here and the
    # wrong place to send a target's name. rangematrix serves it at
    # oob.acme.range with zero egress of its own.
    echo "==> bringing $SCENARIO up (with the in-range OOB collaborator)"
    if grep -q -- "--with-oob" "$SCENARIO_DIR/up.sh" 2>/dev/null; then
        RANGE_ISOLATION_ACK=1 "$SCENARIO_DIR/up.sh" --with-oob
        RANGE_OOB_COLLABORATOR="${RANGE_OOB_COLLABORATOR:-oob.acme.range}"
        RANGE_OOB_ADDRESS="${RANGE_OOB_ADDRESS:-10.10.0.60}"
        export RANGE_OOB_COLLABORATOR RANGE_OOB_ADDRESS
    else
        echo "==> this scenario has no in-range collaborator; callback checks will be skipped"
        RANGE_ISOLATION_ACK=1 "$SCENARIO_DIR/up.sh"
    fi

    # Wait for what the scan depends on: discovery starts at the zone, so the
    # range's DNS has to be authoritative and its web tier has to answer
    # before the first query. A scan that starts early grades the product on
    # a range that was not up yet.
    echo "==> waiting for $SCENARIO to answer DNS and HTTP"
    ready=false
    for attempt in $(seq 1 60); do
        resolved=false
        # Hosts go to dnsx on stdin: -d is its bruteforce entry point and
        # refuses to run without a wordlist.
        if printf '%s\n' "${RANGE_VHOST:-dev.acme.range}" | docker run --rm -i \
            --network "${SCENARIO}_dmz" -e HOME=/home/surfacematrix \
            --entrypoint dnsx "${RANGE_IMAGE:-surfacematrix-surfacematrix}" \
            -silent -a -r "${RANGE_RESOLVER:-10.10.0.53}" 2>/dev/null | grep -q .; then
            resolved=true
        fi
        if [[ "$resolved" == true ]] && docker run --rm --network "${SCENARIO}_dmz" \
            alpine/curl:latest -sf -o /dev/null --max-time 5 \
            -H "Host: ${RANGE_VHOST:-dev.acme.range}" \
            "http://${RANGE_EDGE:-10.10.0.10}/" 2>/dev/null; then
            ready=true
            break
        fi
        sleep 5
    done
    if [[ "$ready" != true ]]; then
        echo "error: $SCENARIO never became ready (DNS and HTTP)" >&2
        exit 1
    fi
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
