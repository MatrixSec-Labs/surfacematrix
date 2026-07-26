// SPDX-License-Identifier: Apache-2.0

// Package dnsenum finds subdomains that nobody published.
//
// Passive enumeration asks the internet what it already knows about a domain,
// which is fast, quiet, and blind to exactly the assets that matter most: a
// private zone, a split-horizon view, or an isolated network has no public
// footprint to read. The staging host nobody registered anywhere is the one
// an attacker finds and the inventory does not.
//
// So this asks the zone itself. A zone transfer, where the authoritative
// server still allows one, returns the whole zone in a single query. Where it
// does not, a wordlist turns names into queries and keeps the ones that
// resolve. Both are ordinary DNS traffic against a domain the operator has
// declared they are authorised to scan.
package dnsenum

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

const binaryName = "dnsx"

// Config controls active enumeration. The zero value attempts a zone transfer
// and brute-forces with the built-in wordlist.
type Config struct {
	// Resolvers are passed to dnsx's -r option. For a private zone this is
	// not optional in practice: a public resolver has never heard of it.
	Resolvers []string
	// Wordlist is a file of names to try. Empty uses the built-in list.
	Wordlist string
	// SkipAXFR turns off the zone transfer attempt.
	SkipAXFR bool
	// SkipBruteforce turns off the wordlist pass.
	SkipBruteforce bool
	// Timeout is passed to dnsx's -timeout option, rounded up to whole
	// seconds.
	Timeout time.Duration
	// ExtraArgs are appended before the required output options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by driving dnsx in its two active modes.
// Its zero value is ready to use.
type Engine struct{}

var _ discovery.Engine = Engine{}

// Name returns the discovery engine name.
func (Engine) Name() string { return "dnsenum" }

// BinaryName returns the executable probed by discovery.Runner.
func (Engine) BinaryName() string { return binaryName }

// Run enumerates subdomains of every target zone.
//
// The two modes are independent: a zone that refuses transfers still gets
// brute-forced, and a zone that allows one is still brute-forced for names
// outside it. Neither failing is fatal — enumeration that found less than it
// could is reported and the scan continues with what it has.
func (engine Engine) Run(
	ctx context.Context,
	targets []string,
	engineConfig discovery.EngineConfig,
) (discovery.EngineResult, error) {
	config, err := configFrom(engineConfig)
	if err != nil {
		return discovery.EngineResult{}, err
	}

	zones := zonesOf(targets)
	if len(zones) == 0 {
		return discovery.EngineResult{}, nil
	}

	collector := newCollector(zones)
	diagnostics := make([]string, 0, 2)

	if !config.SkipAXFR {
		if err := engine.transferZones(ctx, zones, config, collector); err != nil {
			// A refused transfer is the normal case on a well-run zone, and
			// is not worth failing a scan over. It is still reported: an
			// operator comparing two scans deserves to know which one had a
			// zone to read.
			diagnostics = append(diagnostics, "zone transfer unavailable: "+err.Error())
		}
	}

	if !config.SkipBruteforce {
		if err := engine.bruteforce(ctx, zones, config, collector); err != nil {
			diagnostics = append(diagnostics, "wordlist enumeration failed: "+err.Error())
		}
	}

	assets, relationships := collector.results()
	result := discovery.EngineResult{
		Output: discovery.Output{Assets: assets, Relationships: relationships},
		Stderr: strings.Join(diagnostics, "; "),
	}

	// Both modes failing means the stage produced nothing for a reason worth
	// surfacing as a stage error rather than as a footnote.
	if len(diagnostics) == 2 && len(assets) == 0 {
		return result, errors.New("active enumeration produced nothing: " + result.Stderr)
	}

	return result, nil
}

// transferZones asks each zone's authoritative server for the whole zone.
func (engine Engine) transferZones(
	ctx context.Context,
	zones []string,
	config Config,
	collector *collector,
) error {
	listFile, cleanup, err := writeLines("surfacematrix-dnsenum-zones-*", zones)
	if err != nil {
		return err
	}
	defer cleanup()

	args := baseArgs(config)
	args = append(args, "-axfr", "-l", listFile)

	commandResult, err := (discovery.Executor{}).Run(ctx, binaryName, args...)
	if err != nil {
		return err
	}

	return collector.absorb(bytes.NewReader(commandResult.Stdout), true)
}

// bruteforce turns a wordlist into candidate names and keeps the ones that
// resolve.
func (engine Engine) bruteforce(
	ctx context.Context,
	zones []string,
	config Config,
	collector *collector,
) error {
	words, cleanup, err := wordlistFile(config.Wordlist)
	if err != nil {
		return err
	}
	defer cleanup()

	// dnsx brute-forces one domain per run, so zones are walked rather than
	// batched. A failure on one zone does not cancel the others.
	failures := make([]string, 0, len(zones))
	for _, zone := range zones {
		if err := ctx.Err(); err != nil {
			return err
		}

		args := baseArgs(config)
		args = append(args, "-d", zone, "-w", words)

		commandResult, err := (discovery.Executor{}).Run(ctx, binaryName, args...)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", zone, err))

			continue
		}
		if err := collector.absorb(bytes.NewReader(commandResult.Stdout), false); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", zone, err))
		}
	}

	if len(failures) == len(zones) && len(zones) > 0 {
		return errors.New(strings.Join(failures, "; "))
	}

	return nil
}

func baseArgs(config Config) []string {
	args := make([]string, 0, len(config.ExtraArgs)+10)
	if config.Timeout > 0 {
		seconds := config.Timeout / time.Second
		if config.Timeout%time.Second != 0 {
			seconds++
		}
		args = append(args, "-timeout", strconv.FormatInt(int64(seconds), 10))
	}
	if len(config.Resolvers) > 0 {
		args = append(args, "-r", strings.Join(config.Resolvers, ","))
	}
	args = append(args, config.ExtraArgs...)
	args = append(args, "-json", "-silent")

	return args
}

// zonesOf keeps the targets a zone transfer or a wordlist can be applied to.
// An address has no zone to enumerate.
func zonesOf(targets []string) []string {
	zones := make([]string, 0, len(targets))
	seen := make(map[string]struct{}, len(targets))

	for _, target := range targets {
		zone := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
		if zone == "" || net.ParseIP(zone) != nil || !strings.Contains(zone, ".") {
			continue
		}
		if _, duplicate := seen[zone]; duplicate {
			continue
		}
		seen[zone] = struct{}{}
		zones = append(zones, zone)
	}

	return zones
}

func configFrom(engineConfig discovery.EngineConfig) (Config, error) {
	switch config := engineConfig.(type) {
	case nil:
		return Config{}, nil
	case Config:
		return config, nil
	case *Config:
		if config == nil {
			return Config{}, nil
		}

		return *config, nil
	default:
		return Config{}, fmt.Errorf(
			"dnsenum config has type %T, want dnsenum.Config or *dnsenum.Config",
			engineConfig,
		)
	}
}

// jsonLine is the part of dnsx's output this engine reads. The names a zone
// transfer returns are only in the raw records, so they are parsed from
// there rather than from the aggregated address lists.
type jsonLine struct {
	Host       string   `json:"host"`
	A          []string `json:"a"`
	AAAA       []string `json:"aaaa"`
	StatusCode string   `json:"status_code"`
	AXFR       *struct {
		Chain []struct {
			All []string `json:"all"`
		} `json:"chain"`
	} `json:"axfr"`
}

// collector turns dnsx output into graph records, keeping only names inside
// the zones that were asked about.
type collector struct {
	zones         []string
	assets        []graph.Asset
	relationships []graph.AssetRelationship
	seenAsset     map[string]struct{}
	seenEdge      map[string]struct{}
}

func newCollector(zones []string) *collector {
	return &collector{
		zones:     zones,
		seenAsset: make(map[string]struct{}),
		seenEdge:  make(map[string]struct{}),
	}
}

func (collect *collector) absorb(reader io.Reader, zoneTransfer bool) error {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)

	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		var decoded jsonLine
		if err := json.Unmarshal(line, &decoded); err != nil {
			// One malformed line is not a reason to discard the rest.
			continue
		}

		// A name that did not resolve is a candidate that was tried, not an
		// asset that exists: brute-force output reports both, and inventing
		// inventory out of NXDOMAIN answers would be worse than finding
		// nothing.
		host := normalizeName(decoded.Host)
		if collect.inZone(host) && exists(decoded) {
			collect.addHost(host, decoded.A, decoded.AAAA)
		}

		if !zoneTransfer || decoded.AXFR == nil {
			continue
		}
		for _, link := range decoded.AXFR.Chain {
			for _, record := range link.All {
				collect.addRecord(record)
			}
		}
	}

	return scanner.Err()
}

// addRecord reads one raw resource record from a zone transfer.
//
// The owner name is what makes this worth doing: it is a name that exists in
// the zone, whether or not anything ever published it.
func (collect *collector) addRecord(record string) {
	fields := strings.Fields(record)
	if len(fields) < 4 {
		return
	}

	name := normalizeName(fields[0])
	if !collect.inZone(name) {
		return
	}

	recordType := strings.ToUpper(fields[len(fields)-2])
	value := fields[len(fields)-1]

	switch recordType {
	case "A", "AAAA":
		collect.addHost(name, nil, nil)
		if ip := net.ParseIP(strings.TrimSuffix(value, ".")); ip != nil {
			collect.addAddress(name, ip.String())
		}
	case "CNAME", "NS", "MX", "PTR", "SRV":
		collect.addHost(name, nil, nil)
		// The target of a CNAME or an NS record is itself an asset when it
		// lives in the same zone.
		if target := normalizeName(value); collect.inZone(target) {
			collect.addHost(target, nil, nil)
		}
	case "SOA":
		collect.addHost(name, nil, nil)
	}
}

func (collect *collector) addHost(host string, addressesA, addressesAAAA []string) {
	if host == "" {
		return
	}
	collect.addAsset(host)

	for _, address := range append(append([]string{}, addressesA...), addressesAAAA...) {
		if ip := net.ParseIP(strings.TrimSpace(address)); ip != nil {
			collect.addAddress(host, ip.String())
		}
	}
}

func (collect *collector) addAddress(host, address string) {
	collect.addAsset(address)

	key := host + "->" + address
	if _, seen := collect.seenEdge[key]; seen {
		return
	}
	collect.seenEdge[key] = struct{}{}
	collect.relationships = append(collect.relationships, graph.AssetRelationship{
		SourceAssetValue: host,
		TargetAssetValue: address,
		RelType:          graph.RelTypeResolvesTo,
	})
}

func (collect *collector) addAsset(value string) {
	if _, seen := collect.seenAsset[value]; seen {
		return
	}
	collect.seenAsset[value] = struct{}{}
	collect.assets = append(collect.assets, graph.Asset{Value: value})
}

// inZone keeps enumeration inside what was asked for. A zone transfer can
// return names from anywhere, and a scan that followed them would be scanning
// something the operator never authorised.
func (collect *collector) inZone(name string) bool {
	if name == "" {
		return false
	}
	for _, zone := range collect.zones {
		if name == zone || strings.HasSuffix(name, "."+zone) {
			return true
		}
	}

	return false
}

func (collect *collector) results() ([]graph.Asset, []graph.AssetRelationship) {
	return collect.assets, collect.relationships
}

// exists reports whether a dnsx answer describes a name that is really
// there. An address proves it; so does NOERROR, which is how a name with only
// a CNAME or an MX record answers.
func exists(line jsonLine) bool {
	if len(line.A) > 0 || len(line.AAAA) > 0 {
		return true
	}

	return strings.EqualFold(line.StatusCode, "NOERROR")
}

func normalizeName(value string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
}

// writeLines spills values into a temporary file for dnsx to read.
func writeLines(pattern string, values []string) (string, func(), error) {
	file, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", func() {}, fmt.Errorf("create dnsenum input file: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }

	for _, value := range values {
		if _, err := fmt.Fprintln(file, value); err != nil {
			_ = file.Close()
			cleanup()

			return "", func() {}, fmt.Errorf("write dnsenum input file %q: %w", path, err)
		}
	}
	if err := file.Close(); err != nil {
		cleanup()

		return "", func() {}, fmt.Errorf("close dnsenum input file %q: %w", path, err)
	}

	return path, cleanup, nil
}

// wordlistFile returns a path dnsx can read, spilling the built-in list when
// the operator supplied none.
func wordlistFile(configured string) (string, func(), error) {
	if strings.TrimSpace(configured) != "" {
		if _, err := os.Stat(configured); err != nil {
			return "", func() {}, fmt.Errorf("read wordlist %q: %w", configured, err)
		}

		return configured, func() {}, nil
	}

	return writeLines("surfacematrix-dnsenum-words-*", DefaultWordlist())
}
