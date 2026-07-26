// SPDX-License-Identifier: Apache-2.0

package dnsenum

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// axfrLine is a real dnsx -axfr response, captured from a CoreDNS zone that
// allows transfers. The names are only in the raw records, which is why the
// parser reads those rather than the aggregated address lists.
const axfrLine = `{"host":"acme.range","ttl":300,"resolver":["10.0.0.53:53"],` +
	`"a":["10.10.0.10"],"all":["acme.range.\t300\tIN\tA\t10.10.0.10"],` +
	`"status_code":"NOERROR","axfr":{"host":"acme.range","chain":[{` +
	`"host":"acme.range","a":["10.10.0.10","10.10.0.53"],` +
	`"all":[` +
	`"acme.range.\t300\tIN\tSOA\tns1.acme.range. hostmaster.acme.range. 2026072501 7200 3600 1209600 300",` +
	`"acme.range.\t300\tIN\tNS\tns1.acme.range.",` +
	`"acme.range.\t300\tIN\tA\t10.10.0.10",` +
	`"dev.acme.range.\t300\tIN\tA\t10.10.0.10",` +
	`"marketing.acme.range.\t300\tIN\tA\t10.10.0.10",` +
	`"ns1.acme.range.\t300\tIN\tA\t10.10.0.53"` +
	`]}]}}`

// bruteLines are real dnsx wordlist responses: two names resolve and one does
// not.
const bruteLines = `{"host":"marketing.acme.range","a":["10.10.0.10"],"status_code":"NOERROR"}
{"host":"dev.acme.range","a":["10.10.0.10"],"status_code":"NOERROR"}
{"host":"nope.acme.range","status_code":"NXDOMAIN","status_code_raw":3}`

// fixtureDNSX installs a fake dnsx that answers by mode and records how it
// was called.
func fixtureDNSX(t *testing.T, axfrOutput, bruteOutput string) (argsFile, wordsFile string) {
	t.Helper()

	directory := t.TempDir()
	argsFile = filepath.Join(directory, "args")
	wordsFile = filepath.Join(directory, "words")

	script := `#!/bin/sh
mode=brute
for arg in "$@"; do
    printf '%s\n' "$arg" >> "` + argsFile + `"
    if [ "$arg" = "-axfr" ]; then mode=axfr; fi
    if [ "$previous" = "-w" ]; then cp "$arg" "` + wordsFile + `"; fi
    previous="$arg"
done
if [ "$mode" = "axfr" ]; then
    cat <<'AXFR'
` + axfrOutput + `
AXFR
else
    cat <<'BRUTE'
` + bruteOutput + `
BRUTE
fi
`
	path := filepath.Join(directory, "dnsx")
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatalf("write dnsx fixture: %v", err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))

	return argsFile, wordsFile
}

func assetValues(assets []graph.Asset) []string {
	values := make([]string, 0, len(assets))
	for _, asset := range assets {
		values = append(values, asset.Value)
	}
	sort.Strings(values)

	return values
}

// TestZoneTransferFindsUnpublishedNames is the gap this engine was built for:
// a subdomain that exists in the zone and nowhere a passive source could read.
func TestZoneTransferFindsUnpublishedNames(t *testing.T) {
	fixtureDNSX(t, axfrLine, "")

	result, err := Engine{}.Run(
		context.Background(),
		[]string{"acme.range"},
		Config{SkipBruteforce: true, Resolvers: []string{"10.0.0.53"}},
	)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	want := []string{
		"10.10.0.10", "10.10.0.53",
		"acme.range", "dev.acme.range", "marketing.acme.range", "ns1.acme.range",
	}
	if got := assetValues(result.Output.Assets); !reflect.DeepEqual(got, want) {
		t.Errorf("assets = %v, want %v", got, want)
	}

	// The addresses matter as much as the names: a discovered host with no
	// address is a host the later stages cannot scan.
	var resolved bool
	for _, relationship := range result.Output.Relationships {
		if relationship.SourceAssetValue == "dev.acme.range" &&
			relationship.TargetAssetValue == "10.10.0.10" &&
			relationship.RelType == graph.RelTypeResolvesTo {
			resolved = true
		}
	}
	if !resolved {
		t.Errorf("relationships = %+v, want dev.acme.range resolving to its address",
			result.Output.Relationships)
	}
}

// TestBruteforceKeepsOnlyWhatResolves: NXDOMAIN answers are candidates that
// were tried, not assets that exist.
func TestBruteforceKeepsOnlyWhatResolves(t *testing.T) {
	_, wordsFile := fixtureDNSX(t, "", bruteLines)

	result, err := Engine{}.Run(
		context.Background(),
		[]string{"acme.range"},
		Config{SkipAXFR: true},
	)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	want := []string{"10.10.0.10", "dev.acme.range", "marketing.acme.range"}
	if got := assetValues(result.Output.Assets); !reflect.DeepEqual(got, want) {
		t.Errorf("assets = %v, want %v", got, want)
	}

	// The built-in list is what makes this useful without configuration.
	words, err := os.ReadFile(wordsFile)
	if err != nil {
		t.Fatalf("read wordlist handed to dnsx: %v", err)
	}
	for _, expected := range []string{"dev", "staging", "admin"} {
		if !strings.Contains(string(words), expected+"\n") {
			t.Errorf("built-in wordlist does not include %q", expected)
		}
	}
}

// TestOperatorWordlistIsUsedVerbatim: a scan meant to be thorough uses the
// operator's list, not ours.
func TestOperatorWordlistIsUsedVerbatim(t *testing.T) {
	_, wordsFile := fixtureDNSX(t, "", bruteLines)

	list := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(list, []byte("alpha\nbeta\n"), 0o600); err != nil {
		t.Fatalf("write wordlist: %v", err)
	}

	if _, err := (Engine{}).Run(
		context.Background(),
		[]string{"acme.range"},
		Config{SkipAXFR: true, Wordlist: list},
	); err != nil {
		t.Fatalf("run: %v", err)
	}

	words, err := os.ReadFile(wordsFile)
	if err != nil {
		t.Fatalf("read wordlist handed to dnsx: %v", err)
	}
	if strings.TrimSpace(string(words)) != "alpha\nbeta" {
		t.Errorf("wordlist = %q, want the operator's list", words)
	}
}

// TestEnumerationStaysInsideTheRequestedZone: a zone transfer can return
// anything the server feels like sending, and a scan that followed those
// names would be scanning a domain nobody authorised.
func TestEnumerationStaysInsideTheRequestedZone(t *testing.T) {
	hostile := `{"host":"acme.range","axfr":{"host":"acme.range","chain":[{"all":[` +
		`"dev.acme.range.\t300\tIN\tA\t10.10.0.10",` +
		`"victim.example.com.\t300\tIN\tA\t93.184.216.34",` +
		`"acme.range.\t300\tIN\tNS\tns1.somebody-else.net."` +
		`]}]}}`
	fixtureDNSX(t, hostile, "")

	result, err := Engine{}.Run(
		context.Background(),
		[]string{"acme.range"},
		Config{SkipBruteforce: true},
	)
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	for _, value := range assetValues(result.Output.Assets) {
		if strings.Contains(value, "example.com") || strings.Contains(value, "somebody-else") {
			t.Errorf("enumeration adopted %q, which is outside the requested zone", value)
		}
	}
	if got := assetValues(result.Output.Assets); !reflect.DeepEqual(
		got, []string{"10.10.0.10", "acme.range", "dev.acme.range"},
	) {
		t.Errorf("assets = %v, want only in-zone names and their addresses", got)
	}
}

// TestAddressTargetsAreSkipped: there is no zone to transfer and no name to
// brute-force for an address.
func TestAddressTargetsAreSkipped(t *testing.T) {
	argsFile, _ := fixtureDNSX(t, axfrLine, bruteLines)

	result, err := Engine{}.Run(
		context.Background(),
		[]string{"192.0.2.10", "2001:db8::1"},
		Config{},
	)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(result.Output.Assets) != 0 {
		t.Errorf("assets = %v, want none", assetValues(result.Output.Assets))
	}
	if _, err := os.Stat(argsFile); !os.IsNotExist(err) {
		t.Error("dnsx was invoked for an address target")
	}
}

// TestRefusedTransferStillBruteForces: most well-run zones refuse a transfer,
// and that is not a reason to give up on the zone.
func TestRefusedTransferStillBruteForces(t *testing.T) {
	directory := t.TempDir()
	script := `#!/bin/sh
for arg in "$@"; do
    if [ "$arg" = "-axfr" ]; then
        echo "transfer failed" >&2
        exit 1
    fi
done
echo '{"host":"dev.acme.range","a":["10.10.0.10"],"status_code":"NOERROR"}'
`
	if err := os.WriteFile(filepath.Join(directory, "dnsx"), []byte(script), 0o700); err != nil {
		t.Fatalf("write dnsx fixture: %v", err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))

	result, err := Engine{}.Run(context.Background(), []string{"acme.range"}, Config{})
	if err != nil {
		t.Fatalf("run: %v", err)
	}

	if got := assetValues(result.Output.Assets); !reflect.DeepEqual(
		got, []string{"10.10.0.10", "dev.acme.range"},
	) {
		t.Errorf("assets = %v, want the brute-forced name", got)
	}
	// The operator is told which half of the stage worked; comparing two
	// scans is meaningless if "no transfer" and "no zone" look the same.
	if !strings.Contains(result.Stderr, "zone transfer unavailable") {
		t.Errorf("stderr = %q, want the refused transfer reported", result.Stderr)
	}
}

// TestBothModesFailingIsAStageError: silence from a stage that produced
// nothing for two separate reasons should read as a failure, not as an empty
// zone.
func TestBothModesFailingIsAStageError(t *testing.T) {
	directory := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(directory, "dnsx"),
		[]byte("#!/bin/sh\necho boom >&2\nexit 1\n"),
		0o700,
	); err != nil {
		t.Fatalf("write dnsx fixture: %v", err)
	}
	t.Setenv("PATH", directory+string(os.PathListSeparator)+os.Getenv("PATH"))

	_, err := Engine{}.Run(context.Background(), []string{"acme.range"}, Config{})
	if err == nil {
		t.Fatal("run succeeded, want the stage reported as failed")
	}
}

// TestResolversReachBothModes: without them a private zone is invisible, so a
// silent drop here would look like an empty zone.
func TestResolversReachBothModes(t *testing.T) {
	argsFile, _ := fixtureDNSX(t, axfrLine, bruteLines)

	if _, err := (Engine{}).Run(
		context.Background(),
		[]string{"acme.range"},
		Config{Resolvers: []string{"10.0.0.53", "10.0.0.54"}},
	); err != nil {
		t.Fatalf("run: %v", err)
	}

	recorded, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read fixture arguments: %v", err)
	}
	if occurrences := strings.Count(string(recorded), "10.0.0.53,10.0.0.54"); occurrences != 2 {
		t.Errorf("resolvers passed %d times, want once per mode:\n%s", occurrences, recorded)
	}
}

func TestConfigFromRejectsForeignConfiguration(t *testing.T) {
	if _, err := configFrom(struct{}{}); err == nil {
		t.Fatal("a foreign config was accepted")
	}
	if _, err := configFrom(nil); err != nil {
		t.Errorf("nil config = %v, want the defaults", err)
	}
}

func TestEngineIdentity(t *testing.T) {
	var engine discovery.Engine = Engine{}
	if engine.Name() != "dnsenum" || engine.BinaryName() != "dnsx" {
		t.Errorf("identity = %s/%s, want dnsenum/dnsx", engine.Name(), engine.BinaryName())
	}
}
