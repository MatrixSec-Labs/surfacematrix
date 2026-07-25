// SPDX-License-Identifier: Apache-2.0

package feeds

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const kevFixture = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.07.20",
  "dateReleased": "2026-07-20T14:04:03.4341Z",
  "count": 3,
  "vulnerabilities": [
    {
      "cveID": "CVE-2021-44228",
      "vendorProject": "Apache",
      "product": "Log4j2",
      "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
      "dateAdded": "2021-12-10",
      "dueDate": "2021-12-24",
      "knownRansomwareCampaignUse": "Known"
    },
    {
      "cveID": "cve-2023-1234",
      "vendorProject": "Example",
      "product": "Gateway",
      "vulnerabilityName": "Example Gateway Authentication Bypass",
      "dateAdded": "2023-03-01",
      "dueDate": "2023-03-22",
      "knownRansomwareCampaignUse": "Unknown"
    },
    {
      "cveID": "",
      "vendorProject": "Broken",
      "product": "Record"
    }
  ]
}
`

const epssFixture = `#model_version:v2025.03.14,score_date:2026-07-23T00:00:00+0000
cve,epss,percentile
CVE-2021-44228,0.944120,0.999500
cve-2023-1234,0.012340,0.845100
CVE-2024-0001,not-a-number,0.5
malformed-row
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func gzipBytes(t *testing.T, content string) []byte {
	t.Helper()

	var buffer bytes.Buffer
	writer := gzip.NewWriter(&buffer)
	if _, err := writer.Write([]byte(content)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := writer.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}

	return buffer.Bytes()
}

// populatedCache writes both feeds into a fresh cache directory.
func populatedCache(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, KEVFileName), kevFixture)
	if err := os.WriteFile(
		filepath.Join(dir, EPSSFileName),
		gzipBytes(t, epssFixture),
		0o600,
	); err != nil {
		t.Fatalf("write EPSS cache: %v", err)
	}

	return dir
}

func fixedClock(value time.Time) func() time.Time {
	return func() time.Time {
		return value
	}
}

func TestParseKEV(t *testing.T) {
	entries, parsed, err := ParseKEV(strings.NewReader(kevFixture))
	if err != nil {
		t.Fatalf("parse KEV: %v", err)
	}

	if parsed.Version != "2026.07.20" {
		t.Errorf("catalog version = %q, want %q", parsed.Version, "2026.07.20")
	}
	if parsed.Published.IsZero() {
		t.Error("release date was not parsed")
	}
	if parsed.Entries != 2 || parsed.Skipped != 1 {
		t.Errorf("entries/skipped = %d/%d, want 2/1", parsed.Entries, parsed.Skipped)
	}

	log4j, ok := entries["CVE-2021-44228"]
	if !ok {
		t.Fatalf("catalog is missing CVE-2021-44228: %v", entries)
	}
	if !log4j.KnownRansomware {
		t.Error("known ransomware use = false, want true")
	}
	if log4j.Product != "Log4j2" {
		t.Errorf("product = %q, want %q", log4j.Product, "Log4j2")
	}
	if got := log4j.DateAdded.Format("2006-01-02"); got != "2021-12-10" {
		t.Errorf("date added = %q, want %q", got, "2021-12-10")
	}

	// Identifiers are normalized, so a lowercase catalog record still matches.
	if _, ok := entries["CVE-2023-1234"]; !ok {
		t.Error("lowercase catalog identifier was not normalized")
	}
	if entries["CVE-2023-1234"].KnownRansomware {
		t.Error("known ransomware use = true for an Unknown record")
	}
}

func TestParseKEVRejectsMalformedCatalog(t *testing.T) {
	if _, _, err := ParseKEV(strings.NewReader("{not json")); err == nil {
		t.Fatal("parse succeeded, want an error")
	}
}

func TestParseEPSS(t *testing.T) {
	testCases := []struct {
		name  string
		input func(*testing.T) []byte
	}{
		{
			name:  "plain",
			input: func(*testing.T) []byte { return []byte(epssFixture) },
		},
		{
			name:  "gzip",
			input: func(t *testing.T) []byte { return gzipBytes(t, epssFixture) },
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			scores, parsed, err := ParseEPSS(bytes.NewReader(testCase.input(t)))
			if err != nil {
				t.Fatalf("parse EPSS: %v", err)
			}

			if parsed.Version != "v2025.03.14" {
				t.Errorf("model version = %q, want %q", parsed.Version, "v2025.03.14")
			}
			if got := parsed.Published.Format("2006-01-02"); got != "2026-07-23" {
				t.Errorf("score date = %q, want %q", got, "2026-07-23")
			}
			if parsed.Entries != 2 {
				t.Errorf("entries = %d, want 2", parsed.Entries)
			}
			if parsed.Skipped != 2 {
				t.Errorf("skipped = %d, want 2 malformed rows", parsed.Skipped)
			}

			log4j, ok := scores["CVE-2021-44228"]
			if !ok {
				t.Fatalf("scores are missing CVE-2021-44228: %v", scores)
			}
			if log4j.Score != 0.944120 || log4j.Percentile != 0.999500 {
				t.Errorf("score/percentile = %v/%v, want 0.94412/0.9995",
					log4j.Score, log4j.Percentile)
			}
			if _, ok := scores["CVE-2023-1234"]; !ok {
				t.Error("lowercase score identifier was not normalized")
			}
		})
	}
}

func TestParseEPSSWithoutHeader(t *testing.T) {
	scores, parsed, err := ParseEPSS(strings.NewReader("CVE-2021-44228,0.9,0.99\n"))
	if err != nil {
		t.Fatalf("parse EPSS: %v", err)
	}
	if parsed.Entries != 1 || parsed.Skipped != 0 {
		t.Errorf("entries/skipped = %d/%d, want 1/0", parsed.Entries, parsed.Skipped)
	}
	if _, ok := scores["CVE-2021-44228"]; !ok {
		t.Error("header-less feed was not parsed")
	}
}

func TestLoadFromCache(t *testing.T) {
	feeds, err := Load(Config{
		Dir: populatedCache(t),
		Now: fixedClock(time.Date(2026, time.July, 24, 0, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}

	if !feeds.Available() {
		t.Fatal("feeds report unavailable, want both loaded")
	}
	if _, ok := feeds.KEV("cve-2021-44228"); !ok {
		t.Error("KEV lookup missed a catalogued CVE")
	}
	if _, ok := feeds.KEV("CVE-2000-0001"); ok {
		t.Error("KEV lookup hit an uncatalogued CVE")
	}
	score, ok := feeds.EPSS("CVE-2021-44228")
	if !ok {
		t.Fatal("EPSS lookup missed a scored CVE")
	}
	if score.Score != 0.944120 {
		t.Errorf("EPSS score = %v, want 0.94412", score.Score)
	}

	if feeds.KEVMeta.Stale || feeds.EPSSMeta.Stale {
		t.Errorf("fresh feeds reported stale: %+v %+v", feeds.KEVMeta, feeds.EPSSMeta)
	}
	if notes := feeds.Notes(); len(notes) != 0 {
		t.Errorf("notes = %v, want none for fresh feeds", notes)
	}
	if feeds.KEVMeta.Version != "2026.07.20" || feeds.EPSSMeta.Version != "v2025.03.14" {
		t.Errorf("feed versions = %q/%q, want the parsed values",
			feeds.KEVMeta.Version, feeds.EPSSMeta.Version)
	}
}

func TestLoadDegradesOnMissingCache(t *testing.T) {
	feeds, err := Load(Config{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}

	if feeds.Available() {
		t.Fatal("feeds report available, want both missing")
	}
	if _, ok := feeds.KEV("CVE-2021-44228"); ok {
		t.Error("KEV lookup hit without a feed")
	}
	if _, ok := feeds.EPSS("CVE-2021-44228"); ok {
		t.Error("EPSS lookup hit without a feed")
	}

	notes := feeds.Notes()
	if len(notes) != 2 {
		t.Fatalf("notes = %v, want one per missing feed", notes)
	}
	for _, note := range notes {
		if !strings.Contains(note, "feeds update") {
			t.Errorf("note %q does not tell the operator how to fix it", note)
		}
	}
}

func TestLoadDegradesOnCorruptCache(t *testing.T) {
	dir := populatedCache(t)
	writeFile(t, filepath.Join(dir, KEVFileName), "{ truncated")

	feeds, err := Load(Config{Dir: dir, Now: fixedClock(time.Date(
		2026, time.July, 24, 0, 0, 0, 0, time.UTC))})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}

	if feeds.KEVMeta.Available {
		t.Error("corrupt KEV cache reported available")
	}
	if !strings.Contains(feeds.KEVMeta.Reason, "unreadable") {
		t.Errorf("KEV reason = %q, want an unreadable-file explanation", feeds.KEVMeta.Reason)
	}
	// One corrupt feed must not cost the other one.
	if !feeds.EPSSMeta.Available || !feeds.Available() {
		t.Error("a corrupt KEV cache disabled the EPSS feed")
	}
}

func TestLoadFailsOnExplicitFile(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "corrupt.json")
	writeFile(t, corrupt, "{ truncated")

	testCases := []struct {
		name   string
		config Config
	}{
		{
			name:   "missing explicit KEV file",
			config: Config{Dir: dir, KEVPath: filepath.Join(dir, "absent.json")},
		},
		{
			name:   "corrupt explicit KEV file",
			config: Config{Dir: dir, KEVPath: corrupt},
		},
		{
			name:   "missing explicit EPSS file",
			config: Config{Dir: dir, EPSSPath: filepath.Join(dir, "absent.csv")},
		},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := Load(testCase.config); err == nil {
				t.Fatal("load succeeded, want an error for an explicitly requested feed")
			}
		})
	}
}

func TestLoadAcceptsExplicitPlainEPSSFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "epss.csv")
	writeFile(t, path, epssFixture)

	feeds, err := Load(Config{
		Dir:      dir,
		EPSSPath: path,
		Now:      fixedClock(time.Date(2026, time.July, 24, 0, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}
	if !feeds.EPSSMeta.Available {
		t.Fatalf("explicit EPSS file was not loaded: %+v", feeds.EPSSMeta)
	}
	if feeds.EPSSMeta.Source != path {
		t.Errorf("source = %q, want %q", feeds.EPSSMeta.Source, path)
	}
	// The KEV cache is absent, which degrades softly alongside it.
	if feeds.KEVMeta.Available {
		t.Error("KEV feed reported available without a cache file")
	}
}

func TestLoadMarksStaleFeeds(t *testing.T) {
	feeds, err := Load(Config{
		Dir:    populatedCache(t),
		MaxAge: 24 * time.Hour,
		Now:    fixedClock(time.Date(2026, time.August, 30, 0, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("load feeds: %v", err)
	}

	if !feeds.KEVMeta.Stale || !feeds.EPSSMeta.Stale {
		t.Fatalf("feeds not marked stale: %+v %+v", feeds.KEVMeta, feeds.EPSSMeta)
	}
	// Stale data still ranks better than no data.
	if !feeds.Available() {
		t.Error("stale feeds reported unavailable")
	}
	if _, ok := feeds.KEV("CVE-2021-44228"); !ok {
		t.Error("stale KEV feed stopped answering lookups")
	}
	notes := feeds.Notes()
	if len(notes) != 2 {
		t.Fatalf("notes = %v, want one per stale feed", notes)
	}
	for _, note := range notes {
		if !strings.Contains(note, "old") {
			t.Errorf("note %q does not report the age", note)
		}
	}
}

func TestNilFeedsDegradeCleanly(t *testing.T) {
	var feeds *Feeds

	if feeds.Available() {
		t.Error("nil feeds report available")
	}
	if _, ok := feeds.KEV("CVE-2021-44228"); ok {
		t.Error("nil feeds answered a KEV lookup")
	}
	if _, ok := feeds.EPSS("CVE-2021-44228"); ok {
		t.Error("nil feeds answered an EPSS lookup")
	}
	if len(feeds.Metas()) != 2 {
		t.Errorf("metas = %v, want one placeholder per feed", feeds.Metas())
	}
	if len(feeds.Notes()) != 2 {
		t.Errorf("notes = %v, want one per unavailable feed", feeds.Notes())
	}
}

func TestNormalizeCVE(t *testing.T) {
	for input, want := range map[string]string{
		"  cve-2021-44228 ": "CVE-2021-44228",
		"CVE-2021-44228":    "CVE-2021-44228",
		"":                  "",
	} {
		if got := NormalizeCVE(input); got != want {
			t.Errorf("NormalizeCVE(%q) = %q, want %q", input, got, want)
		}
	}
}
