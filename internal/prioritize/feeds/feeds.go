// SPDX-License-Identifier: Apache-2.0

// Package feeds provides the exploitability data the prioritization engine
// ranks with: the CISA KEV catalog and the FIRST EPSS scores.
//
// The package is offline first. Lookups are served from local files only, a
// missing feed degrades the caller instead of failing it, and nothing here
// reaches the network unless the operator explicitly runs an update.
package feeds

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Feed names as reported in FeedMeta and on the command line.
const (
	FeedKEV  = "kev"
	FeedEPSS = "epss"
)

// Cache file names written by Updater and read by Load.
const (
	KEVFileName  = "known_exploited_vulnerabilities.json"
	EPSSFileName = "epss_scores-current.csv.gz"
)

// DefaultMaxAge is how long a cached feed is considered fresh. KEV is
// republished on most working days and EPSS daily, so a week-old copy still
// ranks usefully but should be flagged.
const DefaultMaxAge = 7 * 24 * time.Hour

// KEVEntry is one CISA Known Exploited Vulnerabilities catalog record.
type KEVEntry struct {
	CVE               string
	VendorProject     string
	Product           string
	VulnerabilityName string
	DateAdded         time.Time
	DueDate           time.Time
	KnownRansomware   bool
}

// EPSSScore is one FIRST Exploit Prediction Scoring System record. Score is
// the probability of exploitation in the next 30 days; Percentile ranks the
// CVE against every other scored CVE.
type EPSSScore struct {
	CVE        string
	Score      float64
	Percentile float64
}

// FeedMeta records where a feed came from and whether it can be trusted, so
// the prioritization output can explain what it ranked with.
type FeedMeta struct {
	Name      string
	Source    string
	Version   string
	Published time.Time
	Modified  time.Time
	Entries   int
	Skipped   int
	Available bool
	Stale     bool
	Age       time.Duration
	Reason    string
}

// Feeds answers exploitability lookups. A nil *Feeds is valid and reports
// every lookup as a miss, which is how the ranking engine degrades when no
// feed is installed.
type Feeds struct {
	kev      map[string]KEVEntry
	epss     map[string]EPSSScore
	KEVMeta  FeedMeta
	EPSSMeta FeedMeta
}

// KEV reports whether the CVE is in the KEV catalog.
func (feeds *Feeds) KEV(cve string) (KEVEntry, bool) {
	if feeds == nil {
		return KEVEntry{}, false
	}

	entry, ok := feeds.kev[NormalizeCVE(cve)]

	return entry, ok
}

// EPSS reports the EPSS score for the CVE.
func (feeds *Feeds) EPSS(cve string) (EPSSScore, bool) {
	if feeds == nil {
		return EPSSScore{}, false
	}

	score, ok := feeds.epss[NormalizeCVE(cve)]

	return score, ok
}

// Available reports whether at least one feed was loaded. A false value means
// ranking must fall back to severity and exposure alone.
func (feeds *Feeds) Available() bool {
	if feeds == nil {
		return false
	}

	return feeds.KEVMeta.Available || feeds.EPSSMeta.Available
}

// Metas returns the per-feed provenance in a stable order.
func (feeds *Feeds) Metas() []FeedMeta {
	if feeds == nil {
		return []FeedMeta{
			{Name: FeedKEV, Reason: "no feeds were loaded"},
			{Name: FeedEPSS, Reason: "no feeds were loaded"},
		}
	}

	return []FeedMeta{feeds.KEVMeta, feeds.EPSSMeta}
}

// Notes returns one human-readable line per feed problem: missing, unreadable
// or stale. An empty result means both feeds are loaded and fresh.
func (feeds *Feeds) Notes() []string {
	notes := make([]string, 0, 2)
	for _, meta := range feeds.Metas() {
		switch {
		case !meta.Available:
			notes = append(notes, fmt.Sprintf("%s feed unavailable: %s", meta.Name, meta.Reason))
		case meta.Stale:
			notes = append(notes, fmt.Sprintf(
				"%s feed is %s old: %s",
				meta.Name,
				meta.Age.Round(time.Hour),
				meta.Reason,
			))
		}
	}

	return notes
}

// NormalizeCVE canonicalizes a CVE identifier for lookups.
func NormalizeCVE(cve string) string {
	return strings.ToUpper(strings.TrimSpace(cve))
}

// Config selects where the feeds are read from and when they count as stale.
type Config struct {
	// Dir is the cache directory holding feeds written by Updater. Empty
	// selects DefaultDir.
	Dir string
	// KEVPath and EPSSPath override the cache with operator-supplied files.
	// An override that cannot be read or parsed is an error: an explicitly
	// requested feed must never be silently ignored.
	KEVPath  string
	EPSSPath string
	// MaxAge marks a feed stale. Zero selects DefaultMaxAge.
	MaxAge time.Duration
	Now    func() time.Time
}

// DefaultDir is the per-user cache directory for downloaded feeds.
func DefaultDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("locate user cache directory: %w", err)
	}

	return filepath.Join(base, "surfacematrix", "feeds"), nil
}

// Load reads both feeds from local files.
//
// A feed taken from the cache directory degrades softly: a missing or
// unreadable file leaves that feed unavailable with a reason, and Load still
// returns the feeds it could read. A feed supplied through KEVPath or
// EPSSPath is explicit operator intent, so a failure there is returned as an
// error rather than dropped.
func Load(config Config) (*Feeds, error) {
	now := config.Now
	if now == nil {
		now = time.Now
	}
	maxAge := config.MaxAge
	if maxAge <= 0 {
		maxAge = DefaultMaxAge
	}

	dir := config.Dir
	if dir == "" && (config.KEVPath == "" || config.EPSSPath == "") {
		defaultDir, err := DefaultDir()
		if err != nil {
			return nil, err
		}
		dir = defaultDir
	}

	feeds := &Feeds{
		kev:  make(map[string]KEVEntry),
		epss: make(map[string]EPSSScore),
	}

	kevPath, kevExplicit := resolvePath(config.KEVPath, dir, KEVFileName)
	kevMeta, err := loadFeed(feeds, FeedKEV, kevPath, kevExplicit, now(), maxAge)
	if err != nil {
		return nil, err
	}
	feeds.KEVMeta = kevMeta

	epssPath, epssExplicit := resolvePath(config.EPSSPath, dir, EPSSFileName)
	epssMeta, err := loadFeed(feeds, FeedEPSS, epssPath, epssExplicit, now(), maxAge)
	if err != nil {
		return nil, err
	}
	feeds.EPSSMeta = epssMeta

	return feeds, nil
}

func resolvePath(override, dir, name string) (path string, explicit bool) {
	if override != "" {
		return override, true
	}

	return filepath.Join(dir, name), false
}

func loadFeed(
	feeds *Feeds,
	name string,
	path string,
	explicit bool,
	now time.Time,
	maxAge time.Duration,
) (FeedMeta, error) {
	meta := FeedMeta{Name: name, Source: path}

	file, err := os.Open(path)
	if err != nil {
		if explicit {
			return meta, fmt.Errorf("open %s feed %q: %w", name, path, err)
		}

		meta.Reason = unavailableReason(name, path, err)

		return meta, nil
	}
	defer func() {
		_ = file.Close()
	}()

	if info, statErr := file.Stat(); statErr == nil {
		meta.Modified = info.ModTime()
	}

	parsed, parseErr := parseFeed(feeds, name, file)
	if parseErr != nil {
		if explicit {
			return meta, fmt.Errorf("read %s feed %q: %w", name, path, parseErr)
		}

		meta.Reason = fmt.Sprintf("cached file %s is unreadable: %v", path, parseErr)

		return meta, nil
	}

	meta.Version = parsed.Version
	meta.Published = parsed.Published
	meta.Entries = parsed.Entries
	meta.Skipped = parsed.Skipped
	meta.Available = true
	meta.Age, meta.Stale = age(meta, now, maxAge)
	switch {
	case meta.Stale:
		meta.Reason = fmt.Sprintf(
			"refresh with `surfacematrix feeds update` (source %s)",
			path,
		)
	case parsed.Skipped > 0:
		meta.Reason = fmt.Sprintf("%d malformed records were skipped", parsed.Skipped)
	}

	return meta, nil
}

func unavailableReason(name, path string, err error) string {
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Sprintf(
			"no cached %s feed at %s; run `surfacematrix feeds update` or pass an explicit file",
			name,
			path,
		)
	}

	return fmt.Sprintf("cached file %s cannot be opened: %v", path, err)
}

// age measures the feed against its own publication date when it has one and
// against the file timestamp otherwise.
func age(meta FeedMeta, now time.Time, maxAge time.Duration) (time.Duration, bool) {
	reference := meta.Published
	if reference.IsZero() {
		reference = meta.Modified
	}
	if reference.IsZero() {
		return 0, false
	}

	feedAge := now.Sub(reference)
	if feedAge < 0 {
		feedAge = 0
	}

	return feedAge, feedAge > maxAge
}

// parsedFeed is the format-independent result of parsing one feed file.
type parsedFeed struct {
	Version   string
	Published time.Time
	Entries   int
	Skipped   int
}

func parseFeed(feeds *Feeds, name string, file *os.File) (parsedFeed, error) {
	switch name {
	case FeedKEV:
		entries, parsed, err := ParseKEV(file)
		if err != nil {
			return parsedFeed{}, err
		}
		feeds.kev = entries

		return parsed, nil
	case FeedEPSS:
		scores, parsed, err := ParseEPSS(file)
		if err != nil {
			return parsedFeed{}, err
		}
		feeds.epss = scores

		return parsed, nil
	default:
		return parsedFeed{}, fmt.Errorf("unknown feed %q", name)
	}
}
