// SPDX-License-Identifier: Apache-2.0

package feeds

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

// Published feed locations. These are the only outbound endpoints in this
// package and they are contacted solely when the operator runs an update.
const (
	DefaultKEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEPSSURL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
)

// defaultUpdateTimeout bounds one full refresh.
const defaultUpdateTimeout = 2 * time.Minute

// maxFeedBytes caps a downloaded feed. KEV is a few megabytes and EPSS about
// twenty; the cap stops a redirected or hostile endpoint from filling a disk.
const maxFeedBytes = 256 << 20

// UpdateResult records exactly what one feed refresh contacted and wrote, so
// the outbound call is auditable after the fact.
type UpdateResult struct {
	Name    string
	URL     string
	Path    string
	Bytes   int64
	Version string
	Entries int
	Skipped int
}

// UpdateReport is the outcome of a refresh, in feed order.
type UpdateReport struct {
	Dir   string
	Feeds []UpdateResult
}

// Updater downloads the exploitability feeds into a local cache directory.
//
// Nothing constructs an Updater implicitly: scanning never refreshes feeds,
// because data sovereignty means the operator decides when this process talks
// to the internet.
type Updater struct {
	Dir     string
	KEVURL  string
	EPSSURL string
	Client  *http.Client
	// Notify, when set, is called with each URL immediately before it is
	// contacted so the operator sees the egress as it happens.
	Notify func(name, rawURL string)
}

// Endpoints lists the URLs an Update call would contact, in order. Callers
// print this before asking for confirmation or starting the refresh.
func (updater Updater) Endpoints() []UpdateResult {
	return []UpdateResult{
		{Name: FeedKEV, URL: firstNonEmpty(updater.KEVURL, DefaultKEVURL)},
		{Name: FeedEPSS, URL: firstNonEmpty(updater.EPSSURL, DefaultEPSSURL)},
	}
}

// Update downloads both feeds into the cache directory, replacing each file
// atomically. A feed is validated by parsing it before it replaces the cached
// copy, so a truncated or wrong-format download cannot poison the cache.
func (updater Updater) Update(ctx context.Context) (UpdateReport, error) {
	dir := updater.Dir
	if dir == "" {
		defaultDir, err := DefaultDir()
		if err != nil {
			return UpdateReport{}, err
		}
		dir = defaultDir
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return UpdateReport{}, fmt.Errorf("create feed cache directory %q: %w", dir, err)
	}

	client := updater.Client
	if client == nil {
		client = &http.Client{Timeout: defaultUpdateTimeout}
	}

	report := UpdateReport{Dir: dir}
	fileNames := map[string]string{FeedKEV: KEVFileName, FeedEPSS: EPSSFileName}
	for _, endpoint := range updater.Endpoints() {
		if updater.Notify != nil {
			updater.Notify(endpoint.Name, endpoint.URL)
		}

		result, err := updater.download(
			ctx,
			client,
			endpoint.Name,
			endpoint.URL,
			filepath.Join(dir, fileNames[endpoint.Name]),
		)
		if err != nil {
			return report, err
		}

		report.Feeds = append(report.Feeds, result)
	}

	return report, nil
}

func (updater Updater) download(
	ctx context.Context,
	client *http.Client,
	name string,
	rawURL string,
	path string,
) (UpdateResult, error) {
	if err := checkURL(name, rawURL); err != nil {
		return UpdateResult{}, err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("build %s feed request: %w", name, err)
	}

	response, err := client.Do(request)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("fetch %s feed from %s: %w", name, rawURL, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		return UpdateResult{}, fmt.Errorf(
			"fetch %s feed from %s: unexpected status %s",
			name,
			rawURL,
			response.Status,
		)
	}

	temporaryPath, written, err := writeTemporary(path, io.LimitReader(response.Body, maxFeedBytes))
	if err != nil {
		return UpdateResult{}, err
	}
	defer func() {
		// A no-op once the file has been renamed into place.
		_ = os.Remove(temporaryPath)
	}()

	// Validate before installing: a truncated or wrong-format download must
	// never replace a cached feed that still works.
	parsed, err := validate(name, rawURL, temporaryPath)
	if err != nil {
		return UpdateResult{}, err
	}

	if err := os.Rename(temporaryPath, path); err != nil {
		return UpdateResult{}, fmt.Errorf("install feed file %q: %w", path, err)
	}

	return UpdateResult{
		Name:    name,
		URL:     rawURL,
		Path:    path,
		Bytes:   written,
		Version: parsed.Version,
		Entries: parsed.Entries,
		Skipped: parsed.Skipped,
	}, nil
}

// checkURL keeps the updater on HTTP(S) endpoints so a mistyped configuration
// cannot turn a refresh into a local file read.
func checkURL(name, rawURL string) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse %s feed URL %q: %w", name, rawURL, err)
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return fmt.Errorf(
			"%s feed URL %q must use http or https, not %q",
			name,
			rawURL,
			parsed.Scheme,
		)
	}

	return nil
}

// writeTemporary streams the download into a sibling temporary file and
// returns its path, leaving the caller to validate it before installing it.
func writeTemporary(path string, source io.Reader) (string, int64, error) {
	directory := filepath.Dir(path)
	temporary, err := os.CreateTemp(directory, filepath.Base(path)+".*.partial")
	if err != nil {
		return "", 0, fmt.Errorf("create temporary feed file in %q: %w", directory, err)
	}
	temporaryPath := temporary.Name()

	written, err := io.Copy(temporary, source)
	if err != nil {
		_ = temporary.Close()
		_ = os.Remove(temporaryPath)

		return "", 0, fmt.Errorf("write feed file %q: %w", temporaryPath, err)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(temporaryPath)

		return "", 0, fmt.Errorf("close feed file %q: %w", temporaryPath, err)
	}
	if err := os.Chmod(temporaryPath, 0o600); err != nil {
		_ = os.Remove(temporaryPath)

		return "", 0, fmt.Errorf("set feed file permissions on %q: %w", temporaryPath, err)
	}

	return temporaryPath, written, nil
}

// validate parses a downloaded feed and reports what it contains. Errors name
// the source URL rather than the temporary file the operator never sees.
func validate(name, rawURL, path string) (parsedFeed, error) {
	file, err := os.Open(path)
	if err != nil {
		return parsedFeed{}, fmt.Errorf("open downloaded %s feed: %w", name, err)
	}
	defer func() {
		_ = file.Close()
	}()

	parsed, err := parseFeed(&Feeds{}, name, file)
	if err != nil {
		return parsedFeed{}, fmt.Errorf(
			"%s feed downloaded from %s is unusable, keeping the cached copy: %w",
			name,
			rawURL,
			err,
		)
	}
	if parsed.Entries == 0 {
		return parsedFeed{}, fmt.Errorf(
			"%s feed downloaded from %s contains no records, keeping the cached copy",
			name,
			rawURL,
		)
	}

	return parsed, nil
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}

	return ""
}
