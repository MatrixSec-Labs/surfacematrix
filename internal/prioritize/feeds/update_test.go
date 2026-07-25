// SPDX-License-Identifier: Apache-2.0

package feeds

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// feedServer serves both feeds from a local test server, so the update path is
// exercised without contacting any real endpoint.
func feedServer(t *testing.T, kevBody string, epssBody []byte) *httptest.Server {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(kevBody))
	})
	mux.HandleFunc("/epss.csv.gz", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(epssBody)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return server
}

func TestUpdateWritesValidatedFeeds(t *testing.T) {
	server := feedServer(t, kevFixture, gzipBytes(t, epssFixture))
	dir := filepath.Join(t.TempDir(), "feeds")

	var contacted []string
	updater := Updater{
		Dir:     dir,
		KEVURL:  server.URL + "/kev.json",
		EPSSURL: server.URL + "/epss.csv.gz",
		Client:  server.Client(),
		Notify: func(_, rawURL string) {
			contacted = append(contacted, rawURL)
		},
	}

	report, err := updater.Update(context.Background())
	if err != nil {
		t.Fatalf("update feeds: %v", err)
	}

	if len(report.Feeds) != 2 {
		t.Fatalf("report feeds = %d, want 2", len(report.Feeds))
	}
	if report.Feeds[0].Name != FeedKEV || report.Feeds[1].Name != FeedEPSS {
		t.Errorf("report order = %v, want kev then epss", report.Feeds)
	}
	if report.Feeds[0].Entries != 2 || report.Feeds[1].Entries != 2 {
		t.Errorf("report entries = %d/%d, want 2/2",
			report.Feeds[0].Entries, report.Feeds[1].Entries)
	}
	if report.Feeds[0].Version != "2026.07.20" {
		t.Errorf("KEV version = %q, want the parsed catalog version", report.Feeds[0].Version)
	}

	// Every outbound call is announced before it happens.
	if len(contacted) != 2 || contacted[0] != updater.KEVURL {
		t.Errorf("contacted = %v, want both URLs announced in order", contacted)
	}

	for _, name := range []string{KEVFileName, EPSSFileName} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if mode := info.Mode().Perm(); mode != 0o600 {
			t.Errorf("%s mode = %v, want 0600", name, mode)
		}
	}

	// The freshly written cache is immediately loadable.
	feeds, err := Load(Config{Dir: dir, Now: func() time.Time {
		return time.Date(2026, time.July, 24, 0, 0, 0, 0, time.UTC)
	}})
	if err != nil {
		t.Fatalf("load updated feeds: %v", err)
	}
	if !feeds.Available() {
		t.Error("updated cache is not loadable")
	}
}

func TestUpdateRejectsUnusableDownload(t *testing.T) {
	testCases := []struct {
		name string
		body string
	}{
		{name: "malformed", body: "{ truncated"},
		{name: "empty catalog", body: `{"catalogVersion":"x","vulnerabilities":[]}`},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			server := feedServer(t, testCase.body, gzipBytes(t, epssFixture))
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, KEVFileName), kevFixture)

			updater := Updater{
				Dir:     dir,
				KEVURL:  server.URL + "/kev.json",
				EPSSURL: server.URL + "/epss.csv.gz",
				Client:  server.Client(),
			}
			if _, err := updater.Update(context.Background()); err == nil {
				t.Fatal("update succeeded, want an error for an unusable download")
			}

			// A rejected download must not leave a partial file behind, and the
			// previously cached feed keeps working.
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("read cache directory: %v", err)
			}
			for _, entry := range entries {
				if strings.Contains(entry.Name(), ".partial") {
					t.Errorf("temporary file %q was left behind", entry.Name())
				}
			}
			feeds, err := Load(Config{Dir: dir})
			if err != nil {
				t.Fatalf("load feeds: %v", err)
			}
			if _, ok := feeds.KEV("CVE-2021-44228"); !ok {
				t.Error("a failed update destroyed the cached KEV feed")
			}
		})
	}
}

func TestUpdateReportsServerErrors(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusServiceUnavailable)
		},
	))
	t.Cleanup(server.Close)

	updater := Updater{
		Dir:     t.TempDir(),
		KEVURL:  server.URL,
		EPSSURL: server.URL,
		Client:  server.Client(),
	}

	_, err := updater.Update(context.Background())
	if err == nil {
		t.Fatal("update succeeded, want an error")
	}
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("error = %v, want the HTTP status reported", err)
	}
}

func TestUpdateRejectsNonHTTPURL(t *testing.T) {
	updater := Updater{Dir: t.TempDir(), KEVURL: "file:///etc/passwd"}

	_, err := updater.Update(context.Background())
	if err == nil {
		t.Fatal("update succeeded, want an error for a non-HTTP URL")
	}
	if !strings.Contains(err.Error(), "http") {
		t.Errorf("error = %v, want a scheme explanation", err)
	}
}

func TestUpdateHonorsCanceledContext(t *testing.T) {
	server := feedServer(t, kevFixture, gzipBytes(t, epssFixture))
	updater := Updater{
		Dir:     t.TempDir(),
		KEVURL:  server.URL + "/kev.json",
		EPSSURL: server.URL + "/epss.csv.gz",
		Client:  server.Client(),
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := updater.Update(ctx); err == nil {
		t.Fatal("update succeeded, want the canceled context to stop it")
	}
}

func TestEndpointsListsDefaults(t *testing.T) {
	endpoints := Updater{}.Endpoints()
	if len(endpoints) != 2 {
		t.Fatalf("endpoints = %v, want two", endpoints)
	}
	if endpoints[0].URL != DefaultKEVURL || endpoints[1].URL != DefaultEPSSURL {
		t.Errorf("endpoints = %v, want the published feed URLs", endpoints)
	}
	for _, endpoint := range endpoints {
		if !strings.HasPrefix(endpoint.URL, "https://") {
			t.Errorf("default endpoint %q is not HTTPS", endpoint.URL)
		}
	}
}
