// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
)

const kevTestFeed = `{
  "catalogVersion": "2026.07.20",
  "dateReleased": "2026-07-20T14:04:03Z",
  "vulnerabilities": [
    {
      "cveID": "CVE-2021-44228",
      "vendorProject": "Apache",
      "product": "Log4j2",
      "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
      "dateAdded": "2021-12-10",
      "dueDate": "2021-12-24",
      "knownRansomwareCampaignUse": "Known"
    }
  ]
}
`

const epssTestFeed = `#model_version:v2025.03.14,score_date:2026-07-23T00:00:00+0000
cve,epss,percentile
CVE-2021-44228,0.944120,0.999500
`

func gzipTestBytes(t *testing.T, content string) []byte {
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

func executeCommand(t *testing.T, args ...string) (string, string, error) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	command := NewRootCommand(&stdout, &stderr)
	command.SetArgs(args)
	err := command.Execute()

	return stdout.String(), stderr.String(), err
}

func TestFeedsStatusReportsMissingCache(t *testing.T) {
	stdout, _, err := executeCommand(t, "feeds", "status", "--dir", t.TempDir())
	if err != nil {
		t.Fatalf("execute feeds status: %v", err)
	}

	for _, want := range []string{"FEEDS", "kev", "epss", "unavailable", "feeds update"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("status output is missing %q:\n%s", want, stdout)
		}
	}
}

func TestFeedsStatusReportsInstalledFeeds(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, feeds.KEVFileName), []byte(kevTestFeed), 0o600); err != nil {
		t.Fatalf("write KEV cache: %v", err)
	}
	if err := os.WriteFile(
		filepath.Join(dir, feeds.EPSSFileName),
		gzipTestBytes(t, epssTestFeed),
		0o600,
	); err != nil {
		t.Fatalf("write EPSS cache: %v", err)
	}

	stdout, _, err := executeCommand(t, "feeds", "status", "--dir", dir)
	if err != nil {
		t.Fatalf("execute feeds status: %v", err)
	}

	for _, want := range []string{"2026.07.20", "v2025.03.14", "NOTES"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("status output is missing %q:\n%s", want, stdout)
		}
	}
	if !strings.Contains(stdout, "available") && !strings.Contains(stdout, "stale") {
		t.Errorf("status output does not report the feeds as usable:\n%s", stdout)
	}
}

func TestFeedsStatusRejectsUnusableExplicitFile(t *testing.T) {
	stdout, _, err := executeCommand(t,
		"feeds", "status",
		"--dir", t.TempDir(),
		"--kev-file", filepath.Join(t.TempDir(), "absent.json"),
	)
	if err == nil {
		t.Fatal("feeds status succeeded, want an error for a missing explicit file")
	}
	if code := ExitCode(err); code != ExitUsage {
		t.Errorf("exit code = %d, want %d", code, ExitUsage)
	}
	if stdout != "" {
		t.Errorf("status produced output despite the error:\n%s", stdout)
	}
}

func TestFeedsUpdateDownloadsAndAnnouncesEgress(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(kevTestFeed))
	})
	mux.HandleFunc("/epss.csv.gz", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(gzipTestBytes(t, epssTestFeed))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	dir := t.TempDir()
	stdout, stderr, err := executeCommand(t,
		"feeds", "update",
		"--dir", dir,
		"--kev-url", server.URL+"/kev.json",
		"--epss-url", server.URL+"/epss.csv.gz",
	)
	if err != nil {
		t.Fatalf("execute feeds update: %v", err)
	}

	// Every outbound request is announced before it is made.
	for _, want := range []string{"contacting", server.URL + "/kev.json", server.URL + "/epss.csv.gz"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr does not announce %q:\n%s", want, stderr)
		}
	}
	for _, want := range []string{"UPDATED", "kev", "epss", "2026.07.20"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("update output is missing %q:\n%s", want, stdout)
		}
	}
	for _, name := range []string{feeds.KEVFileName, feeds.EPSSFileName} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("feed %s was not written: %v", name, err)
		}
	}
}

func TestFeedsUpdateReportsFailureAsAborted(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(
		func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusNotFound)
		},
	))
	t.Cleanup(server.Close)

	_, _, err := executeCommand(t,
		"feeds", "update",
		"--dir", t.TempDir(),
		"--kev-url", server.URL,
		"--epss-url", server.URL,
	)
	if err == nil {
		t.Fatal("feeds update succeeded, want an error")
	}
	if code := ExitCode(err); code != ExitAborted {
		t.Errorf("exit code = %d, want %d", code, ExitAborted)
	}
}

func TestFeedsHelpDocumentsEgressBoundary(t *testing.T) {
	stdout, _, err := executeCommand(t, "feeds", "update", "--help")
	if err != nil {
		t.Fatalf("execute feeds update help: %v", err)
	}

	for _, want := range []string{"outbound", "mirror", "--kev-url", "--epss-url"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("help is missing %q:\n%s", want, stdout)
		}
	}
}
