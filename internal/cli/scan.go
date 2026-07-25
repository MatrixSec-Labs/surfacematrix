// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
)

// Exit codes returned by the scan command.
const (
	// ExitOK reports a completed scan, including a degraded one.
	ExitOK = 0
	// ExitUsage reports an input the operator must fix: an unparsable target,
	// an unreadable exclusion file, or a target list that is entirely excluded.
	ExitUsage = 1
	// ExitAborted reports a scan that could not produce engine results: the
	// context was canceled or timed out, or no engine ran at all.
	ExitAborted = 2
)

// ExitError carries the process exit code for a failed command.
type ExitError struct {
	Code int
	Err  error
}

// Error implements error.
func (exitError *ExitError) Error() string {
	return exitError.Err.Error()
}

// Unwrap exposes the underlying cause.
func (exitError *ExitError) Unwrap() error {
	return exitError.Err
}

// ExitCode maps a command error onto a process exit code.
func ExitCode(err error) int {
	if err == nil {
		return ExitOK
	}

	var exitError *ExitError
	if errors.As(err, &exitError) {
		return exitError.Code
	}

	return ExitUsage
}

// scanRunner is the pipeline contract used by the scan command; tests
// substitute a fixture implementation.
type scanRunner interface {
	Run(ctx context.Context, rawTargets []string) (scan.Result, error)
}

type scanOptions struct {
	jsonOutput  bool
	excludeFile string
	feeds       feedsOptions
}

func newScanCommand(deps dependencies) *cobra.Command {
	options := scanOptions{}
	command := &cobra.Command{
		Use:   "scan <target>",
		Short: "Scan an authorized target",
		Long: "Scan an authorized domain, IP address, CIDR, or ASN.\n\n" +
			"The scan orchestrates the discovery engines stage by stage " +
			"(subdomain enumeration, DNS resolution, port scan, web probe, " +
			"exposure detection), merges what they report into one exposure " +
			"graph, and ranks the findings by how exploitable they actually " +
			"are: a known exploited vulnerability on a reachable service " +
			"outranks a high severity rating on something nothing can reach.\n\n" +
			"Ranking uses the local KEV and EPSS cache (see `surfacematrix " +
			"feeds`). Without it the scan still ranks on severity and observed " +
			"exposure, and says so. A missing engine binary degrades the scan " +
			"instead of failing it; every skipped stage is reported.\n\n" +
			"Only scan assets you own or are explicitly authorized to test. " +
			"Targets in the --exclude file are never handed to an engine, " +
			"including targets discovered mid-scan.\n\n" +
			"Exit codes: 0 completed (possibly degraded), 1 invalid input, " +
			"2 scan aborted or no engine available.",
		Example: "  surfacematrix scan example.com\n" +
			"  surfacematrix scan example.com --json\n" +
			"  surfacematrix scan example.com --exclude exclusions.txt",
		Args: cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			return runScan(command, deps, args[0], options)
		},
	}

	command.Flags().BoolVar(&options.jsonOutput, "json", false, "Print the scan result as JSON")
	command.Flags().StringVar(
		&options.excludeFile,
		"exclude",
		"",
		"Path to a file of targets that must never be scanned (one per line)",
	)
	addFeedFileFlags(command, &options.feeds)

	return command
}

func runScan(
	command *cobra.Command,
	deps dependencies,
	rawTarget string,
	options scanOptions,
) error {
	exclusions, err := loadExclusions(options.excludeFile)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	// Ranking data is read from the local cache only. A missing cache
	// degrades the ranking; a file the operator named explicitly must work.
	exploitability, err := feeds.Load(feeds.Config{
		Dir:      options.feeds.dir,
		KEVPath:  options.feeds.kevFile,
		EPSSPath: options.feeds.epssFile,
	})
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	pipeline := deps.newPipeline(scan.Options{
		Exclusions: exclusions,
		Feeds:      exploitability,
	})
	result, runErr := pipeline.Run(command.Context(), []string{rawTarget})

	if writeErr := writeResult(command.OutOrStdout(), result, options.jsonOutput); writeErr != nil {
		return writeErr
	}

	switch {
	case errors.Is(runErr, scan.ErrNoTargets):
		return &ExitError{Code: ExitUsage, Err: runErr}
	case runErr != nil:
		return &ExitError{Code: ExitAborted, Err: fmt.Errorf("scan aborted: %w", runErr)}
	case !result.ProducedResults():
		return &ExitError{Code: ExitAborted, Err: errors.New(
			"no discovery engine ran: install at least one engine binary " +
				"(subfinder, dnsx, naabu, httpx, nuclei) and retry",
		)}
	}

	return nil
}

func writeResult(writer io.Writer, result scan.Result, jsonOutput bool) error {
	if jsonOutput {
		return scan.WriteJSON(writer, result)
	}

	return scan.WriteTable(writer, result)
}

// loadExclusions reads the exclusion list. An unreadable or malformed list is
// an error rather than an empty set: a silently ignored list would let the
// scan reach a target the operator forbade.
func loadExclusions(path string) (*target.ExclusionSet, error) {
	if path == "" {
		return nil, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open exclusion file %q: %w", path, err)
	}
	defer func() {
		_ = file.Close()
	}()

	exclusions, err := target.LoadExclusions(file)
	if err != nil {
		return nil, fmt.Errorf("read exclusion file %q: %w", path, err)
	}

	return exclusions, nil
}
