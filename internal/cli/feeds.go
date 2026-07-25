// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
)

type feedsOptions struct {
	dir      string
	kevFile  string
	epssFile string
	kevURL   string
	epssURL  string
}

func newFeedsCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "feeds",
		Short: "Inspect and refresh the exploitability feeds",
		Long: "Manage the local CISA KEV and FIRST EPSS copies used to rank exposures " +
			"by real exploitability.\n\n" +
			"Scanning never touches the network for feed data: it reads the local " +
			"cache only, and ranks without a feed when none is installed. " +
			"`feeds update` is the one command that makes an outbound request, and " +
			"it prints every endpoint it contacts.",
	}
	command.AddCommand(newFeedsStatusCommand(), newFeedsUpdateCommand())

	return command
}

func newFeedsStatusCommand() *cobra.Command {
	options := feedsOptions{}
	command := &cobra.Command{
		Use:   "status",
		Short: "Show which exploitability feeds are installed and how old they are",
		Args:  cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			loaded, err := feeds.Load(feeds.Config{
				Dir:      options.dir,
				KEVPath:  options.kevFile,
				EPSSPath: options.epssFile,
			})
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}

			return writeFeedStatus(command.OutOrStdout(), loaded)
		},
	}
	addFeedFileFlags(command, &options)

	return command
}

func newFeedsUpdateCommand() *cobra.Command {
	options := feedsOptions{}
	command := &cobra.Command{
		Use:   "update",
		Short: "Download the exploitability feeds into the local cache",
		Long: "Download the CISA KEV catalog and the FIRST EPSS scores into the local " +
			"cache directory.\n\n" +
			"This is the only SurfaceMatrix command that makes an outbound request. " +
			"Every endpoint it contacts is printed before the request is made, and a " +
			"download that fails to parse is discarded rather than replacing the " +
			"working copy. Point --kev-url and --epss-url at an internal mirror to " +
			"keep the refresh inside your network.",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			updater := feeds.Updater{
				Dir:     options.dir,
				KEVURL:  options.kevURL,
				EPSSURL: options.epssURL,
				Notify: func(name, rawURL string) {
					_, _ = fmt.Fprintf(command.ErrOrStderr(), "contacting %s (%s feed)\n", rawURL, name)
				},
			}

			report, err := updater.Update(command.Context())
			if err != nil {
				return &ExitError{Code: ExitAborted, Err: err}
			}

			return writeFeedUpdate(command.OutOrStdout(), report)
		},
	}
	command.Flags().StringVar(&options.dir, "dir", "", "Feed cache directory (default: user cache directory)")
	command.Flags().StringVar(&options.kevURL, "kev-url", feeds.DefaultKEVURL, "KEV catalog URL or internal mirror")
	command.Flags().StringVar(&options.epssURL, "epss-url", feeds.DefaultEPSSURL, "EPSS scores URL or internal mirror")

	return command
}

func addFeedFileFlags(command *cobra.Command, options *feedsOptions) {
	command.Flags().StringVar(&options.dir, "dir", "", "Feed cache directory (default: user cache directory)")
	command.Flags().StringVar(&options.kevFile, "kev-file", "", "Read the KEV catalog from this file instead of the cache")
	command.Flags().StringVar(&options.epssFile, "epss-file", "", "Read the EPSS scores from this file instead of the cache")
}

func writeFeedStatus(writer io.Writer, loaded *feeds.Feeds) error {
	rows := make([][]string, 0, 2)
	for _, meta := range loaded.Metas() {
		status := "unavailable"
		switch {
		case meta.Available && meta.Stale:
			status = "stale"
		case meta.Available:
			status = "available"
		}

		rows = append(rows, []string{
			meta.Name,
			status,
			countCell(meta.Entries, meta.Available),
			cell(meta.Version),
			timeCell(meta.Published),
			ageCell(meta),
			cell(meta.Source),
		})
	}

	if err := writeSection(
		writer,
		"FEEDS",
		[]string{"FEED", "STATUS", "ENTRIES", "VERSION", "PUBLISHED", "AGE", "SOURCE"},
		rows,
	); err != nil {
		return err
	}

	notes := loaded.Notes()
	noteRows := make([][]string, 0, len(notes))
	for _, note := range notes {
		noteRows = append(noteRows, []string{note})
	}

	return writeSection(writer, fmt.Sprintf("NOTES (%d)", len(notes)), nil, noteRows)
}

func writeFeedUpdate(writer io.Writer, report feeds.UpdateReport) error {
	rows := make([][]string, 0, len(report.Feeds))
	for _, feed := range report.Feeds {
		rows = append(rows, []string{
			feed.Name,
			strconv.Itoa(feed.Entries),
			cell(feed.Version),
			strconv.FormatInt(feed.Bytes, 10),
			feed.URL,
			feed.Path,
		})
	}

	return writeSection(
		writer,
		fmt.Sprintf("UPDATED (%s)", report.Dir),
		[]string{"FEED", "ENTRIES", "VERSION", "BYTES", "SOURCE URL", "PATH"},
		rows,
	)
}

// writeSection prints one titled table. It mirrors the scan renderer's shape
// so both commands read the same way.
func writeSection(writer io.Writer, title string, header []string, rows [][]string) error {
	if _, err := fmt.Fprintf(writer, "%s\n", title); err != nil {
		return fmt.Errorf("write %q section: %w", title, err)
	}
	if len(rows) == 0 {
		if _, err := fmt.Fprint(writer, "  none\n\n"); err != nil {
			return fmt.Errorf("write %q section: %w", title, err)
		}

		return nil
	}

	table := tabwriter.NewWriter(writer, 0, 0, 2, ' ', 0)
	if len(header) > 0 {
		rows = append([][]string{header}, rows...)
	}
	for _, row := range rows {
		for index, column := range row {
			separator := "\t"
			if index == len(row)-1 {
				separator = "\n"
			}
			if index == 0 {
				column = "  " + column
			}
			if _, err := fmt.Fprint(table, column, separator); err != nil {
				return fmt.Errorf("write %q section: %w", title, err)
			}
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("write %q section: %w", title, err)
	}
	if _, err := fmt.Fprintln(writer); err != nil {
		return fmt.Errorf("write %q section: %w", title, err)
	}

	return nil
}

func cell(value string) string {
	if value == "" {
		return "-"
	}

	return value
}

func countCell(count int, available bool) string {
	if !available {
		return "-"
	}

	return strconv.Itoa(count)
}

func timeCell(value time.Time) string {
	if value.IsZero() {
		return "-"
	}

	return value.UTC().Format(time.RFC3339)
}

func ageCell(meta feeds.FeedMeta) string {
	if !meta.Available || meta.Age <= 0 {
		return "-"
	}

	return meta.Age.Round(time.Hour).String()
}
