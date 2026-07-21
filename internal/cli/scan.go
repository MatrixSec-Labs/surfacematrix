// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

type scanOptions struct {
	jsonOutput  bool
	excludeFile string
}

func newScanCommand() *cobra.Command {
	options := scanOptions{}
	command := &cobra.Command{
		Use:   "scan <target>",
		Short: "Scan an authorized target",
		Long:  "Scan an authorized domain, IP address, CIDR, or ASN.\nThis milestone validates the command input and prints a placeholder result; discovery is not implemented yet.",
		Example: "  surfacematrix scan example.com\n" +
			"  surfacematrix scan example.com --json\n" +
			"  surfacematrix scan example.com --exclude exclusions.txt",
		Args: cobra.ExactArgs(1),
		RunE: func(command *cobra.Command, args []string) error {
			return writeScanPlaceholder(command.OutOrStdout(), args[0], options)
		},
	}

	command.Flags().BoolVar(&options.jsonOutput, "json", false, "Request JSON output")
	command.Flags().StringVar(&options.excludeFile, "exclude", "", "Path to a file containing targets to exclude")

	return command
}

func writeScanPlaceholder(output io.Writer, target string, options scanOptions) error {
	_, err := fmt.Fprintf(
		output,
		"scan placeholder: target=%q json=%t exclude=%q\n",
		target,
		options.jsonOutput,
		options.excludeFile,
	)
	if err != nil {
		return fmt.Errorf("write scan placeholder: %w", err)
	}

	return nil
}
