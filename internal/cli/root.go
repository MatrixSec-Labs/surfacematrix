// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"io"
	"os"

	"github.com/spf13/cobra"
)

// Execute runs the SurfaceMatrix command-line interface.
func Execute() error {
	return NewRootCommand(os.Stdout, os.Stderr).Execute()
}

// NewRootCommand constructs the SurfaceMatrix root command.
func NewRootCommand(stdout, stderr io.Writer) *cobra.Command {
	command := &cobra.Command{
		Use:           "surfacematrix",
		Short:         "Continuous threat exposure management",
		Long:          "SurfaceMatrix is a self-hosted continuous threat exposure management platform.\nOnly scan assets you own or are explicitly authorized to test.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	command.SetOut(stdout)
	command.SetErr(stderr)
	command.AddCommand(newScanCommand())

	return command
}
