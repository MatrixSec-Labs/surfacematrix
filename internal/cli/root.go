// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
)

// dependencies holds the collaborators the commands construct at run time.
// Tests replace them to keep the CLI off the network and off any engine
// binary.
type dependencies struct {
	newPipeline func(options scan.Options) scanRunner
	newStore    func() store.Store
}

func defaultDependencies() dependencies {
	return dependencies{
		newPipeline: func(options scan.Options) scanRunner {
			return scan.New(options)
		},
		// The in-memory backend is the default; #17 swaps in the
		// runtime-backed one here without the commands noticing.
		newStore: func() store.Store {
			return store.NewMemory(store.MemoryConfig{})
		},
	}
}

// Execute runs the SurfaceMatrix command-line interface. An interrupt or
// termination signal cancels the running scan, which then reports partial
// results and the aborted exit code.
func Execute() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return NewRootCommand(os.Stdout, os.Stderr).ExecuteContext(ctx)
}

// NewRootCommand constructs the SurfaceMatrix root command.
func NewRootCommand(stdout, stderr io.Writer) *cobra.Command {
	return newRootCommand(stdout, stderr, defaultDependencies())
}

func newRootCommand(stdout, stderr io.Writer, deps dependencies) *cobra.Command {
	command := &cobra.Command{
		Use:           "surfacematrix",
		Short:         "Continuous threat exposure management",
		Long:          "SurfaceMatrix is a self-hosted continuous threat exposure management platform.\nOnly scan assets you own or are explicitly authorized to test.",
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	command.SetOut(stdout)
	command.SetErr(stderr)
	command.AddCommand(newScanCommand(deps), newFeedsCommand())

	return command
}
