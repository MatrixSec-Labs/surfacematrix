// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	runtimestore "github.com/MatrixSec-Labs/surfacematrix/internal/store/runtime"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// dependencies holds the collaborators the commands construct at run time.
// Tests replace them to keep the CLI off the network and off any engine
// binary.
type dependencies struct {
	newPipeline func(options scan.Options) scanRunner
	newStore    func(config storeConfig) (store.Store, error)
	newTriage   func(config triage.Config) triage.Triage
}

// storeConfig selects the persistence backend. An empty runtime URL keeps the
// in-memory backend, so SurfaceMatrix stays self-hostable with nothing else
// running.
type storeConfig struct {
	runtimeURL   string
	runtimeToken string
}

func defaultDependencies() dependencies {
	return dependencies{
		newPipeline: func(options scan.Options) scanRunner {
			return scan.New(options)
		},
		newStore: newStore,
		// Unconfigured triage returns the degraded layer, so this is always
		// safe to build: nothing reaches a model until the operator sets the
		// gateway environment.
		newTriage: func(config triage.Config) triage.Triage {
			return triage.New(triage.Options{Config: config})
		},
	}
}

// newStore builds the persistence backend. This is the only place that
// chooses one, which is what keeps the choice invisible to the pipeline, the
// ranking and the output.
func newStore(config storeConfig) (store.Store, error) {
	if strings.TrimSpace(config.runtimeURL) == "" {
		return store.NewMemory(store.MemoryConfig{}), nil
	}

	return runtimestore.New(runtimestore.Config{
		BaseURL: config.runtimeURL,
		Token:   config.runtimeToken,
	})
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
	command.AddCommand(newScanCommand(deps), newServeCommand(deps), newFeedsCommand())

	return command
}
