// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
	"github.com/MatrixSec-Labs/surfacematrix/internal/serve"
	"github.com/MatrixSec-Labs/surfacematrix/internal/store"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

type serveOptions struct {
	scan     scanOptions
	interval time.Duration
	once     bool
}

func newServeCommand(deps dependencies) *cobra.Command {
	options := serveOptions{}

	command := &cobra.Command{
		Use:   "serve",
		Short: "Run scans a Matrix Runtime has been asked for",
		Long: "Take scan jobs from a Matrix Runtime, run them, and write what was " +
			"found back.\n\n" +
			"This is an addition, not a replacement: `surfacematrix scan` keeps " +
			"working exactly as it did, with or without a runtime. Serving is for " +
			"the other shape of deployment, where somebody adds a target through " +
			"an interface and expects a scan to happen.\n\n" +
			"The runtime is wherever you point it with --runtime-url (or " +
			runtimeURLEnv + "): the one in your own bundle, or one shared across a " +
			"few of your own installations. There is no central service to " +
			"register with.\n\n" +
			"Scope is enforced here exactly as it is on the command line. Each job " +
			"is scanned under a scope derived from its own target, and --scope " +
			"declares which targets this server may accept at all: a job naming " +
			"anything else is failed rather than run. Whatever discovery finds " +
			"outside the boundary is recorded and never probed.\n\n" +
			"A job is claimed by moving it from pending to running, which the " +
			"contract allows exactly once, so several servers can share a queue " +
			"without agreeing on anything else.\n\n" +
			"Rate limits, engines, feeds and AI triage are configured the same way " +
			"as for a scan.",
		Example: "  surfacematrix serve --runtime-url http://127.0.0.1:8080\n" +
			"  surfacematrix serve --scope-file programme-scope.txt\n" +
			"  surfacematrix serve --once",
		Args: cobra.NoArgs,
		RunE: func(command *cobra.Command, _ []string) error {
			return runServe(command, deps, options)
		},
	}

	command.Flags().StringVar(
		&options.scan.runtimeURL,
		"runtime-url",
		os.Getenv(runtimeURLEnv),
		"Matrix Runtime holding the scan-job queue (env "+runtimeURLEnv+")",
	)
	command.Flags().DurationVar(
		&options.interval,
		"interval",
		serve.DefaultInterval,
		"How long to wait before asking for work again when the queue is empty",
	)
	command.Flags().BoolVar(
		&options.once,
		"once",
		false,
		"Take whatever is waiting, run it, and exit. Useful for a cron entry or a "+
			"one-off drain",
	)
	command.Flags().StringSliceVar(
		&options.scan.scopeEntries,
		"scope",
		nil,
		"Which targets this server may accept at all: domains, *.wildcards, "+
			"addresses or CIDRs. A job naming anything else is failed. Without this "+
			"any target is accepted and scanned under a scope derived from it",
	)
	command.Flags().StringVar(
		&options.scan.scopeFile,
		"scope-file",
		"",
		"Path to a scope file, one entry per line. Merged with --scope",
	)
	command.Flags().StringVar(
		&options.scan.excludeFile,
		"exclude",
		"",
		"Path to a file of targets that must never be scanned (one per line)",
	)
	command.Flags().IntVar(
		&options.scan.rate,
		"rate",
		defaultRate,
		"Requests (and port-scan packets) per second across a scan",
	)
	command.Flags().IntVar(
		&options.scan.ratePerHost,
		"rate-per-host",
		defaultRatePerHost,
		"Requests per second against any single host",
	)
	command.Flags().StringSliceVar(
		&options.scan.resolvers,
		"resolvers",
		nil,
		"DNS resolvers the discovery engines must use (comma separated)",
	)
	command.Flags().StringVar(
		&options.scan.wordlist,
		"wordlist",
		"",
		"File of subdomain names to try against each requested zone",
	)
	command.Flags().BoolVar(
		&options.scan.passiveDNS,
		"passive-dns",
		false,
		"Skip active subdomain enumeration",
	)
	command.Flags().BoolVar(&options.scan.passive, "passive", false, passiveFlagHelp)
	command.Flags().StringVar(
		&options.scan.cveRules,
		"cve-rules",
		"",
		"File of product version ranges to match services against",
	)
	command.Flags().BoolVar(
		&options.scan.noVersionMatch,
		"no-version-match",
		false,
		"Do not infer vulnerabilities from the versions services announce",
	)
	command.Flags().StringVar(
		&options.scan.interactshServer,
		"oob-collaborator",
		"",
		"Self-hosted interactsh server for checks a target confirms by calling back",
	)
	command.Flags().BoolVar(
		&options.scan.noInteractsh,
		"no-oob",
		false,
		"Skip the checks that need an out-of-band callback",
	)
	command.Flags().IntVar(
		&options.scan.drafts,
		"drafts",
		10,
		"Draft AI remediation for the N highest-ranked exposures (0 to turn drafting off)",
	)
	addFeedFileFlags(command, &options.scan.feeds)

	return command
}

func runServe(command *cobra.Command, deps dependencies, options serveOptions) error {
	if strings.TrimSpace(options.scan.runtimeURL) == "" {
		return &ExitError{Code: ExitUsage, Err: errors.New(
			"serving needs a runtime to take jobs from: pass --runtime-url or set " +
				runtimeURLEnv,
		)}
	}

	admissible, err := scanScope(options.scan)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	exclusions, err := loadExclusions(options.scan.excludeFile)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	exploitability, err := feeds.Load(feeds.Config{
		Dir:      options.scan.feeds.dir,
		KEVPath:  options.scan.feeds.kevFile,
		EPSSPath: options.scan.feeds.epssFile,
	})
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	matcher, err := versionMatcher(options.scan)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	backend, err := deps.newStore(storeConfig{
		runtimeURL:   options.scan.runtimeURL,
		runtimeToken: os.Getenv(runtimeTokenEnv),
	})
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("configure the store: %w", err)}
	}

	queue, ok := backend.(store.JobQueue)
	if !ok {
		return &ExitError{Code: ExitUsage, Err: errors.New(
			"this store cannot hold a job queue: serving needs a runtime-backed store",
		)}
	}

	triageConfig := triage.LoadConfig()
	triageConfig.DraftCount = options.scan.drafts
	if options.scan.drafts == 0 {
		triageConfig.DraftCount = -1
	}

	worker, err := serve.New(serve.Options{
		Queue: queue,
		Scanner: &pipelineScanner{
			deps: deps,
			options: scan.Options{
				Configs:       engineConfigs(options.scan),
				Exclusions:    exclusions,
				Feeds:         exploitability,
				Matcher:       matcher,
				PassiveOnly:   options.scan.passive,
				Store:         backend,
				Triage:        deps.newTriage(triageConfig),
				SuppressAbove: options.scan.minConfidence,
			},
		},
		Admissible: admissible,
		Interval:   options.interval,
		Log:        command.OutOrStdout(),
	})
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	if options.once {
		if _, err := worker.RunOnce(command.Context()); err != nil {
			return &ExitError{Code: ExitAborted, Err: err}
		}

		return nil
	}

	return worker.Run(command.Context())
}

// pipelineScanner builds one pipeline per job.
//
// Per job rather than once, because the scope is part of the pipeline's
// configuration and every job has its own. Everything else — engines, feeds,
// rate limits, the store — is shared, so the per-job cost is a struct.
type pipelineScanner struct {
	deps    dependencies
	options scan.Options
}

func (scanner *pipelineScanner) Scan(
	ctx context.Context,
	target string,
	authorised *scope.Scope,
) (scan.Result, error) {
	options := scanner.options
	options.Scope = authorised

	return scanner.deps.newPipeline(options).Run(ctx, []string{target})
}
