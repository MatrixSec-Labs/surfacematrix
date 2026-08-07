// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/MatrixSec-Labs/surfacematrix/internal/cvematch"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/dnsenum"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/dnsx"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/httpx"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/naabu"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/nuclei"
	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery/target"
	"github.com/MatrixSec-Labs/surfacematrix/internal/lifecycle"
	"github.com/MatrixSec-Labs/surfacematrix/internal/prioritize/feeds"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scan"
	"github.com/MatrixSec-Labs/surfacematrix/internal/scope"
	"github.com/MatrixSec-Labs/surfacematrix/internal/triage"
)

// Environment variables that configure the persistence backend. The token is
// read from the environment only: a bearer token passed as a flag would be
// visible in the process list.
const (
	runtimeURLEnv   = "MATRIX_RUNTIME_URL"
	runtimeTokenEnv = "MATRIX_RUNTIME_TOKEN"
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
	jsonOutput       bool
	excludeFile      string
	baselineFile     string
	runtimeURL       string
	drafts           int
	minConfidence    float64
	resolvers        []string
	wordlist         string
	passiveDNS       bool
	passive          bool
	scopeEntries     []string
	scopeFile        string
	rate             int
	ratePerHost      int
	cveRules         string
	noVersionMatch   bool
	interactshServer string
	interactshToken  string
	noInteractsh     bool
	feeds            feedsOptions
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
			"Scope is the authorisation boundary and it is enforced, not advised: " +
			"discovery may report anything it finds, and nothing outside --scope is " +
			"ever probed. What was found outside it is listed as discovered and not " +
			"scanned. Without --scope the boundary is derived from the targets you " +
			"named, which authorises no more than you asked for.\n\n" +
			"Only scan assets you own or are explicitly authorized to test. " +
			"Targets in the --exclude file are never handed to an engine, " +
			"including targets discovered mid-scan.\n\n" +
			"Pass --baseline with a previous scan's --json output to report what " +
			"is new, what came back after being fixed, and what is gone.\n\n" +
			"Discovery uses the engines' own public resolvers unless --resolvers " +
			"names yours, which is what an internal or split-horizon zone needs.\n\n" +
			"Some checks are confirmed by the target calling back rather than by its " +
			"answer. Point --oob-collaborator at your own interactsh server to keep " +
			"those callbacks inside your network, or pass --no-oob to skip them: the " +
			"default sends the target's name to a public collaborator.\n\n" +
			"Subdomains are enumerated actively as well as passively: each requested " +
			"zone is asked for a transfer, and names from a wordlist are tried against " +
			"it. That is what finds the staging host nobody published. Use " +
			"--passive-dns to omit only this active-enumeration stage. Use --passive " +
			"for public-source inventory that sends no packets at the target's " +
			"infrastructure; it returns names without resolving or probing them.\n\n" +
			"AI triage runs only when " + triage.EnvURL + ", " + triage.EnvProvider +
			" and " + triage.EnvModel + " are set, and every model call goes " +
			"through the Matrix AI Gateway. Without them the scan is unchanged " +
			"and says triage was skipped. Verdicts are annotation: findings are " +
			"hidden only if you ask with --min-confidence, and even then they " +
			"are moved to a separate list rather than dropped.\n\n" +
			"Results stay in memory unless --runtime-url (or " + runtimeURLEnv + ") " +
			"points at a Matrix Runtime, in which case assets, services, edges and " +
			"exposures are persisted there and rescans compare against that " +
			"history with no file needed. The token is read from " +
			runtimeTokenEnv + ".\n\n" +
			"Exit codes: 0 completed (possibly degraded), 1 invalid input, " +
			"2 scan aborted or no engine available.",
		Example: "  surfacematrix scan example.com\n" +
			"  surfacematrix scan example.com --json\n" +
			"  surfacematrix scan example.com --exclude exclusions.txt\n" +
			"  surfacematrix scan example.com --json > scan.json\n" +
			"  surfacematrix scan example.com --baseline scan.json",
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
	command.Flags().StringVar(
		&options.baselineFile,
		"baseline",
		"",
		"Path to a previous scan's --json output, to report what changed since it",
	)
	command.Flags().StringVar(
		&options.runtimeURL,
		"runtime-url",
		os.Getenv(runtimeURLEnv),
		"Matrix Runtime URL to persist through (default: keep results in memory; env "+
			runtimeURLEnv+")",
	)
	command.Flags().IntVar(
		&options.drafts,
		"drafts",
		10,
		"Draft AI remediation for the N highest-ranked exposures (0 to turn drafting off)",
	)
	command.Flags().Float64Var(
		&options.minConfidence,
		"min-confidence",
		0,
		"Move findings the model is at least this confident are false positives into a "+
			"separate list (0 keeps every finding, which is the default)",
	)
	command.Flags().StringSliceVar(
		&options.scopeEntries,
		"scope",
		nil,
		"What this scan is authorised to probe: domains, *.wildcards, addresses or "+
			"CIDRs, comma separated. Prefix an entry with ! to put it out of scope. "+
			"Without this the scope is derived from the targets you named",
	)
	command.Flags().StringVar(
		&options.scopeFile,
		"scope-file",
		"",
		"Path to a scope file, one entry per line (# comments, ! for out of scope). "+
			"Merged with --scope",
	)
	command.Flags().IntVar(
		&options.rate,
		"rate",
		defaultRate,
		"Requests (and port-scan packets) per second across the whole scan. 0 leaves "+
			"each engine on its own default, which is faster and less polite",
	)
	command.Flags().IntVar(
		&options.ratePerHost,
		"rate-per-host",
		defaultRatePerHost,
		"Requests per second against any single host. What matters to whoever is "+
			"being scanned is their own traffic, not the total",
	)
	command.Flags().StringVar(
		&options.interactshServer,
		"oob-collaborator",
		"",
		"Self-hosted interactsh server for the checks a target confirms by calling back "+
			"(Log4Shell and friends). Without one those checks use public collaborators, "+
			"which sends your target's name to somebody else's server",
	)
	command.Flags().StringVar(
		&options.interactshToken,
		"oob-token",
		"",
		"Authentication token for the collaborator named by --oob-collaborator",
	)
	command.Flags().BoolVar(
		&options.noInteractsh,
		"no-oob",
		false,
		"Skip the checks that need an out-of-band callback rather than using a public "+
			"collaborator. The right choice on an isolated network with no collaborator "+
			"of its own: the scan says those checks did not run instead of reporting nothing",
	)
	command.Flags().StringVar(
		&options.cveRules,
		"cve-rules",
		"",
		"File of product version ranges to match services against (default: the short "+
			"built-in ruleset; the scan never fetches these)",
	)
	command.Flags().BoolVar(
		&options.noVersionMatch,
		"no-version-match",
		false,
		"Report only what a check confirmed: do not infer vulnerabilities from the "+
			"versions services announce",
	)
	command.Flags().StringVar(
		&options.wordlist,
		"wordlist",
		"",
		"File of subdomain names to try against each requested zone (default: a short "+
			"built-in list of the names hosts are usually forgotten under)",
	)
	command.Flags().BoolVar(
		&options.passiveDNS,
		"passive-dns",
		false,
		"Skip active subdomain enumeration: no zone-transfer attempt and no wordlist, "+
			"leaving discovery to what public sources already publish",
	)
	command.Flags().BoolVar(&options.passive, "passive", false, passiveFlagHelp)
	command.Flags().StringSliceVar(
		&options.resolvers,
		"resolvers",
		nil,
		"DNS resolvers the discovery engines must use (comma separated). Required to "+
			"scan a zone your own DNS is authoritative for: without it the engines "+
			"use their bundled public resolvers, which have never heard of it",
	)
	addFeedFileFlags(command, &options.feeds)

	return command
}

// Politeness defaults. They are deliberately below every engine's own
// default, because the engines are tuned for scanning your own estate and
// this tool is now pointed at other people's, with their permission and their
// abuse detection.
const (
	defaultRate        = 150
	defaultRatePerHost = 50
)

// scanScope builds the authorisation boundary for a scan.
//
// Nil means "derive it from the targets", which the pipeline does. An empty
// but explicit scope is an error rather than a silent no-op: somebody who
// passed --scope-file meant to constrain the scan, and a file that authorises
// nothing would silently scan nothing at all.
func scanScope(options scanOptions) (*scope.Scope, error) {
	entries := append([]string(nil), options.scopeEntries...)

	if path := strings.TrimSpace(options.scopeFile); path != "" {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open scope file: %w", err)
		}
		defer func() { _ = file.Close() }()

		loaded, err := scope.Load(file)
		if err != nil {
			return nil, err
		}
		entries = append(entries, loaded.Entries()...)
	}

	if len(entries) == 0 {
		return nil, nil
	}

	parsed, err := scope.Parse(entries)
	if err != nil {
		return nil, err
	}
	if parsed.IsEmpty() {
		return nil, errors.New(
			"the scope authorises nothing: every entry is an exclusion, so no target could be scanned",
		)
	}

	return parsed, nil
}

// versionMatcher builds the service-version matcher for a scan.
//
// The rules ship with the binary and an operator's own file replaces them.
// Neither path touches the network: this runs on hosts that have none, and a
// scan that quietly fetched a vulnerability database would break the promise
// that `feeds update` is the only command which reaches out.
func versionMatcher(options scanOptions) (*cvematch.Matcher, error) {
	if options.noVersionMatch {
		return nil, nil
	}

	if strings.TrimSpace(options.cveRules) != "" {
		ruleset, err := cvematch.LoadRuleset(options.cveRules)
		if err != nil {
			return nil, err
		}

		return cvematch.NewMatcher(ruleset), nil
	}

	ruleset, err := cvematch.Builtin()
	if err != nil {
		return nil, err
	}

	return cvematch.NewMatcher(ruleset), nil
}

// engineConfigs turns the operator's resolver choice into per-engine
// configuration.
//
// Only the engines that actually query DNS get it. Handing it to the others
// would be a lie about what the setting does.
func engineConfigs(options scanOptions) map[string]discovery.EngineConfig {
	nucleiConfig := nuclei.Config{
		InteractshServer:  options.interactshServer,
		InteractshToken:   options.interactshToken,
		DisableInteractsh: options.noInteractsh,
	}
	// nuclei can pace each host separately, so it is given the per-host limit
	// directly. The others have only a global limit, and a global limit is
	// also a per-host bound — no single host can receive more than the whole
	// scan sends — so they get the lower of the two. That is conservative:
	// the cost is a slower scan, and the alternative is exceeding a limit an
	// operator asked for.
	if options.ratePerHost > 0 {
		nucleiConfig.RateLimit = options.ratePerHost
		nucleiConfig.PerHostRateLimit = true
	} else if options.rate > 0 {
		nucleiConfig.RateLimit = options.rate
	}

	globalRate := options.rate
	if options.ratePerHost > 0 && (globalRate == 0 || options.ratePerHost < globalRate) {
		globalRate = options.ratePerHost
	}

	configs := map[string]discovery.EngineConfig{
		"nuclei": nucleiConfig,
		"naabu":  naabu.Config{Rate: globalRate},
		"httpx":  httpx.Config{RateLimit: globalRate},
		"dnsenum": dnsenum.Config{
			Resolvers:      options.resolvers,
			Wordlist:       options.wordlist,
			SkipAXFR:       options.passiveDNS,
			SkipBruteforce: options.passiveDNS,
		},
	}

	if len(options.resolvers) > 0 {
		configs["dnsx"] = dnsx.Config{Resolvers: options.resolvers}
		configs["naabu"] = naabu.Config{Resolvers: options.resolvers, Rate: globalRate}
		configs["httpx"] = httpx.Config{Resolvers: options.resolvers, RateLimit: globalRate}
		// nuclei too: a detection template that cannot resolve its target
		// reports nothing, and nothing is what a clean scan looks like.
		nucleiConfig.Resolvers = options.resolvers
		configs["nuclei"] = nucleiConfig
	}

	return configs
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

	baseline, err := loadBaseline(options.baselineFile)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	// The pipeline only ever reads history from the store, so a baseline
	// document is loaded by seeding the backend with it. With a persistent
	// backend the history is already there and no file is needed.
	backend, err := deps.newStore(storeConfig{
		runtimeURL:   options.runtimeURL,
		runtimeToken: os.Getenv(runtimeTokenEnv),
	})
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("configure the store: %w", err)}
	}
	if err := scan.SeedStore(command.Context(), backend, baseline); err != nil {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("load baseline into the store: %w", err)}
	}

	if options.minConfidence < 0 || options.minConfidence > 1 {
		return &ExitError{Code: ExitUsage, Err: errors.New(
			"--min-confidence must be within 0..1",
		)}
	}

	triageConfig := triage.LoadConfig()
	triageConfig.DraftCount = options.drafts
	if options.drafts == 0 {
		// Zero means "off" on the command line; the layer's own zero value
		// means "use the default", so it is translated here rather than
		// making the flag's meaning depend on the package's.
		triageConfig.DraftCount = -1
	}

	matcher, err := versionMatcher(options)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	authorised, err := scanScope(options)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}

	pipeline := deps.newPipeline(scan.Options{
		Scope:         authorised,
		PassiveOnly:   options.passive,
		Matcher:       matcher,
		Configs:       engineConfigs(options),
		Exclusions:    exclusions,
		Feeds:         exploitability,
		Store:         backend,
		Triage:        deps.newTriage(triageConfig),
		SuppressAbove: options.minConfidence,
	})
	result, runErr := pipeline.Run(command.Context(), []string{rawTarget})

	if writeErr := writeResult(command.OutOrStdout(), result, options.jsonOutput); writeErr != nil {
		return writeErr
	}

	switch {
	case errors.Is(runErr, scan.ErrNoTargets):
		return &ExitError{Code: ExitUsage, Err: runErr}
	case errors.Is(runErr, scan.ErrStoreUnavailable):
		// The store is read before anything is scanned, so nothing ran and
		// nothing was lost.
		return &ExitError{Code: ExitAborted, Err: fmt.Errorf(
			"the scan did not run: %w", runErr,
		)}
	case runErr != nil && errors.Is(runErr, context.Canceled),
		runErr != nil && errors.Is(runErr, context.DeadlineExceeded):
		return &ExitError{Code: ExitAborted, Err: fmt.Errorf("scan aborted: %w", runErr)}
	case runErr != nil:
		// The scan itself produced results; only storing them failed, and the
		// results were printed above.
		return &ExitError{Code: ExitAborted, Err: fmt.Errorf("scan could not be stored: %w", runErr)}
	case !result.ProducedResults():
		return &ExitError{Code: ExitAborted, Err: errors.New(
			"no discovery engine ran: install at least one engine binary " +
				"(subfinder, dnsx, naabu, httpx, nuclei) and retry",
		)}
	}

	return nil
}

const passiveFlagHelp = "Use only public-source subdomain discovery; send no packets at " +
	"the target's infrastructure (names only, without DNS resolution or probing)"

func writeResult(writer io.Writer, result scan.Result, jsonOutput bool) error {
	if jsonOutput {
		return scan.WriteJSON(writer, result)
	}

	return scan.WriteTable(writer, result)
}

// loadBaseline reads a previous scan document. Like the exclusion file, a
// baseline the operator named must work: silently scanning without it would
// report every exposure as if it had never been seen before.
func loadBaseline(path string) (*lifecycle.Baseline, error) {
	if path == "" {
		return nil, nil
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open baseline %q: %w", path, err)
	}
	defer func() {
		_ = file.Close()
	}()

	baseline, err := scan.LoadBaseline(file)
	if err != nil {
		return nil, fmt.Errorf("read baseline %q: %w", path, err)
	}

	return baseline, nil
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
