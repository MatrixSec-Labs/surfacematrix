// SPDX-License-Identifier: Apache-2.0

// Package nuclei integrates the nuclei CLI with the discovery engine
// framework.
package nuclei

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

const (
	binaryName           = "nuclei"
	dangerousExcludeTags = "intrusive,dos,fuzz,fuzzing,brute-force"
)

// Config controls nuclei-specific command-line options. The zero value uses
// conservative defaults without adding tag or severity filters.
type Config struct {
	// Timeout is passed to nuclei's -timeout option, rounded up to whole
	// seconds. Process-level cancellation and deadlines still come from ctx.
	Timeout time.Duration
	// Tags narrows execution to the specified template tags. Dangerous tags
	// remain excluded independently.
	Tags []string
	// Severity narrows execution to nuclei's raw severity values.
	Severity string
	// Resolvers are the DNS servers nuclei must use. Without them a template
	// aimed at a private zone resolves nothing and reports no findings, which
	// is indistinguishable from a clean result.
	Resolvers []string
	// RateLimit caps requests per second. PerHostRateLimit turns it into a
	// per-host cap instead, which is what nuclei's own flag does: the global
	// limit becomes unlimited and every host is paced separately.
	RateLimit int
	// PerHostRateLimit paces each host separately rather than the run as a
	// whole. It is the limit that matters to whoever is being scanned: they
	// experience their own traffic, not the total.
	PerHostRateLimit bool
	// InteractshServer is a self-hosted out-of-band collaborator.
	//
	// Some of the most consequential checks — Log4Shell among them — are
	// confirmed by the target calling back rather than by anything in the
	// response. Nuclei's default collaborators are public, which is both an
	// egress dependency and a disclosure: the callback carries the target's
	// name to somebody else's server. Pointing this at a collaborator inside
	// the scanned network keeps the check and drops both problems.
	InteractshServer string
	// InteractshToken authenticates against a self-hosted collaborator that
	// requires it.
	InteractshToken string
	// DisableInteractsh drops every out-of-band template instead of running
	// them against a public collaborator. This is the honest default for an
	// isolated network with no collaborator of its own: those checks cannot
	// work there, and a scan that says so beats one that quietly reports
	// nothing.
	DisableInteractsh bool
	// ExtraArgs are appended after the required safety options and before the
	// required output and target-file options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by invoking the nuclei CLI. Its zero
// value is ready to use.
type Engine struct{}

var _ discovery.Engine = Engine{}

// Name returns the discovery engine name.
func (Engine) Name() string {
	return binaryName
}

// BinaryName returns the executable probed by discovery.Runner.
func (Engine) BinaryName() string {
	return binaryName
}

// Run invokes nuclei and converts its JSON Lines output to graph findings.
func (engine Engine) Run(
	ctx context.Context,
	targets []string,
	engineConfig discovery.EngineConfig,
) (result discovery.EngineResult, returnErr error) {
	if len(targets) == 0 {
		return discovery.EngineResult{}, nil
	}

	config, err := configFrom(engineConfig)
	if err != nil {
		return discovery.EngineResult{}, err
	}

	targetFile, err := os.CreateTemp("", "surfacematrix-nuclei-targets-*")
	if err != nil {
		return discovery.EngineResult{}, fmt.Errorf("create nuclei target file: %w", err)
	}
	targetFilePath := targetFile.Name()
	defer func() {
		removeErr := os.Remove(targetFilePath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			returnErr = errors.Join(
				returnErr,
				fmt.Errorf("remove nuclei target file %q: %w", targetFilePath, removeErr),
			)
		}
	}()

	for _, target := range targets {
		if _, err := fmt.Fprintln(targetFile, target); err != nil {
			closeErr := targetFile.Close()
			return discovery.EngineResult{}, errors.Join(
				fmt.Errorf("write nuclei target file %q: %w", targetFilePath, err),
				wrapCloseError(targetFilePath, closeErr),
			)
		}
	}
	if err := targetFile.Close(); err != nil {
		return discovery.EngineResult{}, fmt.Errorf(
			"close nuclei target file %q: %w",
			targetFilePath,
			err,
		)
	}

	// nuclei takes resolvers as a file, not as a list, so one is spilled for
	// the run.
	resolverPath := ""
	if len(config.Resolvers) > 0 {
		path, cleanup, err := writeResolvers(config.Resolvers)
		if err != nil {
			return discovery.EngineResult{}, err
		}
		defer cleanup()
		resolverPath = path
	}

	commandResult, err := (discovery.Executor{}).Run(
		ctx,
		engine.BinaryName(),
		buildArgs(targetFilePath, resolverPath, config)...,
	)
	result = discovery.EngineResult{Stderr: commandResult.Stderr}
	if err != nil {
		return result, err
	}

	findings, diagnostics, err := parseJSONLines(bytes.NewReader(commandResult.Stdout))
	result.Output.Findings = findings
	result.Stderr = appendParseDiagnostics(result.Stderr, diagnostics)
	if err != nil {
		return result, fmt.Errorf("parse nuclei JSON Lines output: %w", err)
	}

	return result, nil
}

func wrapCloseError(path string, err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("close nuclei target file %q: %w", path, err)
}

func configFrom(engineConfig discovery.EngineConfig) (Config, error) {
	switch config := engineConfig.(type) {
	case nil:
		return Config{}, nil
	case Config:
		return config, nil
	case *Config:
		if config == nil {
			return Config{}, nil
		}
		return *config, nil
	default:
		return Config{}, fmt.Errorf("nuclei config has type %T, want nuclei.Config or *nuclei.Config", engineConfig)
	}
}

// writeResolvers spills the configured resolvers into a file nuclei can read.
func writeResolvers(resolvers []string) (string, func(), error) {
	file, err := os.CreateTemp("", "surfacematrix-nuclei-resolvers-*")
	if err != nil {
		return "", func() {}, fmt.Errorf("create nuclei resolver file: %w", err)
	}
	path := file.Name()
	cleanup := func() { _ = os.Remove(path) }

	for _, resolver := range resolvers {
		if _, err := fmt.Fprintln(file, resolver); err != nil {
			_ = file.Close()
			cleanup()

			return "", func() {}, fmt.Errorf("write nuclei resolver file %q: %w", path, err)
		}
	}
	if err := file.Close(); err != nil {
		cleanup()

		return "", func() {}, fmt.Errorf("close nuclei resolver file %q: %w", path, err)
	}

	return path, cleanup, nil
}

func buildArgs(targetFilePath, resolverFilePath string, config Config) []string {
	args := make([]string, 0, len(config.ExtraArgs)+12)
	if config.Timeout > 0 {
		seconds := config.Timeout / time.Second
		if config.Timeout%time.Second != 0 {
			seconds++
		}
		args = append(args, "-timeout", strconv.FormatInt(int64(seconds), 10))
	}
	if len(config.Tags) > 0 {
		args = append(args, "-tags", strings.Join(config.Tags, ","))
	}
	if config.Severity != "" {
		args = append(args, "-severity", config.Severity)
	}
	if resolverFilePath != "" {
		args = append(args, "-r", resolverFilePath)
	}
	if config.RateLimit > 0 {
		args = append(args, "-rl", strconv.Itoa(config.RateLimit))
		if config.PerHostRateLimit {
			args = append(args, "-per-host-rate-limit")
		}
	}
	switch {
	case config.InteractshServer != "":
		args = append(args, "-iserver", config.InteractshServer)
		if config.InteractshToken != "" {
			args = append(args, "-itoken", config.InteractshToken)
		}
	case config.DisableInteractsh:
		args = append(args, "-no-interactsh")
	}

	// These exclusions are structural safety controls, not optional config:
	// every invocation excludes intrusive, denial-of-service, fuzzing, and
	// brute-force templates.
	args = append(args,
		"-exclude-tags", dangerousExcludeTags,
		"-disable-update-check",
	)
	args = append(args, config.ExtraArgs...)
	args = append(args, "-jsonl", "-silent", "-l", targetFilePath)

	return args
}

type jsonLine struct {
	TemplateID string          `json:"template-id"`
	MatchedAt  string          `json:"matched-at"`
	Host       string          `json:"host"`
	IP         string          `json:"ip"`
	Port       json.RawMessage `json:"port"`
	Type       string          `json:"type"`
	Info       infoJSON        `json:"info"`
}

type infoJSON struct {
	Name           string             `json:"name"`
	Severity       string             `json:"severity"`
	Tags           []string           `json:"tags"`
	Classification classificationJSON `json:"classification"`
}

type classificationJSON struct {
	CVEID json.RawMessage `json:"cve-id"`
}

type parseDiagnostics struct {
	malformedLines     int
	invalidPorts       int
	missingAssetValues int
}

func parseJSONLines(reader io.Reader) ([]graph.Finding, parseDiagnostics, error) {
	buffered := bufio.NewReader(reader)
	var findings []graph.Finding
	var diagnostics parseDiagnostics

	for {
		line, err := buffered.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		switch {
		case len(trimmed) == 0 && len(line) > 0:
			diagnostics.malformedLines++
		case len(trimmed) > 0:
			var record jsonLine
			if trimmed[0] != '{' {
				diagnostics.malformedLines++
			} else if unmarshalErr := json.Unmarshal(trimmed, &record); unmarshalErr != nil {
				diagnostics.malformedLines++
			} else {
				appendRecord(&findings, &diagnostics, record)
			}
		}

		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			return findings, diagnostics, nil
		default:
			return findings, diagnostics, err
		}
	}
}

func appendRecord(
	findings *[]graph.Finding,
	diagnostics *parseDiagnostics,
	record jsonLine,
) {
	assetValue := strings.TrimSpace(record.Host)
	if assetValue == "" {
		assetValue = matchedAtHost(record.MatchedAt)
	}
	if assetValue == "" {
		diagnostics.missingAssetValues++
		return
	}

	port, hasPort, validPort := parsePort(record.Port)
	if !validPort {
		diagnostics.invalidPorts++
		return
	}
	if !hasPort {
		port = inferMatchedAtPort(record.MatchedAt)
	}

	cve := firstCVE(record.Info.Classification.CVEID)
	*findings = append(*findings, graph.Finding{
		AssetValue:   assetValue,
		Kind:         findingKind(cve, record.Info.Tags),
		Template:     record.TemplateID,
		CVE:          cve,
		Port:         port,
		Title:        record.Info.Name,
		Severity:     record.Info.Severity,
		SourceEngine: binaryName,
		MatchedAt:    record.MatchedAt,
	})
}

func parsePort(raw json.RawMessage) (uint16, bool, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return 0, false, true
	}

	var number json.Number
	if err := json.Unmarshal(trimmed, &number); err == nil {
		value, err := strconv.ParseInt(number.String(), 10, 64)
		return checkedPort(value, err)
	}

	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return 0, true, false
	}
	parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	return checkedPort(parsed, err)
}

func checkedPort(value int64, err error) (uint16, bool, bool) {
	if err != nil || value <= 0 || value > 65535 {
		return 0, true, false
	}

	return uint16(value), true, true
}

func matchedAtHost(matchedAt string) string {
	parsedURL, err := parseMatchedAtURL(matchedAt)
	if err != nil {
		return ""
	}

	return parsedURL.Hostname()
}

func inferMatchedAtPort(matchedAt string) uint16 {
	parsedURL, err := parseMatchedAtURL(matchedAt)
	if err != nil {
		return 0
	}

	if rawPort := parsedURL.Port(); rawPort != "" {
		value, err := strconv.ParseInt(rawPort, 10, 64)
		port, _, valid := checkedPort(value, err)
		if valid {
			return port
		}
		return 0
	}

	return defaultPortForScheme(strings.ToLower(parsedURL.Scheme))
}

func parseMatchedAtURL(matchedAt string) (*url.URL, error) {
	value := strings.TrimSpace(matchedAt)
	if value == "" {
		return nil, errors.New("matched-at is empty")
	}
	if !strings.Contains(value, "://") {
		value = "//" + value
	}

	return url.Parse(value)
}

func defaultPortForScheme(scheme string) uint16 {
	switch scheme {
	case "http":
		return 80
	case "https":
		return 443
	default:
		return 0
	}
}

func firstCVE(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return ""
	}

	var single string
	if err := json.Unmarshal(trimmed, &single); err == nil {
		if strings.TrimSpace(single) != "" {
			return single
		}
		return ""
	}

	var values []string
	if err := json.Unmarshal(trimmed, &values); err != nil {
		return ""
	}
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}

	return ""
}

type tagKindRule struct {
	tags []string
	kind graph.FindingKind
}

var orderedTagKindRules = []tagKindRule{
	{tags: []string{"takeover"}, kind: graph.FindingKindTakeover},
	{
		tags: []string{"default-login", "weak-cred", "weak-credentials", "creds", "brute"},
		kind: graph.FindingKindWeakCred,
	},
	{
		tags: []string{"secret", "leak", "disclosure", "exposure-of-secret"},
		kind: graph.FindingKindLeakedSecret,
	},
	{tags: []string{"ssl", "tls"}, kind: graph.FindingKindDeprecatedTLS},
	{tags: []string{"misconfig", "misconfiguration"}, kind: graph.FindingKindMisconfig},
	{tags: []string{"exposure", "exposed", "panel"}, kind: graph.FindingKindExposedService},
}

func findingKind(cve string, tags []string) graph.FindingKind {
	if strings.TrimSpace(cve) != "" {
		return graph.FindingKindCVE
	}

	tagSet := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		tagSet[strings.ToLower(strings.TrimSpace(tag))] = struct{}{}
	}

	// This deterministic heuristic preserves the contract kind values and
	// priority order. M2/AI triage (#20) will refine the classification.
	for _, rule := range orderedTagKindRules {
		for _, tag := range rule.tags {
			if _, exists := tagSet[tag]; exists {
				return rule.kind
			}
		}
	}

	return graph.FindingKindInfo
}

func appendParseDiagnostics(stderr string, diagnostics parseDiagnostics) string {
	if diagnostics.malformedLines > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("nuclei: skipped malformed JSON lines: count=%d\n", diagnostics.malformedLines),
		)
	}
	if diagnostics.invalidPorts > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("nuclei: skipped invalid ports: count=%d\n", diagnostics.invalidPorts),
		)
	}
	if diagnostics.missingAssetValues > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf(
				"nuclei: skipped records without host or matched-at host: count=%d\n",
				diagnostics.missingAssetValues,
			),
		)
	}

	return stderr
}

func appendDiagnostic(stderr, diagnostic string) string {
	if stderr != "" && !strings.HasSuffix(stderr, "\n") {
		stderr += "\n"
	}

	return stderr + diagnostic
}
