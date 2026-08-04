// SPDX-License-Identifier: Apache-2.0

// Package httpx integrates the httpx CLI with the discovery engine framework.
package httpx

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

const binaryName = "httpx"

// Config controls httpx-specific command-line options. The zero value uses
// httpx's conservative defaults.
type Config struct {
	// Timeout is passed to httpx's -timeout option, rounded up to whole
	// seconds. Process-level cancellation and deadlines still come from ctx.
	Timeout time.Duration
	// Resolvers are passed to httpx's -r option. Empty leaves it on its own
	// defaults, which cannot see a private zone.
	Resolvers []string
	// RateLimit caps requests per second across the whole run. Politeness is
	// not decoration here: a scan that trips somebody's abuse detection gets
	// the operator blocked, which ends the engagement more surely than
	// missing a finding would.
	RateLimit int
	// ExtraArgs are appended before the required output and target-file
	// options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by invoking the httpx CLI. Its zero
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

// Run invokes httpx and converts its JSON Lines output to graph services.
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

	targetFile, err := os.CreateTemp("", "surfacematrix-httpx-targets-*")
	if err != nil {
		return discovery.EngineResult{}, fmt.Errorf("create httpx target file: %w", err)
	}
	targetFilePath := targetFile.Name()
	defer func() {
		removeErr := os.Remove(targetFilePath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			returnErr = errors.Join(
				returnErr,
				fmt.Errorf("remove httpx target file %q: %w", targetFilePath, removeErr),
			)
		}
	}()

	for _, target := range targets {
		if _, err := fmt.Fprintln(targetFile, target); err != nil {
			closeErr := targetFile.Close()
			return discovery.EngineResult{}, errors.Join(
				fmt.Errorf("write httpx target file %q: %w", targetFilePath, err),
				wrapCloseError(targetFilePath, closeErr),
			)
		}
	}
	if err := targetFile.Close(); err != nil {
		return discovery.EngineResult{}, fmt.Errorf(
			"close httpx target file %q: %w",
			targetFilePath,
			err,
		)
	}

	commandResult, err := (discovery.Executor{}).Run(
		ctx,
		engine.BinaryName(),
		buildArgs(targetFilePath, config)...,
	)
	result = discovery.EngineResult{Stderr: commandResult.Stderr}
	if err != nil {
		return result, err
	}

	services, diagnostics, err := parseJSONLines(bytes.NewReader(commandResult.Stdout))
	result.Output.Services = services
	result.Stderr = appendParseDiagnostics(result.Stderr, diagnostics)
	if err != nil {
		return result, fmt.Errorf("parse httpx JSON Lines output: %w", err)
	}

	return result, nil
}

func wrapCloseError(path string, err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("close httpx target file %q: %w", path, err)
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
		return Config{}, fmt.Errorf("httpx config has type %T, want httpx.Config or *httpx.Config", engineConfig)
	}
}

func buildArgs(targetFilePath string, config Config) []string {
	args := make([]string, 0, len(config.ExtraArgs)+6)
	if config.Timeout > 0 {
		seconds := config.Timeout / time.Second
		if config.Timeout%time.Second != 0 {
			seconds++
		}
		args = append(args, "-timeout", strconv.FormatInt(int64(seconds), 10))
	}
	if len(config.Resolvers) > 0 {
		args = append(args, "-r", strings.Join(config.Resolvers, ","))
	}
	if config.RateLimit > 0 {
		args = append(args, "-rl", strconv.Itoa(config.RateLimit))
	}
	args = append(args, config.ExtraArgs...)
	// Technology detection runs on the response that was already fetched, so
	// it costs no extra request and is what turns "something answered on 443"
	// into "Solr 8.11.0 answered on 443" — the difference between a service
	// and a version somebody has an advisory for.
	args = append(args, "-json", "-silent", "-tech-detect", "-l", targetFilePath)

	return args
}

type jsonLine struct {
	Input      string          `json:"input"`
	Host       string          `json:"host"`
	Port       json.RawMessage `json:"port"`
	Scheme     string          `json:"scheme"`
	URL        string          `json:"url"`
	StatusCode int             `json:"status_code"`
	Title      string          `json:"title"`
	Webserver  string          `json:"webserver"`
	Tech       []string        `json:"tech"`
	TLS        *tlsJSON        `json:"tls"`
}

type tlsJSON struct {
	IssuerDN  string   `json:"issuer_dn"`
	IssuerCN  string   `json:"issuer_cn"`
	SubjectDN string   `json:"subject_dn"`
	SubjectCN string   `json:"subject_cn"`
	SubjectAN []string `json:"subject_an"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
}

type parseDiagnostics struct {
	malformedLines     int
	invalidPorts       int
	missingAssetValues int
	missingPorts       int
}

func parseJSONLines(reader io.Reader) ([]graph.Service, parseDiagnostics, error) {
	buffered := bufio.NewReader(reader)
	var services []graph.Service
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
				appendRecord(&services, &diagnostics, record)
			}
		}

		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			return services, diagnostics, nil
		default:
			return services, diagnostics, err
		}
	}
}

func appendRecord(
	services *[]graph.Service,
	diagnostics *parseDiagnostics,
	record jsonLine,
) {
	assetValue := strings.TrimSpace(record.Input)
	if assetValue == "" {
		assetValue = strings.TrimSpace(record.Host)
	}
	if assetValue == "" {
		diagnostics.missingAssetValues++
		return
	}

	scheme := strings.ToLower(strings.TrimSpace(record.Scheme))
	port, hasPort, validPort := parsePort(record.Port)
	if !validPort {
		diagnostics.invalidPorts++
		return
	}
	if !hasPort {
		port = inferPort(scheme, record.URL)
		if port == 0 {
			diagnostics.missingPorts++
		}
	}

	*services = append(*services, graph.Service{
		AssetValue: assetValue,
		Protocol:   "tcp",
		Port:       port,
		HTTP: &graph.HTTPInfo{
			Scheme:       scheme,
			URL:          record.URL,
			StatusCode:   record.StatusCode,
			Title:        record.Title,
			Webserver:    record.Webserver,
			Technologies: record.Tech,
			TLS:          tlsInfo(record.TLS),
		},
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

func inferPort(scheme, rawURL string) uint16 {
	if port := defaultPortForScheme(scheme); port != 0 {
		return port
	}

	parsedURL, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return 0
	}

	return defaultPortForScheme(strings.ToLower(parsedURL.Scheme))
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

func tlsInfo(record *tlsJSON) *graph.TLSInfo {
	if record == nil {
		return nil
	}

	issuer := record.IssuerDN
	if issuer == "" {
		issuer = record.IssuerCN
	}
	subject := record.SubjectDN
	if subject == "" {
		subject = record.SubjectCN
	}

	return &graph.TLSInfo{
		Issuer:    issuer,
		Subject:   subject,
		SubjectAN: record.SubjectAN,
		NotBefore: record.NotBefore,
		NotAfter:  record.NotAfter,
	}
}

func appendParseDiagnostics(stderr string, diagnostics parseDiagnostics) string {
	if diagnostics.malformedLines > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("httpx: skipped malformed JSON lines: count=%d\n", diagnostics.malformedLines),
		)
	}
	if diagnostics.invalidPorts > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("httpx: skipped invalid ports: count=%d\n", diagnostics.invalidPorts),
		)
	}
	if diagnostics.missingAssetValues > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf(
				"httpx: skipped records without input or host: count=%d\n",
				diagnostics.missingAssetValues,
			),
		)
	}
	if diagnostics.missingPorts > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("httpx: records without inferable ports: count=%d\n", diagnostics.missingPorts),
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
