// SPDX-License-Identifier: Apache-2.0

// Package naabu integrates the naabu CLI with the discovery engine framework.
package naabu

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

const binaryName = "naabu"

// Config controls naabu-specific command-line options. Its zero value leaves
// ports and rate unset so naabu uses its default top-ports selection and rate
// instead of scanning every port or forcing a high rate.
type Config struct {
	// Ports is passed to naabu's -p option. An empty value omits -p and never
	// requests the all-ports value "-".
	Ports string
	// Rate is passed to naabu's -rate option when positive. Zero leaves the
	// rate at naabu's default.
	Rate int
	// Timeout is passed to naabu's -timeout option, rounded up to whole
	// milliseconds. Process-level cancellation and deadlines still come from
	// ctx.
	Timeout time.Duration
	// Resolvers are passed to naabu's -r option. Empty leaves it on its own
	// defaults, which cannot see a private zone.
	Resolvers []string
	// ExtraArgs are appended before the required output and target options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by invoking the naabu CLI. Its zero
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

// Run invokes naabu and converts its JSON Lines output to graph services.
func (engine Engine) Run(
	ctx context.Context,
	targets []string,
	engineConfig discovery.EngineConfig,
) (discovery.EngineResult, error) {
	config, err := configFrom(engineConfig)
	if err != nil {
		return discovery.EngineResult{}, err
	}

	commandResult, err := (discovery.Executor{}).Run(ctx, engine.BinaryName(), buildArgs(targets, config)...)
	result := discovery.EngineResult{Stderr: commandResult.Stderr}
	if err != nil {
		return result, err
	}

	services, diagnostics, err := parseJSONLines(bytes.NewReader(commandResult.Stdout))
	result.Output.Services = services
	result.Stderr = appendParseDiagnostics(result.Stderr, diagnostics)
	if err != nil {
		return result, fmt.Errorf("parse naabu JSON Lines output: %w", err)
	}

	return result, nil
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
		return Config{}, fmt.Errorf("naabu config has type %T, want naabu.Config or *naabu.Config", engineConfig)
	}
}

func buildArgs(targets []string, config Config) []string {
	args := make([]string, 0, 2+len(config.ExtraArgs)+2*len(targets)+6)
	if config.Ports != "" {
		args = append(args, "-p", config.Ports)
	}
	if config.Rate > 0 {
		args = append(args, "-rate", strconv.Itoa(config.Rate))
	}
	if config.Timeout > 0 {
		milliseconds := config.Timeout / time.Millisecond
		if config.Timeout%time.Millisecond != 0 {
			milliseconds++
		}
		args = append(args, "-timeout", strconv.FormatInt(int64(milliseconds), 10))
	}
	if len(config.Resolvers) > 0 {
		args = append(args, "-r", strings.Join(config.Resolvers, ","))
	}
	args = append(args, config.ExtraArgs...)
	args = append(args, "-json", "-silent")
	for _, target := range targets {
		args = append(args, "-host", target)
	}

	return args
}

type jsonLine struct {
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

type parseDiagnostics struct {
	malformedLines     int
	invalidPorts       int
	missingAssetValues int
}

func parseJSONLines(reader io.Reader) ([]graph.Service, parseDiagnostics, error) {
	buffered := bufio.NewReader(reader)
	var services []graph.Service
	var diagnostics parseDiagnostics

	for {
		line, err := buffered.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var record jsonLine
			if unmarshalErr := json.Unmarshal(trimmed, &record); unmarshalErr != nil {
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

func appendRecord(services *[]graph.Service, diagnostics *parseDiagnostics, record jsonLine) {
	if record.Port <= 0 || record.Port > 65535 {
		diagnostics.invalidPorts++
		return
	}

	assetValue := strings.TrimSpace(record.Host)
	if assetValue == "" {
		assetValue = strings.TrimSpace(record.IP)
	}
	if assetValue == "" {
		diagnostics.missingAssetValues++
		return
	}

	protocol := strings.ToLower(strings.TrimSpace(record.Protocol))
	if protocol == "" {
		protocol = "tcp"
	}
	*services = append(*services, graph.Service{
		AssetValue: assetValue,
		Protocol:   protocol,
		Port:       uint16(record.Port),
	})
}

func appendParseDiagnostics(stderr string, diagnostics parseDiagnostics) string {
	if diagnostics.malformedLines > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("naabu: skipped malformed JSON lines: count=%d\n", diagnostics.malformedLines),
		)
	}
	if diagnostics.invalidPorts > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("naabu: skipped invalid ports: count=%d\n", diagnostics.invalidPorts),
		)
	}
	if diagnostics.missingAssetValues > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf(
				"naabu: skipped records without host or IP: count=%d\n",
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
