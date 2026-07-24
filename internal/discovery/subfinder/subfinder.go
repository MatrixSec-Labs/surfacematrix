// SPDX-License-Identifier: Apache-2.0

// Package subfinder integrates the subfinder CLI with the discovery engine
// framework.
package subfinder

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

const binaryName = "subfinder"

// Config controls subfinder-specific command-line options. The zero value
// uses subfinder's defaults.
type Config struct {
	// Timeout is passed to subfinder's -timeout option, rounded up to whole
	// seconds. Process-level cancellation and deadlines still come from ctx.
	Timeout time.Duration
	// AllSources enables all passive sources instead of subfinder's default
	// source set.
	AllSources bool
	// ExtraArgs are appended before the required output and target options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by invoking the subfinder CLI. Its zero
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

// Run invokes subfinder and converts its JSON Lines output to graph assets.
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

	assets, malformedLines, err := parseJSONLines(bytes.NewReader(commandResult.Stdout))
	result.Output.Assets = assets
	result.Stderr = appendMalformedLineDiagnostic(result.Stderr, malformedLines)
	if err != nil {
		return result, fmt.Errorf("parse subfinder JSON Lines output: %w", err)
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
		return Config{}, fmt.Errorf("subfinder config has type %T, want subfinder.Config or *subfinder.Config", engineConfig)
	}
}

func buildArgs(targets []string, config Config) []string {
	args := make([]string, 0, 2+len(config.ExtraArgs)+2*len(targets))
	if config.Timeout > 0 {
		seconds := config.Timeout / time.Second
		if config.Timeout%time.Second != 0 {
			seconds++
		}
		args = append(args, "-timeout", strconv.FormatInt(int64(seconds), 10))
	}
	if config.AllSources {
		args = append(args, "-all")
	}
	args = append(args, config.ExtraArgs...)
	args = append(args, "-json", "-silent")
	for _, target := range targets {
		args = append(args, "-d", target)
	}

	return args
}

type jsonLine struct {
	Host string `json:"host"`
}

func parseJSONLines(reader io.Reader) ([]graph.Asset, int, error) {
	buffered := bufio.NewReader(reader)
	var assets []graph.Asset
	malformedLines := 0

	for {
		line, err := buffered.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var record jsonLine
			if unmarshalErr := json.Unmarshal(trimmed, &record); unmarshalErr != nil {
				malformedLines++
			} else {
				assets = append(assets, graph.Asset{Value: record.Host})
			}
		}

		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			return assets, malformedLines, nil
		default:
			return assets, malformedLines, err
		}
	}
}

func appendMalformedLineDiagnostic(stderr string, malformedLines int) string {
	if malformedLines == 0 {
		return stderr
	}
	if stderr != "" && !strings.HasSuffix(stderr, "\n") {
		stderr += "\n"
	}

	return stderr + fmt.Sprintf("subfinder: skipped malformed JSON lines: count=%d\n", malformedLines)
}
