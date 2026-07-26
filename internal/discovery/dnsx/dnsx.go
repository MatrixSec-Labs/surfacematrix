// SPDX-License-Identifier: Apache-2.0

// Package dnsx integrates the dnsx CLI with the discovery engine framework.
package dnsx

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/MatrixSec-Labs/surfacematrix/internal/discovery"
	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

const binaryName = "dnsx"

// Config controls dnsx-specific command-line options. The zero value uses
// dnsx's defaults.
type Config struct {
	// Timeout is passed to dnsx's -timeout option, rounded up to whole
	// seconds. Process-level cancellation and deadlines still come from ctx.
	Timeout time.Duration
	// Resolvers are passed to dnsx's -r option. Empty leaves dnsx on its own
	// bundled public resolvers, which is the right default for internet-facing
	// targets and useless for a private zone: an operator scanning names their
	// own DNS is authoritative for has to be able to say so.
	Resolvers []string
	// ExtraArgs are appended before the required output and target options.
	ExtraArgs []string
}

// Engine implements discovery.Engine by invoking the dnsx CLI. Its zero value
// is ready to use.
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

// Run invokes dnsx and converts its JSON Lines output to graph assets and
// resolves_to relationships.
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

	// Hosts to resolve go in a list file, not in -d: dnsx's -d is the
	// bruteforce entry point and refuses to run without a wordlist, so a scan
	// that passed its targets that way resolved nothing at all.
	targetFile, err := os.CreateTemp("", "surfacematrix-dnsx-targets-*")
	if err != nil {
		return discovery.EngineResult{}, fmt.Errorf("create dnsx target file: %w", err)
	}
	targetFilePath := targetFile.Name()
	defer func() {
		removeErr := os.Remove(targetFilePath)
		if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			returnErr = errors.Join(
				returnErr,
				fmt.Errorf("remove dnsx target file %q: %w", targetFilePath, removeErr),
			)
		}
	}()

	for _, target := range targets {
		if _, err := fmt.Fprintln(targetFile, target); err != nil {
			closeErr := targetFile.Close()

			return discovery.EngineResult{}, errors.Join(
				fmt.Errorf("write dnsx target file %q: %w", targetFilePath, err),
				wrapCloseError(targetFilePath, closeErr),
			)
		}
	}
	if err := targetFile.Close(); err != nil {
		return discovery.EngineResult{}, fmt.Errorf(
			"close dnsx target file %q: %w",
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

	assets, relationships, diagnostics, err := parseJSONLines(bytes.NewReader(commandResult.Stdout))
	result.Output.Assets = assets
	result.Output.Relationships = relationships
	result.Stderr = appendParseDiagnostics(result.Stderr, diagnostics)
	if err != nil {
		return result, fmt.Errorf("parse dnsx JSON Lines output: %w", err)
	}

	return result, nil
}

// wrapCloseError keeps a close failure from being lost behind the write
// failure that preceded it.
func wrapCloseError(path string, err error) error {
	if err == nil {
		return nil
	}

	return fmt.Errorf("close dnsx target file %q: %w", path, err)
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
		return Config{}, fmt.Errorf("dnsx config has type %T, want dnsx.Config or *dnsx.Config", engineConfig)
	}
}

func buildArgs(targetFilePath string, config Config) []string {
	args := make([]string, 0, len(config.ExtraArgs)+8)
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
	args = append(args, config.ExtraArgs...)
	args = append(args, "-json", "-silent", "-l", targetFilePath)

	return args
}

type jsonLine struct {
	Host string   `json:"host"`
	A    []string `json:"a"`
	AAAA []string `json:"aaaa"`
}

type parseDiagnostics struct {
	malformedLines  int
	invalidIPs      int
	missingHostRows int
}

func parseJSONLines(
	reader io.Reader,
) ([]graph.Asset, []graph.AssetRelationship, parseDiagnostics, error) {
	buffered := bufio.NewReader(reader)
	var assets []graph.Asset
	var relationships []graph.AssetRelationship
	var diagnostics parseDiagnostics

	for {
		line, err := buffered.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var record jsonLine
			if unmarshalErr := json.Unmarshal(trimmed, &record); unmarshalErr != nil {
				diagnostics.malformedLines++
			} else {
				appendRecord(&assets, &relationships, &diagnostics, record)
			}
		}

		switch {
		case err == nil:
			continue
		case errors.Is(err, io.EOF):
			return assets, relationships, diagnostics, nil
		default:
			return assets, relationships, diagnostics, err
		}
	}
}

func appendRecord(
	assets *[]graph.Asset,
	relationships *[]graph.AssetRelationship,
	diagnostics *parseDiagnostics,
	record jsonLine,
) {
	host := strings.TrimSpace(record.Host)
	addresses := make([]string, 0, len(record.A)+len(record.AAAA))
	addresses = append(addresses, record.A...)
	addresses = append(addresses, record.AAAA...)
	if host == "" {
		if len(addresses) > 0 {
			diagnostics.missingHostRows++
		}
		return
	}

	for _, value := range addresses {
		ip := strings.TrimSpace(value)
		if net.ParseIP(ip) == nil {
			diagnostics.invalidIPs++
			continue
		}

		*assets = append(*assets, graph.Asset{Value: ip})
		*relationships = append(*relationships, graph.AssetRelationship{
			SourceAssetValue: host,
			TargetAssetValue: ip,
			RelType:          graph.RelTypeResolvesTo,
		})
	}
}

func appendParseDiagnostics(stderr string, diagnostics parseDiagnostics) string {
	if diagnostics.malformedLines > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("dnsx: skipped malformed JSON lines: count=%d\n", diagnostics.malformedLines),
		)
	}
	if diagnostics.invalidIPs > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("dnsx: skipped invalid IP values: count=%d\n", diagnostics.invalidIPs),
		)
	}
	if diagnostics.missingHostRows > 0 {
		stderr = appendDiagnostic(
			stderr,
			fmt.Sprintf("dnsx: skipped records without host: count=%d\n", diagnostics.missingHostRows),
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
