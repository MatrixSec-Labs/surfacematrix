// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"context"

	"github.com/MatrixSec-Labs/surfacematrix/internal/graph"
)

// EngineConfig is configuration owned and interpreted by an Engine
// implementation. Keeping it opaque lets plugins use engine-specific,
// strongly typed configuration without adding those details to this package's
// orchestration contract.
type EngineConfig any

// Output is the normalized graph data produced by an Engine. Engines may
// populate only the subsets they discover.
type Output struct {
	Assets        []graph.Asset
	Services      []graph.Service
	Findings      []graph.Finding
	Relationships []graph.AssetRelationship
}

// EngineResult contains normalized output and subprocess diagnostics. Engine
// implementations should retain CommandResult.Stderr here on both successful
// and failed command execution.
type EngineResult struct {
	Output Output
	Stderr string
}

// Engine is the capability contract implemented by discovery plugins. Run
// implementations must honor context cancellation; plugins launching an
// external binary should pass the provided context to Executor.Run.
type Engine interface {
	Name() string
	BinaryName() string
	Run(ctx context.Context, targets []string, config EngineConfig) (EngineResult, error)
}
