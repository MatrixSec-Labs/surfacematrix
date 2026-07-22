// SPDX-License-Identifier: Apache-2.0

package discovery

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
)

// CommandResult is the captured output of an external engine process. Stdout
// is left uninterpreted for the Engine implementation to parse.
type CommandResult struct {
	Stdout []byte
	Stderr string
}

// CommandError records a subprocess failure without discarding its stderr.
type CommandError struct {
	Binary string
	Stderr string
	Err    error
}

// Error implements error.
func (commandError *CommandError) Error() string {
	return fmt.Sprintf("run discovery binary %q: %v", commandError.Binary, commandError.Err)
}

// Unwrap exposes the underlying os/exec error.
func (commandError *CommandError) Unwrap() error {
	return commandError.Err
}

// Executor runs discovery engine subprocesses. The caller supplies a context
// with the desired timeout; exec.CommandContext terminates the process when
// that context is canceled or expires.
type Executor struct{}

// Run starts binary with args, captures stderr, and returns stdout untouched
// so the Engine implementation can parse its own output format.
func (Executor) Run(ctx context.Context, binary string, args ...string) (CommandResult, error) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	command := exec.CommandContext(ctx, binary, args...)
	command.Stdout = &stdout
	command.Stderr = &stderr

	err := command.Run()
	result := CommandResult{
		Stdout: stdout.Bytes(),
		Stderr: stderr.String(),
	}
	if err != nil {
		return result, &CommandError{
			Binary: binary,
			Stderr: result.Stderr,
			Err:    err,
		}
	}

	return result, nil
}
