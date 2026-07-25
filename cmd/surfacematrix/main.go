// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"os"

	"github.com/MatrixSec-Labs/surfacematrix/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "surfacematrix:", err)
		os.Exit(cli.ExitCode(err))
	}
}
