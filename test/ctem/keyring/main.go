// SPDX-License-Identifier: Apache-2.0

// Command keyring prints the verifier keyring the CTEM loop harness needs, so
// the stack can be started with it before any test runs.
package main

import (
	"fmt"
	"os"

	"github.com/MatrixSec-Labs/surfacematrix/test/ctem/verifierkey"
)

func main() {
	keyring, err := verifierkey.KeyringJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "build keyring: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(keyring)
}
