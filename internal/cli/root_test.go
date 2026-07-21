// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestRootCommandRegistersScanFlags(t *testing.T) {
	command := NewRootCommand(&bytes.Buffer{}, &bytes.Buffer{})
	scanCommand, _, err := command.Find([]string{"scan"})
	if err != nil {
		t.Fatalf("find scan command: %v", err)
	}
	if scanCommand.Name() != "scan" {
		t.Fatalf("command name = %q, want %q", scanCommand.Name(), "scan")
	}

	for _, flagName := range []string{"json", "exclude"} {
		if scanCommand.Flags().Lookup(flagName) == nil {
			t.Errorf("scan flag --%s is not registered", flagName)
		}
	}
}

func TestScanCommandParsesFlags(t *testing.T) {
	var stdout bytes.Buffer
	command := NewRootCommand(&stdout, &bytes.Buffer{})
	command.SetArgs([]string{"scan", "example.com", "--json", "--exclude", "exclusions.txt"})

	if err := command.Execute(); err != nil {
		t.Fatalf("execute scan command: %v", err)
	}

	const expected = "scan placeholder: target=\"example.com\" json=true exclude=\"exclusions.txt\"\n"
	if stdout.String() != expected {
		t.Fatalf("scan output = %q, want %q", stdout.String(), expected)
	}
}

func TestScanHelpIncludesFlags(t *testing.T) {
	var stdout bytes.Buffer
	command := NewRootCommand(&stdout, &bytes.Buffer{})
	command.SetArgs([]string{"scan", "--help"})

	if err := command.Execute(); err != nil {
		t.Fatalf("execute scan help: %v", err)
	}

	for _, expected := range []string{"scan <target>", "--json", "--exclude"} {
		if !strings.Contains(stdout.String(), expected) {
			t.Errorf("scan help does not contain %q:\n%s", expected, stdout.String())
		}
	}
}
