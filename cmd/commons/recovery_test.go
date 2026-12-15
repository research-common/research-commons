package main

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// TestRecoveryNewRedirected: the built binary, with its production terminal (internal/tty), refuses recovery new
// when standard output or standard input is a pipe, exit 2, and prints no phrase: its standard output stays empty
// of everything but the problem, which names terminal-required. The same for a phrase typed into recovery commitment
// through a pipe: nothing is read from it.
func TestRecoveryNewRedirected(t *testing.T) {
	bin := build(t)
	for _, c := range []struct {
		name  string
		args  []string
		stdin string
	}{
		{"new, both piped", []string{"recovery", "new"}, "\n"},
		{"new --json", []string{"recovery", "new", "--json"}, "\n"},
		{"commitment, phrase piped", []string{"recovery", "commitment"}, strings.Repeat("abandon ", 23) + "art\n"},
	} {
		cmd := exec.Command(bin, c.args...)
		cmd.Stdin = strings.NewReader(c.stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 {
			t.Fatalf("%s: %v\n%s%s", c.name, err, out.String(), errb.String())
		}
		all := out.String() + errb.String()
		if !strings.Contains(all, "terminal-required") || strings.Contains(all, "Your recovery phrase") || strings.Contains(all, "1. ") ||
			strings.Contains(all, "commitment\":") {
			t.Fatalf("%s: %s", c.name, all)
		}
	}
}
