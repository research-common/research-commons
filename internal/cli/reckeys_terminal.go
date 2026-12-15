package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"strings"

	"github.com/research-common/research-commons/internal/hdkey"
	"github.com/research-common/research-commons/internal/refusal"
)

// Terminal is the interactive terminal the recovery-key commands talk to (Env.Terminal). The phrase is the one
// secret the tool ever prints, and only to it (recoverable-root note §7.2); a typed phrase is read only from it.
// cmd/commons wires the process's own terminal (internal/tty); a test stands in a double.
type Terminal interface {
	// Interactive reports whether standard input and standard output are terminals.
	Interactive() (in, out bool)
	// Show writes to standard output only if it is a terminal at the moment of writing; else it writes nothing
	// and returns an error.
	Show(s string) error
	// ReadSecret prompts on standard error and reads one line from standard input with echo off.
	ReadSecret(prompt string) (string, error)
	// ReadLine prompts on standard error and reads one line from standard input with echo on.
	ReadLine(prompt string) (string, error)
}

// recoveryEntropy is where recovery new draws the phrase's 256 bits; a variable only so a test can fix them.
var recoveryEntropy io.Reader = rand.Reader

// recoveryWords is the length of the phrase of the one kind of recovery key the tool makes (§7.1).
const recoveryWords = 24

// needTerminal refuses (exit 2) unless the invocation has a terminal on the sides it needs and no --json.
func needTerminal(c *Ctx, out bool, why string) (Terminal, *Problem) {
	if c.JSON {
		return nil, usage("terminal-required", "this needs an interactive terminal, not --json", why+"; nothing was done", "option --json",
			"drop --json and run the command yourself at a terminal", "")
	}
	t := c.Env.Terminal
	in, o := false, false
	if t != nil {
		in, o = t.Interactive()
	}
	if s, ok := t.(interface{ Supported() bool }); ok && !s.Supported() {
		// not "standard input is not a terminal": at a real console on such a system that would be false
		return nil, usage("terminal-required", "this needs an interactive terminal, and this build has no terminal support for this system",
			"reading a line with echo off is not built for this system; "+why+"; nothing was done", "invocation",
			"run this step on Linux, macOS or a BSD; the other commands work here", "")
	}
	if !in || (out && !o) {
		side := "standard input is not a terminal"
		if in {
			side = "standard output is not a terminal (it is redirected or piped)"
		}
		return nil, usage("terminal-required", "this needs an interactive terminal", side+"; "+why+"; nothing was done", "invocation",
			"run the command yourself at a terminal, with neither input nor output redirected", "")
	}
	return t, nil
}

// normalizePhrase folds a typed phrase to the form BIP-39 reads: words separated by one space, lowercase ASCII.
// Folding case and spacing changes no word of the English list.
func normalizePhrase(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

// phraseProblem is a typed phrase that does not read: exit 2, and never any of its words in the problem.
func phraseProblem(err error, what string) *Problem {
	return &Problem{Slug: "recovery-phrase-invalid", Title: "the recovery phrase does not read", Class: refusal.Intrinsic, Scope: "recovery phrase",
		Detail: strings.TrimPrefix(err.Error(), "hdkey: ") + "; " + what, Next: "check the words against your backup and type them again", Exit: ExitDidNotStart}
}

// recoveryFromPhrase reads the phrase at the terminal (echo off), derives the recovery key at RecoveryPath with no
// passphrase, and returns its signer string. The phrase, seed and key are zeroed or dropped before it returns.
func recoveryFromPhrase(c *Ctx, what string) (string, *Problem) {
	k, prob := recoveryKeyFromPhrase(c, what)
	if prob != nil {
		return "", prob
	}
	defer k.Zero()
	return "0x" + hexOf(k.Address()), nil
}

// recoveryKeyFromPhrase is recoveryFromPhrase's reading and derivation: the phrase read at the terminal (echo
// off), the recovery key derived at RecoveryPath with no passphrase. The caller must Zero the key once it is used;
// the seed and the intermediate keys are zeroed before this returns.
func recoveryKeyFromPhrase(c *Ctx, what string) (*hdkey.Key, *Problem) {
	t, prob := needTerminal(c, false, "the recovery phrase is typed at a terminal, never given as an argument or an environment variable")
	if prob != nil {
		return nil, prob
	}
	raw, err := t.ReadSecret("recovery phrase (" + itoa(recoveryWords) + " words; not shown as you type): ")
	if err != nil {
		return nil, failed(errors.New("the phrase could not be read from the terminal"), "recovery phrase", false, "run the command again")
	}
	phrase := normalizePhrase(raw)
	if n := len(strings.Fields(phrase)); n != recoveryWords {
		return nil, phraseProblem(errors.New("a recovery phrase has "+itoa(recoveryWords)+" words; "+itoa(n)+" were typed"), what)
	}
	k, err := hdkey.DeriveFromMnemonic(phrase, "", recoveryPath)
	if err != nil {
		return nil, phraseProblem(err, what)
	}
	return k, nil
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }
