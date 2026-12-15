package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/hdkey"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
)

// A 24-word phrase and its address at m/44'/60'/1581'/0/0, from internal/hdkey/testdata/eth-vectors.json (checked
// there against an independent implementation).
const (
	vecPhrase  = "uncle olive sunny timber dad inhale visual nasty gap behave possible ill airport inhale lottery material never tent december finger alert misery census rule"
	vecAddress = "0x3db7bfca69f8dfb4cf731a3714bf649ed2e01d04"
)

// fakeTerm is a terminal double: which sides are terminals, the lines to answer reads with, and what was shown.
// shown collects only what Show wrote; Show refuses when out is false, as the real terminal does.
type fakeTerm struct {
	in, out bool
	lines   []string
	secrets int // reads with echo off
	plain   int // reads with echo on
	shown   bytes.Buffer
	prompts []string
}

func (f *fakeTerm) Interactive() (bool, bool) { return f.in, f.out }
func (f *fakeTerm) Show(s string) error {
	if !f.out {
		return errors.New("not a terminal")
	}
	f.shown.WriteString(s)
	return nil
}
func (f *fakeTerm) next(prompt string) (string, error) {
	f.prompts = append(f.prompts, prompt)
	if len(f.lines) == 0 {
		return "", errors.New("no more input")
	}
	l := f.lines[0]
	f.lines = f.lines[1:]
	return l, nil
}
func (f *fakeTerm) ReadSecret(p string) (string, error) { f.secrets++; return f.next(p) }
func (f *fakeTerm) ReadLine(p string) (string, error)   { f.plain++; return f.next(p) }

// runTerm runs args with a terminal double (nil: none) and, optionally, a Ledger opener.
func runTerm(wd string, term *fakeTerm, open LedgerOpener, args ...string) result {
	if term == nil {
		return runTermI(wd, nil, open, args...)
	}
	return runTermI(wd, term, open, args...)
}

// runTermI is runTerm with any Terminal (nil: none).
func runTermI(wd string, term Terminal, open LedgerOpener, args ...string) result {
	var o, e bytes.Buffer
	env := &Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" },
		Getwd: func() (string, error) { return wd, nil }, Build: Build{Version: "test", Commit: "0000000"}, Ledger: open}
	if term != nil {
		env.Terminal = term
	}
	return result{Main(args, env), o.String(), e.String()}
}

// TestRecoveryCommitment: C-core-172. recovery commitment from a signer string, a typed phrase and a Ledger device
// (the repo's test double) is the profile's commitment of the key under its form's algorithm (wire.KeyCommitment); the key's address is printed only when the
// holder named it with --signer; a non-canonical signer string is exit 2; nothing is written.
func TestRecoveryCommitment(t *testing.T) {
	conformance.Covers(t, "C-core-172")
	wd := t.TempDir()
	want := wire.KeyCommitment(vecAddress)
	// pin the formula independently of wire.RecoveryCommitment: SHA-256 of the PAE of the JCS object that names
	// the algorithm and the signer string, written out here by hand (recoverable-root note §4)
	if want != sha256Hex(wire.PAE(wire.RecoveryCommitmentType, []byte(`{"alg":"eip191-secp256k1","signer":"`+vecAddress+`"}`))) {
		t.Fatal("the commitment is not SHA-256 of the PAE of {alg, signer}")
	}
	// and it is not the commitment to the signer string alone, which a statement under any algorithm would match
	if want == sha256Hex(wire.PAE(wire.RecoveryCommitmentType, []byte(vecAddress))) {
		t.Fatal("the commitment does not cover the algorithm")
	}

	r := runTerm(wd, nil, nil, "recovery", "commitment", "--signer", vecAddress, "--json")
	o := jsonOf(t, r)
	if r.code != ExitOK || o.Members["commitment"] != canon.String(want) || o.Members["signer"] != canon.String(vecAddress) ||
		o.Members["source"] != canon.String("signer") || o.Members["written"] != canon.Bool(false) {
		t.Fatalf("signer: %d %s", r.code, r.stdout)
	}
	ed := testKey("x").Signer()
	if r := runTerm(wd, nil, nil, "recovery", "commitment", "--signer", ed, "--json"); r.code != ExitOK ||
		jsonOf(t, r).Members["commitment"] != canon.String(wire.KeyCommitment(ed)) {
		t.Fatalf("ed25519 signer: %d %s", r.code, r.stdout)
	}
	// a checksummed address, an upper-case one, and not a key: exit 2
	for _, bad := range []string{"0x3DB7bFCA69f8dfB4cF731A3714Bf649ed2e01D04", strings.ToUpper(vecAddress[2:]), "0X" + vecAddress[2:], "ed25519:" + strings.Repeat("A", 64), "nope"} {
		r := runTerm(wd, nil, nil, "recovery", "commitment", "--signer", bad, "--json")
		if r.code != ExitDidNotStart || strings.Contains(r.stdout, want) {
			t.Fatalf("%s: %d %s", bad, r.code, r.stdout)
		}
	}

	// a typed phrase: read with echo off, the address never printed, spacing and case folded
	term := &fakeTerm{in: true, out: true, lines: []string{"  " + strings.ToUpper(vecPhrase[:5]) + vecPhrase[5:] + " \r"}}
	r = runTerm(wd, term, nil, "recovery", "commitment")
	if r.code != ExitOK || !strings.Contains(r.stdout, want) || strings.Contains(r.stdout+r.stderr, vecAddress[2:]) ||
		!strings.Contains(r.stdout, RecoveryPath) || term.secrets != 1 || term.plain != 0 {
		t.Fatalf("phrase: %d %s %s", r.code, r.stdout, r.stderr)
	}
	// the typed phrase with --json at the terminal: --json is refused (the phrase is typed, never piped)
	if r := runTerm(wd, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "recovery", "commitment", "--json"); r.code != ExitDidNotStart ||
		!strings.Contains(r.stdout, "terminal-required") {
		t.Fatalf("phrase --json: %d %s", r.code, r.stdout)
	}
	// stdin not a terminal (a pipe): refused before anything is read
	pipe := &fakeTerm{in: false, out: true, lines: []string{vecPhrase}}
	if r := runTerm(wd, pipe, nil, "recovery", "commitment"); r.code != ExitDidNotStart || pipe.secrets != 0 {
		t.Fatalf("piped phrase: %d %s", r.code, r.stderr)
	}
	// no terminal wired at all
	if r := runTerm(wd, nil, nil, "recovery", "commitment"); r.code != ExitDidNotStart {
		t.Fatalf("no terminal: %d", r.code)
	}
	// a wrong checksum, a short phrase: exit 2, and no word of what was typed in the problem
	words := strings.Fields(vecPhrase)
	swapped := strings.Join(append([]string{words[1], words[0]}, words[2:]...), " ")
	// valid12 is the BIP-39 test vector of 12 words: its checksum holds, so only the 24-word rule refuses it
	const valid12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	for _, bad := range []string{swapped, strings.Join(words[:12], " "), "notaword " + strings.Join(words[1:], " "), valid12} {
		r := runTerm(wd, &fakeTerm{in: true, out: true, lines: []string{bad}}, nil, "recovery", "commitment")
		if r.code != ExitDidNotStart || !strings.Contains(r.stderr, "recovery-phrase-invalid") ||
			strings.Contains(r.stdout+r.stderr, "uncle") || strings.Contains(r.stdout+r.stderr, "notaword") || strings.Contains(r.stdout+r.stderr, "abandon") {
			t.Fatalf("bad phrase: %d %s %s", r.code, r.stdout, r.stderr)
		}
	}
	if r := runTerm(wd, &fakeTerm{in: true, out: true, lines: []string{valid12}}, nil, "recovery", "commitment"); !strings.Contains(r.stderr, "24 words; 12 were typed") {
		t.Fatalf("a valid 12-word phrase is not refused for its length: %s", r.stderr)
	}

	// --show-signer: the address of a typed phrase, on the terminal only, after the phrase is read
	st := &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}
	r = runTerm(wd, st, nil, "recovery", "commitment", "--show-signer")
	if r.code != ExitOK || !strings.Contains(r.stdout, want) || strings.Contains(r.stdout+r.stderr, vecAddress[2:]) ||
		strings.Count(st.shown.String(), vecAddress) != 1 || st.secrets != 1 {
		t.Fatalf("--show-signer: %d %s %s shown %q", r.code, r.stdout, r.stderr, st.shown.String())
	}
	// without the option the address is shown nowhere, as before
	st = &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}
	if r := runTerm(wd, st, nil, "recovery", "commitment"); strings.Contains(r.stdout+r.stderr+st.shown.String(), vecAddress[2:]) {
		t.Fatalf("the address without --show-signer: %s %q", r.stdout, st.shown.String())
	}
	// refused before the phrase is asked for: standard output not a terminal, --json, and with the other sources
	for name, c := range map[string]struct {
		term *fakeTerm
		args []string
	}{
		"output redirected": {&fakeTerm{in: true, out: false, lines: []string{vecPhrase}}, nil},
		"json":              {&fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, []string{"--json"}},
		"with --signer":     {&fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, []string{"--signer", vecAddress}},
		"with --ledger":     {&fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, []string{"--ledger"}},
	} {
		r := runTerm(wd, c.term, nil, append([]string{"recovery", "commitment", "--show-signer"}, c.args...)...)
		if r.code != ExitDidNotStart || c.term.secrets != 0 || c.term.shown.Len() != 0 || strings.Contains(r.stdout+r.stderr, vecAddress[2:]) || strings.Contains(r.stdout, want) {
			t.Fatalf("--show-signer, %s: %d %s %s (secrets %d, shown %q)", name, r.code, r.stdout, r.stderr, c.term.secrets, c.term.shown.String())
		}
	}

	// a device: the address at the fixed path, confirmed on the device, lowercased; not printed
	dev := ledgertest.New("recovery")
	dev.Checksummed = true // the device's answer is EIP-55 mixed case; the commitment is over the lowercase address
	da := strings.ToLower(dev.AddressAt(recoveryPath))
	r = runTerm(wd, nil, dev.Opener(nil), "recovery", "commitment", "--ledger", "--json")
	o = jsonOf(t, r)
	if r.code != ExitOK || o.Members["commitment"] != canon.String(wire.KeyCommitment(da)) || dev.Shown != 1 ||
		strings.Contains(r.stdout, da[2:]) || o.Members["path"] != canon.String(RecoveryPath) || o.Members["source"] != canon.String("ledger") {
		t.Fatalf("ledger: %d %s (shown %d)", r.code, r.stdout, dev.Shown)
	}
	dev.Reject = true
	if r := runTerm(wd, nil, dev.Opener(nil), "recovery", "commitment", "--ledger", "--json"); r.code != ExitWrong || strings.Contains(r.stdout, "commitment\"") {
		t.Fatalf("ledger refused: %d %s", r.code, r.stdout)
	}
	// usage: two sources, a device option without --ledger
	for _, args := range [][]string{{"--signer", vecAddress, "--ledger"}, {"--signer", vecAddress, "--ledger-timeout", "10s"}, {"--ledger-device", "tcp:127.0.0.1:1"}} {
		if r := runTerm(wd, nil, nil, append([]string{"recovery", "commitment", "--json"}, args...)...); r.code != ExitDidNotStart {
			t.Fatalf("%v: %d %s", args, r.code, r.stdout)
		}
	}
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// fixedEntropy is recovery new's random source for a test: the phrase's 32 bytes, then the bytes that pick the
// positions asked back.
func fixedEntropy(t *testing.T, ent []byte, picks ...byte) {
	t.Helper()
	old := recoveryEntropy
	recoveryEntropy = bytes.NewReader(append(append([]byte(nil), ent...), picks...))
	t.Cleanup(func() { recoveryEntropy = old })
}

// TestRecoveryNew: C-core-173. recovery new shows the 24 words, the path and the key's address once, on the terminal only, asks for
// three of them back (echo off) after clearing the screen, and prints the commitment of the key at the recovery
// path; a wrong word is exit 1 with no commitment. It refuses (exit 2), before drawing any entropy or showing
// anything, when standard output or standard input is not a terminal, with no terminal, and with --json; no phrase
// word ever reaches the captured standard output or standard error.
func TestRecoveryNew(t *testing.T) {
	conformance.Covers(t, "C-core-173")
	wd := t.TempDir()
	ent := bytes.Repeat([]byte{0x5a}, 32)
	phrase, _ := hdkey.EntropyToMnemonic(ent)
	words := strings.Fields(phrase)
	k, _ := hdkey.DeriveFromMnemonic(phrase, "", recoveryPath)
	want := wire.KeyCommitment("0x" + hex.EncodeToString(k.Address()))
	addr := hex.EncodeToString(k.Address())
	// picks 2, 2 (a repeat, skipped), 255 (rejected: above the last multiple of 24), 17, 23 → positions 2, 17, 23
	picks := []byte{2, 2, 255, 17, 23}
	leaks := func(s string) bool {
		n := 0
		for _, w := range words {
			if strings.Contains(s, w) {
				n++
			}
		}
		return n > 2 || strings.Contains(s, addr) // a short word may sit inside another; three would be the phrase
	}

	fixedEntropy(t, ent, picks...)
	term := &fakeTerm{in: true, out: true, lines: []string{"", words[2], " " + strings.ToUpper(words[17]), words[23]}}
	r := runTerm(wd, term, nil, "recovery", "new")
	shown := term.shown.String()
	if r.code != ExitOK || !strings.Contains(r.stdout, want) || !strings.Contains(shown, RecoveryPath) || leaks(r.stdout+r.stderr) {
		t.Fatalf("new: %d %s %s", r.code, r.stdout, r.stderr)
	}
	for i, w := range words {
		if !strings.Contains(shown, itoa(i+1)+". "+w) {
			t.Fatalf("word %d not shown: %s", i+1, shown)
		}
	}
	// the phrase is shown before the first read and the screen is cleared before the words are asked back
	if strings.Index(shown, words[0]) > strings.Index(shown, recoveryClear) || !strings.HasSuffix(shown, recoveryClear) {
		t.Fatalf("clear: %q", shown)
	}
	// the key's address is on that same screen, once, lowercase, before the clear, and the prompt asks for it to be
	// written down; it is on the terminal only (leaks, above, has checked standard output and standard error)
	if strings.Count(shown, "Address: 0x"+addr+"\n") != 1 || strings.Index(shown, "0x"+addr) > strings.Index(shown, recoveryClear) ||
		strings.Count(shown, addr) != 1 || !strings.Contains(term.prompts[0], "the address") {
		t.Fatalf("address: %q %q", shown, term.prompts[0])
	}
	// and it is the signer the commitment is of: what is on the paper can be given as --signer
	if r := runTerm(wd, nil, nil, "recovery", "commitment", "--signer", "0x"+addr, "--json"); jsonOf(t, r).Members["commitment"] != canon.String(want) {
		t.Fatalf("the address shown is not the committed key: %s", r.stdout)
	}
	if term.plain != 1 || term.secrets != 3 || !strings.Contains(term.prompts[1], "Word 3 ") || !strings.Contains(term.prompts[2], "Word 18 ") ||
		!strings.Contains(term.prompts[3], "Word 24 ") {
		t.Fatalf("asked %q (plain %d, secret %d)", term.prompts, term.plain, term.secrets)
	}
	// the commitment matches what recovery commitment computes from the same phrase typed in
	if r := runTerm(wd, &fakeTerm{in: true, out: true, lines: []string{phrase}}, nil, "recovery", "commitment"); !strings.Contains(r.stdout, want) {
		t.Fatalf("commitment of the same phrase: %s", r.stdout)
	}

	// a wrong word: exit 1, no commitment, the word not echoed in the problem
	fixedEntropy(t, ent, picks...)
	term = &fakeTerm{in: true, out: true, lines: []string{"", words[2], words[18], words[23]}}
	r = runTerm(wd, term, nil, "recovery", "new")
	if r.code != ExitWrong || strings.Contains(r.stdout+r.stderr, want) || !strings.Contains(r.stderr, "recovery-words-mismatch") || leaks(r.stdout+r.stderr) {
		t.Fatalf("mismatch: %d %s %s", r.code, r.stdout, r.stderr)
	}
	// the terminal closes before the words are asked back
	fixedEntropy(t, ent, picks...)
	if r := runTerm(wd, &fakeTerm{in: true, out: true}, nil, "recovery", "new"); r.code != ExitCouldNot || strings.Contains(r.stdout, want) {
		t.Fatalf("closed: %d %s", r.code, r.stdout)
	}

	// refusals: nothing drawn from the random source, nothing shown, nothing on the captured streams
	for _, c := range []struct {
		name string
		term *fakeTerm
		args []string
	}{
		{"output redirected", &fakeTerm{in: true, out: false}, nil},
		{"input redirected", &fakeTerm{in: false, out: true}, nil},
		{"both redirected", &fakeTerm{}, nil},
		{"json", &fakeTerm{in: true, out: true}, []string{"--json"}},
		{"no terminal", nil, nil},
	} {
		src := bytes.NewReader(append(append([]byte(nil), ent...), picks...))
		old := recoveryEntropy
		recoveryEntropy = src
		r := runTerm(wd, c.term, nil, append([]string{"recovery", "new"}, c.args...)...)
		recoveryEntropy = old
		if r.code != ExitDidNotStart || !strings.Contains(r.stdout+r.stderr, "terminal-required") || leaks(r.stdout+r.stderr) || src.Len() != 32+len(picks) ||
			(c.term != nil && c.term.shown.Len() != 0) {
			t.Fatalf("%s: %d %s %s", c.name, r.code, r.stdout, r.stderr)
		}
	}
	// the terminal's Show refuses a stream that stopped being a terminal after the check: nothing shown, exit 2
	fixedEntropy(t, ent, picks...)
	flip := &flipTerm{fakeTerm: fakeTerm{in: true, out: true}}
	if r := runTermI(wd, flip, nil, "recovery", "new"); r.code != ExitDidNotStart || flip.shown.Len() != 0 || leaks(r.stdout+r.stderr) {
		t.Fatalf("flip: %d %s", r.code, r.stdout)
	}
	// no option writes the phrase anywhere: the command has no options of its own
	if c := commandByName("recovery new"); len(c.Flags) != 0 {
		t.Fatalf("recovery new has options: %v", c.Flags)
	}
}

// flipTerm reports both sides as terminals and then refuses to show anything (a stream redirected in between).
type flipTerm struct{ fakeTerm }

func (f *flipTerm) Show(string) error { return errors.New("not a terminal") }

// TestRecoveryPositions: the positions asked back are distinct, sorted, in range, and drawn without bias.
func TestRecoveryPositions(t *testing.T) {
	// 240 rejected (≥ 240), 47 → 23, 23 → 23 (repeat), 71 → 23 (repeat), 0 → 0, then EOF before a third
	if _, err := recoveryPositions(bytes.NewReader([]byte{240, 47, 23, 71, 0}), 3); err == nil {
		t.Fatal("ran past its source")
	}
	p, err := recoveryPositions(bytes.NewReader([]byte{239, 5, 1}), 3)
	if err != nil || !slices.Equal(p, []int{1, 5, 23}) {
		t.Fatalf("%v %v", p, err)
	}
}

// noTermSupport is the terminal of a build with no terminal support for its system (internal/tty on Windows):
// nothing is a terminal to it, and it says so through Supported.
type noTermSupport struct{ fakeTerm }

func (*noTermSupport) Supported() bool { return false }

// TestTerminalNotBuilt: on a build with no terminal support, a command that needs the terminal says that this
// build has none for this system. "standard input is not a terminal" would be false at a real console there.
func TestTerminalNotBuilt(t *testing.T) {
	wd := t.TempDir()
	for _, args := range [][]string{{"recovery", "commitment"}, {"recovery", "new"}} {
		term := &noTermSupport{}
		r := runTermI(wd, term, nil, args...)
		if r.code != ExitDidNotStart || !strings.Contains(r.stderr+r.stdout, "terminal-required") ||
			!strings.Contains(r.stderr+r.stdout, "not built for this system") || strings.Contains(r.stderr+r.stdout, "standard input is not a terminal") {
			t.Fatalf("%v: %d\n%s%s", args, r.code, r.stdout, r.stderr)
		}
		if term.secrets+term.plain != 0 || term.shown.Len() != 0 {
			t.Fatalf("%v: the terminal was used", args)
		}
	}
	// a build with support that is not at a terminal keeps the old message
	if r := runTerm(wd, &fakeTerm{in: false, out: true}, nil, "recovery", "commitment"); !strings.Contains(r.stderr+r.stdout, "standard input is not a terminal") {
		t.Fatalf("with support, piped: %s%s", r.stdout, r.stderr)
	}
}
