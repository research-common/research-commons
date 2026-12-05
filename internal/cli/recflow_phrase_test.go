package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/tty"
	"github.com/research-common/research-commons/internal/wire"
)

// phraseRecovery is a world whose recovery key is the test vector's phrase key, with the successor's line held and
// the recovery package prepared for that key; it returns the world and the package path.
func phraseRecovery(t *testing.T) (*recflowWorld, string) {
	t.Helper()
	w := newRecflowWorldC(t, vecAddress)
	w.succession()
	pkg := filepath.Join(t.TempDir(), "rec.pkg")
	if r := w.run("", w.recoverArgs("none", "--prepare", pkg, "--signer", vecAddress)...); r.code != ExitOK {
		t.Fatalf("recover --prepare: %d %s%s", r.code, r.stdout, r.stderr)
	}
	return w, pkg
}

// withInterfaces stands in a machine whose live network interfaces are live.
func withInterfaces(t *testing.T, live ...string) {
	t.Helper()
	old := liveInterfaces
	liveInterfaces = func() ([]string, bool) { return live, true }
	t.Cleanup(func() { liveInterfaces = old })
}

// withoutInterfaceList stands in a machine whose interface list cannot be read (not Linux).
func withoutInterfaceList(t *testing.T) {
	t.Helper()
	old := liveInterfaces
	liveInterfaces = func() ([]string, bool) { return nil, false }
	t.Cleanup(func() { liveInterfaces = old })
}

// TestRecflowPhraseNetworkCheckNotRun: C-core-220. Where the interface list cannot be read (any system but Linux),
// key sign --phrase says the live-network check did not run, on standard error and in its result's warnings, and signs; the
// help says so too. Where it runs and sees nothing, no such line is given.
func TestRecflowPhraseNetworkCheckNotRun(t *testing.T) {
	conformance.Covers(t, "C-core-220")
	for _, run := range []bool{false, true} {
		if run {
			withInterfaces(t)
		} else {
			withoutInterfaceList(t)
		}
		_, pkg := phraseRecovery(t)
		dir := t.TempDir()
		r := runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", filepath.Join(dir, "s"))
		said := strings.Contains(r.stderr, "warning: the live network check did not run") && strings.Contains(r.stdout, "network check did not run")
		if r.code != ExitOK || said == run || strings.Contains(r.stdout+r.stderr, "live network connection") {
			t.Fatalf("check run %v: %d said %v\n%s%s", run, r.code, said, r.stdout, r.stderr)
		}
	}
	if h := runIn(t.TempDir(), nil, "help", "key", "sign"); !strings.Contains(h.stdout, "network check did not run") {
		t.Fatalf("key sign help does not say when the check does not run: %s", h.stdout)
	}
}

// TestRecflowPhraseSign: C-core-208. key sign --package <identity_recovery package> --phrase on a machine with no
// store reads the recovery key's phrase at the terminal with echo off, signs once, and the signature completes
// the recovery; the statement is the one a key file of the same key would sign. A live network interface is a
// warning on standard error and in the result, never a refusal; with none there is no warning.
func TestRecflowPhraseSign(t *testing.T) {
	conformance.Covers(t, "C-core-208")
	for _, live := range [][]string{nil, {"eth0"}} {
		withInterfaces(t, live...)
		w, pkg := phraseRecovery(t)
		dir := t.TempDir()
		sig := filepath.Join(dir, "rec.sig")
		term := &fakeTerm{in: true, out: true, lines: []string{"  " + strings.ToUpper(vecPhrase) + "  "}}
		r := runTerm(dir, term, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig)
		if r.code != ExitOK {
			t.Fatalf("key sign --phrase (live %v): %d %s%s", live, r.code, r.stdout, r.stderr)
		}
		if term.secrets != 1 || term.plain != 0 {
			t.Fatalf("the phrase was read %d time(s) with echo off and %d with echo on", term.secrets, term.plain)
		}
		warned := strings.Contains(r.stderr, "live network connection")
		if warned != (len(live) > 0) {
			t.Fatalf("live %v: warned %v\n%s", live, warned, r.stderr)
		}
		if len(live) > 0 && !strings.Contains(r.stderr, "eth0") {
			t.Fatalf("the warning does not name the interface: %s", r.stderr)
		}
		if strings.Contains(r.stdout+r.stderr, "uncle olive") || strings.Contains(r.stdout+r.stderr, "UNCLE OLIVE") {
			t.Fatal("the phrase was echoed")
		}
		c := w.run("", "identity", "recover", "--complete", pkg, "--signature", sig)
		if c.code != ExitOK {
			t.Fatalf("complete: %d %s%s", c.code, c.stdout, c.stderr)
		}
		p, _ := readJSONFile(pkg, "test")
		st, _ := wire.CheckUnsigned(p.Members["envelope"].(*canon.Object))
		if _, held := mustStoreStatements(t, w.store)[st.ID]; !held || recflowStatement(t, jsonOf(t, c)) != st.ID {
			t.Fatal("the recovery is not held under the package's id")
		}
	}
	// the key is zeroed once the signature is made
	zeroed, called := false, false
	phraseKeyUsed = func(z bool) { zeroed, called = z, true }
	t.Cleanup(func() { phraseKeyUsed = nil })
	_, zpkg := phraseRecovery(t)
	zdir := t.TempDir()
	if r := runTerm(zdir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", zpkg, "--phrase", "--out", filepath.Join(zdir, "z.sig")); r.code != ExitOK {
		t.Fatalf("zero check: %d %s", r.code, r.stdout)
	}
	if !called || !zeroed {
		t.Fatalf("the key was not zeroed after signing (hook called %v)", called)
	}
	// --json with a live interface: the warning is in the result too
	withInterfaces(t, "wlan0")
	_, pkg := phraseRecovery(t)
	dir := t.TempDir()
	term := &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}
	r := runTerm(dir, term, nil, "key", "sign", "--package", pkg, "--phrase", "--dry-run")
	if r.code != ExitOK || !strings.Contains(r.stdout+r.stderr, "wlan0") {
		t.Fatalf("--dry-run: %d %s%s", r.code, r.stdout, r.stderr)
	}
}

// TestRecflowPhraseRefusals: C-core-209. key sign --phrase refuses, exit 2, nothing signed or written: (a) with no
// terminal (the production path: standard input not a terminal), (b) with --json, (c) a phrase whose key is not the
// package's signer, (d) a package that is not an identity_recovery, (e) with --key or --ledger too. The phrase is
// never accepted as an argument: --phrase takes no value.
func TestRecflowPhraseRefusals(t *testing.T) {
	conformance.Covers(t, "C-core-209")
	withInterfaces(t)
	w, pkg := phraseRecovery(t)
	dir := t.TempDir()
	sig := filepath.Join(dir, "x.sig")
	refused := func(name string, r result, slug string) {
		t.Helper()
		if r.code != ExitDidNotStart || !strings.Contains(r.stdout+r.stderr, slug) {
			t.Fatalf("%s: want exit 2 %s, got %d %s%s", name, slug, r.code, r.stdout, r.stderr)
		}
		if _, err := os.Stat(sig); err == nil {
			t.Fatalf("%s: a signature was written", name)
		}
	}
	// (a) the production terminal on a non-terminal standard input (the test's own stdin is not a terminal here)
	refused("no terminal (nil)", runTerm(dir, nil, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig), "terminal-required")
	refused("stdin not a terminal", runTerm(dir, &fakeTerm{in: false, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig), "terminal-required")
	refused("production terminal", runTermI(dir, productionTerminal(t), nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig), "terminal-required")
	// (b) --json
	refused("--json", runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig, "--json"), "terminal-required")
	// (c) another phrase: a valid 24-word phrase of another key
	other := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"
	wrong := runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{other}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig)
	refused("another phrase", wrong, "key-not-signer")
	// The typed key's address is not printed: a commitment hides a recovery key until use, and a phrase typed for
	// the wrong identity is another identity's unused recovery key. Only the package's own signer may appear.
	addrs := map[string]bool{}
	for _, a := range regexp.MustCompile(`0x[0-9a-f]{40}`).FindAllString(wrong.stdout+wrong.stderr, -1) {
		addrs[a] = true
	}
	if len(addrs) != 1 {
		t.Fatalf("a wrong phrase's refusal names %d addresses, want only the package's signer:\n%s%s", len(addrs), wrong.stdout, wrong.stderr)
	}
	refused("a misspelt phrase", runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{strings.Replace(vecPhrase, "uncle", "uncl", 1)}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig), "recovery-phrase-invalid")
	// (d) a succession package (prepared for the phrase key would be refused by succession itself; any non-recovery will do)
	spkg := filepath.Join(t.TempDir(), "s.pkg")
	_, fresh := recflowFile(t, wire.AlgEIP191)
	if r := w.run("", "identity", "succession", "--identity", w.ident, "--ts", pkg2TS, "--prepare", spkg, "--signer", fresh); r.code != ExitOK {
		t.Fatalf("succession --prepare: %d %s", r.code, r.stdout)
	}
	term := &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}
	refused("not a recovery package", runTerm(dir, term, nil, "key", "sign", "--package", spkg, "--phrase", "--out", sig), "phrase-not-recovery")
	if term.secrets != 0 {
		t.Fatal("the phrase was asked for a package it cannot sign")
	}
	// (e) --key and --ledger
	f, _ := recflowFile(t, wire.AlgEIP191)
	refused("--key too", runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--key", f, "--out", sig), "conflicting-options")
	// --phrase takes no value: a phrase given as an argument is not read as one
	if r := runTerm(dir, &fakeTerm{in: true, out: true}, nil, "key", "sign", "--package", pkg, "--phrase="+vecPhrase, "--out", sig); r.code != ExitDidNotStart {
		t.Fatalf("--phrase=<words>: %d %s", r.code, r.stdout)
	}
}

// productionTerminal is the production terminal (internal/tty) over files that are not terminals: what a run with
// standard input redirected from a file sees.
func productionTerminal(t *testing.T) Terminal {
	t.Helper()
	in, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { in.Close(); out.Close() })
	return &tty.Terminal{In: in, Out: out, Err: out}
}

// TestRecflowLiveInterfaces: the interface list read as Linux lays it out: loopback skipped, up counts, down does
// not, unknown counts only with a carrier; an unreadable list is none.
func TestRecflowLiveInterfaces(t *testing.T) {
	root := t.TempDir()
	mk := func(name string, files map[string]string) {
		os.MkdirAll(filepath.Join(root, name), 0o755)
		for f, v := range files {
			os.WriteFile(filepath.Join(root, name, f), []byte(v+"\n"), 0o644)
		}
	}
	mk("lo", map[string]string{"operstate": "unknown", "carrier": "1", "type": "772"})
	mk("eth0", map[string]string{"operstate": "up", "type": "1"})
	mk("eth1", map[string]string{"operstate": "down", "type": "1"})
	mk("wg0", map[string]string{"operstate": "unknown", "carrier": "1", "type": "65534"})
	mk("tun9", map[string]string{"operstate": "unknown", "carrier": "0", "type": "65534"})
	if got, ok := sysLiveInterfaces(root); !ok || strings.Join(got, ",") != "eth0,wg0" {
		t.Fatalf("live interfaces %q (read %v), want eth0,wg0", got, ok)
	}
	if got, ok := sysLiveInterfaces(filepath.Join(root, "absent")); got != nil || ok {
		t.Fatalf("an unreadable list: %v, read %v", got, ok)
	}
}

// TestAllZero: the zeroing check the phrase hook is given. A key that was not zeroed, or a short or empty one, is not.
func TestAllZero(t *testing.T) {
	if !allZero(make([]byte, 32), 32) || allZero(append(make([]byte, 31), 1), 32) || allZero(make([]byte, 31), 32) || allZero(nil, 32) {
		t.Fatal("allZero")
	}
}
