package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/ledger"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
)

// modeOf is a file's permission bits.
func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// TestRecoveryFileModes: C-core-219. A signed, unpublished recovery is as sensitive as the recovery key: the record of
// the prepared recovery (local/recovery-prepared/) and the signature key sign writes for an identity_recovery package
// (--phrase, a key file, --ledger) are created 0600, and so are the package files of an identity_recovery and of an
// identity_handover (which carries the signed recovery). Another package, and its signature file, keep their mode
// (0644 less the umask).
func TestRecoveryFileModes(t *testing.T) {
	conformance.Covers(t, "C-core-219")
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits")
	}
	withInterfaces(t)
	w, pkg := phraseRecovery(t)
	recs, _ := filepath.Glob(filepath.Join(w.store, "local", "recovery-prepared", "*"))
	if len(recs) != 1 || modeOf(t, recs[0]) != 0o600 {
		t.Fatalf("the prepared-recovery record: %v", recs)
	}
	dir := t.TempDir()
	sig := filepath.Join(dir, "phrase.sig")
	if r := runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig); r.code != ExitOK {
		t.Fatalf("key sign --phrase: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if m := modeOf(t, sig); m != 0o600 {
		t.Fatalf("the --phrase signature is %o", m)
	}

	// a key-file recovery package
	w2 := newRecflowWorld(t)
	w2.succession()
	kp := filepath.Join(t.TempDir(), "k.pkg")
	if r := w2.run("", w2.recoverArgs("none", "--prepare", kp, "--signer", w2.c)...); r.code != ExitOK {
		t.Fatalf("recover --prepare: %d %s", r.code, r.stdout)
	}
	dev := newSigningMachine(t)
	ks := filepath.Join(dev.dir, "k.sig")
	if r := dev.run("key", "sign", "--package", kp, "--key", w2.C, "--out", ks); r.code != ExitOK {
		t.Fatalf("key sign --key: %d %s", r.code, r.stdout)
	}
	if m := modeOf(t, ks); m != 0o600 {
		t.Fatalf("the key-file recovery signature is %o", m)
	}

	// a device's recovery key: a recovery package prepared for the double's address at its path
	d := ledgertest.New("modes")
	lpath, _ := ledger.ParsePath(ledgerTestPath)
	addr := (wire.EIP191Key{Scalar: d.Key(lpath)}).Signer()
	w3 := newRecflowWorldC(t, addr)
	w3.succession()
	lp := filepath.Join(t.TempDir(), "l.pkg")
	if r := w3.run("", w3.recoverArgs("none", "--prepare", lp, "--signer", addr)...); r.code != ExitOK {
		t.Fatalf("recover --prepare for the device: %d %s%s", r.code, r.stdout, r.stderr)
	}
	ls := filepath.Join(dev.dir, "l.sig")
	if r := runLedger(dev.dir, d.Opener(nil), dev.env, "key", "sign", "--package", lp, "--ledger", "--ledger-path", ledgerTestPath, "--out", ls); r.code != ExitOK {
		t.Fatalf("key sign --ledger: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if m := modeOf(t, ls); m != 0o600 {
		t.Fatalf("the device's recovery signature is %o", m)
	}

	// any other package keeps the mode it had: a succession signed with a key file
	sp := filepath.Join(t.TempDir(), "s.pkg")
	fk, _ := recflowFile(t, wire.AlgEd25519)
	lk, _ := loadKey(fk, "test")
	if r := w2.run("", "identity", "succession", "--identity", w2.ident, "--ts", pkg2TS, "--prepare", sp, "--signer", lk.Key.Signer()); r.code != ExitOK {
		t.Fatalf("succession --prepare: %d %s", r.code, r.stdout)
	}
	ss := filepath.Join(dev.dir, "s.sig")
	if r := dev.run("key", "sign", "--package", sp, "--key", fk, "--out", ss); r.code != ExitOK {
		t.Fatalf("key sign of a succession: %d %s", r.code, r.stdout)
	}
	if m := modeOf(t, ss); m != 0o644&^umaskOf(t) {
		t.Fatalf("a succession's signature changed mode: %o", m)
	}

	// the packages: a recovery's (it names the recovery key's address beside the identity) and a handover's (it
	// carries the signed recovery whole) are 0600; the same recovery prepared again from the record too; a
	// succession's, a grant's and a cut's keep 0644 less the umask
	if m := modeOf(t, pkg); m != 0o600 {
		t.Fatalf("the recovery package is %o", m)
	}
	if m := modeOf(t, kp); m != 0o600 {
		t.Fatalf("the key-file recovery package is %o", m)
	}
	again := filepath.Join(t.TempDir(), "again.pkg")
	if r := w2.run("", w2.recoverArgs("none", "--prepare", again, "--signer", w2.c)...); r.code != ExitOK || modeOf(t, again) != 0o600 {
		t.Fatalf("the recorded recovery package written again: %d %o", r.code, modeOf(t, again))
	}
	if m := modeOf(t, sp); m != 0o644&^umaskOf(t) {
		t.Fatalf("a succession's package changed mode: %o", m)
	}
	w4 := newRecflowWorld(t)
	w4.succession()
	rec4 := recflowStatement(t, w4.ok(w4.C, w4.recoverArgs("none")...))
	hp := filepath.Join(t.TempDir(), "h.pkg")
	if r := w4.run("", "identity", "handover", "--identity", w4.ident, "--recovery", rec4, "--ts", pkg2TS, "--prepare", hp, "--signer", w4.r); r.code != ExitOK {
		t.Fatalf("handover --prepare: %d %s", r.code, r.stdout)
	}
	recLine := mustStoreStatements(t, w4.store)[rec4]
	v, _ := canon.Parse(bytes.TrimRight(recLine, "\n"))
	recSig := string(v.(*canon.Object).Members["sig"].(canon.String))
	hb, _ := os.ReadFile(hp)
	if !bytes.Contains(hb, []byte(recSig)) {
		t.Fatal("the handover package does not carry the recovery's signature: the reason for its mode is gone")
	}
	if m := modeOf(t, hp); m != 0o600 {
		t.Fatalf("the handover package is %o", m)
	}
	cp := filepath.Join(t.TempDir(), "c.pkg")
	if r := w4.run("", "identity", "cut", "--identity", w4.ident, "--grant", w4.grant, "--last-good", "none", "--reason", "key_compromise", "--ts", pkg2TS, "--prepare", cp, "--signer", w4.r); r.code != ExitOK {
		t.Fatalf("cut --prepare: %d %s", r.code, r.stdout)
	}
	if m := modeOf(t, cp); m != 0o644&^umaskOf(t) {
		t.Fatalf("a cut's package changed mode: %o", m)
	}
}

// umaskOf is the process umask, read from a file created 0777.
func umaskOf(t *testing.T) os.FileMode {
	t.Helper()
	p := filepath.Join(t.TempDir(), "u")
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY, 0o777)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	return 0o777 &^ modeOf(t, p)
}
