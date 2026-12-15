package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// unusedKeyNamed fails when out names key's signer string or its recovery commitment: a refusal must never tie an
// unused recovery key's address to an identity or to its commitment (the commitment hides the key until use,
// recoverable-root note §4).
func unusedKeyNamed(t *testing.T, what, key string, rs ...result) {
	t.Helper()
	low := strings.ToLower(strings.TrimPrefix(strings.TrimPrefix(key, "0x"), "ed25519:"))
	for _, r := range rs {
		out := strings.ToLower(r.stdout + r.stderr)
		if n, m := strings.Count(out, low), strings.Count(out, wire.KeyCommitment(key)); n != 0 || m != 0 {
			t.Fatalf("%s names the unused recovery key %d time(s) and its commitment %d time(s):\n%s%s", what, n, m, r.stdout, r.stderr)
		}
	}
}

// TestRecflowUnusedKeyNotNamed: C-core-203, C-core-204. The store holds two recoverable identities, I and IB, and
// neither recovery key has signed. identity recover of I with IB's recovery key (a key file, and --prepare --signer)
// is refused without printing that key's address or its commitment, on the JSON and the human surface; identity
// succession by I's own recovery key is refused the same way. The refusal calls it "the key given".
func TestRecflowUnusedKeyNotNamed(t *testing.T) {
	conformance.Covers(t, "C-core-203", "C-core-204")
	w := newRecflowWorld(t)
	w.succession()
	rb, _ := recflowFile(t, wire.AlgEIP191)
	cbFile, cb := recflowFile(t, wire.AlgEIP191)
	w.ok(rb, "identity", "new", "--recovery", wire.KeyCommitment(cb), "--ts", pkg2TS)
	before := storeFiles(t, w.store)

	args := w.recoverArgs("none")
	pkg := filepath.Join(t.TempDir(), "p.pkg")
	for name, rs := range map[string][]result{
		"identity recover with another identity's recovery key file": {
			w.run(cbFile, args...), runIn(w.store, nil, append(args, "--key", cbFile)...)},
		"identity recover --prepare --signer another identity's recovery key": {
			w.run("", append(args, "--prepare", pkg, "--signer", cb)...), runIn(w.store, nil, append(args, "--prepare", pkg, "--signer", cb)...)},
	} {
		for _, r := range rs {
			if r.code != exitWriterRefused || !strings.Contains(r.stdout+r.stderr, "recovery-key-not-committed") ||
				!strings.Contains(r.stdout+r.stderr, "the key given") {
				t.Fatalf("%s: %d %s%s", name, r.code, r.stdout, r.stderr)
			}
		}
		unusedKeyNamed(t, name, cb, rs...)
	}

	succ := []string{"identity", "succession", "--identity", w.ident, "--ts", pkg2TS}
	rs := []result{w.run(w.C, succ...), runIn(w.store, nil, append(succ, "--key", w.C)...),
		w.run("", append(succ, "--prepare", pkg, "--signer", w.c)...)}
	for _, r := range rs {
		if r.code != exitWriterRefused || !strings.Contains(r.stdout+r.stderr, "successor-committed-recovery-key") ||
			!strings.Contains(r.stdout+r.stderr, "the key given") {
			t.Fatalf("succession by the committed recovery key: %d %s%s", r.code, r.stdout, r.stderr)
		}
	}
	unusedKeyNamed(t, "identity succession by the identity's own recovery key", w.c, rs...)

	// a recovery naming as successor the key its own --next commits to: void (RR-31), and that key is not named
	_, c3 := recflowFile(t, wire.AlgEIP191)
	r := w.run(w.C, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", c3, "--successor-inception", w.ident,
		"--next", c3, "--backed-up", "--ts", pkg2TS)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "RR-31") {
		t.Fatalf("successor = next: %d %s", r.code, r.stdout)
	}
	if strings.Contains(r.stdout, "peer_text") {
		t.Fatalf("the RR-31 refusal names a peer: %s", r.stdout)
	}
	unusedKeyNamed(t, "a recovery whose successor is its own next recovery key", c3, r)
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refusal wrote")
	}
}

// TestRecflowMidRecoveryAdvice: C-core-216. After identity recover and before identity handover, the recovery key's one
// line is the recovery itself. recovery check (the typed phrase) and show <identity> do not say the key "can never
// recover" nor suggest a new identity: they say a recovery by this key is held and the current root's handover
// completes it, naming the recovery. A recovery key with a line of another kind still gets the warning.
func TestRecflowMidRecoveryAdvice(t *testing.T) {
	conformance.Covers(t, "C-core-216")
	withInterfaces(t)
	w, pkg := phraseRecovery(t)
	dir := t.TempDir()
	sig := filepath.Join(dir, "rec.sig")
	if r := runTerm(dir, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "key", "sign", "--package", pkg, "--phrase", "--out", sig); r.code != ExitOK {
		t.Fatalf("key sign --phrase: %d %s%s", r.code, r.stdout, r.stderr)
	}
	rec := recflowStatement(t, w.ok("", "identity", "recover", "--complete", pkg, "--signature", sig))
	check := runTerm(w.store, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "recovery", "check", "--identity", w.ident)
	show := runIn(w.store, nil, "show", w.ident, "--json")
	human := runIn(w.store, nil, "show", w.ident)
	for name, r := range map[string]result{"recovery check": check, "show --json": show, "show": human} {
		out := r.stdout + r.stderr
		if r.code != ExitOK || strings.Contains(out, "can never recover") || strings.Contains(out, "new identity") ||
			!strings.Contains(out, "a recovery by this key is held") || !strings.Contains(out, rec) || !strings.Contains(out, "handover") {
			t.Fatalf("%s mid-recovery: %d %s%s", name, r.code, r.stdout, r.stderr)
		}
	}
	// the note is under `notes`, and there is no `warnings` member beside it: a script that stops on warnings does
	// not stop in the middle of an ordinary recovery (CLI-OUTPUTS, "warnings and notes are separate members")
	so := jsonOf(t, show)
	if n, _ := member(so, "identity", "notes").(canon.Array); len(n) != 1 || member(so, "identity", "warnings") != nil {
		t.Fatalf("show mid-recovery: notes %v, warnings %v", member(so, "identity", "notes"), member(so, "identity", "warnings"))
	}
	// the handover completes it: show then says the inception's key is spent, still without "can never recover".
	// (A recovery key with a line of another kind keeps the warning: TestRecoveryCheck, C-core-175.)
	h := recflowStatement(t, w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS))
	if r := runIn(w.store, nil, "show", w.ident, "--json"); r.code != ExitOK || strings.Contains(r.stdout, "can never recover") ||
		!strings.Contains(r.stdout, "this key is spent") || !strings.Contains(r.stdout, h) {
		t.Fatalf("show after the handover: %d %s", r.code, r.stdout)
	}
}

// TestHeldRecoveryAmong: C-core-216. The note replaces the warning when a valid identity_recovery of THIS identity at
// seq 0 is among the key's lines; the key's other lines here (placed, retained or refused) are counted beside it.
func TestHeldRecoveryAmong(t *testing.T) {
	conformance.Covers(t, "C-core-216")
	const i, j = "I", "J"
	rec := &wire.Statement{ID: "r", Kind: kindRecovery, Seq: 0, Status: wire.Valid, Body: objOf("identity", canon.String(i))}
	other := *rec
	other.ID, other.Body = "o", objOf("identity", canon.String(j))
	holds := &wire.Statement{ID: "h", Kind: "holds", Seq: 1, Status: wire.Valid}
	fork := &wire.Statement{ID: "f", Kind: "identity_inception", Seq: 0, Status: wire.Valid}
	invalid := *rec
	invalid.Status = wire.Invalid
	late := *rec
	late.Seq = 1
	for name, c := range map[string]struct {
		lines  []*wire.Statement
		other  int
		rec    string
		others int
	}{
		"the recovery alone":             {[]*wire.Statement{rec}, 0, "r", 0},
		"a later line beside it":         {[]*wire.Statement{rec, holds}, 0, "r", 1},
		"another first line beside it":   {[]*wire.Statement{fork, rec}, 0, "r", 1},
		"a retained line beside it":      {[]*wire.Statement{rec}, 1, "r", 1},
		"another identity's beside it":   {[]*wire.Statement{&other, rec}, 2, "r", 3},
		"a recovery of another identity": {[]*wire.Statement{&other}, 0, "", 0},
		"an invalid recovery":            {[]*wire.Statement{&invalid}, 0, "", 0},
		"a recovery that is not seq 0":   {[]*wire.Statement{&late}, 0, "", 0},
		"another kind of line":           {[]*wire.Statement{fork, holds}, 0, "", 0},
		"no line":                        {nil, 0, "", 0},
	} {
		if got, n := heldRecoveryAmong(c.lines, c.other, i); got != c.rec || n != c.others {
			t.Errorf("%s: read as (%q, %d), want (%q, %d)", name, got, n, c.rec, c.others)
		}
	}
	if heldOtherLinesNote(0) != "" || !strings.Contains(heldOtherLinesNote(2), "2 other line(s)") {
		t.Error("the other-lines note")
	}
}

// TestRecflowRecoverSuccessorIsSigner: C-core-221. identity recover --successor <the recovery key itself>, with a key
// file and with --prepare --signer, is refused exit 1 (recovery-void, RR-30) before the successor's first line is
// looked for, without printing the key; nothing is written. Without that order it was exit 3, "not held".
func TestRecflowRecoverSuccessorIsSigner(t *testing.T) {
	conformance.Covers(t, "C-core-221")
	w := newRecflowWorld(t)
	before := storeFiles(t, w.store)
	pkg := filepath.Join(t.TempDir(), "p.pkg")
	args := []string{"identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", w.c, "--next", w.c2, "--backed-up", "--ts", pkg2TS}
	rs := []result{w.run(w.C, args...), w.run("", append(args, "--prepare", pkg, "--signer", w.c)...)}
	for _, r := range rs {
		if r.code != exitWriterRefused || !strings.Contains(r.stdout, "recovery-void") || !strings.Contains(r.stdout, "RR-30") {
			t.Fatalf("--successor the recovery key: %d %s%s", r.code, r.stdout, r.stderr)
		}
	}
	unusedKeyNamed(t, "--successor the recovery key", w.c, rs...)
	if _, err := os.Stat(pkg); err == nil {
		t.Fatal("a package was written")
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refusal wrote")
	}
}
