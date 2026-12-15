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

// ordinaryBy is an ordinary statement (authored) signed with key file key in w's store.
func (w *recflowWorld) ordinaryBy(key, name string) result {
	return w.run(key, "publish", "--kind", "authored", "--content", drillWrite(w.t, w.t.TempDir(), name, name), "--licence", "CC0-1.0", "--ts", pkg2TS)
}

// recover runs the whole recovery of the world's identity to its successor R2 (succession, recovery, handover).
func (w *recflowWorld) recover(lastGood string) {
	w.t.Helper()
	w.succession()
	rec := recflowStatement(w.t, w.ok(w.C, w.recoverArgs(lastGood)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
}

// TestSuccessorRootOrdinaryLineRefused: C-core-231. A successor root is an identity's root by its own first line, its
// identity_succession: every writer path refuses an ordinary statement by it (exit 1, nothing written, the identity
// named), from the succession on and after the handover. Statements in the root vocabulary are signed. With the
// guard off the line lands, the identity's acts read unknown, and show <identity> and show <successor> name the
// line and show <replaced root> does not; a second recovery, replacing the successor with a last good line before it,
// restores the identity, as show says.
func TestSuccessorRootOrdinaryLineRefused(t *testing.T) {
	conformance.Covers(t, "C-core-231")
	refused := func(w *recflowWorld, when string, r result) {
		t.Helper()
		if r.code != ExitWrong || !strings.Contains(r.stdout, "root-ordinary-line") || !strings.Contains(r.stdout, w.ident) ||
			!strings.Contains(r.stdout, "identity_succession") {
			t.Fatalf("%s: want root-ordinary-line naming the identity and the succession, got %d\n%s%s", when, r.code, r.stdout, r.stderr)
		}
	}
	w := newRecflowWorld(t)
	act := w.act("act-0")
	tip := recflowTip(t, w, w.r)

	// before any recovery names it: the key has signed its succession, and nothing else may follow it. The holder is
	// told when the line is signed (dedicated), in a dry run too, not at the first refusal.
	for _, extra := range [][]string{{"--dry-run"}, nil} {
		o := w.ok(w.R2, append([]string{"identity", "succession", "--identity", w.ident, "--ts", pkg2TS}, extra...)...)
		if d := str(o.Members["dedicated"]); !strings.Contains(d, "signs only identity statements") || !strings.Contains(d, "whether or not a recovery ever names it") {
			t.Fatalf("identity succession %v does not say the key is dedicated: %s", extra, canon.Encode(o))
		}
	}
	before := storeFiles(t, w.store)
	refused(w, "a successor before the recovery", w.ordinaryBy(w.R2, "early"))
	// The package route (publish --prepare, gc --release) asks the same function with its own "nothing was done"
	// text. A bare authored has no package route, so the shared check is asked directly here; the route itself is
	// exercised for an inception's signer in TestPackage2BareRebuild ("became a root").
	if prob := rootLineRefused(mustStore(t, w.store), []*wire.Statement{{Kind: "holds", Signer: w.r2, Status: wire.Valid}}, "no package was written"); prob == nil ||
		prob.Slug != "root-ordinary-line" || prob.Peer != w.ident || !strings.Contains(prob.Detail, "no package was written") {
		t.Fatalf("the shared check does not refuse a successor's line: %+v", prob)
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refused line by a successor wrote something")
	}

	// after the handover: the successor is the root readers scan
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	before = storeFiles(t, w.store)
	refused(w, "the successor root, authored", w.ordinaryBy(w.R2, "late"))
	refused(w, "the successor root, holds", w.run(w.R2, "publish", "--kind", "holds", "--content", drillWrite(t, t.TempDir(), "h", "h"), "--ts", pkg2TS))
	refused(w, "the successor root, retracts", w.run(w.R2, "publish", "--kind", "retracts", "--of", act, "--ts", pkg2TS))
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refused line by the successor root wrote something")
	}
	// the root vocabulary is signed: a describes by the successor, and the identity still reads
	w.ok(w.R2, "publish", "--kind", "describes", "--about", w.ident, "--note", "the new root's note", "--ts", pkg2TS)
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "eligible" || gen != 1 {
		t.Fatalf("after the recovery and the successor's describes: %s at generation %d", st, gen)
	}
	for _, ref := range []string{w.ident, w.r, w.r2} {
		if r := w.run("", "show", ref); r.code != ExitOK || strings.Contains(r.stdout, "ordinary_root_lines") {
			t.Fatalf("show %s on a sound identity: %d %s", ref, r.code, r.stdout)
		}
	}

	// mutation: with the guard off the successor's line lands, and the refusal is shown to be what kept the identity
	rootLineGuard = false
	bad := w.ordinaryBy(w.R2, "landed")
	rootLineGuard = true
	if bad.code != ExitOK {
		t.Fatalf("guard off: %d %s", bad.code, bad.stdout)
	}
	badID := firstID(t, jsonOf(t, bad))
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "unknown" || gen != 1 {
		t.Fatalf("with the successor's ordinary line held: %s at generation %d, want unknown at 1", st, gen)
	}
	for _, ref := range []string{w.ident, w.r2} {
		r := w.run("", "show", ref)
		if r.code != ExitOK || !strings.Contains(r.stdout, "ordinary_root_lines") || !strings.Contains(r.stdout, badID) {
			t.Fatalf("show %s does not name the successor root's ordinary line %s: %d %s", ref, badID, r.code, r.stdout)
		}
		if h := runIn(w.store, nil, "show", ref); !strings.Contains(h.stdout, badID) || !strings.Contains(h.stdout, "commons identity recover") {
			t.Fatalf("human show %s: %s", ref, h.stdout)
		}
	}
	// the replaced root is not the one readers scan: show <old root> points at nothing
	if r := w.run("", "show", w.r); r.code != ExitOK || strings.Contains(r.stdout, "ordinary_root_lines") {
		t.Fatalf("show <replaced root> lists the successor's line: %d %s", r.code, r.stdout)
	}

	// what show says restores it: a second recovery whose last good line is before the ordinary line
	r3f, r3 := recflowFile(t, wire.AlgEIP191)
	_, c3 := recflowFile(t, wire.AlgEd25519)
	w.ok(r3f, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec2 := recflowStatement(t, w.ok(w.C2, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", r3, "--next", c3, "--backed-up", "--ts", pkg2TS))
	w.ok(w.R2, "identity", "handover", "--identity", w.ident, "--recovery", rec2, "--ts", pkg2TS)
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "eligible" || gen != 2 {
		t.Fatalf("after the second recovery: %s at generation %d, want eligible at 2", st, gen)
	}
	for _, ref := range []string{w.ident, w.r, w.r2, r3} {
		if r := w.run("", "show", ref); r.code != ExitOK || strings.Contains(r.stdout, "ordinary_root_lines") {
			t.Fatalf("show %s after the second recovery: %d %s", ref, r.code, r.stdout)
		}
	}
}

// TestReplacedRootLineNotListed: C-core-233, the other half of show. A root a recovery replaced is still refused by
// the writer (its inception is held), but a line it signs outside the kept prefix is void: the identity reads as
// before, and show lists nothing, since no reader reads the identity's acts unknown for it.
func TestReplacedRootLineNotListed(t *testing.T) {
	conformance.Covers(t, "C-core-233")
	w := newRecflowWorld(t)
	act := w.act("act-0")
	w.recover(recflowTip(t, w, w.r))
	if r := w.ordinaryBy(w.R, "old"); r.code != ExitWrong || !strings.Contains(r.stdout, "root-ordinary-line") {
		t.Fatalf("the replaced root's ordinary line: %d %s", r.code, r.stdout)
	}
	rootLineGuard = false
	r := w.ordinaryBy(w.R, "old-landed")
	rootLineGuard = true
	if r.code != ExitOK {
		t.Fatalf("guard off: %d %s", r.code, r.stdout)
	}
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "eligible" || gen != 1 {
		t.Fatalf("with the replaced root's ordinary line held: %s at generation %d, want eligible at 1", st, gen)
	}
	for _, ref := range []string{w.ident, w.r, w.r2} {
		if s := w.run("", "show", ref); s.code != ExitOK || strings.Contains(s.stdout, "ordinary_root_lines") {
			t.Fatalf("show %s lists a line no reader counts against the identity: %d %s", ref, s.code, s.stdout)
		}
	}
}

// TestRecoverNextKeyWithLog: C-core-232. identity recover refuses a next commitment to a key this store holds a line
// of (a delegate, the root being replaced, a key of another identity), given as --next or --next-commitment, signed
// directly or with --prepare: exit 1, recovery-key-has-log naming the key, nothing written. A commitment the
// identity has used and the successor's own keep their reader refusals (RR-15, RR-31). A fresh key is signed.
// With --complete, when the recovery key has signed already, the same finding is a warning and the recovery is held.
func TestRecoverNextKeyWithLog(t *testing.T) {
	conformance.Covers(t, "C-core-232")
	w := newRecflowWorld(t)
	act := w.act("act-0")
	tip := recflowTip(t, w, w.r)
	w.succession()
	of, other := recflowFile(t, wire.AlgEd25519)
	w.ok(of, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "o", "another key's line"), "--licence", "CC0-1.0", "--ts", pkg2TS)
	base := []string{"identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--backed-up", "--ts", pkg2TS}
	before := storeFiles(t, w.store)
	for name, key := range map[string]string{"a delegate": w.dk, "the root being replaced": w.r, "a key with an ordinary line": other} {
		for _, next := range [][]string{{"--next", key}, {"--next-commitment", wire.KeyCommitment(key)}} {
			r := w.run(w.C, append(append([]string{}, base...), next...)...)
			if r.code != ExitWrong || !strings.Contains(r.stdout, "recovery-key-has-log") || !strings.Contains(r.stdout, key) {
				t.Fatalf("%s as %s: want recovery-key-has-log naming the key, got %d\n%s%s", name, next[0], r.code, r.stdout, r.stderr)
			}
			pkg := filepath.Join(t.TempDir(), "r.pkg")
			r = w.run("", append(append(append([]string{}, base...), next...), "--prepare", pkg, "--signer", w.c)...)
			if r.code != ExitWrong || !strings.Contains(r.stdout, "recovery-key-has-log") {
				t.Fatalf("%s as %s, --prepare: %d\n%s%s", name, next[0], r.code, r.stdout, r.stderr)
			}
			if _, err := os.Stat(pkg); err == nil {
				t.Fatalf("%s as %s: --prepare wrote a package", name, next[0])
			}
		}
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refused next commitment wrote something (a line, or a prepared-recovery record)")
	}
	// the reader's own refusals come first and keep their names
	if r := w.run(w.C, append(append([]string{}, base...), "--next", w.r2)...); r.code != ExitWrong || !strings.Contains(r.stdout, "recovery-void") || !strings.Contains(r.stdout, "RR-31") {
		t.Fatalf("next is the successor: %d %s", r.code, r.stdout)
	}
	if r := w.run(w.C, append(append([]string{}, base...), "--next", w.c)...); r.code != ExitWrong || !strings.Contains(r.stdout, "recovery-void") || !strings.Contains(r.stdout, "RR-15") {
		t.Fatalf("next repeats the commitment in force: %d %s", r.code, r.stdout)
	}
	// a key with no line here is signed, and the recovery completes
	rec := recflowStatement(t, w.ok(w.C, append(append([]string{}, base...), "--next", w.c2)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "eligible" || gen != 1 {
		t.Fatalf("after the recovery: %s at generation %d", st, gen)
	}

	// --complete: the recovery key has signed, and it signs once. A next key that got its line between --prepare
	// and --complete is a warning naming the key, and the signed recovery is published.
	w2 := newRecflowWorld(t)
	tip2 := recflowTip(t, w2, w2.r)
	w2.succession()
	dir := t.TempDir()
	pkg := filepath.Join(dir, "r.pkg")
	w2.ok("", append(w2.recoverArgs(tip2), "--prepare", pkg, "--signer", w2.c)...)
	w2.ok(w2.C2, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "n", "the next key signs a line"), "--licence", "CC0-1.0", "--ts", pkg2TS)
	sig := filepath.Join(dir, "r.sig")
	if r := runIn(dir, nil, "key", "sign", "--package", pkg, "--key", w2.C, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	done := w2.run("", "identity", "recover", "--complete", pkg, "--signature", sig)
	if done.code != ExitOK || !strings.Contains(done.stdout, "no recovery key that works") || !strings.Contains(done.stdout, w2.c2) {
		t.Fatalf("--complete with a next key that now has a log: want exit 0 and a warning naming the key, got %d\n%s%s", done.code, done.stdout, done.stderr)
	}
	if o := jsonOf(t, done); o.Members["warnings"] == nil || recflowStatement(t, o) == "" {
		t.Fatalf("--complete: %s", done.stdout)
	}
}
