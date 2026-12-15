package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/identitymodel"
	"github.com/research-common/research-commons/internal/wire"
)

// TestIdentityNewRecoveryKeyRefusals: C-core-182. identity new --recovery refuses (exit 1, nothing written) a
// commitment to the root's own key (recovery-key-is-root) and a commitment to any key this store holds a line of
// (recovery-key-has-log): a delegate's key, another identity's root, a key with an ordinary line. --prepare of such
// an inception writes no package either (it has no package route: C-core-183). A commitment to a key with no line here is signed.
func TestIdentityNewRecoveryKeyRefusals(t *testing.T) {
	conformance.Covers(t, "C-core-182")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			root := newIDHome(t, alg)
			// another identity's root, and a worker key with an ordinary line, both held in root's store
			other := newIDHome(t, alg)
			other.ok("identity", "new", "--profile", wire.FixedRootProfile)
			worker := newIDHome(t, wire.AlgEd25519)
			worker.ok("publish", "--kind", "authored", "--content", worker.file("c0", "worker line"), "--licence", "CC0-1.0")
			root.pullFrom(other)
			root.pullFrom(worker)
			before := storeBytes(t, root.store)
			for _, bad := range []struct {
				name, key, slug string
			}{
				{"the root", root.signer, "recovery-key-is-root"},
				{"another identity's root", other.signer, "recovery-key-has-log"},
				{"a key with an ordinary line", worker.signer, "recovery-key-has-log"},
			} {
				c := wire.KeyCommitment(bad.key)
				r := root.run("identity", "new", "--recovery", c)
				if r.code != ExitWrong || !strings.Contains(r.stdout, bad.slug) || !strings.Contains(r.stdout, bad.key) {
					t.Fatalf("%s: %d %s", bad.name, r.code, r.stdout)
				}
				pp := root.file(bad.slug+".pkg", "")
				os.Remove(pp)
				r = runIn(root.store, nil, "identity", "new", "--recovery", c, "--prepare", pp, "--signer", root.signer, "--json")
				if r.code != ExitDidNotStart || !strings.Contains(r.stdout, "inception-package-unsupported") {
					t.Fatalf("%s --prepare: %d %s", bad.name, r.code, r.stdout)
				}
				if _, err := os.Stat(pp); err == nil {
					t.Fatalf("%s --prepare wrote a package", bad.name)
				}
			}
			if storeBytes(t, root.store) != before {
				t.Fatal("a refusal wrote")
			}
			root.ok("identity", "new", "--recovery", idnewCommitment(t, alg))
		})
	}
}

// TestIdentityNewRecoveryKeyIsDelegate: C-core-182. A commitment to a delegate of an identity this store holds (a
// key with a first line and a grant naming it) is refused like any key with a log.
func TestIdentityNewRecoveryKeyIsDelegate(t *testing.T) {
	conformance.Covers(t, "C-core-182")
	_, worker, _, _, _ := idSetup(t, wire.AlgEd25519, anyContentPerm)
	fresh := newIDHome(t, wire.AlgEd25519)
	fresh.pullFrom(worker)
	before := storeBytes(t, fresh.store)
	r := fresh.run("identity", "new", "--recovery", wire.KeyCommitment(worker.signer))
	if r.code != ExitWrong || !strings.Contains(r.stdout, "recovery-key-has-log") || storeBytes(t, fresh.store) != before {
		t.Fatalf("delegate: %d %s", r.code, r.stdout)
	}
}

// TestIdentityNewCommittedKeyRefusals: C-core-217. identity new (a) signs, with a warning naming the identity, an
// inception whose root key an identity this store holds commits to as its recovery key: a commitment needs only the
// key's address, so a refusal would let a stranger block the key's holder. --dry-run and a fixed-root --prepare carry
// the same warning before anything is signed. (b) A --recovery commitment that a held identity already commits to
// is signed with a warning naming that identity too (a commitment is public: anyone can copy it); a commitment whose
// key has a line here is still refused. A root and commitment no held identity names are signed with no warning.
func TestIdentityNewCommittedKeyRefusals(t *testing.T) {
	conformance.Covers(t, "C-core-217")
	w := newRecflowWorld(t)
	tip := recflowTip(t, w, w.r)
	w.succession()
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	// generation 0's key C is used (and has a line); generation 1's key C2 is in force and has none
	before := storeBytes(t, w.store)
	warned := func(what string, r result) {
		t.Helper()
		o := jsonOf(t, r)
		ws := warningsOf(o)
		if r.code != ExitOK || !strings.Contains(ws, w.ident) || !strings.Contains(ws, "recovery key") || strings.Contains(r.stdout, "root-key-is-recovery-key") {
			t.Fatalf("%s: %d %s%s", what, r.code, r.stdout, r.stderr)
		}
	}
	// --dry-run: the warning, nothing signed or written
	warned("(a) --dry-run", runIn(w.store, nil, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519), "--key", w.C2, "--dry-run", "--json"))
	if h := runIn(w.store, nil, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519), "--key", w.C2, "--dry-run"); h.code != ExitOK ||
		!strings.Contains(h.stdout, "warnings:") || !strings.Contains(h.stdout, w.ident) {
		t.Fatalf("(a) --dry-run (human): %d %s", h.code, h.stdout)
	}
	if storeBytes(t, w.store) != before {
		t.Fatal("(a) a dry run wrote")
	}
	// a fixed-root inception prepared for that key as root: the package is written, with the warning
	pp := filepath.Join(t.TempDir(), "i.pkg")
	warned("(a) --prepare", runIn(w.store, nil, "identity", "new", "--profile", wire.FixedRootProfile, "--prepare", pp, "--signer", w.c2, "--json"))
	if _, err := os.Stat(pp); err != nil {
		t.Fatal("(a) --prepare wrote no package")
	}
	if storeBytes(t, w.store) != before {
		t.Fatal("(a) --prepare wrote to the store")
	}
	// (b) the used commitment: its key signed its recovery here, so it has a log, and that refusal stands
	freshU, _ := recflowFile(t, wire.AlgEd25519)
	if r := runIn(w.store, nil, "identity", "new", "--recovery", wire.KeyCommitment(w.c), "--key", freshU, "--json"); r.code != ExitWrong ||
		!strings.Contains(r.stdout, "recovery-key-has-log") {
		t.Fatalf("(b) the used commitment: %d %s%s", r.code, r.stdout, r.stderr)
	}
	// (b) the commitment in force: --dry-run warns and writes nothing
	freshB, _ := recflowFile(t, wire.AlgEd25519)
	warned("(b) --dry-run", runIn(w.store, nil, "identity", "new", "--recovery", wire.KeyCommitment(w.c2), "--key", freshB, "--dry-run", "--json"))
	if storeBytes(t, w.store) != before {
		t.Fatal("a refusal or a dry run wrote")
	}
	// (c) a used commitment whose key has no line here (another store's recovery): signed, with the warning
	w2 := newRecflowWorld(t)
	tip2 := recflowTip(t, w2, w2.r)
	w2.succession()
	rec2 := recflowStatement(t, w2.ok(w2.C, w2.recoverArgs(tip2)...))
	w2.ok(w2.R, "identity", "handover", "--identity", w2.ident, "--recovery", rec2, "--ts", pkg2TS)
	other := drillStore(t)
	var lines [][]byte
	for _, b := range mustStoreStatements(t, w2.store) {
		if st, _ := wire.NewIdentityReader().Read(b); st != nil && st.Signer != w2.c {
			lines = append(lines, b)
		}
	}
	deliverLines(t, other, lines...)
	fresh, _ := recflowFile(t, wire.AlgEd25519)
	rc := runIn(other, nil, "identity", "new", "--recovery", wire.KeyCommitment(w2.c), "--key", fresh, "--json")
	if o := jsonOf(t, rc); rc.code != ExitOK || o.Members["committed"] != canon.Bool(true) || !strings.Contains(warningsOf(o), w2.ident) ||
		strings.Contains(rc.stdout, "recovery-key-committed") {
		t.Fatalf("(c) a used commitment whose key has no line here: %d %s", rc.code, rc.stdout)
	}
	// a fresh root and commitment are signed with no warning
	fresh, _ = recflowFile(t, wire.AlgEd25519)
	if o := w.ok(fresh, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519)); o.Members["warnings"] != nil {
		t.Fatalf("a fresh root is warned about: %s", canon.Encode(o))
	}
	// (b) for real: signed, warned, and the reader holds the inception valid
	rb := runIn(w.store, nil, "identity", "new", "--recovery", wire.KeyCommitment(w.c2), "--key", freshB, "--ts", pkg2TS, "--json")
	warned("(b) signed", rb)
	if sh := jsonOf(t, runIn(w.store, nil, "show", firstID(t, jsonOf(t, rb)), "--json")); jsonOf(t, rb).Members["committed"] != canon.Bool(true) || sh.Members["status"] != canon.String("valid") {
		t.Fatalf("(b) signed: %s", rb.stdout)
	}
	// (a) for real: signed, warned, and the reader holds the inception valid
	// (two held identities commit to that key now, the first and (b)'s: the warning names the one with the smaller id)
	r := runIn(w.store, nil, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519), "--key", w.C2, "--ts", pkg2TS, "--json")
	named := min(w.ident, firstID(t, jsonOf(t, rb)))
	if ws := warningsOf(jsonOf(t, r)); r.code != ExitOK || !strings.Contains(ws, named) || !strings.Contains(ws, "recovery key") {
		t.Fatalf("(a) signed: %d %s", r.code, r.stdout)
	}
	if o := jsonOf(t, r); o.Members["committed"] != canon.Bool(true) {
		t.Fatalf("(a) not committed: %s", r.stdout)
	}
	if sh := jsonOf(t, runIn(w.store, nil, "show", firstID(t, jsonOf(t, r)), "--json")); sh.Members["status"] != canon.String("valid") {
		t.Fatalf("(a) the inception reads %v", sh.Members["status"])
	}
}

// TestRecoveryKeyNamedByAStranger: C-core-226. A commitment needs only a key's address. A stranger's identity
// commits to the address of a key K it does not hold; in a store that holds that identity, K's holder (a) creates an
// identity with K as its root: signed with a warning, and the identity works (a grant and a delegate's act read
// eligible); (b) the stranger's identity then shows that its recovery key has a line and can never recover it;
// (c) the stranger copies a commitment the holder is about to use: the holder's identity new with it is signed with a
// warning, and the holder recovers that identity with the key and grants with its new root. Nothing the stranger
// signed changes how the holder's identities read, and the recovery does not touch the stranger's identity.
func TestRecoveryKeyNamedByAStranger(t *testing.T) {
	conformance.Covers(t, "C-core-226")
	_, worker, _, _, _ := idSetup(t, wire.AlgEd25519, anyContentPerm)
	st := worker.store
	kf, k := recflowFile(t, wire.AlgEd25519)
	sf, _ := recflowFile(t, wire.AlgEd25519)
	stranger := firstID(t, jsonOf(t, runIn(st, nil, "identity", "new", "--recovery", wire.KeyCommitment(k), "--key", sf, "--ts", pkg2TS, "--json")))
	// (a) K's holder creates an identity with K as root
	r := runIn(st, nil, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519), "--key", kf, "--ts", pkg2TS, "--json")
	o := jsonOf(t, r)
	if r.code != ExitOK || o.Members["committed"] != canon.Bool(true) || !strings.Contains(warningsOf(o), stranger) {
		t.Fatalf("(a): %d %s%s", r.code, r.stdout, r.stderr)
	}
	mine := firstID(t, o)
	wf, ws := recflowFile(t, wire.AlgEd25519)
	w0 := firstID(t, jsonOf(t, runIn(st, nil, "publish", "--kind", "authored", "--content", worker.file("w0", "a worker's first line"), "--licence", "CC0-1.0", "--key", wf, "--ts", pkg2TS, "--json")))
	g := runIn(st, nil, "identity", "grant", "--identity", mine, "--delegate", ws, "--delegate-inception", w0, "--permissions", anyContentPerm, "--key", kf, "--ts", pkg2TS, "--json")
	if g.code != ExitOK {
		t.Fatalf("(a) grant: %d %s", g.code, g.stdout)
	}
	grant := string(jsonOf(t, g).Members["grant"].(canon.String))
	a := runIn(st, nil, "publish", "--kind", "authored", "--content", worker.file("w1", "an act"), "--licence", "CC0-1.0", "--as", mine, "--grant", grant, "--key", wf, "--ts", pkg2TS, "--json")
	if a.code != ExitOK {
		t.Fatalf("(a) act: %d %s", a.code, a.stdout)
	}
	if e := idnewEvaluate(t, st, firstID(t, jsonOf(t, a))); e.Status != identitymodel.Eligible || e.Generation != 0 {
		t.Fatalf("(a) the act under the warned identity reads %+v", e)
	}
	// (b) the stranger's identity: its recovery key has a line
	sh := jsonOf(t, runIn(st, nil, "show", stranger, "--json"))
	if wv := member(sh, "identity", "warnings"); wv == nil || !strings.Contains(string(canon.Encode(wv)), "can never recover") {
		t.Fatalf("(b) show of the stranger's identity: %s", canon.Encode(sh))
	}
	// (c) the stranger copies the holder's PUBLIC commitment into an inception of its own before the holder's next
	// identity: the holder's identity new with that commitment is signed, with a warning, and recovers
	cf, ck := recflowFile(t, wire.AlgEd25519)
	s2f, _ := recflowFile(t, wire.AlgEd25519)
	stranger2 := firstID(t, jsonOf(t, runIn(st, nil, "identity", "new", "--recovery", wire.KeyCommitment(ck), "--key", s2f, "--ts", pkg2TS, "--json")))
	nf, _ := recflowFile(t, wire.AlgEd25519)
	c := runIn(st, nil, "identity", "new", "--recovery", wire.KeyCommitment(ck), "--key", nf, "--ts", pkg2TS, "--json")
	co := jsonOf(t, c)
	if c.code != ExitOK || co.Members["committed"] != canon.Bool(true) || !strings.Contains(warningsOf(co), stranger2) {
		t.Fatalf("(c): %d %s", c.code, c.stdout)
	}
	mine2 := firstID(t, co)
	n2f, n2 := recflowFile(t, wire.AlgEd25519)
	_, next := recflowFile(t, wire.AlgEd25519)
	if r := runIn(st, nil, "identity", "succession", "--identity", mine2, "--key", n2f, "--ts", pkg2TS, "--json"); r.code != ExitOK {
		t.Fatalf("(c) succession: %d %s", r.code, r.stdout)
	}
	rr := runIn(st, nil, "identity", "recover", "--identity", mine2, "--last-good", "none", "--successor", n2, "--next", next, "--backed-up", "--key", cf, "--ts", pkg2TS, "--json")
	if rr.code != ExitOK {
		t.Fatalf("(c) recover: %d %s", rr.code, rr.stdout)
	}
	ho := runIn(st, nil, "identity", "handover", "--identity", mine2, "--recovery", recflowStatement(t, jsonOf(t, rr)), "--key", nf, "--ts", pkg2TS, "--json")
	if ho.code != ExitOK {
		t.Fatalf("(c) handover: %d %s", ho.code, ho.stdout)
	}
	// the new root administers the holder's identity; the stranger's identity is still at its own root
	g2 := runIn(st, nil, "identity", "grant", "--identity", mine2, "--delegate", ws, "--delegate-inception", w0, "--permissions", anyContentPerm, "--key", n2f, "--ts", pkg2TS, "--json")
	if g2.code != ExitOK {
		t.Fatalf("(c) grant by the new root: %d %s", g2.code, g2.stdout)
	}
	a2 := runIn(st, nil, "publish", "--kind", "authored", "--content", worker.file("w2", "an act after recovery"), "--licence", "CC0-1.0", "--as", mine2,
		"--grant", string(jsonOf(t, g2).Members["grant"].(canon.String)), "--key", wf, "--ts", pkg2TS, "--json")
	if a2.code != ExitOK {
		t.Fatalf("(c) act: %d %s", a2.code, a2.stdout)
	}
	if e := idnewEvaluate(t, st, firstID(t, jsonOf(t, a2))); e.Status != identitymodel.Eligible || e.Generation != 1 {
		t.Fatalf("(c) the act after the recovery reads %+v", e)
	}
	if g := runIn(st, nil, "identity", "grant", "--identity", stranger2, "--delegate", ws, "--delegate-inception", w0, "--permissions", anyContentPerm, "--key", n2f, "--ts", pkg2TS, "--json"); g.code != ExitWrong {
		t.Fatalf("(c) the holder's new root administers the stranger's identity: %d %s", g.code, g.stdout)
	}
}

// TestRecoveryKeySpentAsRoot: C-core-227. The owner's own mistake, made where the tool cannot warn (another store):
// identity I's recovery key C signs an inception of its own. With that line held beside I: show I warns that the key
// can never recover; identity recover of I by C is refused, exit 1, nothing signed (this store's writers sign no
// recovery by a key with a line). A recovery signed where the other line is not held is a different matter: readers
// follow it (the note's §5 asks for a valid identity_recovery at seq 0, and a second seq-0 line is a fork of C's
// log, not a reason to void), so a delegate's act after it reads eligible at generation 1 with both lines held, and
// show says the key recovered the identity (spent, or held until the handover) and has another line, not that it
// "can never recover".
func TestRecoveryKeySpentAsRoot(t *testing.T) {
	conformance.Covers(t, "C-core-227")
	elsewhere := func(t *testing.T, w *recflowWorld) [][]byte {
		t.Helper()
		other := drillStore(t)
		if r := runIn(other, nil, "identity", "new", "--recovery", idnewCommitment(t, wire.AlgEd25519), "--key", w.C, "--ts", pkg2TS, "--json"); r.code != ExitOK ||
			jsonOf(t, r).Members["warnings"] != nil {
			t.Fatalf("the inception elsewhere: %d %s", r.code, r.stdout)
		}
		var lines [][]byte
		for _, b := range mustStoreStatements(t, other) {
			lines = append(lines, b)
		}
		return lines
	}
	// the line arrives BEFORE the recovery is signed
	w := newRecflowWorld(t)
	tip := recflowTip(t, w, w.r)
	w.succession()
	deliverLines(t, w.store, elsewhere(t, w)...)
	if wv := member(jsonOf(t, runIn(w.store, nil, "show", w.ident, "--json")), "identity", "warnings"); wv == nil ||
		!strings.Contains(string(canon.Encode(wv)), "can never recover") {
		t.Fatalf("show: no warning: %v", wv)
	}
	before := storeBytes(t, w.store)
	if r := w.run(w.C, w.recoverArgs(tip)...); r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || storeBytes(t, w.store) != before {
		t.Fatalf("recover by a key with a line: %d %s", r.code, r.stdout)
	}
	pkg := filepath.Join(t.TempDir(), "r.pkg")
	if r := w.run("", append(w.recoverArgs(tip), "--prepare", pkg, "--signer", w.c)...); r.code != exitWriterRefused || storeBytes(t, w.store) != before {
		t.Fatalf("recover --prepare by a key with a line: %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(pkg); err == nil {
		t.Fatal("a package was written")
	}
	// the line arrives AFTER the recovery was signed and handed over
	w2 := newRecflowWorld(t)
	tip2 := recflowTip(t, w2, w2.r)
	w2.succession()
	rec := recflowStatement(t, w2.ok(w2.C, w2.recoverArgs(tip2)...))
	w2.ok(w2.R, "identity", "handover", "--identity", w2.ident, "--recovery", rec, "--ts", pkg2TS)
	act := w2.act("after")
	if e := idnewEvaluate(t, w2.store, act); e.Status != identitymodel.Eligible || e.Generation != 1 {
		t.Fatalf("before the other line: %+v", e)
	}
	deliverLines(t, w2.store, elsewhere(t, w2)...)
	if e := idnewEvaluate(t, w2.store, act); e.Status != identitymodel.Eligible || e.Generation != 1 || len(e.Recoveries) != 1 {
		t.Fatalf("with the recovery key's other first line held: %+v", e)
	}
	// show says what the reader does: the key recovered this identity and is spent; it also has another line
	for _, r := range []result{runIn(w2.store, nil, "show", w2.ident, "--json"), runIn(w2.store, nil, "show", w2.ident)} {
		if r.code != ExitOK || strings.Contains(r.stdout, "can never recover") || !strings.Contains(r.stdout, "this key is spent") ||
			!strings.Contains(r.stdout, rec) || !strings.Contains(r.stdout, "1 other line(s)") {
			t.Fatalf("show after a recovery whose key has another first line: %d %s", r.code, r.stdout)
		}
	}
	// the same between the recovery and its handover: the handover is still what completes it, and it is signed
	w3 := newRecflowWorld(t)
	tip3 := recflowTip(t, w3, w3.r)
	w3.succession()
	rec3 := recflowStatement(t, w3.ok(w3.C, w3.recoverArgs(tip3)...))
	deliverLines(t, w3.store, elsewhere(t, w3)...)
	if r := runIn(w3.store, nil, "show", w3.ident, "--json"); r.code != ExitOK || strings.Contains(r.stdout, "can never recover") ||
		!strings.Contains(r.stdout, "a recovery by this key is held") || !strings.Contains(r.stdout, rec3) || !strings.Contains(r.stdout, "1 other line(s)") {
		t.Fatalf("show mid-recovery, the key has another first line: %d %s", r.code, r.stdout)
	}
	w3.ok(w3.R, "identity", "handover", "--identity", w3.ident, "--recovery", rec3, "--ts", pkg2TS)
	if e := idnewEvaluate(t, w3.store, w3.act("after")); e.Status != identitymodel.Eligible || e.Generation != 1 {
		t.Fatalf("an act after that handover: %+v", e)
	}
}

// TestRecoveryKeySharedByTwoIdentities: C-core-228. Two identities commit to one recovery key (each made in its own
// store, so neither identity new could see the other). In one store holding both, the first recovery by the key is
// signed and the second identity's is refused, exit 1, nothing signed. Signed in separate stores and merged, both
// recoveries are followed: a delegate's act after each reads eligible at generation 1 (§7.2: "nothing in a reader
// refuses the second").
func TestRecoveryKeySharedByTwoIdentities(t *testing.T) {
	conformance.Covers(t, "C-core-228")
	all := func(dir string) [][]byte {
		var lines [][]byte
		for _, b := range mustStoreStatements(t, dir) {
			lines = append(lines, b)
		}
		return lines
	}
	pair := func() (*recflowWorld, *recflowWorld) {
		w1 := newRecflowWorld(t)
		w2 := newRecflowWorldC(t, w1.c)
		w2.C = w1.C
		return w1, w2
	}
	// one store holds both identities and both successions
	w1, w2 := pair()
	tip1, tip2 := recflowTip(t, w1, w1.r), recflowTip(t, w2, w2.r)
	w1.succession()
	w2.succession()
	deliverLines(t, w1.store, all(w2.store)...)
	w1.ok(w1.C, w1.recoverArgs(tip1)...)
	before := storeBytes(t, w1.store)
	r := runIn(w1.store, nil, "identity", "recover", "--identity", w2.ident, "--last-good", tip2, "--successor", w2.r2, "--next", w2.c2, "--backed-up", "--ts", pkg2TS, "--key", w1.C, "--json")
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || storeBytes(t, w1.store) != before {
		t.Fatalf("the second identity's recovery by the same key, one store: %d %s", r.code, r.stdout)
	}
	// each recovered in its own store, then merged
	a, b := pair()
	var acts [2]string
	for i, w := range []*recflowWorld{a, b} {
		tip := recflowTip(t, w, w.r)
		w.succession()
		rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
		w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
		acts[i] = w.act("after")
	}
	m := drillStore(t)
	deliverLines(t, m, all(a.store)...)
	deliverLines(t, m, all(b.store)...)
	for i, id := range acts {
		if e := idnewEvaluate(t, m, id); e.Status != identitymodel.Eligible || e.Generation != 1 || len(e.Recoveries) != 1 {
			t.Fatalf("merged, identity %d: %+v", i, e)
		}
	}
}

// warningsOf is the encoded warnings member of a command's output, "" when it has none.
func warningsOf(o *canon.Object) string {
	if w := o.Members["warnings"]; w != nil {
		return string(canon.Encode(w))
	}
	return ""
}

// TestSuccessionKeyNamedByAStranger: C-core-230. identity succession with a key that ANOTHER held identity commits to
// as its recovery key is signed with a warning naming that identity (a commitment needs only the key's address), and
// the recovery that names the key completes: the key becomes the identity's root and grants. A fresh key is signed
// with no warning. A key the identity ITSELF commits to is still refused (C-core-204).
func TestSuccessionKeyNamedByAStranger(t *testing.T) {
	conformance.Covers(t, "C-core-230")
	w := newRecflowWorld(t)
	tip := recflowTip(t, w, w.r)
	kf, k := recflowFile(t, wire.AlgEIP191)
	sf, _ := recflowFile(t, wire.AlgEd25519)
	stranger := firstID(t, w.ok(sf, "identity", "new", "--recovery", wire.KeyCommitment(k), "--ts", pkg2TS))
	// --dry-run: the warning, nothing written
	before := storeBytes(t, w.store)
	d := w.run(kf, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS, "--dry-run")
	if d.code != ExitOK || !strings.Contains(warningsOf(jsonOf(t, d)), stranger) || storeBytes(t, w.store) != before {
		t.Fatalf("--dry-run: %d %s", d.code, d.stdout)
	}
	r := w.run(kf, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	o := jsonOf(t, r)
	if r.code != ExitOK || o.Members["committed"] != canon.Bool(true) || !strings.Contains(warningsOf(o), stranger) || strings.Contains(warningsOf(o), w.ident) {
		t.Fatalf("succession by a key a stranger's identity commits to: %d %s", r.code, r.stdout)
	}
	rec := recflowStatement(t, w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", k, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if status, gen, _, _ := recflowEval(t, w.store, w.act("after")); status != "eligible" || gen != 1 {
		t.Fatalf("an act after the recovery to that key: %s at generation %d", status, gen)
	}
	xf, xs := recflowFile(t, wire.AlgEd25519)
	x0 := firstID(t, w.ok(xf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "x0", "first"), "--licence", "CC0-1.0", "--ts", pkg2TS))
	w.ok(kf, "identity", "grant", "--identity", w.ident, "--delegate", xs, "--delegate-inception", x0, "--permissions", anyContentPerm, "--ts", pkg2TS)
	// a fresh key: no warning
	w2 := newRecflowWorld(t)
	if o := w2.ok(w2.R2, "identity", "succession", "--identity", w2.ident, "--ts", pkg2TS); o.Members["warnings"] != nil {
		t.Fatalf("a fresh successor is warned about: %s", canon.Encode(o))
	}
	// the identity's own committed key: refused as before, and not turned into the warning
	if r := w2.run(w2.C, "identity", "succession", "--identity", w2.ident, "--ts", pkg2TS); r.code != exitWriterRefused || !strings.Contains(r.stdout, "successor-committed-recovery-key") {
		t.Fatalf("the identity's own recovery key as successor: %d %s", r.code, r.stdout)
	}
}
