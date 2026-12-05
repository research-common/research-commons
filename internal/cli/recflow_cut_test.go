package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// keepCutWorld is a recovery in progress for keep-and-cut: the identity with n grants to delegates (each with one act
// under it), the successor's succession and the recovery (last_good the root's tip: every grant kept), and the
// handover's package prepared (not yet signed).
type keepCutWorld struct {
	*recflowWorld
	grants, acts []string
	delegates    []string // key files
	handoverPkg  string
	dir          string
}

func newKeepCutWorld(t *testing.T, n int) *keepCutWorld {
	t.Helper()
	w := &keepCutWorld{recflowWorld: newRecflowWorld(t), dir: t.TempDir()}
	w.grants, w.acts, w.delegates = []string{w.grant}, []string{w.act("act-0")}, []string{w.D}
	for i := 1; i < n; i++ {
		f, s := recflowFile(t, wire.AlgEd25519)
		content := filepath.Join(t.TempDir(), "c")
		os.WriteFile(content, []byte("first "+itoa(i)), 0o644)
		d0 := firstID(t, w.ok(f, "publish", "--kind", "authored", "--content", content, "--licence", "CC0-1.0", "--ts", pkg2TS))
		g := firstID(t, w.ok(w.R, "identity", "grant", "--identity", w.ident, "--delegate", s, "--delegate-inception", d0, "--permissions", anyContentPerm, "--ts", pkg2TS))
		a := filepath.Join(t.TempDir(), "a")
		os.WriteFile(a, []byte("act "+itoa(i)), 0o644)
		act := firstID(t, w.ok(f, "publish", "--kind", "authored", "--content", a, "--licence", "CC0-1.0", "--as", w.ident, "--grant", g, "--no-holds", "--ts", pkg2TS))
		w.grants, w.acts, w.delegates = append(w.grants, g), append(w.acts, act), append(w.delegates, f)
	}
	tip := recflowTip(t, w.recflowWorld, w.r)
	w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec := recflowStatement(t, w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	w.handoverPkg = filepath.Join(w.dir, "handover.pkg")
	if r := w.run("", "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS, "--prepare", w.handoverPkg, "--signer", w.r); r.code != ExitOK {
		t.Fatalf("handover --prepare: %d %s", r.code, r.stdout)
	}
	return w
}

// prepareCut prepares a cut of grant i under the handover (after the package after, "" for the first) and returns
// the package path.
func (w *keepCutWorld) prepareCut(name string, i int, after string) (string, result) {
	p := filepath.Join(w.dir, name+".pkg")
	args := []string{"identity", "cut", "--identity", w.ident, "--grant", w.grants[i], "--last-good", "none", "--reason", "key_compromise",
		"--ts", pkg2TS, "--prepare", p, "--signer", w.r2, "--under", w.handoverPkg}
	if after != "" {
		args = append(args, "--after", after)
	}
	return p, w.run("", args...)
}

// sign signs a package with key on a machine with no store and returns the signature file.
func (w *keepCutWorld) sign(pkg, key string) string {
	w.t.Helper()
	out := pkg + ".sig"
	os.Remove(out)
	if r := newSigningMachine(w.t).run("key", "sign", "--package", pkg, "--key", key, "--out", out, "--json"); r.code != ExitOK {
		w.t.Fatalf("key sign %s: %d %s", pkg, r.code, r.stdout)
	}
	return out
}

func (w *keepCutWorld) complete(hsig string, cuts ...string) result {
	args := []string{"identity", "handover", "--complete", w.handoverPkg, "--signature", hsig}
	for i := 0; i+1 < len(cuts); i += 2 {
		args = append(args, "--cut", cuts[i], "--cut-signature", cuts[i+1])
	}
	return w.run("", args...)
}

// TestRecflowKeepAndCut: C-core-201 (PKG-51). A cut prepared --under the handover package, signed by the new root,
// given to the handover's --complete: one write appends the handover and the cut; the cut grant's act stops counting,
// another kept grant's act keeps counting at generation 1. With the cut's signature wrong, or a cut of a grant
// outside the kept prefix: exit 2 or 1, nothing appended, the handover included.
func TestRecflowKeepAndCut(t *testing.T) {
	conformance.Covers(t, "C-core-201")
	w := newKeepCutWorld(t, 2)
	cut, r := w.prepareCut("cut0", 0, "")
	if r.code != ExitOK || !strings.Contains(r.stdout, "prepared under a handover") {
		t.Fatalf("cut --prepare --under: %d %s%s", r.code, r.stdout, r.stderr)
	}
	csig := w.sign(cut, w.R2)
	hsig := w.sign(w.handoverPkg, w.R)
	// the cut's signature wrong (signed by another key): exit 2, nothing appended
	before := storeFiles(t, w.store)
	bad := recflowSpoil(t, csig)
	if r := w.complete(hsig, cut, bad); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "signature-does-not-verify") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("wrong cut signature: %d %s", r.code, r.stdout)
	}
	// one write: the handover and the cut
	r = w.complete(hsig, cut, csig)
	if r.code != ExitOK || !strings.Contains(r.stdout, "one_write") {
		t.Fatalf("complete with the cut: %d %s%s", r.code, r.stdout, r.stderr)
	}
	o := jsonOf(t, r)
	sts, _ := o.Members["statements"].(canon.Array)
	if len(sts) != 2 {
		t.Fatalf("want the handover and the cut in one unit, got %d statements: %s", len(sts), r.stdout)
	}
	recs := recflowJournalRecords(t, w.store)
	if len(recs) == 0 || recs[len(recs)-1] != 2 {
		t.Fatalf("the last journal record commits %d statements, want 2 (handover + cut)", recs[len(recs)-1])
	}
	if s, gen, _, _ := recflowEval(t, w.store, w.acts[0]); s == "eligible" || gen != 1 {
		t.Fatalf("the cut grant's act: %s at generation %d", s, gen)
	}
	if s, gen, _, _ := recflowEval(t, w.store, w.acts[1]); s != "eligible" || gen != 1 {
		t.Fatalf("the kept grant's act: %s at generation %d", s, gen)
	}

	// a grant outside the kept prefix: last_good before the second grant voids it, and a cut of it is refused
	v := newKeepCutWorldLG(t)
	_, r = v.prepareCut("cutvoid", 1, "")
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "grant-voided-by-recovery") {
		t.Fatalf("cut of a voided grant, --prepare: %d %s", r.code, r.stdout)
	}
}

// newKeepCutWorldLG is a keep-and-cut world with two grants whose recovery keeps only the first (last_good = the
// first grant), so the second is voided by the recovery.
func newKeepCutWorldLG(t *testing.T) *keepCutWorld {
	t.Helper()
	w := &keepCutWorld{recflowWorld: newRecflowWorld(t), dir: t.TempDir()}
	f, s := recflowFile(t, wire.AlgEd25519)
	content := filepath.Join(t.TempDir(), "c")
	os.WriteFile(content, []byte("first"), 0o644)
	d0 := firstID(t, w.ok(f, "publish", "--kind", "authored", "--content", content, "--licence", "CC0-1.0", "--ts", pkg2TS))
	g := firstID(t, w.ok(w.R, "identity", "grant", "--identity", w.ident, "--delegate", s, "--delegate-inception", d0, "--permissions", anyContentPerm, "--ts", pkg2TS))
	w.grants = []string{w.grant, g}
	w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec := recflowStatement(t, w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", w.grant, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	w.handoverPkg = filepath.Join(w.dir, "handover.pkg")
	if r := w.run("", "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS, "--prepare", w.handoverPkg, "--signer", w.r); r.code != ExitOK {
		t.Fatalf("handover --prepare: %d %s", r.code, r.stdout)
	}
	return w
}

// recflowJournalRecords is the number of statements each committed operation appended, in commit order, read from
// the store's operation history (one line per finished journal record).
func recflowJournalRecords(t *testing.T, store string) []int {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(store, "journal", "history.jsonl"))
	if err != nil {
		t.Fatalf("no operation history: %v", err)
	}
	var out []int
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		v, err := canon.Parse([]byte(l))
		o, ok := v.(*canon.Object)
		if err != nil || !ok {
			t.Fatalf("history line unreadable: %s", l)
		}
		sts, _ := o.Members["statements"].(canon.Array)
		out = append(out, len(sts))
	}
	return out
}

// TestRecflowCutUnderNeverCompleted: C-core-205 (PKG-55). A cut prepared --under a handover package and signed by
// the new root, with the handover never completed: held (delivered to a store), it changes no answer: the act under
// the grant it names still counts.
func TestRecflowCutUnderNeverCompleted(t *testing.T) {
	conformance.Covers(t, "C-core-205")
	w := newKeepCutWorld(t, 1)
	cut, r := w.prepareCut("cut0", 0, "")
	if r.code != ExitOK {
		t.Fatalf("prepare: %d %s", r.code, r.stdout)
	}
	csig := w.sign(cut, w.R2)
	pkg, _ := readJSONFile(cut, "test")
	env := pkg.Members["envelope"].(*canon.Object)
	sig, _ := os.ReadFile(csig)
	full := &canon.Object{Keys: append(append([]string{}, env.Keys...), "sig"), Members: map[string]canon.Value{"sig": canon.String(strings.TrimSpace(string(sig)))}}
	for k, v := range env.Members {
		full.Members[k] = v
	}
	before, _, _, _ := recflowEval(t, w.store, w.acts[0])
	deliverLines(t, w.store, canon.Encode(full))
	after, gen, _, _ := recflowEval(t, w.store, w.acts[0])
	if before != "eligible" || after != "eligible" || gen != 0 {
		t.Fatalf("the act before %s, after the orphan cut %s (generation %d)", before, after, gen)
	}
}

// TestRecflowCutUnderUnsigned: C-core-206 (PKG-56). identity cut --prepare --under a handover package not yet signed
// by the root, naming (a) a grant the recovery voids: refused at prepare, exit 1, nothing written; (b) a grant the
// kept prefix keeps: a package is written.
func TestRecflowCutUnderUnsigned(t *testing.T) {
	conformance.Covers(t, "C-core-206")
	w := newKeepCutWorldLG(t)
	before := storeFiles(t, w.store)
	p, r := w.prepareCut("void", 1, "")
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "grant-voided-by-recovery") || !strings.Contains(r.stdout, w.grants[1]) {
		t.Fatalf("(a): %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(p); err == nil || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("(a): something was written")
	}
	p, r = w.prepareCut("kept", 0, "")
	if r.code != ExitOK {
		t.Fatalf("(b): %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("(b): no package")
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("(b): the store changed")
	}
	// and a cut --under by a key that is not the new root
	other := filepath.Join(w.dir, "other.pkg")
	r = w.run("", "identity", "cut", "--identity", w.ident, "--grant", w.grants[0], "--last-good", "none", "--reason", "x", "--ts", pkg2TS,
		"--prepare", other, "--signer", w.r, "--under", w.handoverPkg)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "not-successor-root") {
		t.Fatalf("cut --under by the old root: %d %s", r.code, r.stdout)
	}
}

// TestRecflowThreeCuts: C-core-207 (PKG-57). Three cuts prepared under one handover, chained; the second cut's
// signature wrong at the handover's --complete: nothing appended. After the second and third are prepared and signed
// again, one write appends the handover and all three.
func TestRecflowThreeCuts(t *testing.T) {
	conformance.Covers(t, "C-core-207")
	w := newKeepCutWorld(t, 3)
	c1, r := w.prepareCut("c1", 0, "")
	if r.code != ExitOK {
		t.Fatalf("c1: %d %s", r.code, r.stdout)
	}
	c2, r := w.prepareCut("c2", 1, c1)
	if r.code != ExitOK {
		t.Fatalf("c2: %d %s", r.code, r.stdout)
	}
	c3, r := w.prepareCut("c3", 2, c2)
	if r.code != ExitOK {
		t.Fatalf("c3: %d %s", r.code, r.stdout)
	}
	hsig := w.sign(w.handoverPkg, w.R)
	s1, s3 := w.sign(c1, w.R2), w.sign(c3, w.R2)
	wrong := recflowSpoil(t, w.sign(c2, w.R2)) // the second cut's signature altered
	before := storeFiles(t, w.store)
	r = w.complete(hsig, c1, s1, c2, wrong, c3, s3)
	if r.code != ExitDidNotStart || !strings.Contains(r.stdout, "signature-does-not-verify") || !strings.Contains(r.stdout, "cut 2") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a wrong second signature: %d %s", r.code, r.stdout)
	}
	// the second and third prepared and signed again (a changed plan: the second now keeps another reason)
	c2b := filepath.Join(w.dir, "c2b.pkg")
	r = w.run("", "identity", "cut", "--identity", w.ident, "--grant", w.grants[1], "--last-good", "none", "--reason", "superseded", "--ts", pkg2TS,
		"--prepare", c2b, "--signer", w.r2, "--under", w.handoverPkg, "--after", c1)
	if r.code != ExitOK {
		t.Fatalf("c2 again: %d %s", r.code, r.stdout)
	}
	c3b, r := w.prepareCut("c3b", 2, c2b)
	if r.code != ExitOK {
		t.Fatalf("c3 again: %d %s", r.code, r.stdout)
	}
	// the old third cut, chained on the old second, is refused with the new second (the cuts chain)
	before = storeFiles(t, w.store)
	r = w.complete(hsig, c1, s1, c2b, w.sign(c2b, w.R2), c3, s3)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "do not chain") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a third cut chained on a replaced second: %d %s", r.code, r.stdout)
	}
	r = w.complete(hsig, c1, s1, c2b, w.sign(c2b, w.R2), c3b, w.sign(c3b, w.R2))
	if r.code != ExitOK {
		t.Fatalf("complete with three cuts: %d %s%s", r.code, r.stdout, r.stderr)
	}
	recs := recflowJournalRecords(t, w.store)
	if len(recs) == 0 || recs[len(recs)-1] != 4 {
		t.Fatalf("the last journal record commits %d statements, want 4 (handover + 3 cuts)", recs[len(recs)-1])
	}
	for i, a := range w.acts {
		if s, _, _, _ := recflowEval(t, w.store, a); s == "eligible" {
			t.Fatalf("act %d under a cut grant still counts", i)
		}
	}
}

// recflowSpoil writes a copy of the signature file with one hex digit changed and returns its path.
func recflowSpoil(t *testing.T, sigFile string) string {
	t.Helper()
	b, _ := os.ReadFile(sigFile)
	sb := []byte(strings.TrimSpace(string(b)))
	if sb[10] == 'a' {
		sb[10] = 'b'
	} else {
		sb[10] = 'a'
	}
	out := sigFile + ".spoiled"
	os.WriteFile(out, append(sb, '\n'), 0o644)
	return out
}

// TestRecflowCutNotBySuccessor: C-core-223. A cut given to the handover's --complete that is signed by a key other
// than the recovery's new root is refused, exit 1 (cut-not-by-successor); nothing is appended, the handover included.
// identity cut --prepare --under refuses such a signer (not-successor-root), so the package is made by hand: the new
// root's prepared cut, the same body and position, under another key.
func TestRecflowCutNotBySuccessor(t *testing.T) {
	conformance.Covers(t, "C-core-223")
	w := newKeepCutWorld(t, 2)
	good, r := w.prepareCut("cut0", 0, "")
	if r.code != ExitOK {
		t.Fatalf("cut --prepare --under: %d %s", r.code, r.stdout)
	}
	gp, _ := readJSONFile(good, "test")
	gst, err := wire.CheckUnsigned(gp.Members["envelope"].(*canon.Object))
	if err != nil {
		t.Fatal(err)
	}
	// the other key has a log here (a key with none makes the handover's second writer lock wait out its timeout:
	// a first write of a key takes statements/ exclusively, and the handover already holds it shared)
	other, _ := recflowFile(t, wire.AlgEIP191)
	content := filepath.Join(t.TempDir(), "c")
	os.WriteFile(content, []byte("another key's line"), 0o644)
	w.ok(other, "publish", "--kind", "authored", "--content", content, "--licence", "CC0-1.0", "--ts", pkg2TS)
	ok, prob := loadKey(other, "test")
	if prob != nil {
		t.Fatal(prob)
	}
	d := wire.Draft{RC: gst.RC, Kind: gst.Kind, Seq: gst.Seq, Prev: gst.Prev, TS: pkg2TS, Crit: gst.Crit, Body: gst.Body}
	p := filepath.Join(w.dir, "foreign.pkg")
	writePkg(t, p, buildPkg(t, 1, d, ok.Key, nil))
	csig := w.sign(p, other)
	hsig := w.sign(w.handoverPkg, w.R)
	before := storeFiles(t, w.store)
	c := w.complete(hsig, p, csig)
	if c.code != exitWriterRefused || !strings.Contains(c.stdout, "cut-not-by-successor") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a cut by another key under the handover: %d %s%s", c.code, c.stdout, c.stderr)
	}
}

// TestRecflowDirectCutBySuccessor: C-core-224. After a completed recovery that kept the old root's grant, a bare
// identity cut (no --under) signed by the successor root is appended, and the delegate's act after last_good stops
// counting; the same cut by the old root is refused, exit 1 (not-identity-root), nothing written.
func TestRecflowDirectCutBySuccessor(t *testing.T) {
	conformance.Covers(t, "C-core-224")
	w := newRecflowWorld(t)
	act := w.act("act-1")
	tip := recflowTip(t, w, w.r)
	w.succession()
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if status, gen, _, _ := recflowEval(t, w.store, act); status != "eligible" || gen != 1 {
		t.Fatalf("before the cut: %s at generation %d", status, gen)
	}
	cut := []string{"identity", "cut", "--identity", w.ident, "--grant", w.grant, "--last-good", "none", "--reason", "key_compromise", "--ts", pkg2TS}
	before := storeFiles(t, w.store)
	if r := w.run(w.R, cut...); r.code != exitWriterRefused || !strings.Contains(r.stdout, "not-identity-root") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a cut by the old root after the recovery: %d %s%s", r.code, r.stdout, r.stderr)
	}
	id := firstID(t, w.ok(w.R2, cut...))
	st, err := wire.NewIdentityReader().Read(mustStoreStatements(t, w.store)[id])
	if err != nil || st.Signer != w.r2 || st.Kind != "identity_cut" {
		t.Fatalf("the cut is not held as the successor's line: %v %+v", err, st)
	}
	if status, _, _, _ := recflowEval(t, w.store, act); status == "eligible" {
		t.Fatalf("the act still counts after the successor's cut: %s", status)
	}
}

// TestRecflowGrantByCurrentRoot: C-core-229. identity grant for a recoverable-root identity is the current root's:
// before any recovery the inception's key grants; with a recovery held and not handed over it still grants, with a
// warning that the handover voids the grant; after the handover the successor grants and a delegate's act under
// that grant reads eligible at generation 1, while the replaced root, the recovery key and a stranger's key are
// refused, exit 1 (not-identity-root), nothing written. After a second recovery the first successor is refused too.
// A closed identity's grant is refused. A fixed-root identity is unchanged.
func TestRecflowGrantByCurrentRoot(t *testing.T) {
	conformance.Covers(t, "C-core-229")
	w := newRecflowWorld(t)
	wf, ws := recflowFile(t, wire.AlgEd25519)
	w0 := firstID(t, w.ok(wf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "w0", "first line"), "--licence", "CC0-1.0", "--ts", pkg2TS))
	grant := func(ident string) []string {
		return []string{"identity", "grant", "--identity", ident, "--delegate", ws, "--delegate-inception", w0, "--permissions", anyContentPerm, "--ts", pkg2TS}
	}
	refused := func(what, key string, args []string) {
		t.Helper()
		before := storeFiles(t, w.store)
		if r := w.run(key, args...); r.code != exitWriterRefused || !strings.Contains(r.stdout, "not-identity-root") || !sameFiles(before, storeFiles(t, w.store)) {
			t.Fatalf("%s: %d %s%s", what, r.code, r.stdout, r.stderr)
		}
	}
	// generation 0, no recovery: the successor-to-be (it has a succession line) is not the root yet
	tip := recflowTip(t, w, w.r)
	w.succession()
	refused("the successor before the handover", w.R2, grant(w.ident))
	// a recovery held, not handed over: the root still grants, warned
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
	mid := w.ok(w.R, grant(w.ident)...)
	if wv := mid.Members["warnings"]; wv == nil || !strings.Contains(string(canon.Encode(wv)), rec) {
		t.Fatalf("mid-recovery grant carries no warning naming the recovery: %s", canon.Encode(mid))
	}
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	// generation 1
	refused("the replaced root", w.R, grant(w.ident))
	refused("the recovery key", w.C, grant(w.ident))
	stranger, _ := recflowFile(t, wire.AlgEd25519)
	refused("a stranger's key", stranger, grant(w.ident))
	g := w.ok(w.R2, grant(w.ident)...)
	if g.Members["warnings"] != nil {
		t.Fatalf("the current root's grant is warned about: %s", canon.Encode(g))
	}
	gid := string(g.Members["grant"].(canon.String))
	act := firstID(t, w.ok(wf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "w1", "an act"), "--licence", "CC0-1.0", "--as", w.ident, "--grant", gid, "--no-holds", "--ts", pkg2TS))
	if status, gen, _, _ := recflowEval(t, w.store, act); status != "eligible" || gen != 1 {
		t.Fatalf("an act under the successor's grant: %s at generation %d", status, gen)
	}
	// the mid-recovery grant is outside the kept prefix: an act under it is refused by the writer's own reading
	midID := string(mid.Members["grant"].(canon.String))
	if r := w.run(wf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "w2", "x"), "--licence", "CC0-1.0", "--as", w.ident, "--grant", midID, "--no-holds", "--ts", pkg2TS); r.code == ExitOK {
		t.Fatalf("an act under the voided mid-recovery grant was signed: %s", r.stdout)
	}
	// a second recovery: R2 → R3 by C2; then R2 is refused and R3 grants
	r3f, r3 := recflowFile(t, wire.AlgEIP191)
	_, c3 := recflowFile(t, wire.AlgEd25519)
	w.ok(r3f, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec2 := recflowStatement(t, w.ok(w.C2, "identity", "recover", "--identity", w.ident, "--last-good", recflowTip(t, w, w.r2), "--successor", r3, "--next", c3, "--backed-up", "--ts", pkg2TS))
	w.ok(w.R2, "identity", "handover", "--identity", w.ident, "--recovery", rec2, "--ts", pkg2TS)
	refused("the first successor after a second recovery", w.R2, grant(w.ident))
	refused("the first root after a second recovery", w.R, grant(w.ident))
	// the third root grants another delegate
	xf, xs := recflowFile(t, wire.AlgEd25519)
	x0 := firstID(t, w.ok(xf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "x0", "first"), "--licence", "CC0-1.0", "--ts", pkg2TS))
	g3 := w.ok(r3f, "identity", "grant", "--identity", w.ident, "--delegate", xs, "--delegate-inception", x0, "--permissions", anyContentPerm, "--ts", pkg2TS)
	act3 := firstID(t, w.ok(xf, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "x1", "act"), "--licence", "CC0-1.0", "--as", w.ident,
		"--grant", string(g3.Members["grant"].(canon.String)), "--no-holds", "--ts", pkg2TS))
	if status, gen, _, _ := recflowEval(t, w.store, act3); status != "eligible" || gen != 2 {
		t.Fatalf("an act under the third root's grant: %s at generation %d", status, gen)
	}

	// a closed identity: nobody grants
	cw := newRecflowWorld(t)
	crec := recflowStatement(t, cw.ok(cw.C, "identity", "recover", "--identity", cw.ident, "--last-good", recflowTip(t, cw, cw.r), "--close", "--ts", pkg2TS))
	cw.ok(cw.R, "identity", "handover", "--identity", cw.ident, "--recovery", crec, "--ts", pkg2TS)
	cbefore := storeFiles(t, cw.store)
	if r := cw.run(cw.R, "identity", "grant", "--identity", cw.ident, "--delegate", ws, "--delegate-inception", w0, "--permissions", anyContentPerm, "--ts", pkg2TS); r.code != exitWriterRefused ||
		!strings.Contains(r.stdout, "identity-closed") || !sameFiles(cbefore, storeFiles(t, cw.store)) {
		t.Fatalf("a grant of a closed identity: %d %s", r.code, r.stdout)
	}

	// a fixed-root identity: its root grants, another key is refused, as before
	ff, _ := recflowFile(t, wire.AlgEd25519)
	fid := firstID(t, w.ok(ff, "identity", "new", "--profile", wire.FixedRootProfile, "--ts", pkg2TS))
	refused("another key, fixed-root", w.R2, grant(fid))
	if o := w.ok(ff, grant(fid)...); o.Members["warnings"] != nil {
		t.Fatalf("fixed-root grant: %s", canon.Encode(o))
	}
}

// TestRecflowGrantPackage: C-core-229, through the package. After a completed recovery, identity grant --prepare
// --signer for the successor writes a package that, signed on a machine with no store and completed, is held as the
// successor's valid grant; --prepare for the replaced root is refused, exit 1, with no package. A grant
// package prepared for the root BEFORE the handover is refused at --complete after it: as stale (the handover moved
// the root's log), and, forked on purpose with --prev, because that root no longer administers the identity.
func TestRecflowGrantPackage(t *testing.T) {
	conformance.Covers(t, "C-core-229")
	build := func() (*recflowWorld, []string, string) {
		w := newRecflowWorld(t)
		_, ws := recflowFile(t, wire.AlgEd25519)
		args := []string{"identity", "grant", "--identity", w.ident, "--delegate", ws, "--delegate-inception", strings.Repeat("c", 64), "--permissions", anyContentPerm, "--ts", pkg2TS}
		return w, args, recflowTip(t, w, w.r)
	}
	recoverIt := func(w *recflowWorld, tip string) {
		w.succession()
		rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
		w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	}
	w, args, tip := build()
	// prepared for the root before the recovery, signed, and completed only after the handover
	early := filepath.Join(t.TempDir(), "early.pkg")
	if r := w.run("", append(slices.Clone(args), "--prepare", early, "--signer", w.r)...); r.code != ExitOK {
		t.Fatalf("prepare before the recovery: %d %s", r.code, r.stdout)
	}
	esig := filepath.Join(t.TempDir(), "early.sig")
	if r := newSigningMachine(t).run("key", "sign", "--package", early, "--key", w.R, "--out", esig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	recoverIt(w, tip)
	before := storeFiles(t, w.store)
	// (the handover moved the root's log, so the package is stale first; forking on purpose with --prev reaches the
	// root check, which is what must hold)
	if r := w.run("", "identity", "grant", "--complete", early, "--signature", esig); r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a grant prepared for the replaced root, completed after the handover: %d %s", r.code, r.stdout)
	}
	if r := w.run("", "identity", "grant", "--complete", early, "--signature", esig, "--prev", tip); r.code != exitWriterRefused || !strings.Contains(r.stdout, "not-identity-root") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("the same with --prev naming the prepared line: %d %s", r.code, r.stdout)
	}
	// --prepare for the replaced root: refused, no package
	old := filepath.Join(t.TempDir(), "old.pkg")
	if r := w.run("", append(slices.Clone(args), "--prepare", old, "--signer", w.r)...); r.code != exitWriterRefused || !strings.Contains(r.stdout, "not-identity-root") {
		t.Fatalf("--prepare for the replaced root: %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("a package was written for the replaced root")
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("a refused --prepare wrote")
	}
	// the successor through the package, and directly in a twin store with the same keys and inputs
	id, _ := w.prepSignComplete(w.R2, w.r2, args...)
	st, err := wire.NewIdentityReader().Read(mustStoreStatements(t, w.store)[id])
	if err != nil || st.Signer != w.r2 || st.Kind != "identity_grant" || st.Status != wire.Valid {
		t.Fatalf("the completed grant: %v %+v", err, st)
	}
}
