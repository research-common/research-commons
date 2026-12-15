package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// recflowWorld is one store holding a recoverable-root identity: its root R (a key file), its recovery key C, the
// successor root R2 and the next recovery key C2 (key files), and a delegate D with a grant.
//
// Everything goes through the command line, the inception included (identity new --recovery).
type recflowWorld struct {
	t                *testing.T
	store            string
	R, C, R2, C2, D  string // key files
	r, c, r2, c2, dk string // signers
	ident            string
	grant            string
}

func recflowFile(t *testing.T, alg string) (string, string) { return newKeyFile(t, t.TempDir(), alg) }

func newRecflowWorld(t *testing.T) *recflowWorld { return newRecflowWorldC(t, "") }

// newRecflowWorldC is newRecflowWorld whose inception commits to recovery key c ("" for the world's own key file C).
func newRecflowWorldC(t *testing.T, c string) *recflowWorld {
	t.Helper()
	w := &recflowWorld{t: t, store: drillStore(t)}
	w.R, w.r = recflowFile(t, wire.AlgEIP191)
	w.C, w.c = recflowFile(t, wire.AlgEd25519)
	w.R2, w.r2 = recflowFile(t, wire.AlgEIP191)
	w.C2, w.c2 = recflowFile(t, wire.AlgEd25519)
	w.D, w.dk = recflowFile(t, wire.AlgEd25519)
	if c != "" {
		w.C, w.c = "", c
	}
	// the identity: identity new --recovery, signed with the root's key file
	w.ident = firstID(t, w.ok(w.R, "identity", "new", "--recovery", wire.KeyCommitment(w.c), "--ts", pkg2TS))
	if inc, _ := wire.NewIdentityReader().Read(mustStoreStatements(t, w.store)[w.ident]); inc == nil || wire.InceptionCommitment(inc) != wire.KeyCommitment(w.c) {
		t.Fatalf("identity new --recovery did not write the recoverable inception")
	}
	// the delegate's first line, and the root's grant to it
	content := filepath.Join(t.TempDir(), "c0")
	os.WriteFile(content, []byte("delegate first line"), 0o644)
	d0 := w.ok(w.D, "publish", "--kind", "authored", "--content", content, "--licence", "CC0-1.0", "--ts", pkg2TS)
	w.grant = firstID(t, w.ok(w.R, "identity", "grant", "--identity", w.ident, "--delegate", w.dk, "--delegate-inception", firstID(t, d0),
		"--permissions", anyContentPerm, "--ts", pkg2TS))
	return w
}

func (w *recflowWorld) run(key string, args ...string) result {
	if key != "" {
		args = append(args, "--key", key)
	}
	return runIn(w.store, nil, append(args, "--json")...)
}

func (w *recflowWorld) ok(key string, args ...string) *canon.Object {
	w.t.Helper()
	r := w.run(key, args...)
	if r.code != ExitOK {
		w.t.Fatalf("%v: %d\n%s%s", args, r.code, r.stdout, r.stderr)
	}
	return jsonOf(w.t, r)
}

// storeFiles is every file under the store (path → bytes): what "nothing written" is checked against.
func storeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := os.ReadFile(p)
			out[p] = string(b)
		}
		return nil
	})
	return out
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

// succession signs R2's identity_succession and returns its id.
func (w *recflowWorld) succession() string {
	return recflowStatement(w.t, w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS))
}

func recflowStatement(t *testing.T, o *canon.Object) string {
	t.Helper()
	if s, ok := o.Members["statement"].(canon.String); ok {
		return string(s)
	}
	return firstID(t, o)
}

// recoverArgs are identity recover's options for a recovery naming R2 and C2.
func (w *recflowWorld) recoverArgs(lastGood string, extra ...string) []string {
	return append([]string{"identity", "recover", "--identity", w.ident, "--last-good", lastGood, "--successor", w.r2, "--next", w.c2,
		"--backed-up", "--ts", pkg2TS}, extra...)
}

// TestRecflowRecoverRefusals: C-core-196 (PKG-46), C-core-203 (PKG-53), C-core-204 (PKG-54). identity recover
// refuses, before the recovery key signs and with nothing written, every recovery a reader reads as void.
func TestRecflowRecoverRefusals(t *testing.T) {
	conformance.Covers(t, "C-core-196", "C-core-203", "C-core-204")
	w := newRecflowWorld(t)
	w.succession()
	refused := func(name string, r result, code int, slug, peer string) {
		t.Helper()
		if r.code != code || !strings.Contains(r.stdout, slug) || (peer != "" && !strings.Contains(r.stdout, peer)) {
			t.Fatalf("%s: want exit %d %s naming %s, got %d\n%s%s", name, code, slug, peer, r.code, r.stdout, r.stderr)
		}
	}
	// PKG-53: (a) a key at another path, (b) the recovery key of an earlier generation (C2 before any recovery), both
	// exit 1; (c) the right key in upper-case hex, exit 2. Nothing written: no package, no store change.
	other, _ := recflowFile(t, wire.AlgEd25519)
	for name, key := range map[string]string{"wrong path": other, "earlier generation": w.C2} {
		before := storeFiles(t, w.store)
		pkg := filepath.Join(t.TempDir(), "p.pkg")
		lk, _ := loadKey(key, "test")
		refused(name+" --prepare", w.run("", append(w.recoverArgs("none"), "--prepare", pkg, "--signer", lk.Key.Signer())...), exitWriterRefused, "recovery-key-not-committed", "the key given")
		refused(name+" direct", w.run(key, w.recoverArgs("none")...), exitWriterRefused, "recovery-key-not-committed", "")
		if _, err := os.Stat(pkg); err == nil || !sameFiles(before, storeFiles(t, w.store)) {
			t.Fatalf("%s: something was written", name)
		}
	}
	upper := "ed25519:" + strings.ToUpper(strings.TrimPrefix(w.c, "ed25519:"))
	refused("upper-case signer", w.run("", append(w.recoverArgs("none"), "--prepare", filepath.Join(t.TempDir(), "u.pkg"), "--signer", upper)...), ExitDidNotStart, "", "")

	// PKG-54: the successor is (a) a recovery key the identity has used (C itself is refused as RR-30 first; the
	// used key of an earlier generation is the commitment set: C's commitment), (b) the key its own next
	// commitment names
	refused("successor is its own next recovery key", w.run(w.C, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", w.r2,
		"--next", w.r2, "--backed-up", "--ts", pkg2TS), exitWriterRefused, "recovery-void", "RR-31")
	// a successor that is a committed recovery key cannot sign its succession either (identity succession refuses it)
	refused("succession by the committed recovery key", w.run(w.C, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS),
		exitWriterRefused, "successor-committed-recovery-key", "the key given")

	// PKG-46: the kept prefix holds (a) a raw key event of the root, (b) an ordinary statement by the root. Both are
	// delivered as lines (the writers refuse to sign them), and last_good is the line after them.
	w2 := newRecflowWorld(t)
	w2.succession()
	rk, _ := loadKey(w2.R, "test")
	tip := recflowTip(t, w2, w2.r)
	// a withdrawn holds: an ordinary statement (outside the root vocabulary) that needs no blob
	ord, _ := wire.Sign(wire.Draft{Kind: "holds", Seq: 2, Prev: tip, TS: pkg2TS,
		Body: obj("content", canon.Value(content("E")), "withdrawn", true)}, rk.Key)
	deliverLines(t, w2.store, ord)
	ordSt, _ := wire.Read(ord)
	before := storeFiles(t, w2.store)
	refused("prefix holds an ordinary root line", w2.run(w2.C, w2.recoverArgs(ordSt.ID)...), exitWriterRefused, "RR-25", ordSt.ID)
	if !sameFiles(before, storeFiles(t, w2.store)) {
		t.Fatal("RR-25: the store changed")
	}
	w3 := newRecflowWorld(t)
	w3.succession()
	rk3, _ := loadKey(w3.R, "test")
	_, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	ev, _ := wire.Sign(wire.Draft{RC: "rc/1", Kind: "rotate_key", Seq: 2, Prev: recflowTip(t, w3, w3.r), TS: pkg2TS,
		Body: objOf("successor", canon.String(succ))}, rk3.Key)
	deliverLines(t, w3.store, ev)
	evSt, _ := wire.Read(ev)
	if evSt.Status != wire.Valid {
		t.Fatalf("rotate_key: %s %s", evSt.Status, evSt.Why)
	}
	refused("prefix holds a raw key event", w3.run(w3.C, w3.recoverArgs(evSt.ID)...), exitWriterRefused, "RR-19", evSt.ID)
}

// recflowTip is the one tip of signer's log: its line no other line of it names as prev.
func recflowTip(t *testing.T, w *recflowWorld, signer string) string {
	t.Helper()
	lines, err := mustStore(t, w.store).Statements()
	if err != nil {
		t.Fatal(err)
	}
	ids, named := map[string]bool{}, map[string]bool{}
	for id, b := range lines {
		st, _ := wire.NewIdentityReader().Read(b)
		if st == nil || st.Signer != signer {
			continue
		}
		ids[id] = true
		if st.Prev != "" {
			named[st.Prev] = true
		}
	}
	var tips []string
	for id := range ids {
		if !named[id] {
			tips = append(tips, id)
		}
	}
	if len(tips) != 1 {
		t.Fatalf("%d tips of %s", len(tips), signer)
	}
	return tips[0]
}

// TestRecflowRecoverOnce: C-core-194 (PKG-44), C-core-197 (PKG-47), C-core-198 (PKG-48). One prepared recovery
// per identity and generation; once the recovery key's statement is held nothing discards it; the same package
// signed and completed twice is one statement.
func TestRecflowRecoverOnce(t *testing.T) {
	conformance.Covers(t, "C-core-194", "C-core-197", "C-core-198")
	w := newRecflowWorld(t)
	w.succession()
	dir := t.TempDir()
	prep := func(name, lastGood string, extra ...string) (result, string) {
		p := filepath.Join(dir, name)
		return w.run("", append(w.recoverArgs(lastGood, extra...), "--prepare", p, "--signer", w.c)...), p
	}
	r1, p1 := prep("a.pkg", "none")
	if r1.code != ExitOK {
		t.Fatalf("prepare: %d %s%s", r1.code, r1.stdout, r1.stderr)
	}
	// (a) the same inputs (another file) give the same package, byte for byte
	r2, p2 := prep("b.pkg", "none")
	b1, _ := os.ReadFile(p1)
	b2, _ := os.ReadFile(p2)
	if r2.code != ExitOK || !bytes.Equal(b1, b2) {
		t.Fatalf("(a) same inputs: %d %s\n%s\n%s", r2.code, r2.stdout, b1, b2)
	}
	// the same inputs at another ts: still the recorded package, its ts included
	pb := filepath.Join(dir, "b2.pkg")
	r2b := w.run("", "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", w.r2, "--next", w.c2, "--backed-up",
		"--ts", "2026-11-15T00:00:00Z", "--prepare", pb, "--signer", w.c)
	b2b, _ := os.ReadFile(pb)
	if r2b.code != ExitOK || !bytes.Equal(b1, b2b) {
		t.Fatalf("(a) same inputs, another ts: %d %s", r2b.code, r2b.stdout)
	}
	// (b) another last_good is refused, naming the recorded package, until it is discarded
	lg := recflowTip(t, w, w.r)
	r3, p3 := prep("c.pkg", lg)
	if r3.code != exitWriterRefused || !strings.Contains(r3.stdout, "recovery-already-prepared") || !strings.Contains(r3.stdout, "a.pkg") {
		t.Fatalf("(b): %d %s", r3.code, r3.stdout)
	}
	if _, err := os.Stat(p3); err == nil {
		t.Fatal("(b): a package was written")
	}
	r4, p4 := prep("d.pkg", lg, "--discard-prepared")
	if r4.code != ExitOK {
		t.Fatalf("(b) discard: %d %s", r4.code, r4.stdout)
	}
	// sign the recorded package (d) with C and complete it
	sig := filepath.Join(dir, "d.sig")
	if r := runIn(dir, nil, "key", "sign", "--package", p4, "--key", w.C, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	rc := w.run("", "identity", "recover", "--complete", p4, "--signature", sig)
	if rc.code != ExitOK {
		t.Fatalf("complete: %d %s%s", rc.code, rc.stdout, rc.stderr)
	}
	recID := recflowStatement(t, jsonOf(t, rc))
	// PKG-48: completing it again changes nothing; the same package signed again is the same statement
	sig2 := filepath.Join(dir, "d2.sig")
	runIn(dir, nil, "key", "sign", "--package", p4, "--key", w.C, "--out", sig2, "--json")
	before := storeFiles(t, w.store)
	rc2 := w.run("", "identity", "recover", "--complete", p4, "--signature", sig2)
	if rc2.code != ExitOK || recflowStatement(t, jsonOf(t, rc2)) != recID || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("PKG-48: %d %s", rc2.code, rc2.stdout)
	}
	// (c) after the signature is held: another recovery is refused, with no option that overrides
	r5, _ := prep("e.pkg", "none", "--discard-prepared")
	if r5.code != exitWriterRefused || !strings.Contains(r5.stdout, recID) {
		t.Fatalf("(c): %d %s", r5.code, r5.stdout)
	}
	// PKG-44: a recovery package of the same key, completed while another line of that key is held: stale-prepare
	r6 := w.run("", "identity", "recover", "--complete", p1, "--signature", sig)
	if r6.code == ExitOK {
		t.Fatalf("PKG-44: a second recovery by the same key completed: %s", r6.stdout)
	}
	s1 := filepath.Join(dir, "a.sig")
	runIn(dir, nil, "key", "sign", "--package", p1, "--key", w.C, "--out", s1, "--json")
	before = storeFiles(t, w.store)
	r7 := w.run("", "identity", "recover", "--complete", p1, "--signature", s1)
	if r7.code != exitWriterRefused || !strings.Contains(r7.stdout, "stale-prepare") || !strings.Contains(r7.stdout, recID) || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("PKG-44: %d %s", r7.code, r7.stdout)
	}
}

// TestRecflowRecoverListing: the listing and confirmations of recoverable-root note §7.3, and closing an identity.
func TestRecflowRecoverListing(t *testing.T) {
	w := newRecflowWorld(t)
	w.succession()
	// without --backed-up and with no terminal: refused, exit 2, nothing written
	before := storeFiles(t, w.store)
	r := w.run(w.C, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", w.r2, "--next", w.c2, "--ts", pkg2TS)
	if r.code != ExitDidNotStart || !strings.Contains(r.stdout, "backup-not-confirmed") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("no backup confirmation: %d %s", r.code, r.stdout)
	}
	// --last-good none: the grant stops counting, listed with how many acts depend on it; a warning, not a refusal
	o := w.ok(w.C, append(w.recoverArgs("none"), "--dry-run")...)
	stop, _ := o.Members["stop_counting"].(canon.Array)
	found := false
	for _, e := range stop {
		eo := e.(*canon.Object)
		if eo.Members["statement"] == canon.String(w.grant) && eo.Members["acts_held"] != nil {
			found = true
		}
	}
	if !found || o.Members["warnings"] == nil {
		t.Fatalf("listing: %s", canon.Encode(o))
	}
	// closing the identity: no successor, no next, no backup question
	c := w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", recflowTip(t, w, w.r), "--close", "--ts", pkg2TS, "--dry-run")
	if !strings.Contains(string(canon.Encode(c)), "closed") || c.Members["warnings"] != nil {
		t.Fatalf("close: %s", canon.Encode(c))
	}
}

// recflowAct publishes an act of the delegate for the identity under the world's grant, and returns its id.
func (w *recflowWorld) act(name string) string {
	w.t.Helper()
	content := filepath.Join(w.t.TempDir(), name)
	os.WriteFile(content, []byte(name), 0o644)
	return firstID(w.t, w.ok(w.D, "publish", "--kind", "authored", "--content", content, "--licence", "CC0-1.0", "--as", w.ident, "--grant", w.grant, "--no-holds", "--ts", pkg2TS))
}

// recflowEval evaluates statement id over every line the store holds.
func recflowEval(t *testing.T, store, id string) (status string, gen uint64, recoveries int, closed bool) {
	t.Helper()
	lines, err := mustStore(t, store).Statements()
	if err != nil {
		t.Fatal(err)
	}
	var all [][]byte
	for _, b := range lines {
		all = append(all, b)
	}
	s, err := identity.Admit(all)
	if err != nil {
		t.Fatal(err)
	}
	r := s.Evaluate(id)
	return string(r.Status), r.Generation, len(r.Recoveries), r.Closed
}

// prepSignComplete prepares a statement with --prepare --signer, signs the package with key on a machine with no
// store, and completes it; it returns the committed statement id and the package path.
func (w *recflowWorld) prepSignComplete(key, signer string, args ...string) (string, string) {
	w.t.Helper()
	dir := w.t.TempDir()
	pkg := filepath.Join(dir, "p.pkg")
	if r := w.run("", append(args, "--prepare", pkg, "--signer", signer)...); r.code != ExitOK {
		w.t.Fatalf("prepare %v: %d %s%s", args, r.code, r.stdout, r.stderr)
	}
	sig := filepath.Join(dir, "p.sig")
	dev := newSigningMachine(w.t)
	if r := dev.run("key", "sign", "--package", pkg, "--key", key, "--out", sig, "--json"); r.code != ExitOK {
		w.t.Fatalf("key sign %v: %d %s", args, r.code, r.stdout)
	}
	r := w.run("", args[0], args[1], "--complete", pkg, "--signature", sig)
	if r.code != ExitOK {
		w.t.Fatalf("complete %v: %d %s%s", args, r.code, r.stdout, r.stderr)
	}
	return recflowStatement(w.t, jsonOf(w.t, r)), pkg
}

// TestRecflowThreePackageRecovery: C-core-190 (PKG-40). The succession, the recovery and the handover, each prepared
// in the store, signed on a machine with no store by its own key, and completed: the identity reads recovered at
// generation 1, the delegate's act under the kept grant still counts. Each line is byte-identical to direct signing
// at the same --ts (a second store, the same keys and inputs, signed with key files).
func TestRecflowThreePackageRecovery(t *testing.T) {
	conformance.Covers(t, "C-core-190")
	w := newRecflowWorld(t)
	act := w.act("act-1")
	tip := recflowTip(t, w, w.r)
	// a twin store with the same lines: the direct route
	twin := drillStore(t)
	copyData(t, w.store, twin)
	direct := &recflowWorld{t: t, store: twin, R: w.R, C: w.C, R2: w.R2, C2: w.C2, D: w.D, r: w.r, c: w.c, r2: w.r2, c2: w.c2, dk: w.dk, ident: w.ident, grant: w.grant}

	succ, _ := w.prepSignComplete(w.R2, w.r2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec, _ := w.prepSignComplete(w.C, w.c, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS)
	hand, _ := w.prepSignComplete(w.R, w.r, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)

	dsucc := recflowStatement(t, direct.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS))
	drec := recflowStatement(t, direct.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	dhand := recflowStatement(t, direct.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", drec, "--ts", pkg2TS))
	if succ != dsucc || rec != drec || hand != dhand {
		t.Fatalf("package route %s %s %s, direct %s %s %s", succ, rec, hand, dsucc, drec, dhand)
	}
	a, b := mustStore(t, w.store), mustStore(t, twin)
	la, _ := a.Statements()
	lb, _ := b.Statements()
	for _, id := range []string{succ, rec, hand} {
		if !bytes.Equal(la[id], lb[id]) {
			t.Fatalf("%s: the lines differ", id)
		}
	}
	status, gen, n, closed := recflowEval(t, w.store, act)
	if status != "eligible" || gen != 1 || n != 1 || closed {
		t.Fatalf("after the recovery: %s generation %d recoveries %d closed %v", status, gen, n, closed)
	}
}

// TestRecflowHandoverMovedLog: C-core-192 (PKG-42). The root's log gains a line between the handover's --prepare and
// its --complete (a thief extending it): the handover is appended where it was prepared, as a disclosed fork.
func TestRecflowHandoverMovedLog(t *testing.T) {
	conformance.Covers(t, "C-core-192")
	w := newRecflowWorld(t)
	tip := recflowTip(t, w, w.r)
	w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec := recflowStatement(t, w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	dir := t.TempDir()
	pkg := filepath.Join(dir, "h.pkg")
	if r := w.run("", "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS, "--prepare", pkg, "--signer", w.r); r.code != ExitOK {
		t.Fatalf("prepare: %d %s", r.code, r.stdout)
	}
	// the thief extends the root's log: another grant
	_, other := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	w.ok(w.R, "identity", "grant", "--identity", w.ident, "--delegate", other, "--delegate-inception", strings.Repeat("f", 64), "--permissions", anyContentPerm, "--ts", pkg2TS)
	sig := filepath.Join(dir, "h.sig")
	if r := newSigningMachine(t).run("key", "sign", "--package", pkg, "--key", w.R, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	r := w.run("", "identity", "handover", "--complete", pkg, "--signature", sig)
	if r.code != ExitOK || !strings.Contains(r.stdout, "fork_note") {
		t.Fatalf("complete on a moved log: %d %s%s", r.code, r.stdout, r.stderr)
	}
	o := jsonOf(t, r)
	hand := recflowStatement(t, o)
	if _, held := mustStoreStatements(t, w.store)[hand]; !held {
		t.Fatal("the handover was not appended")
	}
}

func mustStoreStatements(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	m, err := mustStore(t, dir).Statements()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestRecflowHandoverRivals: C-core-193 (PKG-43), C-core-202 (PKG-52). Another complete handover of the same root
// with a different effect is held: --prepare and --complete refuse, exit 1, naming it; --retire-on-rival appends
// and the identity reads retired. A held VOID handover is reported and is no rival.
func TestRecflowHandoverRivals(t *testing.T) {
	conformance.Covers(t, "C-core-193", "C-core-202")
	w := newRecflowWorld(t)
	tip := recflowTip(t, w, w.r)
	act := w.act("act-r")
	w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	rec := recflowStatement(t, w.ok(w.C, "identity", "recover", "--identity", w.ident, "--last-good", tip, "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", pkg2TS))
	// the rival: the same recovery key (stolen) signs a different recovery closing the identity, delivered as lines
	// (the writer would refuse it: C already signed), and handed over by the root
	ck, _ := loadKey(w.C, "test")
	rk, _ := loadKey(w.R, "test")
	other := signedRecovery(t, ck.Key, recoveryBodyOf(w.ident, "", nil, "", nil))
	// a handover is a line of R's log: sign it at R's tip
	d := recoveryDraft(kindHandover, 0, "", pkg2TS, objOf("identity", canon.String(w.ident), "recovery", other))
	tipSt := mustStoreStatements(t, w.store)[tip]
	tst, _ := wire.NewIdentityReader().Read(tipSt)
	d.Seq, d.Prev = tst.Seq+1, tip
	line, _ := wire.Sign(d, rk.Key)
	rst, _ := wire.NewIdentityReader().Read(line)
	// the rival's recovery statement is C's line at seq 0 too: a reader needs only the handover (it carries it)
	deliverLines(t, w.store, line)
	before := storeFiles(t, w.store)
	r := w.run(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "rival-recovery") || !strings.Contains(r.stdout, rst.ID) || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("rival, direct: %d %s", r.code, r.stdout)
	}
	pkg := filepath.Join(t.TempDir(), "h.pkg")
	if r := w.run("", "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS, "--prepare", pkg, "--signer", w.r); r.code != exitWriterRefused || !strings.Contains(r.stdout, rst.ID) {
		t.Fatalf("rival, --prepare: %d %s", r.code, r.stdout)
	}
	r = w.run(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS, "--retire-on-rival", "--prev", tip)
	if r.code != ExitOK || !strings.Contains(r.stdout, "retired for good") {
		t.Fatalf("--retire-on-rival: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if status, _, _, _ := recflowEval(t, w.store, act); status != "denied" {
		t.Fatalf("after two rival recoveries the act reads %s, want denied (retired for good)", status)
	}

	// PKG-52: a void handover (its carried recovery signed by a key that is not the committed one) is no rival
	v := newRecflowWorld(t)
	vtip := recflowTip(t, v, v.r)
	v.ok(v.R2, "identity", "succession", "--identity", v.ident, "--ts", pkg2TS)
	vrec := recflowStatement(t, v.ok(v.C, "identity", "recover", "--identity", v.ident, "--last-good", vtip, "--successor", v.r2, "--next", v.c2, "--backed-up", "--ts", pkg2TS))
	jk, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	jkey, _ := loadKey(jk, "test")
	vrk, _ := loadKey(v.R, "test")
	voidRec := signedRecovery(t, jkey.Key, recoveryBodyOf(v.ident, "", nil, "", nil))
	vd := recoveryDraft(kindHandover, 0, "", pkg2TS, objOf("identity", canon.String(v.ident), "recovery", voidRec))
	vt, _ := wire.NewIdentityReader().Read(mustStoreStatements(t, v.store)[vtip])
	vd.Seq, vd.Prev = vt.Seq+1, vtip
	vline, _ := wire.Sign(vd, vrk.Key)
	vst, _ := wire.NewIdentityReader().Read(vline)
	deliverLines(t, v.store, vline)
	r = v.run(v.R, "identity", "handover", "--identity", v.ident, "--recovery", vrec, "--ts", pkg2TS, "--prev", vtip)
	if r.code != ExitOK || !strings.Contains(r.stdout, "void_handovers") || !strings.Contains(r.stdout, vst.ID) {
		t.Fatalf("void handover held: %d %s%s", r.code, r.stdout, r.stderr)
	}
}

// TestRecflowHandoverCommitment: C-core-203 (PKG-53, the handover half): a handover whose carried recovery is
// signed by a key that is not the committed one is refused at --prepare and on direct signing, exit 1, nothing written.
func TestRecflowHandoverCommitment(t *testing.T) {
	conformance.Covers(t, "C-core-203")
	w := newRecflowWorld(t)
	w.ok(w.R2, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS)
	// a recovery by another key (the writer refuses to sign it, so it is delivered as a line)
	of, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	ok, _ := loadKey(of, "test")
	succ := mustStoreStatements(t, w.store)
	var dp string
	for id, b := range succ {
		if st, _ := wire.NewIdentityReader().Read(b); st != nil && st.Kind == kindSuccession {
			dp = id
		}
	}
	rk2, _ := loadKey(w.R2, "test")
	ck2, _ := loadKey(w.C2, "test")
	line, _ := wire.Sign(recoveryDraft(kindRecovery, 0, "", pkg2TS, recoveryBodyOf(w.ident, "", rk2.Key, dp, ck2.Key)), ok.Key)
	rst, _ := wire.NewIdentityReader().Read(line)
	deliverLines(t, w.store, line)
	before := storeFiles(t, w.store)
	pkg := filepath.Join(t.TempDir(), "h.pkg")
	for _, r := range []result{
		w.run(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rst.ID, "--ts", pkg2TS),
		w.run("", "identity", "handover", "--identity", w.ident, "--recovery", rst.ID, "--ts", pkg2TS, "--prepare", pkg, "--signer", w.r),
	} {
		if r.code != exitWriterRefused || !strings.Contains(r.stdout, "recovery-key-not-committed") || !strings.Contains(r.stdout, rst.ID) {
			t.Fatalf("handover of another key's recovery: %d %s", r.code, r.stdout)
		}
	}
	if _, err := os.Stat(pkg); err == nil || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("something was written")
	}
	// at --complete: a handover package carrying that recovery, built as --prepare would build it at R's tip
	// (--prepare refuses to write one), signed by R: refused the same way, nothing appended
	rk, _ := loadKey(w.R, "test")
	tip := recflowTip(t, w, w.r)
	tst, _ := wire.NewIdentityReader().Read(mustStoreStatements(t, w.store)[tip])
	full, _ := canon.Parse(line)
	hd := recoveryDraft(kindHandover, tst.Seq+1, tip, pkg2TS, objOf("identity", canon.String(w.ident), "recovery", full))
	cpkg := filepath.Join(t.TempDir(), "c.pkg")
	writePkg(t, cpkg, buildPkg(t, 2, hd, rk.Key, []string{tip}))
	sig := filepath.Join(t.TempDir(), "c.sig")
	if r := newSigningMachine(t).run("key", "sign", "--package", cpkg, "--key", w.R, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	r := w.run("", "identity", "handover", "--complete", cpkg, "--signature", sig)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "recovery-key-not-committed") || !strings.Contains(r.stdout, rst.ID) {
		t.Fatalf("--complete of a handover carrying another key's recovery: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatal("--complete appended something")
	}
}

// TestRecflowReaderAgreement: the recovery commands take the commitment in force from the identity reader (the one
// helper recovery check uses); when the writer's walk and the reader disagree, they refuse before signing (exit 3).
// The disagreement is stood in by corrupting the walk's commitment (recflowWalkHook); the reader's is then kept.
func TestRecflowReaderAgreement(t *testing.T) {
	w := newRecflowWorld(t)
	w.succession()
	recflowWalkHook = func(ch *rfChain) {
		if len(ch.gens) > 0 {
			ch.gens[0].commitment = strings.Repeat("0", 64)
		}
	}
	t.Cleanup(func() { recflowWalkHook = nil })
	before := storeFiles(t, w.store)
	r := w.run(w.C, w.recoverArgs("none")...)
	if r.code != ExitCouldNot || !strings.Contains(r.stdout, "read differently") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("a walk that disagrees with the reader: %d %s", r.code, r.stdout)
	}
}

// TestRecflowDirectAfterPrepared: C-core-225 (PKG-60). Signing a recovery directly while a prepared one is on
// record: other inputs are refused until --discard-prepared; the recorded inputs go ahead.
func TestRecflowDirectAfterPrepared(t *testing.T) {
	conformance.Covers(t, "C-core-225")
	setup := func() (*recflowWorld, string, string, string) {
		w := newRecflowWorld(t)
		w.succession()
		pkg := filepath.Join(t.TempDir(), "a.pkg")
		if r := w.run("", append(w.recoverArgs("none"), "--prepare", pkg, "--signer", w.c)...); r.code != ExitOK {
			t.Fatalf("prepare: %d %s%s", r.code, r.stdout, r.stderr)
		}
		recs, _ := filepath.Glob(filepath.Join(w.store, store.LocalDir, "recovery-prepared", "*.json"))
		if len(recs) != 1 {
			t.Fatalf("%d records", len(recs))
		}
		return w, pkg, recs[0], recflowTip(t, w, w.r)
	}
	w, pkg, rec, lg := setup()
	before := storeFiles(t, w.store)
	// (a) another last_good, signed directly: refused, naming the recorded package
	ra := w.run(w.C, w.recoverArgs(lg)...)
	if ra.code != exitWriterRefused || !strings.Contains(ra.stdout, "recovery-already-prepared") || !strings.Contains(ra.stdout, "a.pkg") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("(a): %d %s", ra.code, ra.stdout)
	}
	// (b) --discard-prepared --dry-run: reported, nothing discarded
	rb := w.run(w.C, w.recoverArgs(lg, "--discard-prepared", "--dry-run")...)
	if rb.code != ExitOK || !strings.Contains(rb.stdout, "discarded_prepared") || !sameFiles(before, storeFiles(t, w.store)) {
		t.Fatalf("(b): %d %s%s", rb.code, rb.stdout, rb.stderr)
	}
	if _, err := os.Stat(rec); err != nil {
		t.Fatal("(b): the dry run removed the record")
	}
	// --discard-prepared with --complete: exit 2
	if r := w.run("", "identity", "recover", "--complete", pkg, "--signature", pkg, "--discard-prepared"); r.code != ExitDidNotStart {
		t.Fatalf("--complete --discard-prepared: %d %s", r.code, r.stdout)
	}
	// (c) the recorded inputs at another ts: one effect, signed
	rc := w.run(w.C, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", w.r2, "--next", w.c2, "--backed-up", "--ts", "2026-11-15T00:00:00Z")
	if rc.code != ExitOK || strings.Contains(rc.stdout, "discarded_prepared") {
		t.Fatalf("(c): %d %s%s", rc.code, rc.stdout, rc.stderr)
	}
	sig := filepath.Join(t.TempDir(), "a.sig")
	if r := runIn(t.TempDir(), nil, "key", "sign", "--package", pkg, "--key", w.C, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	if r := w.run("", "identity", "recover", "--complete", pkg, "--signature", sig); r.code == ExitOK {
		t.Fatalf("(c): the recorded package completed as a second line of the recovery key: %s", r.stdout)
	}
	// (d) a second store: another last_good with --discard-prepared is signed, and the record goes
	w2, _, rec2, lg2 := setup()
	rd := w2.run(w2.C, w2.recoverArgs(lg2, "--discard-prepared")...)
	if rd.code != ExitOK || !strings.Contains(rd.stdout, "discarded_prepared") || !strings.Contains(rd.stdout, "a.pkg") {
		t.Fatalf("(d): %d %s%s", rd.code, rd.stdout, rd.stderr)
	}
	if _, err := os.Stat(rec2); err == nil {
		t.Fatal("(d): the discarded package's record is still there")
	}
}
