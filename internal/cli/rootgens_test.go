package cli

import (
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// gensOf is show <identity>'s root_generations.generations, each an object; nil when the member is absent.
func gensOf(t *testing.T, w *recflowWorld, ident string) []*canon.Object {
	t.Helper()
	r := w.run("", "show", ident)
	if r.code != ExitOK {
		t.Fatalf("show %s: %d %s", ident, r.code, r.stdout)
	}
	o := jsonOf(t, r)
	if o.Members["root_generations"] == nil {
		return nil
	}
	if !strings.Contains(str(member(o, "root_generations", "reading")), "never the identity's id") || str(member(o, "root_generations", "identity")) != ident {
		t.Fatalf("root_generations without its reading or identity: %s", r.stdout)
	}
	return grantsOf(t, o.Members["root_generations"].(*canon.Object), "generations")
}

// rootOf is show <key>'s root_of, each an object; nil when the member is absent.
func rootOf(t *testing.T, w *recflowWorld, key string) []*canon.Object {
	t.Helper()
	r := w.run("", "show", key)
	if r.code != ExitOK {
		t.Fatalf("show %s: %d %s", key, r.code, r.stdout)
	}
	return grantsOf(t, jsonOf(t, r), "root_of")
}

func meaningIs(o *canon.Object, word string) bool {
	return strings.HasPrefix(str(o.Members["meaning"]), word+":")
}

// TestShowRootGenerations: C-core-235. show says that a recovery replaced an identity's root, and what follows from
// it: show <identity> lists every generation's root (root_generations), show <key> the key's own generation
// (root_of), each with the handover that replaced it, the last good line and its meaning in words. An identity no
// recovery has touched, a fixed-root identity and a key that is no root print neither. A key that only signed a
// succession reads "offered": no root, dedicated all the same.
func TestShowRootGenerations(t *testing.T) {
	conformance.Covers(t, "C-core-235")
	w := newRecflowWorld(t)
	act := w.act("act-0")
	tip := recflowTip(t, w, w.r)
	kf, k := recflowFile(t, wire.AlgEIP191)
	ks := firstID(t, w.ok(kf, "identity", "succession", "--identity", w.ident, "--ts", pkg2TS))

	// no recovery yet: the identity and its root print nothing new; the offered key says what it is
	if g := gensOf(t, w, w.ident); g != nil {
		t.Fatalf("an identity no recovery has touched prints root_generations: %v", g)
	}
	if ro := rootOf(t, w, w.r); ro != nil {
		t.Fatalf("the root of an identity no recovery has touched prints root_of: %v", ro)
	}
	offered := func(when string) {
		t.Helper()
		ro := rootOf(t, w, k)
		if len(ro) != 1 || !meaningIs(ro[0], "offered") || str(ro[0].Members["identity"]) != w.ident || str(ro[0].Members["offered_by"]) != ks ||
			!strings.Contains(str(ro[0].Members["meaning"]), "It is no root of the identity") || !strings.Contains(str(ro[0].Members["meaning"]), "dedicated all the same") {
			t.Fatalf("%s: show <offered key>: %v", when, ro)
		}
	}
	offered("before the recovery")

	// one recovery: generation 0 replaced, generation 1 in force; the reader's generation agrees
	w.recover(tip)
	if st, gen, _, _ := recflowEval(t, w.store, act); st != "eligible" || gen != 1 {
		t.Fatalf("after the recovery: %s at generation %d", st, gen)
	}
	hand := recflowTip(t, w, w.r)
	g := gensOf(t, w, w.ident)
	if len(g) != 2 {
		t.Fatalf("after one recovery: %d generations, want 2: %v", len(g), g)
	}
	if str(g[0].Members["root"]) != w.r || str(g[0].Members["first_line"]) != w.ident || str(g[0].Members["replaced_by"]) != hand || str(g[0].Members["last_good"]) != tip ||
		!meaningIs(g[0], "replaced") || !strings.Contains(str(g[0].Members["meaning"]), "its lines up to last_good still count") ||
		!strings.Contains(str(g[0].Members["meaning"]), "it issues no grant and no cut") {
		t.Fatalf("generation 0: %s", canon.Encode(g[0]))
	}
	if str(g[1].Members["root"]) != w.r2 || g[1].Members["replaced_by"] != nil || !meaningIs(g[1], "in force") || g[1].Members["generation"] != canon.Int(1) {
		t.Fatalf("generation 1: %s", canon.Encode(g[1]))
	}
	if ro := rootOf(t, w, w.r); len(ro) != 1 || !meaningIs(ro[0], "replaced") || str(ro[0].Members["replaced_by"]) != hand || str(ro[0].Members["identity"]) != w.ident ||
		!strings.Contains(str(ro[0].Members["reading"]), "never the identity's id") {
		t.Fatalf("show <replaced root>: %v", ro)
	}
	if ro := rootOf(t, w, w.r2); len(ro) != 1 || !meaningIs(ro[0], "in force") || ro[0].Members["generation"] != canon.Int(1) {
		t.Fatalf("show <root in force>: %v", ro)
	}
	offered("passed over by the recovery")
	if ro := rootOf(t, w, w.dk); ro != nil {
		t.Fatalf("a delegate's key prints root_of: %v", ro)
	}
	// both surfaces: the human output names the handover and says "replaced"
	if h := runIn(w.store, nil, "show", w.ident); !strings.Contains(h.stdout, "root generations:") || !strings.Contains(h.stdout, hand) || !strings.Contains(h.stdout, "meaning: replaced:") {
		t.Fatalf("human show: %s", h.stdout)
	}

	// a second recovery keeping nothing of the second root, to the key that was passed over: three generations
	_, c3 := recflowFile(t, wire.AlgEd25519)
	rec2 := recflowStatement(t, w.ok(w.C2, "identity", "recover", "--identity", w.ident, "--last-good", "none", "--successor", k, "--successor-inception", ks, "--next", c3, "--backed-up", "--ts", pkg2TS))
	w.ok(w.R2, "identity", "handover", "--identity", w.ident, "--recovery", rec2, "--ts", pkg2TS)
	g = gensOf(t, w, w.ident)
	if len(g) != 3 || !meaningIs(g[0], "replaced") || !meaningIs(g[1], "replaced") || !meaningIs(g[2], "in force") || str(g[2].Members["root"]) != k ||
		!strings.HasPrefix(str(g[1].Members["last_good"]), "none") || !strings.Contains(str(g[1].Members["meaning"]), "only its first line still counts") {
		t.Fatalf("after the second recovery: %v", g)
	}
	if ro := rootOf(t, w, k); len(ro) != 1 || !meaningIs(ro[0], "in force") || ro[0].Members["offered_by"] != nil {
		t.Fatalf("the once-offered key, now the root: %v", ro)
	}

	// closed: the last generation says so, and that nothing new is administered
	cw := newRecflowWorld(t)
	crec := recflowStatement(t, cw.ok(cw.C, "identity", "recover", "--identity", cw.ident, "--last-good", recflowTip(t, cw, cw.r), "--close", "--ts", pkg2TS))
	cw.ok(cw.R, "identity", "handover", "--identity", cw.ident, "--recovery", crec, "--ts", pkg2TS)
	if g := gensOf(t, cw, cw.ident); len(g) != 1 || !meaningIs(g[0], "closed") || !strings.Contains(str(g[0].Members["meaning"]), "nothing new is administered") {
		t.Fatalf("a closed identity: %v", g)
	}
	if ro := rootOf(t, cw, cw.r); len(ro) != 1 || !meaningIs(ro[0], "closed") {
		t.Fatalf("show <root of a closed identity>: %v", ro)
	}

	// retired for good: two complete recoveries of one root that differ (the rival is delivered as a line)
	rw := newRecflowWorld(t)
	rtip := recflowTip(t, rw, rw.r)
	rw.succession()
	rrec := recflowStatement(t, rw.ok(rw.C, rw.recoverArgs(rtip)...))
	ck, _ := loadKey(rw.C, "test")
	rk, _ := loadKey(rw.R, "test")
	d := recoveryDraft(kindHandover, 0, "", pkg2TS, objOf("identity", canon.String(rw.ident), "recovery", signedRecovery(t, ck.Key, recoveryBodyOf(rw.ident, "", nil, "", nil))))
	tst, _ := wire.NewIdentityReader().Read(mustStoreStatements(t, rw.store)[rtip])
	d.Seq, d.Prev = tst.Seq+1, rtip
	line, _ := wire.Sign(d, rk.Key)
	deliverLines(t, rw.store, line)
	rw.ok(rw.R, "identity", "handover", "--identity", rw.ident, "--recovery", rrec, "--ts", pkg2TS, "--retire-on-rival", "--prev", rtip)
	if g := gensOf(t, rw, rw.ident); len(g) != 1 || !meaningIs(g[0], "retired for good") || g[0].Members["replaced_by"] != nil {
		t.Fatalf("a retired identity: %v", g)
	}
	if ro := rootOf(t, rw, rw.r2); len(ro) != 1 || !meaningIs(ro[0], "offered") {
		t.Fatalf("the successor a retired identity never followed: %v", ro)
	}

	// not established: a handover by the root, carrying a recovery by the committed key, whose successor's first
	// line is not held. The identity reads unknown, and show says which handover is in the way.
	uw := newRecflowWorld(t)
	uact := uw.act("act-u")
	utip := recflowTip(t, uw, uw.r)
	uck, _ := loadKey(uw.C, "test")
	urk, _ := loadKey(uw.R, "test")
	ur2, _ := loadKey(uw.R2, "test")
	uc2, _ := loadKey(uw.C2, "test")
	ud := recoveryDraft(kindHandover, 0, "", pkg2TS, objOf("identity", canon.String(uw.ident), "recovery",
		signedRecovery(t, uck.Key, recoveryBodyOf(uw.ident, utip, ur2.Key, strings.Repeat("ab", 32), uc2.Key))))
	utst, _ := wire.NewIdentityReader().Read(mustStoreStatements(t, uw.store)[utip])
	ud.Seq, ud.Prev = utst.Seq+1, utip
	uline, uid := wire.Sign(ud, urk.Key)
	deliverLines(t, uw.store, uline)
	if st, _, _, _ := recflowEval(t, uw.store, uact); st != "unknown" {
		t.Fatalf("a handover whose successor line is not held: the act reads %s, want unknown", st)
	}
	if g := gensOf(t, uw, uw.ident); len(g) != 1 || !meaningIs(g[0], "not established here") || !strings.Contains(str(g[0].Members["meaning"]), uid) {
		t.Fatalf("an unresolved handover: %v", g)
	}

	// a fixed-root identity has no generations to show
	fw := &recflowWorld{t: t, store: drillStore(t)}
	ff, fr := recflowFile(t, wire.AlgEIP191)
	fid := firstID(t, fw.ok(ff, "identity", "new", "--profile", "fixed-root-v1", "--ts", pkg2TS))
	if g := gensOf(t, fw, fid); g != nil {
		t.Fatalf("a fixed-root identity prints root_generations: %v", g)
	}
	if ro := rootOf(t, fw, fr); ro != nil {
		t.Fatalf("a fixed-root identity's root prints root_of: %v", ro)
	}

	// the walk's limit is said, not read as "in force"
	recflowWalkHook = func(ch *rfChain) {
		for len(ch.gens) <= rootGensLimit {
			ch.gens = append(ch.gens, ch.gens[len(ch.gens)-1])
		}
	}
	t.Cleanup(func() { recflowWalkHook = nil })
	if g := gensOf(t, w, w.ident); !meaningIs(g[len(g)-1], "not read further") {
		t.Fatalf("at the walk's limit: %s", canon.Encode(g[len(g)-1]))
	}
}
