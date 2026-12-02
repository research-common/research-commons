package identity_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/identitymodel"
	"github.com/research-common/research-commons/internal/policy"
	"github.com/research-common/research-commons/internal/wire"
)

// Which keys' grants bind an act to an identity (Actors.bound).

// ownerBase is a recoverable identity with one delegate, one grant and one act under it.
func ownerBase(t *testing.T) (w *rw, grant, act string) {
	w = newRW(t)
	w.inception("R0", "C0")
	w.delegate("d1")
	grant = w.grant("R0", "I", "d1")
	return w, grant, w.act("d1", "", grant)
}

// stranger signs, with keys that are no part of the identity: an identity_succession naming I, a grant "of I" to
// its own delegate, and a log of n acts under that grant. It returns the last act.
func (w *rw) stranger(n int) string {
	succ := w.succession("X")
	w.delegate("xd")
	g := w.grant("X", succ, "xd")
	a := ""
	for i := 0; i < n; i++ {
		a = w.act("xd", a, g)
	}
	return a
}

func capped(why []string) bool {
	return slices.ContainsFunc(why, func(s string) bool { return strings.Contains(s, "model_limit") })
}

// TestStrangerSuccessionBindsNothing: anyone can sign an identity_succession naming an identity. Once the
// identity's chain is read to its end (a fixed root; a recoverable root never recovered, recovered, closed, or
// retired by rival recoveries), a grant by such a key binds its delegate's acts to no identity, at the production
// caps and at every lowered cap that still reads the chain. A stranger's capped (unknown) answer must never stand
// as the identity's: a bound unknown approval is a doubted one, and a doubted approval contests an edition.
func TestStrangerSuccessionBindsNothing(t *testing.T) {
	worlds := map[string]func(w *rw) (own string){
		"fixed root": func(w *rw) string {
			w.key("R0")
			w.sign(stmt{name: "I", by: "R0", kind: "identity_inception", body: obj("profile", wire.FixedRootProfile)})
			w.delegate("d1")
			return w.act("d1", "", w.grant("R0", "I", "d1"))
		},
		"never recovered": func(w *rw) string {
			w.inception("R0", "C0")
			w.delegate("d1")
			return w.act("d1", "", w.grant("R0", "I", "d1"))
		},
		"recovered": func(w *rw) string {
			w.inception("R0", "C0")
			w.delegate("d1")
			g := w.grant("R0", "I", "d1")
			w.recover("R0", g, g, "C0", "R1", "C1")
			return w.act("d1", "", g)
		},
		"closed": func(w *rw) string {
			w.inception("R0", "C0")
			w.delegate("d1")
			g := w.grant("R0", "I", "d1")
			w.handover("R0", g, w.recovery("C0", g, "", "", ""))
			return w.act("d1", "", g)
		},
		"retired by rivals": func(w *rw) string {
			w.inception("R0", "C0")
			w.delegate("d1")
			g := w.grant("R0", "I", "d1")
			w.recover("R0", g, g, "C0", "R1", "C1")
			w.recover("R0", g, g, "C0", "R1y", "C1y")
			return w.act("d1", "", g)
		},
	}
	for name, build := range worlds {
		t.Run(name, func(t *testing.T) {
			w := newRW(t)
			own := build(w)
			x := w.stranger(60)
			actors := w.admit().Actors()
			if id, _, why := actors.Eligible(w.stOf(own)); id != w.ids["I"] || capped(why) {
				t.Fatalf("the owner's act: identity %q, %v", short12(id), why)
			}
			w.eligible(actors, x, "", policy.ActorDenied, "no issuer-authenticated binding")

			// The least inspection cap under which the owner's act is read whole: the identity's chain is read
			// within it, and the stranger's longer log is not.
			least := 0
			for c := 1; c < 10000 && least == 0; c++ {
				if _, _, why := actors.WithLimits(0, 0, c).Eligible(w.stOf(own)); !capped(why) {
					least = c
				}
			}
			if least == 0 {
				t.Fatal("no cap reads the owner's act")
			}
			sawCap := false
			for c := least; ; c++ {
				id, state, why := actors.WithLimits(0, 0, c).Eligible(w.stOf(x))
				if id != "" {
					t.Fatalf("inspections cap %d: the stranger's act is bound to %s (%s, %v)", c, short12(id), state, why)
				}
				if !capped(why) {
					break
				}
				sawCap = true
				if state != policy.ActorUnknown {
					t.Fatalf("inspections cap %d: a capped answer reads %s", c, state)
				}
			}
			if !sawCap {
				t.Fatal("no cap stopped the stranger's act: the test exercised nothing")
			}
		})
	}
}

// TestLaterRootsBind: a grant by a root the identity's chain reaches binds, at every generation, and a stranger's
// succession binds nothing once the chain is read to its end. While the chain is open the reader cannot tell a
// root past the unread point from a claimant, so both bind and the answer is the identity's: here the second
// recovery's last good line is not held, and then the chain is one recovery longer than the reader follows.
func TestLaterRootsBind(t *testing.T) {
	w, g, a1 := ownerBase(t)
	s1, _, _ := w.recover("R0", g, g, "C0", "R1", "C1")
	w.delegate("d2")
	g2 := w.grant("R1", s1, "d2")
	a2 := w.act("d2", "", g2)
	s2, _, _ := w.recover("R1", g2, g2, "C1", "R2", "C2")
	s3, _, _ := w.recover("R2", s2, s2, "C2", "R3", "C3")
	w.delegate("d9")
	a9 := w.act("d9", "", w.grant("R3", s3, "d9"))
	x := w.stranger(1)

	whole := w.admit()
	for _, a := range []string{a1, a2, a9} {
		w.eligible(whole.Actors(), a, w.ids["I"], policy.ActorEligible, "")
	}
	w.eligible(whole.Actors(), x, "", policy.ActorDenied, "no issuer-authenticated binding")
	if r := whole.Evaluate(w.ids[a9]); r.Generation != 3 || r.RootsOpen || len(r.Roots) != 4 {
		t.Fatalf("generation %d open %v roots %d", r.Generation, r.RootsOpen, len(r.Roots))
	}

	// The second recovery is unresolved: R2 is named by it (both the root and the recovery key signed over it),
	// R3 is past the unread point.
	open := w.admit(without(w.order, g2)...)
	r := open.Evaluate(w.ids[a9])
	if !r.RootsOpen || r.Status == identitymodel.Eligible || !slices.Contains(r.Roots, identitymodel.Key(w.signer("R2"))) ||
		slices.Contains(r.Roots, identitymodel.Key(w.signer("R3"))) {
		t.Fatalf("status %s open %v roots %v: want an open chain that names R2 and not R3", r.Status, r.RootsOpen, r.Roots)
	}
	for _, a := range []string{a9, x} {
		if id, state, why := open.Actors().Eligible(w.stOf(a)); id != w.ids["I"] || state == policy.ActorEligible {
			t.Fatalf("open chain: (%q, %s) %v; want the identity's own non-passing answer", short12(id), state, why)
		}
	}
}

// TestOpenChainBindsOnlyASuccessionForThisIdentity: while the chain is open, what binds is a key's own verified
// first line naming this identity as the one it succeeds to. A succession for another identity does not, and
// neither does a first line this reader could not read (another format major, or a critical extension it lacks),
// even though the line is authenticated.
func TestOpenChainBindsOnlyASuccessionForThisIdentity(t *testing.T) {
	w, g, _ := ownerBase(t)
	s1, _, _ := w.recover("R0", g, g, "C0", "R1", "C1")
	g2 := w.grant("R1", s1, "d1")
	w.recover("R1", g2, g2, "C1", "R2", "C2") // unresolved below: g2 is withheld

	w.key("Y")
	w.sign(stmt{name: "SY", by: "Y", kind: "identity_succession", body: obj("identity", w.ids["d1.0"])})
	w.delegate("yd")
	ay := w.act("yd", "", w.grant("Y", "SY", "yd"))

	w.key("Z")
	w.sign(stmt{name: "SZ", by: "Z", rc: "rc/3", kind: "identity_succession", body: obj("identity", w.ids["I"])})
	w.delegate("zd")
	az := w.act("zd", "", w.grant("Z", "SZ", "zd"))

	w.key("V")
	w.sign(stmt{name: "SV", by: "V", kind: "identity_succession", body: obj("identity", w.ids["I"], "x_future", obj()),
		crit: []string{"x_future", wire.IdentityCrit}})
	w.delegate("vd")
	av := w.act("vd", "", w.grant("V", "SV", "vd"))

	x := w.stranger(1) // the control: a succession for I, read and verified

	open := w.admit(without(w.order, g2)...)
	if !open.Authenticated(w.ids["SZ"]) {
		t.Fatal("the other-major first line is not vouched for: the case is not the one meant")
	}
	if r := open.Evaluate(w.ids[x]); !r.RootsOpen {
		t.Fatalf("the chain is not open: %+v", r.Reasons)
	}
	if id, _, _ := open.Actors().Eligible(w.stOf(x)); id != w.ids["I"] {
		t.Fatal("control: a succession for I did not bind on an open chain")
	}
	if !open.Authenticated(w.ids["SV"]) {
		t.Fatal("the first line under an unimplemented critical extension is not authenticated: the case is not the one meant")
	}
	for name, a := range map[string]string{"a succession for another identity": ay, "a first line in another major": az,
		"a first line under a critical extension this reader lacks": av} {
		if id, state, why := open.Actors().Eligible(w.stOf(a)); id != "" || state == policy.ActorEligible {
			t.Fatalf("%s: (%q, %s) %v", name, short12(id), state, why)
		}
	}
}

// TestBindingPastTheGenerationLimit: an identity recovered twice more than the reader follows, so the walk stops
// before it reads the handover that names the last root. The act of that root's delegate is the identity's and
// unknown, naming the limit. Read as bound to no identity it would be left out of a count, which is a guess at
// the current root.
func TestBindingPastTheGenerationLimit(t *testing.T) {
	w, g, _ := ownerBase(t)
	root, prev := "R0", g
	for i := 1; i <= identitymodel.DefaultMaxGenerations+2; i++ {
		succ, _, _ := w.recover(root, prev, prev, fmt.Sprintf("C%d", i-1), fmt.Sprintf("R%d", i), fmt.Sprintf("C%d", i))
		root, prev = fmt.Sprintf("R%d", i), succ
	}
	w.delegate("d9")
	a := w.act("d9", "", w.grant(root, prev, "d9"))
	s := w.admit()
	if r := s.Evaluate(w.ids[a]); !r.RootsOpen || slices.Contains(r.Roots, identitymodel.Key(w.signer(root))) {
		t.Fatalf("open %v, %d roots: want an open chain that stopped before the last root", r.RootsOpen, len(r.Roots))
	}
	w.eligible(s.Actors(), a, w.ids["I"], policy.ActorUnknown, "model_limit: "+identitymodel.LimitGenerations)
}
