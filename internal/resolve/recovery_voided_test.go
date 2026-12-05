package resolve

import (
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// RR-28 (C-id-73) through the resolver: an edition approved under a grant that a recovery voids, and another under a
// grant the recovery keeps. The first counted before the recovery is read and counts toward nothing after, without
// doubt (as a cut's exclusion does since C-id-30): the edition is unauthorized, not contested, `current` moves back
// to the kept edition, verify exits 0, and the view names the approval, the grant and the handover. The second
// counts both times. Another delegate approving the voided edition's bytes under a kept grant restores it.

// recoverableCtrlWorld is a ctrlWorld whose identity I is recoverable-root-v1, root IR committing to recovery key C0.
func recoverableCtrlWorld(t *testing.T, workers ...string) *ctrlWorld {
	w := newWorld(t)
	for _, k := range workers {
		w.authored(k+"-0", k, k+"-zero")
	}
	commitment := obj("commitments", []string{wire.RecoveryCommitment(w.key("C0").Alg(), w.signer("C0"))}, "rule", obj("any_one", true))
	i := w.signRC2("I", "IR", "identity_inception", obj("profile", wire.RecoverableRootProfile, "recovery", commitment), rc2MarkerOnly, [2]string{})
	return &ctrlWorld{world: w, I: i}
}

// lineObject is a signed line of the world as the object a handover carries.
func (w *world) lineObject(id string) *canon.Object {
	w.t.Helper()
	for _, l := range w.lines {
		if st, err := wire.Read(l); err == nil && st.ID == id {
			v, err := canon.Parse(l)
			if err != nil {
				w.t.Fatal(err)
			}
			return v.(*canon.Object)
		}
	}
	w.t.Fatalf("no line %s", id)
	return nil
}

// recover replaces root IR by R1 with the recovery key C0, keeping IR's log through lastGood (recoverable-root note
// §4): R1's succession, C0's recovery and IR's handover carrying it. It returns the handover's id.
func (w *ctrlWorld) recover(lastGood string) string {
	w.t.Helper()
	succ := w.signRC2("S1", "R1", "identity_succession", obj("identity", w.I), rc2MarkerOnly, [2]string{})
	next := obj("commitments", []string{wire.RecoveryCommitment(w.key("C1").Alg(), w.signer("C1"))}, "rule", obj("any_one", true))
	rec := w.signRC2("REC", "C0", "identity_recovery", obj("identity", w.I, "last_good", lastGood,
		"successor", obj("key", w.signer("R1"), "inception", succ), "next", next), rc2MarkerOnly, [2]string{})
	return w.signRC2("H", "IR", "identity_handover", obj("identity", w.I, "recovery", w.lineObject(rec)), rc2MarkerOnly, [2]string{})
}

func TestRecoveryVoidedApproval(t *testing.T) {
	conformance.Covers(t, "C-id-73")
	w := recoverableCtrlWorld(t, "K1", "K2", "X")
	g := w.genesis2("G", "X", 1, "I")
	g1 := w.grant("G1", "K1", g, "edition") // kept by the recovery
	g2 := w.grant("G2", "K2", g, "edition") // voided by it
	b1 := body2(g, []string{g}, obj("members", canon.Array{}, "note", "one"))
	b2 := body2(g, []string{edID2(b1)}, obj("members", canon.Array{}, "note", "two"))
	e1, e2 := edID2(b1), edID2(b2)
	a1 := w.approve("A1", "K1", b1, g1)
	a2 := w.approve("A2", "K2", b2, g2)
	// before the recovery is read: both count
	w.resolveCtrl(g, true, func(res *Resource) {
		edState(t, res, e1, Authorized, "")
		edState(t, res, e2, Authorized, "")
		if res.Current != e2 || res.VerifyExit() != 0 || len(res.RecoveryVoided) != 0 {
			t.Fatalf("before: current %s exit %d\n%s", res.Current, res.VerifyExit(), res.Render())
		}
	})
	// the recovery keeps IR's log through G1: G2 is outside the kept prefix
	h := w.recover(g1)
	w.resolveCtrl(g, true, func(res *Resource) {
		edState(t, res, e1, Authorized, "")
		e := edState(t, res, e2, Unauthorized, "")
		x := approvalOf(t, e, a2)
		if x.Counted || x.Doubted || !strings.Contains(x.Why, "recovery_voided") || !slices.Equal(x.VoidedBy, []string{h}) || len(x.CutBy) != 0 {
			t.Fatalf("voided approval %+v", x)
		}
		if y := approvalOf(t, edState(t, res, e1, Authorized, ""), a1); !y.Counted || len(y.VoidedBy) != 0 {
			t.Fatalf("kept approval %+v", y)
		}
		if res.Current != e1 || res.VerifyExit() != 0 || len(res.Contested) != 0 {
			t.Fatalf("after: current %s exit %d contested %v\n%s", res.Current, res.VerifyExit(), res.Contested, res.Render())
		}
		want := []RecoveryVoided{{Edition: e2, State: Unauthorized, Approval: a2, Grant: g2, Handovers: []string{h}}}
		if !slices.EqualFunc(res.RecoveryVoided, want, func(a, b RecoveryVoided) bool {
			return a.Edition == b.Edition && a.State == b.State && a.Approval == b.Approval && a.Grant == b.Grant && slices.Equal(a.Handovers, b.Handovers)
		}) || !strings.Contains(res.Render(), "recovery voided: approval "+short12(a2)) {
			t.Fatalf("recovery voided %+v\n%s", res.RecoveryVoided, res.Render())
		}
	})
	// the holder of K2 signs one more edition under the voided grant: it changes nothing
	b3 := body2(g, []string{e1}, obj("members", canon.Array{}, "note", "three, by the voided key"))
	a3 := w.approve("A3", "K2", b3, g2)
	w.resolveCtrl(g, true, func(res *Resource) {
		e := edState(t, res, edID2(b3), Unauthorized, "")
		if x := approvalOf(t, e, a3); x.Counted || x.Doubted || !slices.Equal(x.VoidedBy, []string{h}) {
			t.Fatalf("%+v", x)
		}
		if res.Current != e1 || res.VerifyExit() != 0 || len(res.RecoveryVoided) != 2 {
			t.Fatalf("current %s exit %d voided %d", res.Current, res.VerifyExit(), len(res.RecoveryVoided))
		}
	})
	// K1, under the kept grant, approves E2's bytes: E2 is restored and current, and no longer listed
	w.approve("A4", "K1", b2, g1)
	w.resolveCtrl(g, true, func(res *Resource) {
		edState(t, res, e2, Authorized, "")
		if res.Current != e2 || res.VerifyExit() != 0 {
			t.Fatalf("restored: current %s exit %d\n%s", res.Current, res.VerifyExit(), res.Render())
		}
		for _, x := range res.RecoveryVoided {
			if x.Edition == e2 {
				t.Fatalf("a restored edition is still listed: %+v", x)
			}
		}
	})
}

func short12(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
