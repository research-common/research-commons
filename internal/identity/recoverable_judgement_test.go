package identity_test

import (
	"testing"

	"github.com/research-common/research-commons/internal/identitymodel"
)

// Four checks of a handover's judgement (recoverable-root note §5 step 1) that no scenario of the note's §6
// exercises by itself: each of them, removed, left every other test passing.

func stillGenerationZero(t *testing.T, w *rw, act string) {
	t.Helper()
	r := w.expect(w.snap(), act, identitymodel.Eligible, "")
	if r.Generation != 0 || r.Closed || len(r.Recoveries) != 0 || !hasWarning(r, "void_handover") {
		t.Fatalf("generation %d closed %v recoveries %v warnings %+v", r.Generation, r.Closed, r.Recoveries, r.Warnings)
	}
}

// TestSuccessorFirstLineMustBeItsSuccessionForI: the successor's first line is a succession for another identity,
// or is no succession at all. Void in both.
func TestSuccessorFirstLineMustBeItsSuccessionForI(t *testing.T) {
	w, g, a := ownerBase(t)
	w.key("R1")
	w.sign(stmt{name: "S-other", by: "R1", kind: "identity_succession", body: obj("identity", w.ids["d1.0"])})
	w.handover("R0", g, w.recovery("C0", g, "S-other", "R1", "C1"))
	stillGenerationZero(t, w, a)

	w, g, a = ownerBase(t)
	w.delegate("R1x") // R1x.0 is an authored line
	w.handover("R0", g, w.recovery("C0", g, "R1x.0", "R1x", "C1"))
	stillGenerationZero(t, w, a)
}

// TestRecoveryForAnotherIdentity: a closing recovery the committed key signed for another identity, carried in a
// handover naming I. It names no successor, so no succession check stands in its way: without the identity check a
// holder of the root alone who finds such a statement (one recovery key committed by two identities) closes I.
func TestRecoveryForAnotherIdentity(t *testing.T) {
	w, g, a := ownerBase(t)
	w.sign(stmt{name: "REC-J", by: "C0", kind: "identity_recovery", body: obj("identity", w.ids["d1.0"], "last_good", nil, "successor", nil)})
	w.handover("R0", g, "REC-J")
	stillGenerationZero(t, w, a)
}

// TestHandoverNamingAnotherIdentity: a handover that names another identity is no handover of I, whatever it
// carries (note §5 step 1: "that names I"). It is not even a void handover of I.
func TestHandoverNamingAnotherIdentity(t *testing.T) {
	w, g, a := ownerBase(t)
	succ := w.succession("R1")
	rec := w.recovery("C0", g, succ, "R1", "C1")
	w.sign(stmt{name: "H-J", by: "R0", parent: g, kind: "identity_handover", body: obj("identity", w.ids["d1.0"], "recovery", w.statement(rec))})
	r := w.snap().Evaluate(w.ids[a])
	if r.Generation != 0 || len(r.Recoveries) != 0 || hasWarning(r, "void_handover") {
		t.Fatalf("a handover naming another identity was read as one of I: %+v", r)
	}
}

// TestLastGoodOnAnotherKeysLog: a recovery whose last good line is a line of another key keeps nothing of the
// root's log and is void (note §5 step 1: "a line of another key or another lineage").
func TestLastGoodOnAnotherKeysLog(t *testing.T) {
	w, g, a := ownerBase(t)
	succ := w.succession("R1")
	w.handover("R0", g, w.recovery("C0", "d1.0", succ, "R1", "C1"))
	stillGenerationZero(t, w, a)
}
