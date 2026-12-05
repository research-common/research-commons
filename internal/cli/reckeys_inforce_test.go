package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/hdkey"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
)

// rrCommit is the commitments object naming the recovery key named n (one commitment, any_one).
func (w *world) rrCommit(n string) *canon.Object {
	return obj("commitments", []string{wire.KeyCommitment(w.signer(n))}, "rule", obj("any_one", true))
}

// rrLine parses a committed line back into the object a handover carries.
func (w *world) rrLine(name string) *canon.Object {
	w.t.Helper()
	l, ok := w.lines(name)
	if !ok {
		w.t.Fatalf("%s not held", name)
	}
	v, err := canon.Parse(l)
	if err != nil {
		w.t.Fatal(err)
	}
	return v.(*canon.Object)
}

// lines reads a committed line by its test name.
func (w *world) lines(name string) ([]byte, bool) {
	all, err := w.s.Statements()
	if err != nil {
		w.t.Fatal(err)
	}
	l, ok := all[w.ids[name]]
	return l, ok
}

// rrInception signs root's recoverable-root inception committing to recovery key rec.
func (w *world) rrInception(name, root, rec string) string {
	return w.signRC2(name, root, "identity_inception", obj("profile", wire.RecoverableRootProfile, "recovery", w.rrCommit(rec)), [2]string{})
}

// rrRecover runs one complete recovery of identity i from root to succ, by recovery key rec, committing to next
// ("" closes the identity: no successor). It returns the handover's id.
func (w *world) rrRecover(tag, i, root, rec, succ, next string) string {
	body := obj("identity", i, "last_good", canon.Null{}, "successor", canon.Null{})
	if succ != "" {
		s := w.signRC2(tag+".S", succ, "identity_succession", obj("identity", i), [2]string{})
		body = obj("identity", i, "last_good", canon.Null{}, "successor", obj("key", w.signer(succ), "inception", s), "next", w.rrCommit(next))
	}
	w.signRC2(tag+".REC", rec, "identity_recovery", body, [2]string{})
	return w.signRC2(tag+".H", root, "identity_handover", obj("identity", i, "recovery", w.rrLine(tag+".REC")), [2]string{})
}

// TestReckeysInForce: the commitment in force follows the inception, then each complete recovery's next; a closed
// identity has none in force; rival recoveries retire it; a fixed-root identity has none.
func TestReckeysInForce(t *testing.T) {
	conformance.Covers(t, "C-core-222")
	w := newWorld(t)
	held := func() map[string][]byte {
		l, err := w.s.Statements()
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	c := func(n string) string { return wire.KeyCommitment(w.signer(n)) }
	i := w.rrInception("I", "R0", "C0")
	r, err := reckeysReadInForce(held(), i)
	if got, ok := r.InForce(); err != nil || !ok || got != c("C0") || len(r.Used) != 1 {
		t.Fatalf("gen 0: %+v %v", r, err)
	}
	h1 := w.rrRecover("g1", i, "R0", "C0", "R1", "C1")
	r, _ = reckeysReadInForce(held(), i)
	if got, ok := r.InForce(); !ok || got != c("C1") || !slices.Equal(r.Used, []string{c("C0"), c("C1")}) || !slices.Equal(r.Recoveries, []string{h1}) ||
		r.Generation(c("C0")) != 0 || r.Generation(c("C1")) != 1 {
		t.Fatalf("gen 1: %+v", r)
	}
	w.rrRecover("g2", i, "R1", "C1", "R2", "C2")
	r, _ = reckeysReadInForce(held(), i)
	if got, ok := r.InForce(); !ok || got != c("C2") || len(r.Used) != 3 {
		t.Fatalf("gen 2: %+v", r)
	}
	w.rrRecover("g3", i, "R2", "C2", "", "")
	r, _ = reckeysReadInForce(held(), i)
	if _, ok := r.InForce(); ok || !r.Closed || len(r.Used) != 3 {
		t.Fatalf("closed: %+v", r)
	}

	// rival recoveries of one root: retired for good
	j := w.rrInception("J", "Q0", "D0")
	w.rrRecover("j1", j, "Q0", "D0", "Q1", "D1")
	w.signRC2("j2.S", "Q2", "identity_succession", obj("identity", j), [2]string{})
	rival := obj("identity", j, "last_good", canon.Null{}, "successor", obj("key", w.signer("Q2"), "inception", w.ids["j2.S"]), "next", w.rrCommit("D2"))
	// the same recovery key cannot sign a second seq-0 line; a rival is the same key's other first line, signed apart
	w.seq["D0"], w.head["D0"] = 0, ""
	w.signRC2("j2.REC", "D0", "identity_recovery", rival, [2]string{})
	w.signRC2("j2.H", "Q0", "identity_handover", obj("identity", j, "recovery", w.rrLine("j2.REC")), [2]string{})
	r, _ = reckeysReadInForce(held(), j)
	if _, ok := r.InForce(); ok || len(r.Retired) == 0 {
		t.Fatalf("rivals: %+v", r)
	}

	// fixed-root, and not held
	f, _ := w.identityOf("F", "P0", canon.Null{})
	if r, _ := reckeysReadInForce(held(), f); r.Profile != wire.FixedRootProfile {
		t.Fatalf("fixed: %+v", r)
	} else if _, ok := r.InForce(); ok {
		t.Fatal("fixed root has a commitment in force")
	}
	if r, _ := reckeysReadInForce(held(), wire.ID([]byte("nothing"))); r.Profile != "" {
		t.Fatalf("absent: %+v", r)
	}

	// an inception whose signature this reader cannot check (an algorithm it does not know): it reads, retained, with
	// no body; it is never settled and has nothing in force. (A signature that fails outright is refused by the
	// reader and never held.) Before, the nil body was dereferenced: recovery check exited 3, internal error.
	k := w.rrInception("K", "S0", "E0")
	lines := held()
	unk := bytes.Replace(lines[k], []byte(`"alg":"eip191-secp256k1"`), []byte(`"alg":"x-future-alg"`), 1)
	ust, err := wire.NewIdentityReader().Read(unk)
	if err != nil || ust.Verified || ust.Kind != "identity_inception" {
		t.Fatalf("the unknown-alg inception does not read as an unverified inception: %v %+v", err, ust)
	}
	r, err = reckeysReadInForce(map[string][]byte{ust.ID: unk}, ust.ID)
	if err != nil || r.Settled || len(r.Unresolved) == 0 || !strings.Contains(strings.Join(r.Unresolved, " "), "signature is not verified") {
		t.Fatalf("an unverified inception: %+v %v", r, err)
	}
	if _, ok := r.InForce(); ok {
		t.Fatalf("an unverified inception has a commitment in force: %+v", r)
	}
	dst := drillStore(t)
	deliverLines(t, dst, unk)
	if rc := runTerm(dst, &fakeTerm{in: true, out: true, lines: []string{vecPhrase}}, nil, "recovery", "check", "--identity", ust.ID); rc.code != ExitCouldNot || !strings.Contains(rc.stdout+rc.stderr, "recovery-unresolved") ||
		strings.Contains(rc.stdout+rc.stderr, "internal error") {
		t.Fatalf("recovery check of an unverified inception: %d %s%s", rc.code, rc.stdout, rc.stderr)
	}
}

// TestRecoveryCheck: C-core-174 and C-core-175. recovery check compares the typed phrase's (or the device's)
// commitment with the one in force; a match is exit 0, a mismatch exit 1 naming the generation compared and, for a
// spent key, the generation it belonged to; fixed-root, closed and retired identities are refusals (exit 1), one not
// held exit 3; it warns when the key in force has a log here; --json with a typed phrase and a piped phrase are exit 2;
// nothing is written.
func TestRecoveryCheck(t *testing.T) {
	conformance.Covers(t, "C-core-174", "C-core-175")
	w := newWorld(t)
	// the recovery keys behind the phrase vector and a device: generation 0 is the phrase's key, generation 1 the device's
	dev := ledgertest.New("check")
	devKey := wire.EIP191Key{Scalar: dev.Key(recoveryPath)}
	phraseKey, _ := hdkey.DeriveFromMnemonic(vecPhrase, "", recoveryPath)
	w.keys["PH"] = wire.EIP191Key{Scalar: phraseKey.Private()}
	w.keys["DV"] = devKey
	if w.signer("PH") != vecAddress {
		t.Fatalf("the phrase key is %s", w.signer("PH"))
	}
	i := w.rrInception("I", "R0", "PH")
	check := func(term *fakeTerm, open LedgerOpener, args ...string) result {
		return runTerm(w.root, term, open, append([]string{"recovery", "check", "--identity", i}, args...)...)
	}
	typed := func() *fakeTerm { return &fakeTerm{in: true, out: true, lines: []string{vecPhrase}} }
	before := snapshot(t, w.root)

	// generation 0: the phrase matches
	r := check(typed(), nil)
	if r.code != ExitOK || !strings.Contains(r.stdout, wire.KeyCommitment(vecAddress)) || strings.Contains(r.stdout+r.stderr, vecAddress[2:]) {
		t.Fatalf("match: %d %s %s", r.code, r.stdout, r.stderr)
	}
	// the device is not generation 0's key: exit 1, generation 0 compared, not spent
	r = check(nil, dev.Opener(nil), "--ledger", "--json")
	o := jsonOf(t, r)
	if r.code != ExitWrong || o.Members["match"] != canon.Bool(false) || o.Members["generation"] != canon.Int(0) || o.Members["spent_generation"] != nil {
		t.Fatalf("device at gen 0: %d %s", r.code, r.stdout)
	}
	// recover to R1 with the device's key as the next commitment
	w.rrRecover("g1", i, "R0", "PH", "R1", "DV")
	before = snapshot(t, w.root)
	r = check(nil, dev.Opener(nil), "--ledger", "--json")
	o = jsonOf(t, r)
	if r.code != ExitOK || o.Members["match"] != canon.Bool(true) || o.Members["generation"] != canon.Int(1) || dev.Shown != 2 {
		t.Fatalf("device at gen 1: %d %s", r.code, r.stdout)
	}
	// the phrase now is a spent key: exit 1, generation 1 compared, spent generation 0 said
	r = check(typed(), nil)
	if r.code != ExitWrong || !strings.Contains(r.stdout, "generation 0 committed to, spent") || !strings.Contains(r.stdout, "generation 1") {
		t.Fatalf("spent: %d %s", r.code, r.stdout)
	}
	// a wrong phrase: exit 2, nothing compared
	if r := check(&fakeTerm{in: true, out: true, lines: []string{"abandon abandon"}}, nil); r.code != ExitDidNotStart {
		t.Fatalf("bad phrase: %d", r.code)
	}
	// --json with a typed phrase, a piped phrase, no --identity: exit 2 before any read
	pipe := &fakeTerm{in: false, out: true, lines: []string{vecPhrase}}
	for _, rr := range []result{check(typed(), nil, "--json"), check(pipe, nil), runTerm(w.root, typed(), nil, "recovery", "check")} {
		if rr.code != ExitDidNotStart {
			t.Fatalf("usage: %d %s %s", rr.code, rr.stdout, rr.stderr)
		}
	}
	if pipe.secrets != 0 {
		t.Fatal("read a piped phrase")
	}
	if snapshot(t, w.root) != before {
		t.Fatal("recovery check changed the store")
	}

	// the key in force has a log here: a warning beside the answer (C-core-175)
	w.signRC2("DV.0", "DV", "identity_succession", obj("identity", i), [2]string{})
	r = check(nil, dev.Opener(nil), "--ledger", "--json")
	if r.code != ExitOK || !strings.Contains(r.stdout, "can never recover") {
		t.Fatalf("logged key: %d %s", r.code, r.stdout)
	}

	// refusals: fixed-root, closed, retired, not held
	f, _ := w.identityOf("F", "P0", canon.Null{})
	if r := runTerm(w.root, typed(), nil, "recovery", "check", "--identity", f); r.code != ExitWrong || !strings.Contains(r.stderr, "identity-not-recoverable") {
		t.Fatalf("fixed: %d %s", r.code, r.stderr)
	}
	k := w.rrInception("K", "Q0", "E0")
	w.rrRecover("k1", k, "Q0", "E0", "", "")
	if r := runTerm(w.root, typed(), nil, "recovery", "check", "--identity", k); r.code != ExitWrong || !strings.Contains(r.stderr, "identity-closed") {
		t.Fatalf("closed: %d %s", r.code, r.stderr)
	}
	m := w.rrInception("M", "U0", "F0")
	w.rrRecover("m1", m, "U0", "F0", "U1", "F1")
	w.signRC2("m2.S", "U2", "identity_succession", obj("identity", m), [2]string{})
	w.seq["F0"], w.head["F0"] = 0, ""
	w.signRC2("m2.REC", "F0", "identity_recovery", obj("identity", m, "last_good", canon.Null{}, "successor", obj("key", w.signer("U2"), "inception", w.ids["m2.S"]), "next", w.rrCommit("F2")), [2]string{})
	w.signRC2("m2.H", "U0", "identity_handover", obj("identity", m, "recovery", w.rrLine("m2.REC")), [2]string{})
	if r := runTerm(w.root, typed(), nil, "recovery", "check", "--identity", m); r.code != ExitWrong || !strings.Contains(r.stderr, "identity-retired") {
		t.Fatalf("retired: %d %s", r.code, r.stderr)
	}
	if r := runTerm(w.root, typed(), nil, "recovery", "check", "--identity", strings.Repeat("ab", 32)); r.code != ExitCouldNot || !strings.Contains(r.stderr, "identity-not-held") {
		t.Fatalf("not held: %d %s", r.code, r.stderr)
	}
}
