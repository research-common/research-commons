package cli

import (
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// TestRootLineAfterRecovery: C-core-215. A recoverable-root identity's handover is in its root's vocabulary, so after a
// complete recovery `show <identity>` and `show <old root>` list no ordinary root line (the reader reads the
// delegate's act eligible). A fixed-root identity's root signing a handover is outside that identity's vocabulary:
// the writer refuses it, and once held (written past the writer) show lists it.
func TestRootLineAfterRecovery(t *testing.T) {
	conformance.Covers(t, "C-core-215")
	w := newRecflowWorld(t)
	act := w.act("act-1")
	tip := recflowTip(t, w, w.r)
	w.succession()
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(tip)...))
	w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if status, gen, _, _ := recflowEval(t, w.store, act); status != "eligible" || gen != 1 {
		t.Fatalf("after the recovery: %s at generation %d", status, gen)
	}
	for _, ref := range []string{w.ident, w.r} {
		if r := runIn(w.store, nil, "show", ref, "--json"); r.code != ExitOK || strings.Contains(r.stdout, "ordinary_root_lines") {
			t.Fatalf("show %s after a complete recovery lists an ordinary root line: %d %s", ref, r.code, r.stdout)
		}
		if h := runIn(w.store, nil, "show", ref); strings.Contains(h.stdout, "outside the closed root vocabulary") {
			t.Fatalf("human show %s after a complete recovery: %s", ref, h.stdout)
		}
	}

	// a fixed-root identity: its root's handover is refused by the writer and, once held, shown
	root := newIDHome(t, wire.AlgEd25519)
	ident := string(root.ok("identity", "new", "--profile", "fixed-root-v1").Members["identity"].(canon.String))
	line, hid := fixedRootHandover(t, root, ident)
	st, err := wire.ReadStored(line)
	if err != nil || st.Status != wire.Valid {
		t.Fatalf("the handover does not read valid: %v %v", err, st)
	}
	s := mustStore(t, root.store)
	prob := rootLineRefused(s, []*wire.Statement{st}, "nothing was appended")
	if prob == nil || prob.Slug != "root-ordinary-line" || !strings.Contains(prob.Detail, ident) {
		t.Fatalf("a fixed-root root's handover is not refused by the writer: %+v", prob)
	}
	if _, err := s.Commit("publish", [][]byte{line}, nil); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{ident, root.signer} {
		r := runIn(root.store, nil, "show", ref, "--json")
		if r.code != ExitOK || !strings.Contains(r.stdout, "ordinary_root_lines") || !strings.Contains(r.stdout, hid) {
			t.Fatalf("show %s does not name a fixed-root root's handover %s: %d %s", ref, hid, r.code, r.stdout)
		}
	}
}

// fixedRootHandover is an identity_handover signed by root (whose fixed-root inception is ident) at seq 1, carrying a
// recovery by a fresh key that closes the identity: well formed, so only the profile decides whether it is in the
// root's vocabulary.
func fixedRootHandover(t *testing.T, root *idHome, ident string) ([]byte, string) {
	t.Helper()
	rk, prob := loadKey(root.key, "test")
	if prob != nil {
		t.Fatal(prob)
	}
	cf, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	ck, prob := loadKey(cf, "test")
	if prob != nil {
		t.Fatal(prob)
	}
	rec := signedRecovery(t, ck.Key, recoveryBodyOf(ident, "", nil, "", nil))
	return wire.Sign(recoveryDraft(kindHandover, 1, ident, pkg2TS, objOf("identity", canon.String(ident), "recovery", rec)), rk.Key)
}
