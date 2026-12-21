package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// The old key (backup) owns a published rc/1 collection. The grant alone
// gives the worker no authority over it. Keep one real member throughout.
func legacyCollection(t *testing.T, alg string) (*mixedCollection, string, string) {
	t.Helper()
	k := newIDHome(t, alg)
	g := firstID(t, k.ok("publish", "--draft", k.file("g.json",
		`{"kind":"genesis","body":{"type":"collection","name":"archive","controllers":["`+k.signer+`"],"rule":{"any_one":true}}}`)))
	k.ok("publish", "--kind", "authored", "--content", k.file("paper", "original"), "--type", "report", "--licence", "CC0-1.0")
	root, worker, i, _, grant := idSetup(t, alg, `[{"kind":"edition","targets":{"resources":["`+g+`"]}}]`)
	m := &mixedCollection{root: root, worker: worker, backup: k, gid: g, ident: i, grant: grant}
	a := firstID(t, k.ok("publish", "--draft", m.successor(k, g, "")))
	_, e := m.stateOf(t, members(t, jsonOf(t, k.read("verify", g)), "resource_view"), a)
	worker.pullFrom(k)
	return m, e, a
}

func (m *mixedCollection) successor(h *idHome, pred, change string) string {
	return h.file("next.json", `{"kind":"edition","body":{"resource":"`+m.gid+`","predecessors":["`+pred+`"],"contents":{"members":[{"role":"report","content":"`+dig("original")+`"}]`+change+`}}}`)
}

func (m *mixedCollection) handoff(h *idHome, pred string) string {
	return m.successor(h, pred, `,"controllers":[{"identity":"`+m.ident+`"}],"rule":{"any_one":true}`)
}

func (m *mixedCollection) checkApproval(t *testing.T, h *idHome, approval, want string) string {
	t.Helper()
	rv := members(t, jsonOf(t, h.read("show", m.gid)), "resource_view")
	state, id := m.stateOf(t, rv, approval)
	if state != want {
		t.Fatalf("approval %s: want %s, got %s", approval, want, canon.Encode(rv))
	}
	return id
}

func TestCollectionControllerTransition(t *testing.T) {
	conformance.Covers(t, "C-core-81a")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			m, prev, _ := legacyCollection(t, alg)
			k, w := m.backup, m.worker
			old, err := mustStore(t, k.store).Statements()
			if err != nil {
				t.Fatal(err)
			}
			// Even an eligible delegate cannot install itself.
			early := firstID(t, w.ok("publish", "--draft", m.handoff(w, prev), "--as", m.ident, "--grant", m.grant))
			wantID := m.checkApproval(t, w, early, "unauthorized")
			k.pullFrom(w)
			d := m.handoff(k, prev)
			before := storeBytes(t, k.store)
			const ts = "2026-11-20T00:00:00Z"
			preview := firstID(t, k.ok("publish", "--draft", d, "--dry-run", "--ts", ts))
			if storeBytes(t, k.store) != before {
				t.Fatal("dry run changed the store")
			}
			a := firstID(t, k.ok("publish", "--draft", d, "--ts", ts))
			markerOnly(t, lineOf(t, k.store, a))
			if a != preview || m.checkApproval(t, k, a, "edition") != wantID {
				t.Fatal("transition approval or edition ID changed")
			}
			// The old key is no longer a controller. Its bare proposal and
			// the delegate's later approval must name the same successor.
			bare := firstID(t, k.ok("publish", "--draft", m.successor(k, wantID, "")))
			next := m.checkApproval(t, k, bare, "unauthorized")
			w.pullFrom(k)
			act := firstID(t, w.ok("publish", "--draft", m.successor(w, wantID, ""), "--as", m.ident, "--grant", m.grant))
			reader, rv := m.view(t)
			state, id := m.stateOf(t, rv, act)
			if state != "edition" || id != next || rv.Members["resource"] != canon.String(m.gid) || rv.Members["current"] != canon.String(next) ||
				string(canon.Encode(rv.Members["controllers"])) != `["identity:`+m.ident+`"]` || len(m.nonGenesis(rv)) != 3 {
				t.Fatalf("unexpected chain: %s", canon.Encode(rv))
			}
			rows := member(rv, "membership", "members").(canon.Array)
			if len(rows) != 1 || rows[0].(*canon.Object).Members["member"] != canon.String(dig("original")) {
				t.Fatalf("membership changed: %s", canon.Encode(rv))
			}
			for id, raw := range old {
				if lineOf(t, reader.store, id) != string(raw) {
					t.Fatalf("historical line %s changed", id)
				}
			}
			for _, args := range [][]string{{"fsck"}, {"verify", m.gid}, {"verify", prev}, {"verify", dig("original")}} {
				if r := reader.read(args...); r.code != ExitOK {
					t.Fatalf("%v: %d %s", args, r.code, r.stdout)
				}
			}
		})
	}
}

func TestTransitionMixedQuorum(t *testing.T) {
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			m, prev, _ := legacyCollection(t, alg)
			k, w := m.backup, m.worker
			b := bareOf(t, m)
			d := m.successor(k, prev, `,"controllers":[{"identity":"`+m.ident+`"},{"key":"`+k.signer+`"}],"rule":{"k_of_n":{"k":2}}`)
			const ts = "2026-11-20T00:00:00Z"
			twin := b.twin()
			pkg, line := b.viaPackage("transition", d, ts)
			markerOnly(t, line)
			if line != b.direct(twin, d, ts) {
				t.Fatal("external and direct signing disagree")
			}
			transition := m.checkApproval(t, k, string(pkg.Members["statement"].(canon.String)), "edition")
			// Approve bare first. There is no identity approval to copy.
			a := firstID(t, k.ok("publish", "--draft", m.successor(k, transition, "")))
			next := m.checkApproval(t, k, a, "pending")
			w.pullFrom(k)
			act := firstID(t, w.ok("publish", "--draft", m.successor(w, transition, ""), "--as", m.ident, "--grant", m.grant))
			k.pullFrom(w)
			if m.checkApproval(t, k, act, "edition") != next {
				t.Fatal("mixed approvals split")
			}
			wid := firstID(t, k.ok("publish", "--draft", k.file("withdraw.json", `{"kind":"withdraw_approval","body":{"resource":"`+m.gid+`","edition":"`+next+`"}}`)))
			markerOnly(t, lineOf(t, k.store, wid))
			m.checkApproval(t, k, a, "pending")
			// A proposal from the pre-transition branch still uses rc/1.
			side := firstID(t, k.ok("publish", "--draft", m.successor(k, prev, "")))
			if !strings.Contains(lineOf(t, k.store, side), `"rc":"rc/1"`) {
				t.Fatal("unrelated branch changed major")
			}
		})
	}
}

func TestTransitionRetiredController(t *testing.T) {
	for _, reason := range []string{"cessation_of_operation", "key_compromise"} {
		t.Run(reason, func(t *testing.T) {
			m, prev, _ := legacyCollection(t, wire.AlgEd25519)
			k, w := m.backup, m.worker
			a := firstID(t, k.ok("publish", "--draft", m.handoff(k, prev)))
			transition := m.checkApproval(t, k, a, "edition")
			w.pullFrom(k)
			act := firstID(t, w.ok("publish", "--draft", m.successor(w, transition, ""), "--as", m.ident, "--grant", m.grant))
			next := m.checkApproval(t, w, act, "edition")
			stale := *k
			stale.store = copyStore(t, k.store)
			args := []string{"revoke", "--reason", reason}
			if reason == "key_compromise" {
				args = append(args, "--last-good", a)
			}
			k.ok(args...)
			w.pullFrom(k)
			if r := w.read("verify", m.gid); r.code != ExitOK || member(jsonOf(t, r), "resource_view", "current") != canon.String(next) {
				t.Fatalf("retirement broke the chain: %d %s", r.code, r.stdout)
			}
			// L-23 survives migration. The old key cannot authorize a
			// sibling, but a proposal off its old branch still casts doubt.
			side := firstID(t, stale.ok("publish", "--draft", m.successor(&stale, prev, "")))
			w.pullFrom(&stale)
			m.checkApproval(t, w, side, "contested")
			if r := w.read("verify", m.gid); r.code != ExitCouldNot {
				t.Fatalf("expected contested: %d %s", r.code, r.stdout)
			}
		})
	}
}

// The old threshold controls the handoff even when the new one is lower.
func TestTransitionNeedsOldQuorum(t *testing.T) {
	m, prev, _ := legacyCollection(t, wire.AlgEd25519)
	k, other := m.backup, newIDHome(t, wire.AlgEd25519)
	keys := []string{k.signer, other.signer}
	slices.Sort(keys)
	d := m.successor(k, prev, `,"controllers":["`+strings.Join(keys, `","`)+`"],"rule":{"k_of_n":{"k":2}}`)
	old := firstID(t, k.ok("publish", "--draft", d))
	before := m.checkApproval(t, k, old, "edition")
	a := firstID(t, k.ok("publish", "--draft", m.handoff(k, before)))
	id := m.checkApproval(t, k, a, "pending")
	other.pullFrom(k)
	b := firstID(t, other.ok("publish", "--draft", m.handoff(other, before)))
	if m.checkApproval(t, other, b, "edition") != id {
		t.Fatal("the two old controllers approved different editions")
	}
}

// A hard cutoff that excludes the very approval installing the identity
// contests the handoff and the editions that depend on it.
func TestTransitionCutTooEarly(t *testing.T) {
	m, prev, last := legacyCollection(t, wire.AlgEd25519)
	k, w := m.backup, m.worker
	a := firstID(t, k.ok("publish", "--draft", m.handoff(k, prev)))
	transition := m.checkApproval(t, k, a, "edition")
	w.pullFrom(k)
	act := firstID(t, w.ok("publish", "--draft", m.successor(w, transition, ""), "--as", m.ident, "--grant", m.grant))
	m.checkApproval(t, w, act, "edition")
	k.ok("revoke", "--reason", "key_compromise", "--last-good", last)
	w.pullFrom(k)
	m.checkApproval(t, w, a, "contested")
	m.checkApproval(t, w, act, "contested")
	if r := w.read("verify", m.gid); r.code != ExitCouldNot {
		t.Fatalf("expected contested: %d %s", r.code, r.stdout)
	}
}
