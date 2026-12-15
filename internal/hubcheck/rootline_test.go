package hubcheck

import (
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/gate"
	"github.com/research-common/research-commons/internal/wire"
)

// TestRootOrdinaryLineLabel: issue #271. `hub check` labels an added statement signed by the root of an identity
// the evaluated set holds, of a kind outside the closed root vocabulary, naming the identity and the line. A label
// only (I8): the statement is admitted and the exit stays 0. Root lines inside the vocabulary, other keys' lines,
// and a root whose inception the evaluated set does not hold carry no label (the last is the negative half: the
// label rests on the held inception, so removing it removes the label).
func TestRootOrdinaryLineLabel(t *testing.T) {
	wantLabel := func(t *testing.T, res *Result, path, ident, id string) {
		t.Helper()
		r := verdict(t, res, path)
		if r.Verdict != gate.Admitted || !r.HasLabel(gate.LabelRootOrdinaryLine) {
			t.Fatalf("%s: %s, labels %v\n%s", path, r.Verdict, r.Labels, res.Render())
		}
		for _, l := range r.Labels {
			if l.Token == gate.LabelRootOrdinaryLine && (!strings.Contains(l.Detail, ident) || !strings.Contains(l.Detail, id) ||
				!strings.Contains(l.Detail, "this line stops the identity's delegates' acts from counting")) {
				t.Fatalf("%s: the label does not name the identity and the line: %q", path, l.Detail)
			}
		}
		if res.Exit() != 0 {
			t.Fatalf("the label changed the exit to %d\n%s", res.Exit(), res.Render())
		}
		if !strings.Contains(res.Render(), gate.LabelRootOrdinaryLine) {
			t.Fatalf("the human report lacks the label\n%s", res.Render())
		}
	}
	noLabel := func(t *testing.T, res *Result) {
		t.Helper()
		for _, r := range res.Results {
			if r.HasLabel(gate.LabelRootOrdinaryLine) {
				t.Fatalf("%s is labelled: %v", r.Path, r.Labels)
			}
		}
	}

	t.Run("the root signs an authored after its identity is held", func(t *testing.T) {
		w, h := newIDWorld(), newHub(t, "")
		w.inception(h)
		w.workerGenesis(h, "W")
		w.grant(h, "G", "W")
		w.act(h, "A", "W", "G")
		h.commit("base: identity, grant and an act")
		h.branch("root-line")
		p, l := w.put("R.y", "R", "rc/1", "authored", w.authored("the root's own bytes"))
		h.write(p, l)
		h.commit("the root signs an ordinary statement")
		wantLabel(t, h.check("main"), p, w.ids["I"], w.ids["R.y"])
		wantLabel(t, h.check(""), p, w.ids["I"], w.ids["R.y"])
	})

	t.Run("a change brings the inception and the root's ordinary line", func(t *testing.T) {
		w, h := newIDWorld(), newHub(t, "")
		h.commit("empty base")
		h.branch("all")
		w.inception(h)
		p, l := w.put("R.h", "R", "rc/1", "holds", obj("content", contentOf([]byte("held"))))
		h.write(p, l)
		h.commit("inception and a holds by the root")
		wantLabel(t, h.check("main"), p, w.ids["I"], w.ids["R.h"])
	})

	t.Run("vocabulary lines, other keys and unheld inceptions carry no label", func(t *testing.T) {
		w, h := newIDWorld(), newHub(t, "")
		w.inception(h)
		w.workerGenesis(h, "W")
		h.commit("base")
		h.branch("fine")
		w.grant(h, "G", "W")
		p, l := w.put("R.d", "R", "rc/1", "describes", obj("about", obj("statement", w.ids["I"]), "note", "the root's note"))
		h.write(p, l)
		w.cut(h, "G")
		w.workerGenesis(h, "V")
		h.commit("a grant, a describes and a cut by the root; another key's authored")
		res := h.check("main")
		noLabel(t, res)
		if res.Exit() != 0 {
			t.Fatalf("exit %d\n%s", res.Exit(), res.Render())
		}

		// a root key whose inception is nowhere in the evaluated set: nothing to label
		w2, h2 := newIDWorld(), newHub(t, "")
		w2.put("I", "R", "rc/2", "identity_inception", obj("profile", "fixed-root-v1")) // signed, never written
		h2.commit("empty base")
		h2.branch("orphan")
		p2, l2 := w2.put("R.y", "R", "rc/1", "authored", w2.authored("the root's bytes elsewhere"))
		h2.write(p2, l2)
		h2.commit("the root's line without its inception")
		noLabel(t, h2.check("main"))
	})

	// A recovery's handover is in a recoverable-root identity's root vocabulary: no label. The same handover by a
	// fixed-root identity's root is outside its vocabulary: labelled (C-core-215).
	for _, profile := range []string{"recoverable-root-v1", "fixed-root-v1"} {
		t.Run("a handover by the root of a "+profile+" identity", func(t *testing.T) {
			conformance.Covers(t, "C-core-215")
			w, h := newIDWorld(), newHub(t, "")
			body := obj("profile", profile)
			if profile == "recoverable-root-v1" {
				body = obj("profile", profile, "recovery", obj("commitments", canon.Array{canon.String(wire.KeyCommitment(w.s.key("C").Signer()))},
					"rule", obj("any_one", true)))
			}
			p, l := w.put("I", "R", "rc/2", "identity_inception", body)
			h.write(p, l)
			h.commit("base: the identity")
			h.branch("recovery")
			p, l = w.put("rec", "C", "rc/2", "identity_recovery", obj("identity", w.ids["I"], "last_good", canon.Null{}, "successor", canon.Null{}))
			h.write(p, l)
			carried, err := canon.Parse(l)
			if err != nil {
				t.Fatal(err)
			}
			p, l = w.put("hand", "R", "rc/2", "identity_handover", obj("identity", w.ids["I"], "recovery", carried))
			h.write(p, l)
			h.commit("the recovery and its handover")
			res := h.check("main")
			if profile == "fixed-root-v1" {
				wantLabel(t, res, p, w.ids["I"], w.ids["hand"])
				return
			}
			if r := verdict(t, res, p); r.Verdict != gate.Admitted {
				t.Fatalf("the handover is %s\n%s", r.Verdict, res.Render())
			}
			noLabel(t, res)
		})
	}

	// A successor root is a root by its own first line, its identity_succession (C-core-234): its ordinary line is
	// labelled with the identity it names, whether the succession is in the base or arrives in the same change; its
	// describes is in the root vocabulary and carries no label. The label rests on the held succession: a key that
	// signed none carries no label for the same line.
	t.Run("a successor root's ordinary line", func(t *testing.T) {
		conformance.Covers(t, "C-core-234")
		w, h := newIDWorld(), newHub(t, "")
		w.inception(h)
		p, l := w.put("S", "R2", "rc/2", "identity_succession", obj("identity", w.ids["I"]))
		h.write(p, l)
		h.commit("base: the identity and a successor's first line")
		h.branch("successor-line")
		p, l = w.put("R2.d", "R2", "rc/1", "describes", obj("about", obj("statement", w.ids["I"]), "note", "the new root's note"))
		h.write(p, l)
		py, ly := w.put("R2.y", "R2", "rc/1", "authored", w.authored("the successor's own bytes"))
		h.write(py, ly)
		w.workerGenesis(h, "V")
		h.commit("a describes and an authored by the successor; another key's authored")
		// The wording is the successor's own: anyone can sign a succession naming any identity, so the label says
		// what the key signed and when the line would matter, never that the key is the identity's root.
		wantOffered := func(res *Result, path, ident, id string) {
			t.Helper()
			r := verdict(t, res, path)
			if r.Verdict != gate.Admitted || !r.HasLabel(gate.LabelRootOrdinaryLine) || res.Exit() != 0 {
				t.Fatalf("%s: %s, labels %v, exit %d\n%s", path, r.Verdict, r.Labels, res.Exit(), res.Render())
			}
			for _, l := range r.Labels {
				if l.Token != gate.LabelRootOrdinaryLine {
					continue
				}
				if !strings.Contains(l.Detail, ident) || !strings.Contains(l.Detail, id) || !strings.Contains(l.Detail, "identity_succession") ||
					!strings.Contains(l.Detail, "if a recovery of that identity names this key") || strings.Contains(l.Detail, "signed by the root of identity") {
					t.Fatalf("%s: the successor's label: %q", path, l.Detail)
				}
			}
		}
		res := h.check("main")
		wantOffered(res, py, w.ids["I"], w.ids["R2.y"])
		for _, r := range res.Results {
			if r.Path != py && r.HasLabel(gate.LabelRootOrdinaryLine) {
				t.Fatalf("%s is labelled: %v", r.Path, r.Labels)
			}
		}

		// the succession and the ordinary line in one change
		w2, h2 := newIDWorld(), newHub(t, "")
		w2.inception(h2)
		h2.commit("base: the identity")
		h2.branch("both")
		p, l = w2.put("S", "R2", "rc/2", "identity_succession", obj("identity", w2.ids["I"]))
		h2.write(p, l)
		py, ly = w2.put("R2.y", "R2", "rc/1", "authored", w2.authored("signed right after the succession"))
		h2.write(py, ly)
		h2.commit("a succession and an authored by the same key")
		wantOffered(h2.check("main"), py, w2.ids["I"], w2.ids["R2.y"])
	})
}

// TestLocalRecordCommitted: C-core-218. A store's local record (local/, never transported) committed to a hub change
// is refused by hub check as outside the data surface: pull skips it, the hub never admits it.
func TestLocalRecordCommitted(t *testing.T) {
	conformance.Covers(t, "C-core-218")
	h := newHub(t, "")
	h.branch("local")
	h.write("local/recovery-prepared/x.0.json", []byte("{}\n"))
	h.commit("a prepared recovery committed by mistake")
	res := h.check("main")
	if r := verdict(t, res, "local/recovery-prepared/x.0.json"); r.Verdict != gate.Refused || r.Refusal.Reason != gate.OutsideSurface {
		t.Fatalf("local/ in a hub change: %s\n%s", r.Verdict, res.Render())
	}
	if res.Exit() == 0 {
		t.Fatal("hub check exits 0 on a committed local record")
	}
}
