package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// successorLine signs a describes by the world's successor key at seq with prev, outside the tool: a line that
// arrives by pull, which no writer's refusal on this store could have stopped.
func (w *recflowWorld) successorLine(seq int64, prev, note string) ([]byte, string) {
	w.t.Helper()
	k, prob := loadKey(w.R2, "test")
	if prob != nil {
		w.t.Fatal(prob)
	}
	return wire.Sign(wire.Draft{RC: "rc/" + itoa(wire.CandidateMajor), Kind: "describes", Seq: seq, Prev: prev, TS: pkg2TS,
		Body: objOf("about", canon.String(w.ident), "note", canon.String(note))}, k.Key)
}

// TestRecoverSuccessorWithLog: C-core-236. identity recover refuses, before the recovery key signs, a new root whose
// log this store holds a line of beside its identity_succession: exit 1, successor-has-log naming the line, nothing
// written, with a key file, with --prepare and in a dry run. The cases are the ones a reader judges from the handover
// on (an ordinary statement and a line with a gap below it: unknown; a key event and a line the key's log refuses:
// denied) and one it does not mind (a describes), refused all the same because a new root is a fresh key. A line that only claims the key and cannot be
// verified here is not counted. With --complete, and at the handover, the recovery key has signed: a warning naming
// the line, and the way back it names (a further recovery) restores the identity.
func TestRecoverSuccessorWithLog(t *testing.T) {
	conformance.Covers(t, "C-core-236")
	type world struct {
		*recflowWorld
		act, tip, succ string
	}
	fresh := func() world {
		w := newRecflowWorld(t)
		x := world{recflowWorld: w, act: w.act("act-0"), tip: recflowTip(t, w, w.r)}
		x.succ = w.succession()
		return x
	}
	// each case adds one line to the successor's log and returns its id; after is what an act of the identity reads
	// once the recovery is handed over all the same (the reason the line matters, or does not)
	cases := []struct {
		name  string
		add   func(w world) string
		after string
	}{
		{"an ordinary statement (delivered: the writer here refuses it)", func(w world) string {
			rootLineGuard = false
			defer func() { rootLineGuard = true }()
			return firstID(t, jsonOf(t, w.ordinaryBy(w.R2, "ordinary")))
		}, "unknown"},
		{"a key event (the key revoked itself)", func(w world) string {
			w.ok(w.R2, "revoke", "--reason", "superseded", "--ts", pkg2TS)
			return recflowTip(t, w.recflowWorld, w.r2)
		}, "denied"},
		{"a line in the root vocabulary whose earlier line is not held", func(w world) string {
			line, id := w.successorLine(2, "ab"+w.succ[2:], "gap")
			deliverLines(t, w.store, line)
			return id
		}, "unknown"},
		{"a line the key's log refuses (seq 3 whose prev is the succession)", func(w world) string {
			line, id := w.successorLine(3, w.succ, "bad seq")
			deliverLines(t, w.store, line)
			return id
		}, "denied"},
		{"a describes, which changes no answer", func(w world) string {
			return firstID(t, w.ok(w.R2, "publish", "--kind", "describes", "--about", w.ident, "--note", "n", "--ts", pkg2TS))
		}, "eligible"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := fresh()
			id := tc.add(w)
			before := storeFiles(t, w.store)
			pkg := filepath.Join(t.TempDir(), "r.pkg")
			for how, r := range map[string]result{
				"a key file": w.run(w.C, w.recoverArgs(w.tip)...),
				"--dry-run":  w.run(w.C, w.recoverArgs(w.tip, "--dry-run")...),
				"--prepare":  w.run("", w.recoverArgs(w.tip, "--prepare", pkg, "--signer", w.c)...),
			} {
				if r.code != ExitWrong || !strings.Contains(r.stdout, "successor-has-log") || !strings.Contains(r.stdout, id) || !strings.Contains(r.stdout, w.succ) {
					t.Fatalf("%s: want exit 1 successor-has-log naming %s and the succession, got %d\n%s%s", how, id, r.code, r.stdout, r.stderr)
				}
			}
			if _, err := os.Stat(pkg); err == nil {
				t.Fatal("--prepare wrote a package")
			}
			if !sameFiles(before, storeFiles(t, w.store)) {
				t.Fatal("a refused recovery wrote something (a line, or a prepared-recovery record)")
			}
			// what the refusal prevents: with the check off the recovery completes, and the identity reads tc.after
			recflowSuccessorCheck = false
			rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(w.tip)...))
			recflowSuccessorCheck = true
			h := w.run(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
			if h.code != ExitOK || !strings.Contains(h.stdout, id) || !strings.Contains(h.stdout, "a further recovery") {
				t.Fatalf("the handover of a recovery whose new root has a line: want exit 0 and a warning naming %s, got %d\n%s", id, h.code, h.stdout)
			}
			if st, gen, _, _ := recflowEval(t, w.store, w.act); st != tc.after || gen != 1 {
				t.Fatalf("after the handover: %s at generation %d, want %s at 1", st, gen, tc.after)
			}
		})
	}

	// not counted: a line that claims the successor's key and cannot be verified here (an algorithm this reader does
	// not know). No reader scans it, and anyone could deliver one, so it must not block a recovery.
	w := fresh()
	good, _ := w.successorLine(1, w.succ, "claimed")
	unk := bytes.Replace(good, []byte(`"alg":"eip191-secp256k1"`), []byte(`"alg":"x-future-alg"`), 1)
	if ust, err := wire.NewIdentityReader().Read(unk); err != nil || ust.Verified || ust.Signer != w.r2 {
		t.Fatalf("the unverifiable line does not read as an unverified claim of the successor's key: %v %+v", err, ust)
	}
	deliverLines(t, w.store, unk)
	rec := recflowStatement(t, w.ok(w.C, w.recoverArgs(w.tip)...))
	h := w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS)
	if h.Members["warnings"] != nil {
		t.Fatalf("an unverifiable claim of the successor's key warns at the handover: %s", canon.Encode(h))
	}
	if st, gen, _, _ := recflowEval(t, w.store, w.act); st != "eligible" || gen != 1 {
		t.Fatalf("with an unverifiable claim held: %s at generation %d", st, gen)
	}
	// the new root's own later lines are its work: the handover run again says nothing about them
	df, dk := recflowFile(t, wire.AlgEd25519)
	d0 := firstID(t, w.ok(df, "publish", "--kind", "authored", "--content", drillWrite(t, t.TempDir(), "d", "d"), "--licence", "CC0-1.0", "--ts", pkg2TS))
	w.ok(w.R2, "identity", "grant", "--identity", w.ident, "--delegate", dk, "--delegate-inception", d0, "--permissions", anyContentPerm, "--ts", pkg2TS)
	if again := w.ok(w.R, "identity", "handover", "--identity", w.ident, "--recovery", rec, "--ts", pkg2TS); again.Members["warnings"] != nil {
		t.Fatalf("a handover run again warns about the root in force's own grant: %s", canon.Encode(again))
	}

	// --complete: the line arrives between --prepare, which would refuse it, and --complete. The recovery key has
	// signed and signs once: a warning naming the line, the recovery held. The way back the warning names works.
	c := fresh()
	dir := t.TempDir()
	pkg := filepath.Join(dir, "r.pkg")
	c.ok("", c.recoverArgs(c.tip, "--prepare", pkg, "--signer", c.c)...)
	rootLineGuard = false
	late := firstID(t, jsonOf(t, c.ordinaryBy(c.R2, "late")))
	rootLineGuard = true
	sig := filepath.Join(dir, "r.sig")
	if r := runIn(dir, nil, "key", "sign", "--package", pkg, "--key", c.C, "--out", sig, "--json"); r.code != ExitOK {
		t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	done := c.run("", "identity", "recover", "--complete", pkg, "--signature", sig)
	if done.code != ExitOK || !strings.Contains(done.stdout, late) || !strings.Contains(done.stdout, "The recovery key has signed, and it signs once") ||
		jsonOf(t, done).Members["warnings"] == nil {
		t.Fatalf("--complete with a new root that now has a line: want exit 0 and a warning naming %s, got %d\n%s%s", late, done.code, done.stdout, done.stderr)
	}
	c.ok(c.R, "identity", "handover", "--identity", c.ident, "--recovery", recflowStatement(t, jsonOf(t, done)), "--ts", pkg2TS)
	if st, gen, _, _ := recflowEval(t, c.store, c.act); st != "unknown" || gen != 1 {
		t.Fatalf("after that handover: %s at generation %d, want unknown at 1", st, gen)
	}
	kf, k := recflowFile(t, wire.AlgEIP191)
	ks := firstID(t, c.ok(kf, "identity", "succession", "--identity", c.ident, "--ts", pkg2TS))
	_, c3 := recflowFile(t, wire.AlgEd25519)
	rec2 := recflowStatement(t, c.ok(c.C2, "identity", "recover", "--identity", c.ident, "--last-good", "none", "--successor", k, "--successor-inception", ks, "--next", c3, "--backed-up", "--ts", pkg2TS))
	c.ok(c.R2, "identity", "handover", "--identity", c.ident, "--recovery", rec2, "--ts", pkg2TS)
	if st, gen, _, _ := recflowEval(t, c.store, c.act); st != "eligible" || gen != 2 {
		t.Fatalf("after the further recovery the warning names: %s at generation %d, want eligible at 2", st, gen)
	}
}
