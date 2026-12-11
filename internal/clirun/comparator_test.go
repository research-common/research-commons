package clirun

import (
	"bytes"
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/cli"
	"github.com/research-common/research-commons/internal/run"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// protoWorld is a store holding a `protocol` workflow whose `authored` names a comparator, and that comparator as
// a workflow of its own (spec, code, `authored`). The runner signs with its own key file. Everything goes through
// the command line over a Bridge with no comparator of its own: the bridge builds the runner, as the binary does.
type protoWorld struct {
	*runWorld
	cmp string // the comparator's spec digest
}

var cmpCode = []byte("code:cmp")

// cmpOpts varies the comparator: its spec inputs, the replication its author declares, whether its code is held,
// and whether its `authored` exists at all.
type cmpOpts struct {
	inputs      *canon.Object
	replication string
	noCode      bool
	noAuthored  bool
	otherAuthor bool // the comparator is authored by a key the policy does not admit
	// image, code and cmpCode replace the fake's image and the two code blobs (the OCI test runs real scripts)
	image         *canon.Object
	code, cmpCode []byte
}

func newProtoWorld(t *testing.T, o cmpOpts) *protoWorld {
	t.Helper()
	data := []byte("input-v1")
	if o.inputs == nil {
		o.inputs = object("a", canon.String(run.Digest([]byte("placeholder a"))), "b", canon.String(run.Digest([]byte("placeholder b"))))
	}
	if o.replication == "" {
		o.replication = "bytes"
	}
	if o.image == nil {
		o.image = object("reference", canon.String("registry.example/step:1"), "digest", canon.String(imgDigest))
	}
	if o.code == nil {
		o.code, o.cmpCode = []byte("code:s"), cmpCode
	}
	res := object("memory", canon.Int(64<<20), "wall_time", canon.Int(30_000))
	cmpSpec := canon.Encode(object(
		"code", canon.String(run.Digest(o.cmpCode)), "interpreter", canon.String("sh >=1"), "image", o.image,
		"inputs", o.inputs, "outputs", object("verdict", canon.String("verdict")), "resources", res))
	k := run.Digest(cmpSpec)
	spec := canon.Encode(object(
		"code", canon.String(run.Digest(o.code)), "interpreter", canon.String("sh >=1"), "image", o.image,
		"inputs", object("in", canon.String(run.Digest(data))), "outputs", object("result", canon.String("result.txt")), "resources", res))
	if _, err := run.ParseSpec(spec); err != nil {
		t.Fatal(err)
	}
	w := &runWorld{t: t, code: o.code, spec: run.Digest(spec), root: t.TempDir()}
	s, err := store.Open(w.root, store.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	held := [][]byte{spec, w.code, data, cmpSpec}
	if !o.noCode {
		held = append(held, o.cmpCode)
	}
	for _, b := range held {
		if _, _, err := s.InstallBlob(bytes.NewReader(b), ""); err != nil {
			t.Fatal(err)
		}
	}
	author := seedKey("workflow author")
	w.author = author.Signer()
	commit := func(key wire.Ed25519Key, d wire.Draft) string {
		line, id := wire.Sign(d, key)
		if _, err := s.Commit("publish", [][]byte{line}, nil); err != nil {
			t.Fatal(err)
		}
		return id
	}
	wf := object("type", canon.String("workflow"), "replication", canon.String("protocol"), "comparator", canon.String(k),
		"content", object("digest", canon.String(w.spec), "size", canon.Int(int64(len(spec)))))
	prev := commit(author, wire.Draft{Kind: "authored", TS: "2026-10-16T00:00:00Z", Body: wf})
	if !o.noAuthored {
		cb := object("type", canon.String("workflow"), "replication", canon.String(o.replication),
			"content", object("digest", canon.String(k), "size", canon.Int(int64(len(cmpSpec)))))
		if o.otherAuthor {
			commit(seedKey("comparator author"), wire.Draft{Kind: "authored", TS: "2026-10-16T00:00:01Z", Body: cb})
		} else {
			commit(author, wire.Draft{Kind: "authored", Seq: 1, Prev: prev, TS: "2026-10-16T00:00:01Z", Body: cb})
		}
	}
	rk := seedKey("runner")
	w.runner = rk.Signer()
	kf := object("alg", canon.String(wire.AlgEd25519), "format", canon.String(cli.KeyFormat), "seed", canon.String(hex.EncodeToString(rk.Seed)))
	w.key = filepath.Join(t.TempDir(), "runner.key")
	if err := os.WriteFile(w.key, append(canon.Encode(kf), '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	w.policy = filepath.Join(t.TempDir(), "exec-policy.json")
	os.WriteFile(w.policy, []byte(`{"format":"`+cli.ExecPolicyFormat+`","exec_signers":["`+w.author+`"],"ceiling":{"memory":1073741824,"wall_time":60000,"pids":256,"disk":1073741824}}`), 0o644)
	return &protoWorld{runWorld: w, cmp: k}
}

// fake runs the workflow step as given and the comparator as a tolerance check on the first byte of each side:
// "x…" against "x…" is a match, "?" on either side is not comparable, anything else diverged. verdict replaces
// the comparator's answer when set.
func (w *protoWorld) fake(step run.Step, verdict string) *run.Fake {
	f := w.runWorld.fake(step)
	f.Steps[run.Digest(cmpCode)] = func(_ context.Context, in, out string, _ map[string]string) (int, run.Resources) {
		a, errA := os.ReadFile(filepath.Join(in, "a"))
		b, errB := os.ReadFile(filepath.Join(in, "b"))
		if errA != nil || errB != nil || len(a) == 0 || len(b) == 0 {
			return 2, run.Resources{run.CapWallTime: 5}
		}
		v := "diverged"
		switch {
		case verdict != "":
			v = verdict
		case a[0] == '?' || b[0] == '?':
			v = "not comparable"
		case a[0] == b[0]:
			v = "match"
		}
		os.WriteFile(filepath.Join(out, "verdict"), []byte(v+"\n"), 0o644)
		return 0, run.Resources{run.CapMemory: 1000, run.CapWallTime: 5, run.CapPids: 1}
	}
	return f
}

func (w *protoWorld) verify(f *run.Fake, d string) result {
	var o, e bytes.Buffer
	env := &cli.Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return w.root, nil },
		Build: cli.Build{Version: "test", Commit: "0000000"}, Rerun: &Bridge{Runner: f}}
	code := cli.Main([]string{"verify", "--json", d, "--rerun", "--exec-policy", w.policy}, env)
	return result{code, o.String() + e.String()}
}

// TestProtocolRerunRunsTheComparator: execution note §5.3 through the command line, on the bridge as the binary
// builds it. A `protocol` workflow's re-run that produces different bytes is judged by the declared comparator,
// run as a workflow under the reader's own execution policy: match (exit 0), diverged (1), not comparable (3).
// Identical bytes run no comparator. `run --publish` then signs a `reproduced` carrying the result and the
// comparator, and the statements' grade stays the resolver's: a signed result is never graded.
func TestProtocolRerunRunsTheComparator(t *testing.T) {
	w := newProtoWorld(t, cmpOpts{})
	first := w.fake(writes("result.txt", "x-run-1"), "")
	want(t, "first", w.publish(first), 0, `"committed":true`, `"kind":"authored"`)
	if first.Spawned != 1 {
		t.Fatalf("a first derivation compares nothing: spawned %d", first.Spawned)
	}
	out1 := run.Digest([]byte("x-run-1"))

	for _, c := range []struct {
		name, bytes string
		exit        int
		state       string
		spawned     int
	}{
		{"identical bytes", "x-run-1", 0, "match (identical bytes)", 1},
		{"match under the comparator", "x-run-2", 0, "match", 2},
		{"diverged", "y-run-2", 1, "diverged", 2},
		{"not comparable", "?-run-2", 3, "not comparable", 2},
	} {
		f := w.fake(writes("result.txt", c.bytes), "")
		r := w.verify(f, out1)
		if r.code != c.exit || !strings.Contains(r.stdout, `"about":"re-run","state":"`+c.state+`"`) {
			t.Fatalf("%s: exit %d, want %d and re-run state %q\n%s", c.name, r.code, c.exit, c.state, r.stdout)
		}
		if f.Spawned != c.spawned {
			t.Fatalf("%s: spawned %d, want %d (the step, and the comparator only for different bytes)", c.name, f.Spawned, c.spawned)
		}
		if strings.Contains(r.stdout, "no comparator runner configured") {
			t.Fatalf("%s: %s", c.name, r.stdout)
		}
	}
	// the comparator is asked the pair in ascending digest order, whichever side is the pin
	var seen [][2]string
	f := w.fake(writes("result.txt", "x-run-2"), "")
	inner := f.Steps[run.Digest(cmpCode)]
	f.Steps[run.Digest(cmpCode)] = func(ctx context.Context, in, out string, env map[string]string) (int, run.Resources) {
		a, _ := os.ReadFile(filepath.Join(in, "a"))
		b, _ := os.ReadFile(filepath.Join(in, "b"))
		seen = append(seen, [2]string{run.Digest(a), run.Digest(b)})
		return inner(ctx, in, out, env)
	}
	w.verify(f, out1)
	if len(seen) != 1 || seen[0][0] >= seen[0][1] {
		t.Fatalf("comparator inputs: %v", seen)
	}

	// run --publish: the same key's second run of different bytes signs a reproduced with the comparator's result
	f = w.fake(writes("result.txt", "x-run-2"), "")
	want(t, "reproduced: match", w.publish(f), 0, `"kind":"reproduced"`, `"state":"match"`)
	rp := w.statements("reproduced")
	au := w.statements("authored")
	if len(au) != 1 || len(rp) != 1 || f.Spawned != 2 {
		t.Fatalf("%d authored, %d reproduced, spawned %d", len(au), len(rp), f.Spawned)
	}
	b := rp[0].Body
	if member(b, "of") != canon.String(au[0].ID) || member(b, "result") != canon.String("match") || member(b, "comparator") != canon.String(w.cmp) ||
		member(b, "content", "digest") != canon.String(run.Digest([]byte("x-run-2"))) {
		t.Fatalf("reproduced: %s", canon.Encode(b))
	}
	want(t, "reproduced: diverged", w.publish(w.fake(writes("result.txt", "y-run-3"), "")), 0, `"kind":"reproduced"`, `"state":"diverged"`)
	if rp = w.statements("reproduced"); len(rp) != 2 || member(rp[1].Body, "result") != canon.String("diverged") || member(rp[1].Body, "comparator") != canon.String(w.cmp) {
		t.Fatalf("diverged: %d reproduced", len(rp))
	}
	// identical bytes: a reproduced with no comparator named (none ran)
	want(t, "reproduced: identical", w.publish(w.fake(writes("result.txt", "x-run-1"), "")), 0, `"kind":"reproduced"`, `"state":"match (identical bytes)"`)
	if rp = w.statements("reproduced"); len(rp) != 3 || member(rp[2].Body, "comparator") != nil {
		t.Fatalf("identical bytes: %s", canon.Encode(rp[len(rp)-1].Body))
	}
	// a signed result is never graded: the statement-only answer is still not a pass, and runs nothing
	if r := w.cmd("verify", "--json", out1); r.code != 3 {
		t.Fatalf("statement-only verify after a signed match: exit %d\n%s", r.code, r.stdout)
	}
}

// TestProtocolRerunComparatorNotRun: every reason the declared comparator is not run leaves the comparison
// `unchecked` (exit 3) with the reason in words, never a default verdict, and `run --publish` then signs nothing.
func TestProtocolRerunComparatorNotRun(t *testing.T) {
	d := func(s string) canon.Value { return canon.String(run.Digest([]byte(s))) }
	for _, c := range []struct {
		name    string
		o       cmpOpts
		verdict string
		why     string
		spawned int
	}{
		{"spec outside the interface (no inputs)", cmpOpts{inputs: object()}, "", "does not follow the comparator ABI", 1},
		{"spec outside the interface (other names)", cmpOpts{inputs: object("left", d("l"), "right", d("r"))}, "", "does not follow the comparator ABI", 1},
		{"comparator declares protocol", cmpOpts{replication: "protocol"}, "", "a comparator must declare replication: bytes", 1},
		{"comparator has no authored held", cmpOpts{noAuthored: true}, "", "has no replication declaration held", 1},
		{"comparator not admitted by the policy", cmpOpts{otherAuthor: true}, "", "comparator not run", 1},
		{"comparator code not held", cmpOpts{noCode: true}, "", "is not held here", 1},
		{"verdict outside the vocabulary", cmpOpts{}, "fine", "comparator verdict is not match, diverged or not comparable", 2},
	} {
		w := newProtoWorld(t, c.o)
		want(t, c.name+": first", w.publish(w.fake(writes("result.txt", "x-run-1"), "")), 0, `"kind":"authored"`)
		f := w.fake(writes("result.txt", "x-run-2"), c.verdict)
		r := w.verify(f, run.Digest([]byte("x-run-1")))
		if r.code != 3 || !strings.Contains(r.stdout, `"about":"re-run","state":"unchecked"`) || !strings.Contains(r.stdout, c.why) {
			t.Fatalf("%s: exit %d\n%s", c.name, r.code, r.stdout)
		}
		if f.Spawned != c.spawned {
			t.Fatalf("%s: spawned %d, want %d", c.name, f.Spawned, c.spawned)
		}
		before := tree(t, w.root)
		r = w.publish(w.fake(writes("result.txt", "x-run-2"), c.verdict))
		if r.code != 3 || !strings.Contains(r.stdout, "a reproduced needs a completed comparison") || !strings.Contains(r.stdout, c.why) {
			t.Fatalf("%s: publish exit %d\n%s", c.name, r.code, r.stdout)
		}
		if len(w.statements("reproduced")) != 0 || tree(t, w.root) != before {
			t.Fatalf("%s: a comparison that did not run signed something", c.name)
		}
	}
}
