package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
)

// The rc-signing-package/1 fixture (C-core-151, PKG-02): one package of each of the four /1 actions (inception,
// grant, act, cut), with the signature over it and the line --complete commits. It was written, with pinned Ed25519
// keys and timestamps, by the code of next before rc-signing-package/2 was added, and a 1.0.0-rc.1 build run with the
// same keys, timestamps and commands prepares the same package bytes, makes the same signatures with key sign, and
// commits the same lines (checked by hand; no test here runs an older release). Ed25519 signing is deterministic, so
// this release must prepare the same package bytes, key sign must make the same signature, and --complete of the
// fixture's package and signature must commit the same line. RC_UPDATE_PKG1_FIXTURE=1 rewrites the fixture: never
// run it, because the fixture is the record of what the release before rc-signing-package/2 wrote.

const pkg1FixtureDir = "testdata/pkg1"

// pinnedKeyFile writes an Ed25519 key file with a fixed seed byte repeated.
func pinnedKeyFile(t *testing.T, dir, name, seedByte string) (string, string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(`{"alg":"ed25519","format":"rc-key/0","seed":"`+strings.Repeat(seedByte, 32)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runIn(dir, nil, "key", "show", p, "--json")
	if r.code != ExitOK {
		t.Fatalf("key show: %d %s", r.code, r.stdout)
	}
	return p, string(jsonOf(t, r).Members["signer"].(canon.String))
}

// pkg1Step is one action of the fixture: the package, the signature over it and the committed line.
type pkg1Step struct {
	name     string
	complete []string // the command that completes it
	content  string   // --content for an act about bytes, "" otherwise
	pkg      []byte
	sig      string
	line     string
}

// pkg1Run prepares, signs (with the key file, in-test) and completes the four /1 actions with pinned keys and
// timestamps, and returns each step as this build writes it.
func pkg1Run(t *testing.T) []pkg1Step {
	t.Helper()
	keys := t.TempDir()
	rootF, rootS := pinnedKeyFile(t, keys, "root.key", "5a")
	workF, workS := pinnedKeyFile(t, keys, "worker.key", "6b")
	rk, _ := loadKey(rootF, "test")
	wk, _ := loadKey(workF, "test")
	root := &extHome{t: t, store: drillStore(t), dir: t.TempDir(), key: rk.Key, keyF: rootF, signer: rootS}
	worker := &extHome{t: t, store: drillStore(t), dir: t.TempDir(), key: wk.Key, keyF: workF, signer: workS}
	ts := []string{"--ts", "2026-11-14T00:00:00Z"}
	var steps []pkg1Step
	do := func(h *extHome, name string, prep, complete []string, content string) string {
		t.Helper()
		pp, pkg := h.prepare(name+".pkg", prep...)
		sig := h.key.Sign(paeOf(t, pkg))
		sp := h.path(name + ".sig")
		os.WriteFile(sp, []byte(sig+"\n"), 0o644)
		args := append(append([]string{}, complete...), "--complete", pp, "--signature", sp)
		if content != "" {
			args = append(args, "--content", content)
		}
		r := h.run(args...)
		if r.code != ExitOK {
			t.Fatalf("%s complete: %d %s", name, r.code, r.stdout)
		}
		id := string(pkg.Members["statement"].(canon.String))
		b, _ := os.ReadFile(pp)
		steps = append(steps, pkg1Step{name: name, complete: complete, content: filepath.Base(content), pkg: b, sig: sig, line: lineOf(t, h.store, id)})
		return id
	}
	ident := do(root, "inception", append([]string{"identity", "new", "--profile", "fixed-root-v1"}, ts...), []string{"identity", "new"}, "")
	c0 := filepath.Join(worker.dir, "c0")
	os.WriteFile(c0, []byte("worker first line"), 0o644)
	r := runIn(worker.store, nil, append([]string{"publish", "--kind", "authored", "--content", c0, "--licence", "CC0-1.0", "--key", workF, "--json"}, ts...)...)
	if r.code != ExitOK {
		t.Fatalf("worker publish: %d %s", r.code, r.stdout)
	}
	d := firstID(t, jsonOf(t, r))
	root.pullFrom(worker.store)
	grant := do(root, "grant", append([]string{"identity", "grant", "--identity", ident, "--delegate", workS, "--delegate-inception", d, "--permissions", anyContentPerm}, ts...),
		[]string{"identity", "grant"}, "")
	worker.pullFrom(root.store)
	c1 := filepath.Join(worker.dir, "c1")
	os.WriteFile(c1, []byte("an act for the identity, signed on a device"), 0o644)
	act := do(worker, "act", append([]string{"publish", "--kind", "authored", "--content", c1, "--licence", "CC0-1.0", "--as", ident, "--grant", grant, "--no-holds"}, ts...),
		[]string{"publish"}, c1)
	root.pullFrom(worker.store)
	do(root, "cut", append([]string{"identity", "cut", "--identity", ident, "--grant", grant, "--last-good", act, "--reason", "superseded"}, ts...),
		[]string{"identity", "cut"}, "")
	// the stores the steps ran on, for the replay
	pkg1Stores = map[string]*extHome{"root": root, "worker": worker}
	return steps
}

var pkg1Stores map[string]*extHome

// TestSigningPackage1Fixture: C-core-151 (PKG-02). The /1 packages a release before rc-signing-package/2 wrote are the bytes
// this release writes for the same inputs, key sign signs them with the same signature on a machine with no store,
// and --complete of the fixture's package and signature commits the fixture's line, for each of the four actions.
func TestSigningPackage1Fixture(t *testing.T) {
	steps := pkg1Run(t)
	if os.Getenv("RC_UPDATE_PKG1_FIXTURE") == "1" {
		os.MkdirAll(pkg1FixtureDir, 0o755)
		for _, s := range steps {
			os.WriteFile(filepath.Join(pkg1FixtureDir, s.name+".pkg"), s.pkg, 0o644)
			os.WriteFile(filepath.Join(pkg1FixtureDir, s.name+".sig"), []byte(s.sig+"\n"), 0o644)
			os.WriteFile(filepath.Join(pkg1FixtureDir, s.name+".line"), []byte(s.line+"\n"), 0o644)
		}
		return
	}
	dev := newSigningMachine(t)
	for _, s := range steps {
		want := func(ext string) []byte {
			b, err := os.ReadFile(filepath.Join(pkg1FixtureDir, s.name+ext))
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		if !bytes.Equal(s.pkg, want(".pkg")) {
			t.Fatalf("%s: --prepare writes other bytes than the /1 fixture\n got %s\nwant %s", s.name, s.pkg, want(".pkg"))
		}
		if s.sig+"\n" != string(want(".sig")) || s.line+"\n" != string(want(".line")) {
			t.Fatalf("%s: the signature or the committed line is not the fixture's", s.name)
		}
		if !strings.Contains(string(s.pkg), `"format":"rc-signing-package/1"`) {
			t.Fatalf("%s: the fixture is not a /1 package", s.name)
		}
		// key sign of the fixture package, on a machine with no store, makes the fixture's signature
		fp := filepath.Join(dev.dir, s.name+".pkg")
		os.WriteFile(fp, want(".pkg"), 0o644)
		key := pkg1Stores["root"].keyF
		if s.name == "act" {
			key = pkg1Stores["worker"].keyF
		}
		if r := dev.run("key", "sign", "--package", fp, "--key", key); r.code != ExitOK || r.stdout != string(want(".sig")) {
			t.Fatalf("%s: key sign of the fixture: %d %q", s.name, r.code, r.stdout)
		}
	}
	// --complete of the fixture's packages and signatures, in order, into fresh stores, commits the fixture's lines
	replayPkg1(t)
	conformance.Covers(t, "C-core-151")
}

// replayPkg1 completes the fixture's packages with the fixture's signatures into fresh stores holding only what each
// step needs (the worker's first line, then each completed line), and checks each committed line is the fixture's.
func replayPkg1(t *testing.T) {
	t.Helper()
	read := func(name string) string {
		abs, err := filepath.Abs(filepath.Join(pkg1FixtureDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return abs
	}
	keys := t.TempDir()
	workF, _ := pinnedKeyFile(t, keys, "worker.key", "6b")
	root, worker := drillStore(t), drillStore(t)
	dir := t.TempDir()
	c0 := filepath.Join(dir, "c0")
	os.WriteFile(c0, []byte("worker first line"), 0o644)
	if r := runIn(worker, nil, "publish", "--kind", "authored", "--content", c0, "--licence", "CC0-1.0", "--key", workF, "--ts", "2026-11-14T00:00:00Z", "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	pull := func(into, from string) {
		if r := runIn(into, nil, "pull", from, "--json"); r.code != ExitOK {
			t.Fatalf("pull: %s", r.stdout)
		}
	}
	c1 := filepath.Join(dir, "c1")
	os.WriteFile(c1, []byte("an act for the identity, signed on a device"), 0o644)
	for _, s := range []struct {
		name, store string
		cmd         []string
		before      func()
	}{
		{"inception", root, []string{"identity", "new"}, func() {}},
		{"grant", root, []string{"identity", "grant"}, func() { pull(root, worker) }},
		{"act", worker, []string{"publish"}, func() { pull(worker, root) }},
		{"cut", root, []string{"identity", "cut"}, func() { pull(root, worker) }},
	} {
		s.before()
		args := append(append([]string{}, s.cmd...), "--complete", read(s.name+".pkg"), "--signature", read(s.name+".sig"), "--json")
		if s.name == "act" {
			args = append(args, "--content", c1)
		}
		r := runIn(s.store, nil, args...)
		if r.code != ExitOK {
			t.Fatalf("%s: --complete of the fixture: %d %s", s.name, r.code, r.stdout)
		}
		wantLine, _ := os.ReadFile(filepath.Join(pkg1FixtureDir, s.name+".line"))
		pkg := readPkg(t, read(s.name+".pkg"))
		if got := lineOf(t, s.store, string(pkg.Members["statement"].(canon.String))); got+"\n" != string(wantLine) {
			t.Fatalf("%s: --complete of the fixture committed\n%s\nwant %s", s.name, got, wantLine)
		}
	}
}
