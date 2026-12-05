package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/wire"
)

// rc-signing-package/2, bare-key statements (the note's §3.2, §3.3): a controller key held apart signs its edition
// approval and its withdraw_approval through publish --prepare (no --as), key sign on a machine with no store, and
// publish --complete. The committed line is byte for byte the one the key file signs on a twin store at the same
// --ts.

// bareHome is a store whose bare controller key is held apart: the store prepares and completes; the test signs.
type bareHome struct {
	*extHome
}

// twin copies the store, so one history is signed twice: once through the package, once by the key file.
func (b *bareHome) twin() string { return copyStore(b.t, b.store) }

// direct publishes the draft on store with the key file at ts and returns the committed line.
func (b *bareHome) direct(store, draft, ts string) string {
	b.t.Helper()
	r := runIn(store, nil, "publish", "--draft", draft, "--key", b.keyF, "--ts", ts, "--json")
	if r.code != ExitOK {
		b.t.Fatalf("direct publish: %d %s", r.code, r.stdout)
	}
	return lineOf(b.t, store, firstID(b.t, jsonOf(b.t, r)))
}

// viaPackage prepares the draft at ts, signs the package with key sign on a machine with no store, completes it,
// and returns the package and the committed line.
func (b *bareHome) viaPackage(name, draft, ts string) (*canon.Object, string) {
	b.t.Helper()
	pp, pkg := b.prepare(name+".pkg", "publish", "--draft", draft, "--ts", ts)
	if pkg.Members["format"] != canon.String(SigningPackageFormat2) {
		b.t.Fatalf("a bare %s is not prepared as %s: %s", name, SigningPackageFormat2, canon.Encode(pkg))
	}
	dev := newSigningMachine(b.t)
	sig := filepath.Join(dev.dir, name+".sig")
	if r := dev.run("key", "sign", "--package", pp, "--key", b.keyF, "--out", sig, "--json"); r.code != ExitOK {
		b.t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	r := b.complete([]string{"publish"}, pp, sig)
	if r.code != ExitOK {
		b.t.Fatalf("publish --complete: %d %s", r.code, r.stdout)
	}
	return pkg, lineOf(b.t, b.store, string(pkg.Members["statement"].(canon.String)))
}

// bareOf is the mixed collection's backup key (the bare {key: K} controller) as a key held apart.
func bareOf(t *testing.T, m *mixedCollection) *bareHome {
	lk, prob := loadKey(m.backup.key, "test")
	if prob != nil {
		t.Fatal(prob)
	}
	return &bareHome{&extHome{t: t, store: m.backup.store, dir: t.TempDir(), key: lk.Key, keyF: m.backup.key, signer: m.backup.signer}}
}

// TestPackage2BareApprovals: C-core-157 (PKG-10) and C-core-158 (PKG-11). A two-subject collection {identity I, key
// K}, k_of_n 2. K, held apart, approves the edition I approved, through the package: the line is the marker-only rc/2
// line direct signing commits at the same --ts, its edition id is the identity approval's, and the edition is
// authorized and current (the approval filled the {key: K} slot). K then withdraws its approval through the package:
// byte-identical to direct signing, and the edition is pending again. An rc/1 collection's bare edition and
// withdrawal go the same way, in rc/1. Both algorithms.
func TestPackage2BareApprovals(t *testing.T) {
	conformance.Covers(t, "C-core-157", "C-core-158")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			m := newMixedCollection(t, alg, `{"k_of_n":{"k":2}}`)
			m.worker.ok("publish", "--draft", m.edition(m.worker, "e.json"), "--as", m.ident, "--grant", m.grant)
			m.backup.pullFrom(m.worker)
			m.backup.pullFrom(m.root)
			b := bareOf(t, m)
			twin := b.twin()
			ed := m.edition(m.backup, "e.json")
			pkg, line := b.viaPackage("edition", ed, "2026-11-20T00:00:00Z")
			if want := b.direct(twin, ed, "2026-11-20T00:00:00Z"); line != want {
				t.Fatalf("the package's line is not direct signing's\n got %s\nwant %s", line, want)
			}
			markerOnly(t, line)
			sum := pkg.Members["summary"].(*canon.Object)
			if sum.Members["action"] != canon.String("approve") || sum.Members["major"] != canon.String("rc/2") || sum.Members["resource"] != canon.String(m.gid) {
				t.Fatalf("summary: %s", canon.Encode(sum))
			}
			if string(canon.Encode(pkg.Members["log_tips"])) != "[]" {
				t.Fatalf("K held no line before its approval, so log_tips is []: %s", canon.Encode(pkg.Members["log_tips"]))
			}
			k2 := string(pkg.Members["statement"].(canon.String))
			_, rv := m.view(t)
			eds := m.nonGenesis(rv)
			if len(eds) != 1 || eds[0].Members["state"] != canon.String("edition") || len(eds[0].Members["approvals"].(canon.Array)) != 2 || rv.Members["current"] != eds[0].Members["edition"] {
				t.Fatalf("the identity's approval and the package's are not one authorized edition: %s", canon.Encode(rv))
			}
			if eds[0].Members["edition"] != sum.Members["edition"] {
				t.Fatalf("the summary's edition %s is not the edition approved %s", sum.Members["edition"], eds[0].Members["edition"])
			}
			_, eid := m.stateOf(t, rv, k2)
			wd := m.backup.file("w.json", `{"kind":"withdraw_approval","body":{"resource":"`+m.gid+`","edition":"`+eid+`"}}`)
			twin = b.twin()
			wpkg, wline := b.viaPackage("withdraw", wd, "2026-11-20T00:00:01Z")
			if want := b.direct(twin, wd, "2026-11-20T00:00:01Z"); wline != want {
				t.Fatalf("the withdrawal's line is not direct signing's\n got %s\nwant %s", wline, want)
			}
			markerOnly(t, wline)
			if l := wpkg.Members["log_tips"].(canon.Array); len(l) != 1 || l[0] != canon.String(k2) {
				t.Fatalf("log_tips is not the approval K signed: %s", canon.Encode(l))
			}
			_, rv = m.view(t)
			if st, _ := m.stateOf(t, rv, k2); st != "pending" || rv.Members["current"] != canon.String(m.gid) {
				t.Fatalf("after K's withdrawal through the package: %s %s", st, canon.Encode(rv))
			}
		})
	}
	t.Run("rc1", func(t *testing.T) {
		b := &bareHome{newExtHome(t, wire.AlgEd25519)}
		g := filepath.Join(b.dir, "g.json")
		os.WriteFile(g, []byte(`{"kind":"genesis","body":{"type":"collection","name":"plain","controllers":["`+b.signer+`"],"rule":{"any_one":true}}}`), 0o644)
		r := runIn(b.store, nil, "publish", "--draft", g, "--key", b.keyF, "--ts", "2026-11-18T00:00:00Z", "--json")
		if r.code != ExitOK {
			t.Fatal(r.stdout)
		}
		gid := firstID(t, jsonOf(t, r))
		ed := filepath.Join(b.dir, "e.json")
		os.WriteFile(ed, []byte(`{"kind":"edition","body":{"resource":"`+gid+`","predecessors":["`+gid+`"],"contents":{"members":[],"selection":"curated"}}}`), 0o644)
		twin := b.twin()
		pkg, line := b.viaPackage("edition", ed, "2026-11-18T00:00:01Z")
		if want := b.direct(twin, ed, "2026-11-18T00:00:01Z"); line != want {
			t.Fatalf("rc/1 edition: the package's line is not direct signing's\n got %s\nwant %s", line, want)
		}
		if !strings.Contains(line, `"rc":"rc/1"`) || strings.Contains(line, wire.IdentityCrit) || pkg.Members["summary"].(*canon.Object).Members["major"] != canon.String("rc/1") {
			t.Fatalf("an edition of an rc/1 collection is not a plain rc/1 line: %s", line)
		}
		if l := pkg.Members["log_tips"].(canon.Array); len(l) != 1 || l[0] != canon.String(gid) {
			t.Fatalf("log_tips is not the genesis: %s", canon.Encode(l))
		}
		eid := string(pkg.Members["summary"].(*canon.Object).Members["edition"].(canon.String))
		wd := filepath.Join(b.dir, "w.json")
		os.WriteFile(wd, []byte(`{"kind":"withdraw_approval","body":{"resource":"`+gid+`","edition":"`+eid+`"}}`), 0o644)
		twin = b.twin()
		_, wline := b.viaPackage("withdraw", wd, "2026-11-18T00:00:02Z")
		if want := b.direct(twin, wd, "2026-11-18T00:00:02Z"); wline != want || !strings.Contains(wline, `"rc":"rc/1"`) {
			t.Fatalf("rc/1 withdrawal: the package's line is not direct signing's\n got %s\nwant %s", wline, want)
		}
		rv := members(t, jsonOf(t, runIn(b.store, nil, "show", gid, "--json")), "resource_view")
		if rv.Members["current"] != canon.String(gid) {
			t.Fatalf("after the withdrawal, the genesis is current again: %s", canon.Encode(rv))
		}
	})
}

// rc1Collection is a store holding an rc/1 collection whose one controller is b's key, and an edition draft of it
// naming the members given (content digests of 64 d's each).
func rc1Collection(t *testing.T, b *bareHome) (gid string, edition func(name string, digits ...string) string) {
	t.Helper()
	g := filepath.Join(b.dir, "g.json")
	os.WriteFile(g, []byte(`{"kind":"genesis","body":{"type":"collection","name":"plain","controllers":["`+b.signer+`"],"rule":{"any_one":true}}}`), 0o644)
	r := runIn(b.store, nil, "publish", "--draft", g, "--key", b.keyF, "--ts", "2026-11-18T00:00:00Z", "--json")
	if r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	gid = firstID(t, jsonOf(t, r))
	return gid, func(name string, digits ...string) string {
		ms := make([]string, len(digits))
		for i, d := range digits {
			ms[i] = `{"content":"sha256:` + strings.Repeat(d, 64) + `","role":"dataset"}`
		}
		p := filepath.Join(b.dir, name)
		os.WriteFile(p, []byte(`{"kind":"edition","body":{"resource":"`+gid+`","predecessors":["`+gid+`"],"contents":{"members":[`+strings.Join(ms, ",")+`],"selection":"curated"}}}`), 0o644)
		return p
	}
}

// TestPackage2BareStale: C-core-159 (PKG-12). K prepares an edition on its genesis, then signs another line
// directly. Completing the package is stale-prepare, exit 1, appending nothing: the log moved (§3.3, first row).
// --complete --prev naming the line the package was prepared on commits it as a deliberate fork, and the output
// says so (FORK, fork_note). A package prepared with K's log at one tip completes even when another branch of K's
// log is not involved: for a bare approval log_tips is written and not compared.
func TestPackage2BareStale(t *testing.T) {
	conformance.Covers(t, "C-core-159")
	b := &bareHome{newExtHome(t, wire.AlgEd25519)}
	gid, edition := rc1Collection(t, b)
	pp, pkg := b.prepare("e.pkg", "publish", "--draft", edition("e.json", "a"), "--ts", "2026-11-18T00:00:01Z")
	sig := b.sign("e.sig", pkg)
	if r := runIn(b.store, nil, "publish", "--draft", edition("o.json", "b"), "--key", b.keyF, "--ts", "2026-11-18T00:00:02Z", "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	before := storeBytes(t, b.store)
	r := b.complete([]string{"publish"}, pp, sig)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || !strings.Contains(r.stdout, "your log moved") {
		t.Fatalf("a package over a moved log: %d %s", r.code, r.stdout)
	}
	if storeBytes(t, b.store) != before {
		t.Fatal("a stale package changed the store")
	}
	r = b.run("publish", "--complete", pp, "--signature", sig, "--prev", gid)
	if r.code != ExitOK {
		t.Fatalf("--complete --prev of the prepared line: %d %s", r.code, r.stdout)
	}
	o := jsonOf(t, r)
	if o.Members["line"] != canon.String("FORK") || !strings.Contains(r.stdout, "makes a FORK") {
		t.Fatalf("a deliberate fork is not disclosed: %s", r.stdout)
	}
	if lineOf(t, b.store, string(pkg.Members["statement"].(canon.String))) == "" {
		t.Fatal("the forked line is not committed")
	}
}

// TestPackage2BareRebuild: C-core-160 (PKG-13). Between --prepare and --complete of K's approval, the resource moves
// (another controller approves a rival edition), or K's key becomes something direct signing refuses for (the root
// of an identity this store now holds the inception of: root-ordinary-line, #271; a key event: key-already-retired).
// --complete runs direct signing's checks over the statements held then: it commits, or refuses with direct
// signing's refusal, exactly as the key file does on a twin store in the same state, and every refusal appends
// nothing. A key that is already an identity's root is refused at --prepare, writing no package.
func TestPackage2BareRebuild(t *testing.T) {
	conformance.Covers(t, "C-core-160")
	parity := func(t *testing.T, b *bareHome, pp, sig, draft, ts, wantSlug string) {
		t.Helper()
		twin := b.twin()
		before := storeBytes(t, b.store)
		r := b.complete([]string{"publish"}, pp, sig)
		d := runIn(twin, nil, "publish", "--draft", draft, "--key", b.keyF, "--ts", ts, "--json")
		if wantSlug == "" {
			if r.code != ExitOK || d.code != ExitOK {
				t.Fatalf("both should commit: package %d %s; direct %d %s", r.code, r.stdout, d.code, d.stdout)
			}
			id := firstID(t, jsonOf(t, d))
			if lineOf(t, b.store, id) != lineOf(t, twin, id) {
				t.Fatal("the package's line is not direct signing's")
			}
			return
		}
		if r.code != d.code || !strings.Contains(r.stdout, wantSlug) || !strings.Contains(d.stdout, wantSlug) {
			t.Fatalf("not refused alike (%s): package %d %s; direct %d %s", wantSlug, r.code, r.stdout, d.code, d.stdout)
		}
		if storeBytes(t, b.store) != before {
			t.Fatal("a refused completion changed the store")
		}
	}
	t.Run("rival edition", func(t *testing.T) {
		m := newMixedCollection(t, wire.AlgEd25519, `{"any_one":true}`)
		b := bareOf(t, m)
		ed := m.edition(m.backup, "e.json", "a")
		pp, pkg := b.prepare("e.pkg", "publish", "--draft", ed, "--ts", "2026-11-20T00:00:00Z")
		sig := b.sign("e.sig", pkg)
		m.worker.ok("publish", "--draft", m.edition(m.worker, "r.json", "b"), "--as", m.ident, "--grant", m.grant)
		m.backup.pullFrom(m.worker)
		parity(t, b, pp, sig, ed, "2026-11-20T00:00:00Z", "")
	})
	t.Run("became a root", func(t *testing.T) {
		b := &bareHome{newExtHome(t, wire.AlgEd25519)}
		_, edition := rc1Collection(t, b)
		ed := edition("e.json", "a")
		pp, pkg := b.prepare("e.pkg", "publish", "--draft", ed, "--ts", "2026-11-18T00:00:01Z")
		sig := b.sign("e.sig", pkg)
		// the key's inception, signed elsewhere (its log forks there), reaches this store
		other := drillStore(t)
		if r := runIn(other, nil, "identity", "new", "--profile", "fixed-root-v1", "--key", b.keyF, "--json"); r.code != ExitOK {
			t.Fatal(r.stdout)
		}
		if r := runIn(b.store, nil, "pull", other, "--json"); r.code != ExitOK {
			t.Fatal(r.stdout)
		}
		// the log now forks (two seq 0 lines): name the prepared line, as direct signing must
		parityPrev(t, b, pp, sig, ed, "2026-11-18T00:00:01Z", "root-ordinary-line")
		// and a fresh --prepare by the root is refused, writing no package
		np := b.path("n.pkg")
		r := b.run("publish", "--draft", edition("n.json", "c"), "--prepare", np, "--signer", b.signer, "--prev", prevOf(pkg.Members["envelope"].(*canon.Object)))
		if r.code != exitWriterRefused || !strings.Contains(r.stdout, "root-ordinary-line") || !strings.Contains(r.stdout, "no package was written") {
			t.Fatalf("a root's bare edition prepared: %d %s", r.code, r.stdout)
		}
		if _, err := os.Stat(np); err == nil {
			t.Fatal("a package was written for a root's bare edition")
		}
	})
	t.Run("key event", func(t *testing.T) {
		b := &bareHome{newExtHome(t, wire.AlgEd25519)}
		_, edition := rc1Collection(t, b)
		ed := edition("e.json", "a")
		pp, pkg := b.prepare("e.pkg", "publish", "--draft", ed, "--ts", "2026-11-18T00:00:01Z")
		sig := b.sign("e.sig", pkg)
		// a soft revocation signed elsewhere on the genesis forks the log here
		other := copyStore(t, b.store)
		if r := runIn(other, nil, "revoke", "--reason", "superseded", "--key", b.keyF, "--json"); r.code != ExitOK {
			t.Fatal(r.stdout)
		}
		if r := runIn(b.store, nil, "pull", other, "--json"); r.code != ExitOK {
			t.Fatal(r.stdout)
		}
		parityPrev(t, b, pp, sig, ed, "2026-11-18T00:00:01Z", "key-already-retired")
	})
}

// parityPrev is the refusal half of parity with --prev naming the line the package was prepared on, on both sides.
func parityPrev(t *testing.T, b *bareHome, pp, sig, draft, ts, slug string) {
	t.Helper()
	pkg := readPkg(t, pp)
	prev := prevOf(pkg.Members["envelope"].(*canon.Object))
	twin := b.twin()
	before := storeBytes(t, b.store)
	r := b.run("publish", "--complete", pp, "--signature", sig, "--prev", prev)
	d := runIn(twin, nil, "publish", "--draft", draft, "--key", b.keyF, "--ts", ts, "--prev", prev, "--json")
	if r.code != d.code || r.code == ExitOK || !strings.Contains(r.stdout, slug) || !strings.Contains(d.stdout, slug) {
		t.Fatalf("not refused alike (%s): package %d %s; direct %d %s", slug, r.code, r.stdout, d.code, d.stdout)
	}
	if storeBytes(t, b.store) != before {
		t.Fatal("a refused completion changed the store")
	}
}
