package cli

import (
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/identitymodel"
	"github.com/research-common/research-commons/internal/wire"
)

// idnewCommitment is the commitment to a fresh key of alg that no store in the test holds a line of.
func idnewCommitment(t *testing.T, alg string) string {
	t.Helper()
	_, s := newKeyFile(t, t.TempDir(), alg)
	return wire.KeyCommitment(s)
}

// idnewEvaluate reads statement id with the production identity reader over every line the store holds.
func idnewEvaluate(t *testing.T, store, id string) identitymodel.Result {
	t.Helper()
	lines, err := mustStore(t, store).Statements()
	if err != nil {
		t.Fatal(err)
	}
	var all [][]byte
	for _, l := range lines {
		all = append(all, l)
	}
	s, err := identity.Admit(all)
	if err != nil {
		t.Fatal(err)
	}
	return s.Evaluate(id)
}

// TestIdentityNewRecoverable: C-core-180. identity new --recovery <c> signs a recoverable-root-v1 inception whose
// body is {profile, recovery:{commitments:[c], rule:{any_one:true}}}; the reader holds it valid, and a grant and a
// delegate's act under it, written by the commands, read eligible at generation 0. A commitment that is not 64
// lowercase hex is exit 2 with nothing written.
func TestIdentityNewRecoverable(t *testing.T) {
	conformance.Covers(t, "C-core-180")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			c := idnewCommitment(t, wire.AlgEd25519)
			root, worker := newIDHome(t, alg), newIDHome(t, alg)
			o := root.ok("identity", "new", "--recovery", c, "--ts", "2026-11-20T00:00:00Z")
			ident := string(o.Members["identity"].(canon.String))
			if o.Members["profile"] != canon.String(wire.RecoverableRootProfile) {
				t.Fatalf("profile: %s", canon.Encode(o))
			}
			line := lineOf(t, root.store, ident)
			want := `"body":{"profile":"recoverable-root-v1","recovery":{"commitments":["` + c + `"],"rule":{"any_one":true}},"x_identity_v1":{}}`
			if !strings.Contains(line, want) {
				t.Fatalf("inception line %s\nwant body %s", line, want)
			}
			st, err := wire.ReadStored([]byte(line))
			if err != nil || st.Status != wire.Valid || wire.InceptionCommitment(st) != c {
				t.Fatalf("read back: %v %v %q", err, st, wire.InceptionCommitment(st))
			}
			d := firstID(t, worker.ok("publish", "--kind", "authored", "--content", worker.file("c0", "worker first line"), "--licence", "CC0-1.0"))
			root.pullFrom(worker)
			grant := string(root.ok("identity", "grant", "--identity", ident, "--delegate", worker.signer, "--delegate-inception", d, "--permissions", anyContentPerm).Members["grant"].(canon.String))
			worker.pullFrom(root)
			a := worker.ok("publish", "--kind", "authored", "--content", worker.file("c1", "an act"), "--licence", "CC0-1.0", "--as", ident, "--grant", grant)
			if member(a, "actor", "state") != canon.String("eligible") || member(a, "actor", "identity") != canon.String(ident) {
				t.Fatalf("act: %s", canon.Encode(a))
			}
			act := firstID(t, a)
			r := idnewEvaluate(t, worker.store, act)
			if r.Status != identitymodel.Eligible || r.Generation != 0 || len(r.Recoveries) != 0 || r.Closed {
				t.Fatalf("reader: %+v", r)
			}
			sh := jsonOf(t, worker.read("show", act))
			if member(sh, "actor", "state") != canon.String("eligible") || sh.Members["counted"] != canon.String("counted") {
				t.Fatalf("show act: %s", canon.Encode(sh))
			}
		})
	}
	t.Run("malformed", func(t *testing.T) {
		root := newIDHome(t, wire.AlgEd25519)
		c := idnewCommitment(t, wire.AlgEd25519)
		before := storeBytes(t, root.store)
		for _, bad := range []string{strings.ToUpper(c), c[:63], c + "0", "sha256:" + c, root.signer, ""} {
			if r := root.run("identity", "new", "--recovery", bad); r.code != ExitDidNotStart {
				t.Fatalf("--recovery %q: %d %s", bad, r.code, r.stdout)
			}
		}
		if storeBytes(t, root.store) != before {
			t.Fatal("a refused --recovery wrote")
		}
	})
}

// TestIdentityNewProfileOption: C-core-181. Bare identity new refuses (exit 2, missing-argument) and names both ways
// forward: a commitment from recovery new or recovery commitment, or --profile fixed-root-v1. --profile fixed-root-v1
// signs the fixed-root inception (byte for byte the fixture, TestIdentityNewFixedRootFixture) and refuses
// --recovery; --profile recoverable-root-v1 needs --recovery; an unknown profile exits 2. Nothing is written by any
// refusal. A recoverable inception prepared, signed and completed by package commits the line direct signing does.
func TestIdentityNewProfileOption(t *testing.T) {
	conformance.Covers(t, "C-core-181")
	root := newIDHome(t, wire.AlgEd25519)
	c := idnewCommitment(t, wire.AlgEd25519)
	before := storeBytes(t, root.store)
	for _, bad := range []struct {
		args []string
		slug string
		says []string
	}{
		{[]string{}, "missing-argument", []string{"--recovery", "commons recovery new", "commons recovery commitment", "--profile fixed-root-v1"}},
		{[]string{"--profile", wire.RecoverableRootProfile}, "missing-argument", []string{"--recovery"}},
		{[]string{"--profile", wire.FixedRootProfile, "--recovery", c}, "conflicting-options", []string{"--recovery"}},
		{[]string{"--profile", "fixed-root-v2"}, "", nil},
	} {
		r := root.run(append([]string{"identity", "new"}, bad.args...)...)
		if r.code != ExitDidNotStart || !strings.Contains(r.stdout, bad.slug) {
			t.Fatalf("%v: %d %s", bad.args, r.code, r.stdout)
		}
		for _, w := range bad.says {
			if !strings.Contains(r.stdout, w) {
				t.Fatalf("%v: the refusal does not name %q: %s", bad.args, w, r.stdout)
			}
		}
	}
	if storeBytes(t, root.store) != before {
		t.Fatal("a refusal wrote")
	}
	o := root.ok("identity", "new", "--profile", wire.FixedRootProfile)
	if o.Members["profile"] != canon.String(wire.FixedRootProfile) {
		t.Fatalf("fixed-root: %s", canon.Encode(o))
	}
	help := runIn(t.TempDir(), nil, "identity", "new", "--help").stdout
	for _, w := range []string{"--recovery", "--profile", "commons recovery new", "commons recovery commitment", wire.FixedRootProfile, wire.RecoverableRootProfile} {
		if !strings.Contains(help, w) {
			t.Fatalf("help does not name %q", w)
		}
	}
}

// TestIdentityNewShowsProfile: C-core-184. identity new and show <identity> name the profile; for recoverable-root-v1
// they name the commitment and print the custody text of the recoverable-root note §7.4 (two backups, not together;
// the recovery key's seed is not the root's; recovery is not prevention), never the fixed-root "has no recovery".
// show warns when the key behind the commitment has a line in the store. identity new of a recoverable identity
// names recovery check for the new id (check_recovery). A fixed-root identity keeps its text and has no such member.
func TestIdentityNewShowsProfile(t *testing.T) {
	conformance.Covers(t, "C-core-184")
	recKeyF, recSigner := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	c := wire.KeyCommitment(recSigner)
	root := newIDHome(t, wire.AlgEd25519)
	o := root.ok("identity", "new", "--recovery", c)
	ident := string(o.Members["identity"].(canon.String))
	custodyWords := []string{"never in one place", "not the root's seed", "Recovery is not prevention"}
	check := func(what string, custody canon.Value) {
		t.Helper()
		s, _ := custody.(canon.String)
		for _, w := range custodyWords {
			if !strings.Contains(string(s), w) {
				t.Fatalf("%s custody lacks %q: %s", what, w, s)
			}
		}
		if strings.Contains(string(s), "no recovery") {
			t.Fatalf("%s prints the fixed-root sentence for a recoverable identity: %s", what, s)
		}
	}
	if o.Members["recovery_commitment"] != canon.String(c) || o.Members["profile"] != canon.String(wire.RecoverableRootProfile) {
		t.Fatalf("identity new: %s", canon.Encode(o))
	}
	// it points to the possession check, with the new identity's id, on both surfaces
	want := "commons recovery check --identity " + ident
	if cr, _ := o.Members["check_recovery"].(canon.String); !strings.Contains(string(cr), want) || !strings.Contains(string(cr), "from the backup") {
		t.Fatalf("identity new does not point to recovery check: %s", canon.Encode(o))
	}
	h2 := newIDHome(t, wire.AlgEd25519)
	if hr := runIn(h2.store, nil, "identity", "new", "--recovery", c, "--key", h2.key); hr.code != ExitOK || !strings.Contains(hr.stdout, "commons recovery check --identity ") {
		t.Fatalf("identity new (human) does not point to recovery check: %d %s", hr.code, hr.stdout)
	}
	check("identity new", o.Members["custody"])
	sh := jsonOf(t, root.read("show", ident))
	if member(sh, "identity", "profile") != canon.String(wire.RecoverableRootProfile) || member(sh, "identity", "recovery_commitment") != canon.String(c) ||
		member(sh, "identity", "warnings") != nil {
		t.Fatalf("show: %s", canon.Encode(sh))
	}
	check("show", member(sh, "identity", "custody"))
	human := runIn(root.store, nil, "show", ident).stdout
	if !strings.Contains(human, c) || !strings.Contains(human, wire.RecoverableRootProfile) || strings.Contains(human, "no recovery") {
		t.Fatalf("show (human): %s", human)
	}
	// the recovery key signs an ordinary line, which this store then holds: show warns
	rec := &idHome{t: t, store: drillStore(t), key: recKeyF, signer: recSigner}
	rec.ok("publish", "--kind", "authored", "--content", rec.file("x", "a line by the recovery key"), "--licence", "CC0-1.0")
	root.pullFrom(rec)
	w := member(jsonOf(t, root.read("show", ident)), "identity", "warnings")
	if w == nil || !strings.Contains(string(canon.Encode(w)), recSigner) {
		t.Fatalf("no warning for a recovery key with a log: %v", w)
	}
	// fixed-root keeps its text
	fr := newIDHome(t, wire.AlgEd25519)
	fo := fr.ok("identity", "new", "--profile", wire.FixedRootProfile)
	fsh := jsonOf(t, fr.read("show", string(fo.Members["identity"].(canon.String))))
	if _, has := fo.Members["check_recovery"]; has {
		t.Fatalf("a fixed-root identity is pointed to recovery check: %s", canon.Encode(fo))
	}
	if _, ok := fo.Members["recovery_commitment"]; ok || member(fsh, "identity", "profile") != canon.String(wire.FixedRootProfile) ||
		!strings.Contains(string(member(fsh, "identity", "custody").(canon.String)), "no recovery") {
		t.Fatalf("fixed-root: %s %s", canon.Encode(fo), canon.Encode(fsh))
	}
}
