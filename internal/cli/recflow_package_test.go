package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
)

// The read side of the recovery statements in an rc-signing-package/2 package (signing-package note §5.2, §6):
// package show, key sign (a key file and the Ledger test double) and --complete, on packages the test builds from
// drafts the way --prepare builds one. No store is involved here; the commands that prepare and complete these
// packages are tested in their own files.

// recflowKeys are the keys of one recovery: the identity's root R, its recovery key C, the successor root R2 and
// the next recovery key C2. Roots are EIP-191 (a device can hold them), the others Ed25519, so both algorithms sign.
// files maps each key's signer to its key file.
type recflowKeys struct {
	R, C, R2, C2 wire.Key
	files        map[string]string
}

func newRecflowKeys(t *testing.T) recflowKeys {
	files := map[string]string{}
	load := func(alg string) wire.Key {
		f, _ := newKeyFile(t, t.TempDir(), alg)
		lk, prob := loadKey(f, "test")
		if prob != nil {
			t.Fatal(prob)
		}
		files[lk.Key.Signer()] = f
		return lk.Key
	}
	return recflowKeys{R: load(wire.AlgEIP191), C: load(wire.AlgEd25519), R2: load(wire.AlgEIP191), C2: load(wire.AlgEd25519), files: files}
}

// recflowIDs are fixed statement ids the bodies name (the packages here are read with no store).
var (
	recflowI      = strings.Repeat("a", 64) // the identity (R's inception)
	recflowPrev   = strings.Repeat("b", 64) // R's tip the handover extends
	recflowLG     = strings.Repeat("c", 64) // last_good
	recflowDPrime = strings.Repeat("d", 64) // the successor's first line D'
)

// recoveryBodyOf is a recovery body for identity i: last_good lg ("" for null), successor succ with inception inc
// and next commitment to next; succ nil closes the identity.
func recoveryBodyOf(i, lg string, succ wire.Key, inc string, next wire.Key) *canon.Object {
	var lgV canon.Value = canon.Null{}
	if lg != "" {
		lgV = canon.String(lg)
	}
	if succ == nil {
		return objOf("identity", canon.String(i), "last_good", lgV, "successor", canon.Null{})
	}
	return objOf("identity", canon.String(i), "last_good", lgV,
		"successor", objOf("inception", canon.String(inc), "key", canon.String(succ.Signer())),
		"next", commitmentsValue(wire.KeyCommitment(next.Signer())))
}

// signedRecovery is the signed identity_recovery by c as a canon object (the handover's body.recovery).
func signedRecovery(t *testing.T, c wire.Key, body *canon.Object) *canon.Object {
	t.Helper()
	line, _ := wire.Sign(recoveryDraft(kindRecovery, 0, "", pkg2TS, body), c)
	v, err := canon.Parse(line)
	if err != nil {
		t.Fatal(err)
	}
	return v.(*canon.Object)
}

// handoverDraft is R's handover of identity i at seq 3 after recflowPrev, carrying rec.
func handoverDraft(i string, rec *canon.Object) wire.Draft {
	return recoveryDraft(kindHandover, 3, recflowPrev, pkg2TS, objOf("identity", canon.String(i), "recovery", rec))
}

// recflowDrafts are one statement of each recovery action: the succession by R2, the recovery by C, the handover by R
// (carrying the recovery), and a recovery that closes the identity.
func recflowDrafts(t *testing.T, k recflowKeys) map[string]struct {
	d   wire.Draft
	key wire.Key
} {
	rb := recoveryBodyOf(recflowI, recflowLG, k.R2, recflowDPrime, k.C2)
	type dk = struct {
		d   wire.Draft
		key wire.Key
	}
	return map[string]dk{
		"succession": {recoveryDraft(kindSuccession, 0, "", pkg2TS, objOf("identity", canon.String(recflowI))), k.R2},
		"recovery":   {recoveryDraft(kindRecovery, 0, "", pkg2TS, rb), k.C},
		"close":      {recoveryDraft(kindRecovery, 0, "", pkg2TS, recoveryBodyOf(recflowI, "", nil, "", nil)), k.C},
		"handover":   {handoverDraft(recflowI, signedRecovery(t, k.C, rb)), k.R},
	}
}

// TestRecflowPackageSummaries: C-core-195 (PKG-45), and the summaries of §6: a /2 package of each recovery statement
// reads on a machine with no store; its summary carries the members §6 names, the handover's recovery_commitment is
// computed from the carried signer and equals the commitment the inception records; the review names the action.
// key sign (a key file and the Ledger test double) signs it, and the signature verifies over the PAE.
func TestRecflowPackageSummaries(t *testing.T) {
	conformance.Covers(t, "C-core-195")
	k := newRecflowKeys(t)
	dev := newSigningMachine(t)
	want := map[string][]string{
		"succession": {"action", "identity", "major", "root"},
		"recovery":   {"action", "identity", "last_good", "major", "next_commitment", "successor", "successor_inception"},
		"close":      {"action", "identity", "last_good", "major", "next_commitment", "successor", "successor_inception"},
		"handover": {"action", "identity", "last_good", "major", "next_commitment", "recovery", "recovery_commitment", "recovery_signer",
			"successor", "successor_inception"},
	}
	review := map[string]string{"succession": "from this line on the key signs only identity statements", "recovery": "this key signs one recovery",
		"close": "close the identity", "handover": "compare recovery_commitment"}
	for name, x := range recflowDrafts(t, k) {
		p := buildPkg(t, 2, x.d, x.key, nil)
		path := filepath.Join(dev.dir, name+".pkg")
		writePkg(t, path, p)
		r := dev.run("package", "show", path, "--json")
		if r.code != ExitOK {
			t.Fatalf("%s: package show: %d %s", name, r.code, r.stdout)
		}
		o := jsonOf(t, r)
		sum := o.Members["summary"].(*canon.Object)
		if got := canon.SortedKeys(sum); strings.Join(got, ",") != strings.Join(want[name], ",") {
			t.Fatalf("%s: summary members %v, want %v", name, got, want[name])
		}
		if sum.Members["major"] != canon.String("rc/2") || !strings.Contains(r.stdout, review[name]) {
			t.Fatalf("%s: summary or review: %s", name, r.stdout)
		}
		if string(canon.Encode(sum)) != string(canon.Encode(p.Members["summary"])) {
			t.Fatalf("%s: package show's summary is not the package's", name)
		}
		out := filepath.Join(dev.dir, name+".sig")
		if r := dev.run("key", "sign", "--package", path, "--key", k.files[x.key.Signer()], "--out", out, "--json"); r.code != ExitOK {
			t.Fatalf("%s: key sign: %d %s", name, r.code, r.stdout)
		}
		sig, _ := os.ReadFile(out)
		st, _ := wire.CheckUnsigned(p.Members["envelope"].(*canon.Object))
		if why := verifyOver(p.Members["envelope"].(*canon.Object), st, strings.TrimSpace(string(sig))); why != "" {
			t.Fatalf("%s: key sign's signature: %s", name, why)
		}
		switch name {
		case "close":
			if sum.Members["successor"] != (canon.Null{}) || sum.Members["next_commitment"] != (canon.Null{}) || sum.Members["last_good"] != (canon.Null{}) {
				t.Fatalf("close: %s", canon.Encode(sum))
			}
		case "succession":
			if sum.Members["root"] != canon.String(k.R2.Signer()) {
				t.Fatalf("succession root: %s", canon.Encode(sum))
			}
		case "recovery":
			if sum.Members["successor"] != canon.String(k.R2.Signer()) || sum.Members["successor_inception"] != canon.String(recflowDPrime) ||
				sum.Members["next_commitment"] != canon.String(wire.KeyCommitment(k.C2.Signer())) || sum.Members["last_good"] != canon.String(recflowLG) {
				t.Fatalf("recovery: %s", canon.Encode(sum))
			}
		case "handover":
			// PKG-45: the commitment computed from the carried signer is the one the inception records
			inc, err := wire.CheckUnsigned(recoveryDraft("identity_inception", 0, "", pkg2TS,
				objOf("profile", canon.String(wire.RecoverableRootProfile), "recovery", commitmentsValue(wire.KeyCommitment(k.C.Signer())))).Envelope(k.R))
			if err != nil || inc.Status != wire.Valid {
				t.Fatalf("inception: %v %+v", err, inc)
			}
			if sum.Members["recovery_commitment"] != canon.String(wire.InceptionCommitment(inc)) || sum.Members["recovery_signer"] != canon.String(k.C.Signer()) ||
				sum.Members["successor"] != canon.String(k.R2.Signer()) || !strings.Contains(r.stdout, wire.InceptionCommitment(inc)) {
				t.Fatalf("handover: %s", canon.Encode(sum))
			}
			carried, _ := wire.NewIdentityReader().Read(canon.Encode(x.d.Body.Members["recovery"]))
			if sum.Members["recovery"] != canon.String(carried.ID) {
				t.Fatalf("handover's recovery id: %s", canon.Encode(sum))
			}
		}
	}
	t.Run("ledger", func(t *testing.T) {
		d := ledgertest.New("recflow")
		root := newLedgerHome(t, d)
		k2 := k
		k2.R = root.key
		x := recflowDrafts(t, k2)["handover"]
		p := buildPkg(t, 2, x.d, root.key, nil)
		path := filepath.Join(dev.dir, "ledger-handover.pkg")
		writePkg(t, path, p)
		out := filepath.Join(dev.dir, "ledger-handover.sig")
		r := runLedger(dev.dir, d.Opener(nil), dev.env, "key", "sign", "--package", path, "--ledger", "--ledger-path", ledgerTestPath, "--out", out)
		if r.code != ExitOK || !strings.Contains(r.stderr, "recovery_commitment") {
			t.Fatalf("key sign --ledger: %d %s%s", r.code, r.stdout, r.stderr)
		}
		sig, _ := os.ReadFile(out)
		st, _ := wire.CheckUnsigned(p.Members["envelope"].(*canon.Object))
		if why := verifyOver(p.Members["envelope"].(*canon.Object), st, strings.TrimSpace(string(sig))); why != "" {
			t.Fatalf("the device's signature: %s", why)
		}
	})
}

// TestRecflowPackageStoreFreeChecks: C-core-191 (PKG-41), C-core-199 (PKG-49) and C-core-200 (PKG-50). A handover
// package whose carried recovery's signature is altered, which names another identity, or whose carried statement
// is not a recovery at seq 0; a recovery whose signer is the successor it names; a handover whose carried statement
// is signed by the handover's signer or by the successor it names: malformed, exit 2, on package show, key sign (key
// file and Ledger) and every --complete; nothing signed, no device asked, nothing appended. A handover whose carried
// statement is under an algorithm this build cannot verify: exit 3 everywhere, and package show still prints
// recovery_commitment.
func TestRecflowPackageStoreFreeChecks(t *testing.T) {
	conformance.Covers(t, "C-core-191", "C-core-199", "C-core-200")
	k := newRecflowKeys(t)
	dir := t.TempDir()
	write := func(name string, d wire.Draft, key wire.Key) string {
		p := filepath.Join(dir, name+".pkg")
		writePkg(t, p, recflowPkg(t, d, key))
		return p
	}
	rb := recoveryBodyOf(recflowI, recflowLG, k.R2, recflowDPrime, k.C2)
	good := signedRecovery(t, k.C, rb)

	// PKG-41: the carried signature altered (a body member changed after signing), and another identity
	altered := withMember(good, "body", withMember(good.Members["body"].(*canon.Object), "note", canon.String("altered after signing")))
	recflowRefused(t, "carried signature altered", write("altered", handoverDraft(recflowI, altered), k.R), ExitDidNotStart, "malformed-package", "does not verify")
	other := strings.Repeat("e", 64)
	recflowRefused(t, "carried recovery of another identity", write("other", handoverDraft(other, good), k.R), ExitDidNotStart, "malformed-package", "names another identity")
	// a carried statement that is no recovery: the successor's first line
	succLine := func() *canon.Object {
		line, _ := wire.Sign(recoveryDraft(kindSuccession, 0, "", pkg2TS, objOf("identity", canon.String(recflowI))), k.C)
		v, _ := canon.Parse(line)
		return v.(*canon.Object)
	}()
	recflowRefused(t, "carried statement is a succession", write("notrec", handoverDraft(recflowI, succLine), k.R), ExitDidNotStart, "malformed-package", "does not carry a recovery")

	// PKG-49: a recovery signed by the successor it names; a handover whose carried recovery is signed by the
	// handover's signer, or by the successor it names
	selfSucc := recoveryBodyOf(recflowI, recflowLG, k.C, recflowDPrime, k.C2)
	recflowRefused(t, "recovery signed by its successor", write("selfsucc", recoveryDraft(kindRecovery, 0, "", pkg2TS, selfSucc), k.C), ExitDidNotStart,
		"malformed-package", "the successor it names")
	byRoot := signedRecovery(t, k.R, rb)
	recflowRefused(t, "carried recovery signed by the handover's signer", write("byroot", handoverDraft(recflowI, byRoot), k.R), ExitDidNotStart,
		"malformed-package", "the handover's signer")
	bySucc := signedRecovery(t, k.C, selfSucc)
	recflowRefused(t, "carried recovery signed by its successor", write("bysucc", handoverDraft(recflowI, bySucc), k.R), ExitDidNotStart,
		"malformed-package", "the successor it names")

	// PKG-50: the carried statement under an algorithm this build cannot verify (the committed key's future form)
	future := "mldsa65:" + strings.Repeat("ab", 32)
	fut := withMember(withMember(withMember(good, "alg", canon.String("mldsa-65")), "signer", canon.String(future)), "sig", canon.String("mldsa65:"+strings.Repeat("cd", 32)))
	fp := write("future", handoverDraft(recflowI, fut), k.R)
	recflowRefused(t, "carried recovery under an unknown algorithm", fp, ExitCouldNot, "could not be checked", wire.RecoveryCommitment("mldsa-65", future))
	kf := k.files[k.R.Signer()]
	sm := newSigningMachine(t)
	if r := sm.run("key", "sign", "--package", fp, "--key", kf, "--out", filepath.Join(sm.dir, "f.sig"), "--json"); r.code != ExitCouldNot || !strings.Contains(r.stdout, "carried-signature-unchecked") {
		t.Fatalf("key sign of a future-algorithm handover: %d %s", r.code, r.stdout)
	}
	// package show prints the summary with the commitment, computed first, beside the exit 3
	r := newSigningMachine(t).run("package", "show", fp, "--json")
	o := jsonOf(t, r)
	sum, _ := o.Members["summary"].(*canon.Object)
	if r.code != ExitCouldNot || sum == nil || sum.Members["recovery_commitment"] != canon.String(wire.RecoveryCommitment("mldsa-65", future)) || o.Members["carried_check"] == nil {
		t.Fatalf("package show of a future-algorithm handover: %d %s", r.code, r.stdout)
	}
	// and --pae-out writes nothing
	pae := filepath.Join(dir, "future.pae")
	if r := newSigningMachine(t).run("package", "show", fp, "--pae-out", pae, "--json"); r.code != ExitCouldNot {
		t.Fatalf("package show --pae-out: %d", r.code)
	}
	if _, err := os.Stat(pae); err == nil {
		t.Fatal("package show wrote the PAE of a handover it could not check")
	}
}

// recflowPkg is a /2 package of d signed by key, built as --prepare builds one, but without requiring the envelope's
// store-free recovery check to pass (the refusals above are what this test is about).
func recflowPkg(t *testing.T, d wire.Draft, key wire.Key) *canon.Object {
	t.Helper()
	return buildPkg(t, 2, d, key, nil)
}

// recflowCompleteCommands are the recovery commands' --complete.
var recflowCompleteCommands = [][]string{{"identity", "succession"}, {"identity", "recover"}, {"identity", "handover"}}

// recflowRefused is pkg2Refused (package show, key sign with a key file and a Ledger, and the identity and publish
// --complete), plus --complete of each recovery command: each refused with exit and the words, the store unchanged.
func recflowRefused(t *testing.T, what, path string, exit int, words ...string) {
	t.Helper()
	pkg2Refused(t, what, path, exit, words...)
	h := newExtHome(t, wire.AlgEd25519)
	before := storeBytes(t, h.store)
	sig := filepath.Join(t.TempDir(), "any.sig")
	os.WriteFile(sig, []byte(strings.Repeat("0", 128)+"\n"), 0o644)
	for _, cmd := range recflowCompleteCommands {
		r := h.complete(cmd, path, sig)
		if r.code != exit {
			t.Fatalf("%s: %s --complete: exit %d, want %d: %s", what, strings.Join(cmd, " "), r.code, exit, r.stdout)
		}
		for _, w := range words {
			if !strings.Contains(r.stdout, w) {
				t.Fatalf("%s: %s --complete does not say %q: %s", what, strings.Join(cmd, " "), w, r.stdout)
			}
		}
	}
	if storeBytes(t, h.store) != before {
		t.Fatalf("%s: a recovery command's --complete changed the store", what)
	}
}
