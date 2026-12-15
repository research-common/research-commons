package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
)

// TestIdentityNewRecoverablePackageRefused: C-core-183. Until a package format shows the recovery commitment to the
// reviewer, a recoverable-root-v1 inception has no package route: identity new --recovery --prepare refuses (exit 2,
// inception-package-unsupported, no file written, nothing appended), and a /1 package whose envelope is such an
// inception (every derived member consistent, as a writer before this check would have made it) is refused as
// malformed by package show, key sign with a key file, key sign --ledger (the device is never asked) and every
// --complete. A fixed-root-v1 inception package is unaffected (TestSigningPackage1Fixture).
func TestIdentityNewRecoverablePackageRefused(t *testing.T) {
	conformance.Covers(t, "C-core-183")
	dev := ledgertest.New("idnew")
	root := newLedgerHome(t, dev)
	c := idnewCommitment(t, wire.AlgEd25519)
	before := storeBytes(t, root.store)
	pp := root.path("rec.pkg")
	r := root.run("identity", "new", "--recovery", c, "--prepare", pp, "--signer", root.signer, "--ts", pkg2TS)
	if r.code != ExitDidNotStart || !strings.Contains(r.stdout, "inception-package-unsupported") || !strings.Contains(r.stdout, "--key") {
		t.Fatalf("--prepare: %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(pp); err == nil || storeBytes(t, root.store) != before {
		t.Fatal("--prepare of a recoverable inception wrote")
	}
	// a /1 package of the inception, built as the format's writer would, every derived member consistent
	d := wire.Draft{Kind: "identity_inception", TS: pkg2TS, Body: idnewInceptionBody(c)}
	d, err := wire.IdentityDraft(d, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pkg := buildPkg(t, 1, d, root.key, nil)
	if pkg.Members["summary"].(*canon.Object).Members["profile"] != canon.String(wire.RecoverableRootProfile) {
		t.Fatalf("the crafted package is not a recoverable inception: %s", canon.Encode(pkg))
	}
	if strings.Contains(string(canon.Encode(pkg.Members["summary"])), c) {
		t.Fatal("the /1 summary shows the commitment: the refusal's premise no longer holds")
	}
	path := root.path("crafted.pkg")
	os.WriteFile(path, append(canon.Encode(pkg), '\n'), 0o644)
	pkg2Refused(t, "a /1 package of a recoverable-root-v1 inception", path, ExitDidNotStart, "malformed-package", wire.RecoverableRootProfile)
	// direct signing with the same key is the route, and is unaffected
	direct := &idHome{t: t, store: drillStore(t), key: root.keyF, signer: root.signer}
	if o := direct.ok("identity", "new", "--recovery", c); o.Members["profile"] != canon.String(wire.RecoverableRootProfile) {
		t.Fatalf("direct: %s", canon.Encode(o))
	}
}
