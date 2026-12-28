package cli

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// rc-signing-package/2, the format half (the note's §2 and §3.1): what package show, key sign and --complete do with a
// /2 package before any store is involved. The packages here are built by the test from a draft, the way --prepare
// builds one (the envelope wire.Draft.Envelope writes, every derived member recomputed), so the reader is checked
// apart from the /2 writer.

const pkg2TS = "2026-11-14T00:00:00Z"

// buildPkg is a package of format n for the draft d signed by k, with tips as /2's log_tips (ignored for /1).
func buildPkg(t *testing.T, n int, d wire.Draft, k wire.Key, tips []string) *canon.Object {
	t.Helper()
	env := d.Envelope(k)
	st, err := wire.CheckUnsigned(env)
	if err != nil || st.Status != wire.Valid {
		t.Fatalf("the draft is not a valid unsigned statement (%v, %+v), so this case tests nothing", err, st)
	}
	var tv canon.Value
	p := objOf("format", canon.String(packageFormat(n)), "envelope", env,
		"pae", canon.String(base64.StdEncoding.EncodeToString(st.SignedString)), "alg", canon.String(st.Alg), "signer", canon.String(st.Signer),
		"statement", canon.String(st.ID), "log_head", logHead(head{seq: st.Seq, prev: st.Prev}))
	if n == 2 {
		tv = tipsValue(tips)
		p.Keys = append(p.Keys, "log_tips")
		p.Members["log_tips"] = tv
	}
	p.Keys = append(p.Keys, "summary")
	p.Members["summary"] = summaryOf(st, tv)
	return p
}

// pkg2Drafts are one statement of each /2 action (and of each major an approval takes), for a key: a bare edition and
// withdraw_approval in rc/1 and rc/2 (marker-only), a revoke_key (hard, with last_good and merges) and a rotate_key.
func pkg2Drafts(t *testing.T, k wire.Key) map[string]wire.Draft {
	t.Helper()
	res, ed := strings.Repeat("c", 64), strings.Repeat("d", 64)
	prev, tip2, lg := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	edBody := func() *canon.Object {
		return objOf("resource", canon.String(res), "predecessors", canon.Array{canon.String(res)},
			"contents", objOf("members", canon.Array{}, "selection", canon.String("curated")))
	}
	marker := func(d wire.Draft) wire.Draft {
		md, err := wire.MarkerOnlyDraft(d)
		if err != nil {
			t.Fatal(err)
		}
		return md
	}
	succ, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	sl, _ := loadKey(succ, "test")
	return map[string]wire.Draft{
		"edition-rc1":  {Kind: "edition", TS: pkg2TS, Body: edBody()},
		"edition-rc2":  marker(wire.Draft{Kind: "edition", TS: pkg2TS, Body: edBody()}),
		"withdraw-rc1": {Kind: "withdraw_approval", TS: pkg2TS, Body: objOf("resource", canon.String(res), "edition", canon.String(ed))},
		"withdraw-rc2": marker(wire.Draft{Kind: "withdraw_approval", TS: pkg2TS, Body: objOf("resource", canon.String(res), "edition", canon.String(ed))}),
		"revoke": {Kind: "revoke_key", Seq: 5, Prev: prev, Merges: []string{tip2}, TS: pkg2TS,
			Body: objOf("reason", canon.String("key_compromise"), "last_good", canon.String(lg))},
		"rotate": {Kind: "rotate_key", Seq: 5, Prev: prev, TS: pkg2TS, Body: objOf("successor", canon.String(sl.Key.Signer()))},
	}
}

// TestPackage2ShowAndSign: package show and key sign (a key file, and a Ledger: the in-process fake) read a /2
// package of every /2 action on a machine with no store: the format is named, log_tips is shown and said to be
// unchecked, the summary is the one the envelope and log_tips give, and the signature key sign makes verifies over
// the PAE. Both algorithms for the key file; the Ledger signs eip191 only.
func TestPackage2ShowAndSign(t *testing.T) {
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			kf, _ := newKeyFile(t, t.TempDir(), alg)
			lk, _ := loadKey(kf, "test")
			dev := newSigningMachine(t)
			tips := []string{strings.Repeat("2", 64), strings.Repeat("1", 64)}
			for name, d := range pkg2Drafts(t, lk.Key) {
				p := buildPkg(t, 2, d, lk.Key, tips)
				path := filepath.Join(dev.dir, name+".pkg")
				writePkg(t, path, p)
				r := dev.run("package", "show", path, "--json")
				if r.code != ExitOK {
					t.Fatalf("%s: package show: %d %s", name, r.code, r.stdout)
				}
				o := jsonOf(t, r)
				if o.Members["format"] != canon.String(SigningPackageFormat2) || string(canon.Encode(o.Members["log_tips"])) != string(canon.Encode(tipsValue(tips))) ||
					!strings.Contains(r.stdout, "the store checks them") {
					t.Fatalf("%s: package show does not name the format and the unchecked tips: %s", name, r.stdout)
				}
				if string(canon.Encode(o.Members["summary"])) != string(canon.Encode(p.Members["summary"])) {
					t.Fatalf("%s: package show's summary is not the package's", name)
				}
				out := filepath.Join(dev.dir, name+".sig")
				if r := dev.run("key", "sign", "--package", path, "--key", kf, "--out", out, "--json"); r.code != ExitOK {
					t.Fatalf("%s: key sign: %d %s", name, r.code, r.stdout)
				}
				sig, _ := os.ReadFile(out)
				st, _ := wire.CheckUnsigned(p.Members["envelope"].(*canon.Object))
				if why := verifyOver(p.Members["envelope"].(*canon.Object), st, strings.TrimSpace(string(sig))); why != "" {
					t.Fatalf("%s: key sign's signature: %s", name, why)
				}
			}
		})
	}
	t.Run("ledger", func(t *testing.T) {
		d := ledgertest.New("pkg2")
		root := newLedgerHome(t, d)
		machine := newSigningMachine(t)
		for name, dr := range pkg2Drafts(t, root.key) {
			p := buildPkg(t, 2, dr, root.key, nil)
			path := filepath.Join(machine.dir, name+".pkg")
			writePkg(t, path, p)
			out := filepath.Join(machine.dir, name+".sig")
			r := runLedger(machine.dir, d.Opener(nil), machine.env, "key", "sign", "--package", path, "--ledger", "--ledger-path", ledgerTestPath, "--out", out)
			if r.code != ExitOK || !strings.Contains(r.stderr, SigningPackageFormat2) {
				t.Fatalf("%s: key sign --ledger: %d %s%s", name, r.code, r.stdout, r.stderr)
			}
			sig, _ := os.ReadFile(out)
			st, _ := wire.CheckUnsigned(p.Members["envelope"].(*canon.Object))
			if why := verifyOver(p.Members["envelope"].(*canon.Object), st, strings.TrimSpace(string(sig))); why != "" {
				t.Fatalf("%s: the device's signature: %s", name, why)
			}
		}
	})
}

// completeCommands are the commands that take --complete.
var completeCommands = [][]string{{"identity", "new"}, {"identity", "grant"}, {"identity", "cut"}, {"publish"}}

// pkg2Refused runs package show, key sign (a key file, a Ledger and a YubiKey) and every --complete on path and checks each is
// refused with exit and the words, that nothing is signed or written, the device is never asked, and the store is
// unchanged.
func pkg2Refused(t *testing.T, what, path string, exit int, words ...string) {
	t.Helper()
	dev := newSigningMachine(t)
	kf, _ := newKeyFile(t, t.TempDir(), wire.AlgEIP191)
	fake := ledgertest.New("refuse")
	h := newExtHome(t, wire.AlgEd25519)
	before := storeBytes(t, h.store)
	check := func(cmd string, r result, want int) {
		t.Helper()
		if r.code != want {
			t.Fatalf("%s: %s: exit %d, want %d: %s", what, cmd, r.code, want, r.stdout)
		}
		for _, w := range words {
			if !strings.Contains(r.stdout, w) {
				t.Fatalf("%s: %s does not say %q: %s", what, cmd, w, r.stdout)
			}
		}
	}
	check("package show", dev.run("package", "show", path, "--json"), exit)
	out := filepath.Join(dev.dir, "k.sig")
	check("key sign", dev.run("key", "sign", "--package", path, "--key", kf, "--out", out, "--json"), exit)
	lout := filepath.Join(dev.dir, "l.sig")
	check("key sign --ledger", runLedger(dev.dir, fake.Opener(nil), dev.env, "key", "sign", "--package", path, "--ledger", "--ledger-path", ledgerTestPath, "--out", lout, "--json"), exit)
	card := yubikeytest.New("refuse")
	yout := filepath.Join(dev.dir, "y.sig")
	check("key sign --yubikey", runYubiKey(dev.dir, card, nil, "key", "sign", "--package", path, "--yubikey", "--out", yout, "--json"), exit)
	for _, f := range []string{out, lout, yout} {
		if _, err := os.Stat(f); err == nil {
			t.Fatalf("%s: a signature file was written", what)
		}
	}
	if fake.Signed != 0 || card.Asked != 0 {
		t.Fatalf("%s: the device was asked to sign (ledger %d, card %d)", what, fake.Signed, card.Asked)
	}
	sig := filepath.Join(dev.dir, "any.sig")
	os.WriteFile(sig, []byte(strings.Repeat("0", 128)+"\n"), 0o644)
	cexit := exit
	if cexit == ExitWrong {
		cexit = ExitDidNotStart // a derived member that differs is exit 1 when shown, exit 2 at --complete (as /1)
	}
	for _, cmd := range completeCommands {
		check(strings.Join(cmd, " ")+" --complete", h.complete(cmd, path, sig), cexit)
	}
	if storeBytes(t, h.store) != before {
		t.Fatalf("%s: a refusal changed the store", what)
	}
}

// TestPackage2FormatRules: C-core-152 (PKG-03), C-core-154 (PKG-05), C-core-155 (PKG-06) and C-core-156 (PKG-07),
// through package show, key sign (key file and Ledger) and --complete. Every refusal signs, writes and appends
// nothing and asks no device.
func TestPackage2FormatRules(t *testing.T) {
	conformance.Covers(t, "C-core-152", "C-core-154", "C-core-155", "C-core-156")
	kf, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	lk, _ := loadKey(kf, "test")
	k := lk.Key
	dir := t.TempDir()
	write := func(name string, p *canon.Object) string {
		path := filepath.Join(dir, name)
		writePkg(t, path, p)
		return path
	}
	drafts := pkg2Drafts(t, k)
	inception, err := wire.IdentityDraft(wire.Draft{Kind: "identity_inception", TS: pkg2TS, Body: objOf("profile", canon.String(wire.FixedRootProfile))}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// PKG-03: the tag is not the one the envelope determines
	pkg2Refused(t, "a /2 inception", write("inc2.pkg", buildPkg(t, 2, inception, k, nil)), ExitDidNotStart, "package-format-mismatch", "rc-signing-package/1")
	for _, name := range []string{"revoke", "edition-rc1", "edition-rc2", "withdraw-rc2"} {
		pkg2Refused(t, "a /1 "+name, write(name+"-1.pkg", buildPkg(t, 1, drafts[name], k, nil)), ExitDidNotStart, "package-format-mismatch", "rc-signing-package/2")
	}

	// PKG-05: a /2 package of a kind /2 does not carry
	authored := wire.Draft{Kind: "authored", TS: pkg2TS, Body: objOf("content", canon.String(strings.Repeat("a", 64)), "licence", canon.String("CC0-1.0"))}
	if st, err := wire.CheckUnsigned(authored.Envelope(k)); err != nil || st.Status != wire.Valid {
		authored = wire.Draft{Kind: "describes", TS: pkg2TS, Body: objOf("subject", canon.String(strings.Repeat("a", 64)))}
	}
	ctrl := canon.Array{objOf("identity", canon.String(strings.Repeat("c", 64))), objOf("key", canon.String(k.Signer()))}
	if string(canon.Encode(ctrl[0])) > string(canon.Encode(ctrl[1])) {
		ctrl[0], ctrl[1] = ctrl[1], ctrl[0]
	}
	genesis, err := wire.TypedGenesisDraft(wire.Draft{Kind: "genesis", TS: pkg2TS, Body: objOf("type", canon.String("collection"), "name", canon.String("c"),
		"controllers", ctrl, "rule", objOf("any_one", canon.Bool(true)))})
	if err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]wire.Draft{"genesis": genesis, "genesis-rc1": {Kind: "genesis", TS: pkg2TS, Body: objOf("type", canon.String("collection"), "name", canon.String("c"),
		"controllers", canon.Array{canon.String(k.Signer())}, "rule", objOf("any_one", canon.Bool(true)))}} {
		p := pkg2Unchecked(t, d, k)
		pkg2Refused(t, "a /2 "+name, write(name+".pkg", p), ExitDidNotStart, "package-kind-unsupported")
	}
	if st, err := wire.CheckUnsigned(authored.Envelope(k)); err == nil && st.Status == wire.Valid {
		pkg2Refused(t, "a /2 bare "+authored.Kind, write("bare.pkg", pkg2Unchecked(t, authored, k)), ExitDidNotStart, "package-kind-unsupported")
	}

	// PKG-06: a newer format, and a format that is not one at all
	newer := buildPkg(t, 2, drafts["revoke"], k, nil)
	newer.Members["format"] = canon.String("rc-signing-package/3")
	pkg2Refused(t, "format /3", write("v3.pkg", newer), ExitDidNotStart, "unsupported-package-format", "rc-signing-package/3")
	for _, f := range []string{"rc-signing-package/02", "rc-signing-package/", "rc-signing-package/2 ", "rc-signing-package/x"} {
		odd := buildPkg(t, 2, drafts["revoke"], k, nil)
		odd.Members["format"] = canon.String(f)
		pkg2Refused(t, "format "+f, write("odd.pkg", odd), ExitDidNotStart, "malformed-package", "not an external-signing package")
	}

	// PKG-07: an extra envelope member, an extra package member, log_tips malformed, each derived member changed
	base := func() *canon.Object { return buildPkg(t, 2, drafts["revoke"], k, []string{strings.Repeat("2", 64)}) }
	inert := base()
	env := inert.Members["envelope"].(*canon.Object)
	env.Keys = append(env.Keys, "x_note")
	env.Members["x_note"] = canon.String("ignored by every reader")
	pkg2Refused(t, "an inert envelope member", write("inert.pkg", inert), ExitDidNotStart, "envelope member x_note")
	extra := base()
	extra.Keys = append(extra.Keys, "comment")
	extra.Members["comment"] = canon.String("x")
	pkg2Refused(t, "an extra package member", write("extra.pkg", extra), ExitDidNotStart, "the package's members are not the format's", "log_tips")
	missing := base()
	delete(missing.Members, "log_tips")
	missing.Keys = []string{"alg", "envelope", "format", "log_head", "pae", "signer", "statement", "summary"}
	pkg2Refused(t, "a /2 package without log_tips", write("missing.pkg", missing), ExitDidNotStart, "the package's members are not the format's")
	for name, tips := range map[string]canon.Value{
		"unsorted":   canon.Array{canon.String(strings.Repeat("2", 64)), canon.String(strings.Repeat("1", 64))},
		"duplicated": canon.Array{canon.String(strings.Repeat("2", 64)), canon.String(strings.Repeat("2", 64))},
		"not an id":  canon.Array{canon.String("seq 4")},
		"not a set":  canon.String(strings.Repeat("2", 64)),
	} {
		p := base()
		p.Members["log_tips"] = tips
		pkg2Refused(t, "log_tips "+name, write("tips.pkg", p), ExitWrong, "package-mismatch", "package member log_tips")
	}
	for member, v := range map[string]canon.Value{
		"pae":       canon.String(base64.StdEncoding.EncodeToString([]byte("other bytes"))),
		"statement": canon.String(strings.Repeat("9", 64)),
		"alg":       canon.String(wire.AlgEIP191),
		"signer":    canon.String("ed25519:" + strings.Repeat("0", 64)),
		"log_head":  canon.String("genesis"),
	} {
		p := base()
		p.Members[member] = v
		pkg2Refused(t, member+" changed", write("m.pkg", p), ExitWrong, "package-mismatch", "package member "+member)
	}
	// the summary: each member edited, including tips (which the summary must copy from log_tips)
	for _, member := range []string{"reason_class", "tips", "merges", "last_good", "major"} {
		p := base()
		sum := p.Members["summary"].(*canon.Object)
		switch member {
		case "reason_class":
			sum.Members[member] = canon.String("soft")
		case "major":
			sum.Members[member] = canon.String("rc/2")
		case "last_good":
			sum.Members[member] = canon.Null{}
		default:
			sum.Members[member] = canon.Array{}
		}
		pkg2Refused(t, "summary."+member+" changed", write("s.pkg", p), ExitWrong, "package-mismatch", "package member summary")
	}
}

// pkg2Unchecked is buildPkg for a statement no package carries: the derived members are computed directly, since
// summaryOf has no summary for it (the reader must refuse before computing one).
func pkg2Unchecked(t *testing.T, d wire.Draft, k wire.Key) *canon.Object {
	t.Helper()
	env := d.Envelope(k)
	st, err := wire.CheckUnsigned(env)
	if err != nil || st.Status != wire.Valid {
		t.Fatalf("%s: not a valid unsigned statement (%v, %+v), so this case tests nothing", d.Kind, err, st)
	}
	return objOf("format", canon.String(SigningPackageFormat2), "envelope", env,
		"pae", canon.String(base64.StdEncoding.EncodeToString(st.SignedString)), "alg", canon.String(st.Alg), "signer", canon.String(st.Signer),
		"statement", canon.String(st.ID), "log_head", logHead(head{seq: st.Seq, prev: st.Prev}), "log_tips", canon.Array{},
		"summary", objOf("action", canon.String("approve"), "kind", canon.String(d.Kind)))
}

// TestPackage2Summary: C-core-171 (PKG-30; the edit half is C-core-156's summary edits). a revocation's reason_class is hard for key_compromise, soft for
// superseded and cessation_of_operation, hard for an undocumented token (fail closed, the reader's rule); tips is
// log_tips; merges is [] when there are none and last_good null when absent. An approval's edition is the edition
// id under the envelope's major (rc/1 and rc/2 differ for the same body) and a withdrawal's is its body.edition.
func TestPackage2Summary(t *testing.T) {
	conformance.Covers(t, "C-core-171")
	kf, _ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	lk, _ := loadKey(kf, "test")
	k := lk.Key
	tips := []string{strings.Repeat("4", 64)}
	for reason, want := range map[string]string{"key_compromise": "hard", "superseded": "soft", "cessation_of_operation": "soft", "x_vendor_reason": "hard", "unspecified": "hard"} {
		d := wire.Draft{Kind: "revoke_key", TS: pkg2TS, Body: objOf("reason", canon.String(reason))}
		p := buildPkg(t, 2, d, k, tips)
		sum := p.Members["summary"].(*canon.Object)
		if sum.Members["reason_class"] != canon.String(want) || sum.Members["action"] != canon.String("revoke") || sum.Members["major"] != canon.String("rc/1") {
			t.Fatalf("%s: summary %s", reason, canon.Encode(sum))
		}
		if _, null := sum.Members["last_good"].(canon.Null); !null || string(canon.Encode(sum.Members["merges"])) != "[]" ||
			string(canon.Encode(sum.Members["tips"])) != string(canon.Encode(tipsValue(tips))) {
			t.Fatalf("%s: last_good, merges or tips: %s", reason, canon.Encode(sum))
		}
	}
	drafts := pkg2Drafts(t, k)
	e1 := buildPkg(t, 2, drafts["edition-rc1"], k, nil).Members["summary"].(*canon.Object)
	e2 := buildPkg(t, 2, drafts["edition-rc2"], k, nil).Members["summary"].(*canon.Object)
	if e1.Members["edition"] == e2.Members["edition"] || e1.Members["major"] != canon.String("rc/1") || e2.Members["major"] != canon.String("rc/2") {
		t.Fatalf("an rc/1 and an rc/2 approval of one body name one edition: %s %s", canon.Encode(e1), canon.Encode(e2))
	}
	w := buildPkg(t, 2, drafts["withdraw-rc1"], k, nil).Members["summary"].(*canon.Object)
	if w.Members["edition"] != canon.String(strings.Repeat("d", 64)) || w.Members["kind"] != canon.String("withdraw_approval") {
		t.Fatalf("a withdrawal's summary: %s", canon.Encode(w))
	}
	if _, null := w.Members["predecessors"].(canon.Null); !null {
		t.Fatalf("a withdrawal has no predecessors: %s", canon.Encode(w))
	}
	r := buildPkg(t, 2, drafts["rotate"], k, tips).Members["summary"].(*canon.Object)
	if r.Members["action"] != canon.String("rotate") || string(canon.Encode(r.Members["tips"])) != string(canon.Encode(tipsValue(tips))) {
		t.Fatalf("a rotation's summary: %s", canon.Encode(r))
	}
}
