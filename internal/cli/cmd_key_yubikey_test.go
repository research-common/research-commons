package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/smartcard"
	"github.com/research-common/research-commons/internal/wire"
	"github.com/research-common/research-commons/internal/yubikey"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// runYubiKey runs args in wd with the fake card (nil: a build without the connector) and a PIN reader answering pin
// (nil: no terminal).
func runYubiKey(wd string, card *yubikeytest.Card, pin *string, args ...string) result {
	var o, e bytes.Buffer
	env := &Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return wd, nil },
		Build: Build{Version: "test", Commit: "0000000"}}
	if card != nil {
		env.YubiKey = func(reader string) (smartcard.Card, string, error) {
			if reader != "" && reader != "Fake YubiKey" {
				return nil, "", &smartcard.Error{Slug: smartcard.NoReader, Detail: "no reader matches " + reader}
			}
			card.Reopen()
			return card, "Fake YubiKey", nil
		}
	}
	if pin != nil {
		env.ReadPIN = func(string) ([]byte, error) { return []byte(*pin), nil }
	}
	return result{Main(args, env), o.String(), e.String()}
}

func cardSigner(t *testing.T, card *yubikeytest.Card) string {
	t.Helper()
	r := runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json")
	if r.code != ExitOK {
		t.Fatalf("key show: %d %s", r.code, r.stdout)
	}
	return string(jsonOf(t, r).Members["signer"].(canon.String))
}

// TestYubiKeyShow: the card's signer, algorithm and policies, with the warnings the conditions ask for (#270: touch
// off or cached, PIN once, secp256k1 before firmware 5.7).
func TestYubiKeyShow(t *testing.T) {
	card := yubikeytest.New("show")
	r := runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json")
	o := jsonOf(t, r)
	if r.code != ExitOK || !strings.HasPrefix(string(o.Members["signer"].(canon.String)), "ed25519:") || o.Members["alg"] != canon.String("ed25519") {
		t.Fatalf("%d %s", r.code, r.stdout)
	}
	if !strings.Contains(r.stdout, "touch is off") || !strings.Contains(r.stdout, "PIN policy is once") || strings.Contains(r.stdout, "YSA-2024-03") {
		t.Fatalf("ed25519 warnings: %s", r.stdout)
	}
	card = yubikeytest.New("k1")
	card.Alg, card.Touch, card.PINAlways = yubikey.AlgSecp256k1, 3, true
	r = runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json")
	if r.code != ExitOK || !strings.HasPrefix(r.stdout, `{"alg":"eip191-secp256k1"`) || !strings.Contains(r.stdout, "touch is cached") ||
		!strings.Contains(r.stdout, "YSA-2024-03") || strings.Contains(r.stdout, "PIN policy is once") {
		t.Fatalf("secp256k1 cached: %s", r.stdout)
	}
	card.Firmware, card.Touch = [3]byte{5, 7, 2}, 1
	if r = runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json"); strings.Contains(r.stdout, "warnings") {
		t.Fatalf("firmware 5.7, touch on, PIN always: no warning expected: %s", r.stdout)
	}
	// option conflicts and a build without the connector
	for name, c := range map[string]struct {
		card *yubikeytest.Card
		args []string
		code int
	}{
		"with a file":    {card, []string{"key", "show", "some.key", "--yubikey"}, ExitDidNotStart},
		"reader alone":   {card, []string{"key", "show", "--yubikey-reader", "x"}, ExitDidNotStart},
		"with ledger":    {card, []string{"key", "show", "--yubikey", "--ledger", "--ledger-path", "m/44'/60'/0'/0/0"}, ExitDidNotStart},
		"not built":      {nil, []string{"key", "show", "--yubikey"}, ExitCouldNot},
		"no such reader": {card, []string{"key", "show", "--yubikey", "--yubikey-reader", "other"}, ExitCouldNot},
	} {
		if r := runYubiKey(t.TempDir(), c.card, nil, append(c.args, "--json")...); r.code != c.code {
			t.Errorf("%s: %d %s", name, r.code, r.stdout)
		}
	}
}

// TestYubiKeySignFlow: an inception prepared for the card's key is signed on the card and completed; the store's
// reader verifies it. Both algorithms.
func TestYubiKeySignFlow(t *testing.T) {
	conformance.Partial(t, "C-id-40", "the YubiKey connector (key sign --yubikey) signs an identity's inception through the package against an in-process fake of the OpenPGP applet, for both algorithms, each committed line verified by the reader's own rule; a physical card is drilled by hand (#270), not by a test")
	for _, alg := range []string{yubikey.AlgEd25519, yubikey.AlgSecp256k1} {
		card := yubikeytest.New("flow-" + alg)
		card.Alg = alg
		signer := cardSigner(t, card)
		store := drillStore(t)
		dir := t.TempDir()
		pkg := filepath.Join(dir, "inc.pkg")
		if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
			t.Fatalf("%s prepare: %d %s", alg, r.code, r.stdout)
		}
		pin := "123456"
		sigF := filepath.Join(dir, "sig")
		// a dry run asks for no PIN and signs nothing
		r := runYubiKey(dir, card, nil, "key", "sign", "--package", pkg, "--yubikey", "--dry-run", "--json")
		if r.code != ExitOK || card.Asked != 0 || !strings.Contains(r.stdout, `"signed":false`) {
			t.Fatalf("%s dry run: %d %s", alg, r.code, r.stdout)
		}
		r = runYubiKey(dir, card, &pin, "key", "sign", "--package", pkg, "--yubikey", "--out", sigF, "--json")
		if r.code != ExitOK || card.Signed != 1 || !strings.Contains(r.stderr, "commons: warning: touch is off") {
			t.Fatalf("%s sign: %d %s %s", alg, r.code, r.stdout, r.stderr)
		}
		if c := runIn(store, nil, "identity", "new", "--complete", pkg, "--signature", sigF, "--json"); c.code != ExitOK || !strings.Contains(c.stdout, `"committed":true`) {
			t.Fatalf("%s complete: %d %s", alg, c.code, c.stdout)
		}
		if f := runIn(store, nil, "fsck", "--json"); f.code != ExitOK {
			t.Fatalf("%s fsck: %d %s", alg, f.code, f.stdout)
		}
	}
}

// TestYubiKeySignPackage2: key sign --yubikey reads the package as key sign does, so since #302 the card also signs
// rc-signing-package/2, a bare key's own statements. The card's key, the one controller of an rc/1 collection,
// approves an edition and withdraws the approval (publish --prepare without --as), then revokes itself (revoke
// --prepare); on a second store it rotates itself (rotate --prepare). Each package is /2, is signed with one request
// to the card and is completed; the committed line is the package's statement, read back by the store's reader as a
// valid line of the card's key; the edition becomes current and the withdrawal ends that; fsck is clean. Both
// algorithms.
func TestYubiKeySignPackage2(t *testing.T) {
	conformance.Partial(t, "C-id-40", "the YubiKey connector (key sign --yubikey) signs rc-signing-package/2 packages against an in-process fake of the OpenPGP applet, for both algorithms: a bare controller key's edition approval and its withdraw_approval, a revoke_key and a rotate_key, each completed and its committed line verified by the reader's own rule; the lines are not compared byte for byte with direct signing (no key file holds the fake's key), and none of this is drilled on a physical card")
	for _, alg := range []string{yubikey.AlgEd25519, yubikey.AlgSecp256k1} {
		t.Run(alg, func(t *testing.T) {
			card := yubikeytest.New("package2-" + alg)
			card.Alg = alg
			signer := cardSigner(t, card)
			dir := t.TempDir() // the signing machine: the card and no store
			pin := "123456"
			// viaCard prepares cmd on store for the card's key, signs the package on the card, completes it, and returns
			// the package and the statement id.
			viaCard := func(store, name, kind string, cmd ...string) (*canon.Object, string) {
				t.Helper()
				pp, sigF := filepath.Join(dir, name+".pkg"), filepath.Join(dir, name+".sig")
				if r := runIn(store, nil, append(append([]string{}, cmd...), "--prepare", pp, "--signer", signer, "--json")...); r.code != ExitOK {
					t.Fatalf("%s --prepare: %d %s", name, r.code, r.stdout)
				}
				pkg := readPkg(t, pp)
				if pkg.Members["format"] != canon.String(SigningPackageFormat2) {
					t.Fatalf("%s is not prepared as %s: %s", name, SigningPackageFormat2, canon.Encode(pkg.Members["format"]))
				}
				asked, signed := card.Asked, card.Signed
				if r := runYubiKey(dir, card, &pin, "key", "sign", "--package", pp, "--yubikey", "--out", sigF, "--json"); r.code != ExitOK || card.Asked != asked+1 || card.Signed != signed+1 || !exists(sigF) {
					t.Fatalf("%s key sign --yubikey: %d (asked %d, signed %d)\n%s%s", name, r.code, card.Asked-asked, card.Signed-signed, r.stdout, r.stderr)
				}
				if r := runIn(store, nil, cmd[0], "--complete", pp, "--signature", sigF, "--json"); r.code != ExitOK {
					t.Fatalf("%s --complete: %d %s", name, r.code, r.stdout)
				}
				id := string(pkg.Members["statement"].(canon.String))
				st, err := wire.ReadStored([]byte(lineOf(t, store, id)))
				if err != nil || st.Status != wire.Valid || !st.Verified || st.Signer != signer || st.Alg != alg || st.Kind != kind {
					t.Fatalf("%s: the committed line is not a valid %s of the card's key: %v %+v", name, kind, err, st)
				}
				return pkg, id
			}
			current := func(store, gid string) canon.Value {
				t.Helper()
				return members(t, jsonOf(t, runIn(store, nil, "show", gid, "--json")), "resource_view").Members["current"]
			}

			// a collection whose one controller is the card's key; a key file publishes the genesis, which has no package route
			store := drillStore(t)
			pubF, _ := newKeyFile(t, t.TempDir(), alg)
			g := drillWrite(t, dir, "g.json", `{"kind":"genesis","body":{"type":"collection","name":"card","controllers":["`+signer+`"],"rule":{"any_one":true}}}`)
			r := runIn(store, nil, "publish", "--draft", g, "--key", pubF, "--ts", "2026-11-18T00:00:00Z", "--json")
			if r.code != ExitOK {
				t.Fatalf("genesis: %d %s", r.code, r.stdout)
			}
			gid := firstID(t, jsonOf(t, r))

			ed := drillWrite(t, dir, "e.json", `{"kind":"edition","body":{"resource":"`+gid+`","predecessors":["`+gid+`"],"contents":{"members":[{"content":"sha256:`+strings.Repeat("d", 64)+`","role":"dataset"}],"selection":"curated"}}}`)
			pkg, _ := viaCard(store, "edition", "edition", "publish", "--draft", ed, "--ts", "2026-11-19T00:00:00Z")
			sum := pkg.Members["summary"].(*canon.Object)
			eid := sum.Members["edition"]
			if sum.Members["action"] != canon.String("approve") || current(store, gid) != eid {
				t.Fatalf("the card's approval did not make its edition current: summary %s, current %s", canon.Encode(sum), canon.Encode(current(store, gid)))
			}

			wd := drillWrite(t, dir, "w.json", `{"kind":"withdraw_approval","body":{"resource":"`+gid+`","edition":"`+string(eid.(canon.String))+`"}}`)
			_, wid := viaCard(store, "withdraw", "withdraw_approval", "publish", "--draft", wd, "--ts", "2026-11-20T00:00:00Z")
			if current(store, gid) != canon.String(gid) {
				t.Fatalf("after the card's withdrawal the genesis is not current again: %s", canon.Encode(current(store, gid)))
			}

			pkg, _ = viaCard(store, "revoke", "revoke_key", "revoke", "--reason", "key_compromise", "--last-good", wid, "--ts", keTS)
			if sum := pkg.Members["summary"].(*canon.Object); sum.Members["action"] != canon.String("revoke") || sum.Members["reason_class"] != canon.String("hard") {
				t.Fatalf("revoke summary: %s", canon.Encode(sum))
			}

			// a rotation retires the key as a revocation does, so it is the key's first line on a store of its own
			store2 := drillStore(t)
			_, succ := newKeyFile(t, t.TempDir(), alg)
			pkg, _ = viaCard(store2, "rotate", "rotate_key", "rotate", "--successor", succ, "--ts", keTS)
			if sum := pkg.Members["summary"].(*canon.Object); sum.Members["action"] != canon.String("rotate") || sum.Members["successor"] != canon.String(succ) {
				t.Fatalf("rotate summary: %s", canon.Encode(sum))
			}

			for _, s := range []string{store, store2} {
				if f := runIn(s, nil, "fsck", "--json"); f.code != ExitOK {
					t.Fatalf("fsck: %d %s", f.code, f.stdout)
				}
			}
		})
	}
}

// TestYubiKeySignRefusals: every refusal writes nothing; a refused PIN is exit 1, a device failure exit 3, a request
// that cannot start exit 2.
func TestYubiKeySignRefusals(t *testing.T) {
	conformance.Partial(t, "C-id-40", "every YubiKey connector failure (another card's key, no terminal, a wrong PIN, no touch, a signature by another key, the card removed, a key file beside --yubikey) writes no signature and appends nothing; against an in-process fake only")
	card := yubikeytest.New("refuse")
	signer := cardSigner(t, card)
	store := drillStore(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "inc.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	other := yubikeytest.New("another card")
	good, wrong := "123456", "000000"
	for name, c := range map[string]struct {
		card  *yubikeytest.Card
		pin   *string
		set   func(*yubikeytest.Card)
		code  int
		want  string
		extra []string
	}{
		"another card's key": {other, &good, nil, ExitDidNotStart, "key-not-signer", nil},
		"no terminal":        {card, nil, nil, ExitDidNotStart, "no-terminal", nil},
		"wrong PIN":          {card, &wrong, nil, ExitWrong, yubikey.PINWrong, nil},
		"no touch":           {card, &good, func(c *yubikeytest.Card) { c.Touch = 1 }, ExitCouldNot, yubikey.NoTouch, nil},
		"signs as another":   {card, &good, func(c *yubikeytest.Card) { c.Form = yubikeytest.OtherKey }, ExitCouldNot, yubikey.BadAnswer, nil},
		"card removed":       {card, &good, func(c *yubikeytest.Card) { c.Removed = true }, ExitCouldNot, "yubikey", nil},
		"with a key file":    {card, &good, nil, ExitDidNotStart, "two signers", []string{"--key", filepath.Join(dir, "k")}},
	} {
		c.card.Tries, c.card.Touch, c.card.Form, c.card.Removed = 3, 0, yubikeytest.Good, false
		if c.set != nil {
			c.set(c.card)
		}
		out := filepath.Join(t.TempDir(), "sig")
		r := runYubiKey(dir, c.card, c.pin, append([]string{"key", "sign", "--package", pkg, "--yubikey", "--out", out, "--json"}, c.extra...)...)
		if r.code != c.code || !strings.Contains(r.stdout, c.want) {
			t.Errorf("%s: %d %s", name, r.code, r.stdout)
		}
		if exists(out) {
			t.Errorf("%s: a signature file was written", name)
		}
	}
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return !errors.Is(err, os.ErrNotExist)
}
