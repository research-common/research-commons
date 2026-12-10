package cli

import (
	"encoding/hex"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/smartcard"
	"github.com/research-common/research-commons/internal/yubikey"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// Tests the #277 review found missing: each would pass with its check removed, so each is written to fail then.

// cardIdentity incepts an identity whose root is the card's key, through the package, and returns the store and the
// identity id.
func cardIdentity(t *testing.T, card *yubikeytest.Card) (string, string) {
	t.Helper()
	signer := cardSigner(t, card)
	store := drillStore(t)
	dir := t.TempDir()
	pkg, sigF := filepath.Join(dir, "inc.pkg"), filepath.Join(dir, "inc.sig")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
		t.Fatalf("prepare: %d %s", r.code, r.stdout)
	}
	pin := "123456"
	if r := runYubiKey(dir, card, &pin, "key", "sign", "--package", pkg, "--yubikey", "--out", sigF, "--json"); r.code != ExitOK {
		t.Fatalf("sign: %d %s", r.code, r.stdout)
	}
	r := runIn(store, nil, "identity", "new", "--complete", pkg, "--signature", sigF, "--json")
	if r.code != ExitOK {
		t.Fatalf("complete: %d %s", r.code, r.stdout)
	}
	return store, string(jsonOf(t, r).Members["identity"].(canon.String))
}

// TestYubiKeyLongPAERefusedBeforeTheCard: an Ed25519 PAE over 3,072 bytes (a grant with many permissions, prepared
// for the card's root key) is refused by key sign --yubikey with no request to the card: Asked stays 0, which the
// fake now counts at a request's first chunk, so a removed check would leave 1.
func TestYubiKeyLongPAERefusedBeforeTheCard(t *testing.T) {
	conformance.Partial(t, "C-id-40", "a package too long for the card's Ed25519 buffer is refused by key sign --yubikey before the card is asked anything, nothing written; against an in-process fake only")
	card := yubikeytest.New("long-grant")
	store, identity := cardIdentity(t, card)
	// a delegate with a held first line, pulled into the card's store
	dir := t.TempDir()
	worker := newIDHome(t, "ed25519")
	d := firstID(t, worker.ok("publish", "--kind", "authored", "--content", worker.file("c0", "worker first line"), "--licence", "CC0-1.0"))
	if r := runIn(store, nil, "pull", worker.store, "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	// 40 edition permissions over distinct resources: about 3.7 KB of PAE
	var perms []string
	for i := 0; i < 40; i++ {
		perms = append(perms, `{"kind":"edition","targets":{"resources":["`+hex.EncodeToString(append([]byte{byte(i)}, make([]byte, 31)...))+`"]}}`)
	}
	pkg := filepath.Join(dir, "grant.pkg")
	r := runIn(store, nil, "identity", "grant", "--prepare", pkg, "--signer", cardSigner(t, card), "--identity", identity, "--delegate", worker.signer,
		"--delegate-inception", d, "--permissions", "["+strings.Join(perms, ",")+"]", "--json")
	if r.code != ExitOK {
		t.Fatalf("grant prepare: %d %s", r.code, r.stdout)
	}
	pin := "123456"
	card.Asked, card.Signed = 0, 0
	r = runYubiKey(dir, card, &pin, "key", "sign", "--package", pkg, "--yubikey", "--out", filepath.Join(dir, "g.sig"), "--json")
	if r.code != ExitCouldNot || !strings.Contains(r.stdout, yubikey.TooLong) || card.Asked != 0 || card.Signed != 0 {
		t.Fatalf("long PAE: exit %d asked %d signed %d\n%s", r.code, card.Asked, card.Signed, r.stdout)
	}
	if exists(filepath.Join(dir, "g.sig")) {
		t.Fatal("a signature file was written")
	}
}

// TestYubiKeyDryRunAsksNoPIN: a dry run with a PIN reader attached never calls it, and asks the card nothing.
func TestYubiKeyDryRunAsksNoPIN(t *testing.T) {
	card := yubikeytest.New("dry")
	signer := cardSigner(t, card)
	store := drillStore(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "inc.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	var o, e strings.Builder
	env := &Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return dir, nil },
		Build: Build{Version: "test", Commit: "0000000"}}
	env.YubiKey = func(string) (smartcard.Card, string, error) { card.Reopen(); return card, "Fake YubiKey", nil }
	env.ReadPIN = func(string) ([]byte, error) { t.Fatal("the PIN was asked on a dry run"); return nil, nil }
	card.Asked = 0
	if code := Main([]string{"key", "sign", "--package", pkg, "--yubikey", "--dry-run", "--json"}, env); code != ExitOK || card.Asked != 0 || !strings.Contains(o.String(), `"signed":false`) {
		t.Fatalf("dry run: %d asked %d\n%s", code, card.Asked, o.String())
	}
}

// TestYubiKeyFirmwareBoundary: the YSA-2024-03 warning for a secp256k1 key is given below 5.7.0 and not at it.
func TestYubiKeyFirmwareBoundary(t *testing.T) {
	for _, tc := range []struct {
		fw   [3]byte
		warn bool
	}{{[3]byte{5, 6, 9}, true}, {[3]byte{5, 7, 0}, false}, {[3]byte{5, 4, 3}, true}, {[3]byte{6, 0, 0}, false}} {
		card := yubikeytest.New("fw")
		card.Alg, card.Firmware = yubikey.AlgSecp256k1, tc.fw
		r := runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json")
		if r.code != ExitOK || strings.Contains(r.stdout, "YSA-2024-03") != tc.warn {
			t.Fatalf("firmware %v: exit %d warn=%v\n%s", tc.fw, r.code, !tc.warn, r.stdout)
		}
	}
}

// TestYubiKeyPINTries: the tries left are read from the right byte (the fake's admin count differs), none left refuses
// before any PIN is asked, one left refuses unless --yubikey-last-try is given, and with it the card signs.
func TestYubiKeyPINTries(t *testing.T) {
	card := yubikeytest.New("tries")
	card.Tries = 2
	r := runYubiKey(t.TempDir(), card, nil, "key", "show", "--yubikey", "--json")
	if r.code != ExitOK || !strings.Contains(r.stdout, `"pin_tries_left":2`) {
		t.Fatalf("tries 2: %d %s", r.code, r.stdout)
	}
	card.Tries = 3
	signer := cardSigner(t, card)
	store := drillStore(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "inc.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	asked := false
	pinReader := func(string) ([]byte, error) { asked = true; return []byte("123456"), nil }
	run := func(tries int, extra ...string) result {
		card.Tries = tries
		asked = false
		var o, e strings.Builder
		env := &Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return dir, nil },
			Build: Build{Version: "test", Commit: "0000000"}, ReadPIN: pinReader}
		env.YubiKey = func(string) (smartcard.Card, string, error) { card.Reopen(); return card, "Fake YubiKey", nil }
		return result{Main(append([]string{"key", "sign", "--package", pkg, "--yubikey", "--out", filepath.Join(t.TempDir(), "sig"), "--json"}, extra...), env), o.String(), e.String()}
	}
	if r := run(0); r.code != ExitCouldNot || !strings.Contains(r.stdout, yubikey.PINBlocked) || asked {
		t.Fatalf("no tries left: %d asked=%v\n%s", r.code, asked, r.stdout)
	}
	if r := run(1); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "pin-last-try") || asked {
		t.Fatalf("one try left: %d asked=%v\n%s", r.code, asked, r.stdout)
	}
	if r := run(1, "--yubikey-last-try"); r.code != ExitOK || !asked || card.Signed == 0 {
		t.Fatalf("one try left, confirmed: %d asked=%v signed=%d\n%s", r.code, asked, card.Signed, r.stdout)
	}
}
