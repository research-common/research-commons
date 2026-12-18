package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/smartcard"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// TestYubiKeyTouchUnknown: a touch policy the card will not give, or gives with a value this reader does not know, is
// reported as off with the reason, and the signing path still prints the touch cue (the policy may be one that asks).
func TestYubiKeyTouchUnknown(t *testing.T) {
	unreadable := yubikeytest.New("uif")
	unreadable.TouchUnreadable = true
	r := runYubiKey(t.TempDir(), unreadable, nil, "key", "show", "--yubikey", "--json")
	if r.code != ExitOK || !strings.Contains(r.stdout, "the touch policy could not be read (treated as off)") || !strings.Contains(r.stdout, "touch is off") {
		t.Fatalf("unreadable: %d %s", r.code, r.stdout)
	}
	unknown := yubikeytest.New("uif")
	unknown.Touch = 0x7f
	r = runYubiKey(t.TempDir(), unknown, nil, "key", "show", "--yubikey", "--json")
	if r.code != ExitOK || !strings.Contains(r.stdout, "unknown value 7f (treated as off)") || !strings.Contains(r.stdout, "touch is off") {
		t.Fatalf("unknown: %d %s", r.code, r.stdout)
	}
	// signing with the note set: the cue is printed, and the signature is made (the fake asks no touch at policy 0)
	store := drillStore(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "inc.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", cardSigner(t, unreadable), "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	pin := "123456"
	r = runYubiKey(dir, unreadable, &pin, "key", "sign", "--package", pkg, "--yubikey", "--out", filepath.Join(dir, "s.sig"), "--json")
	if r.code != ExitOK || !strings.Contains(r.stderr, "touch the card now") || !strings.Contains(r.stderr, "could not be read") {
		t.Fatalf("sign with an unreadable policy: %d\nstdout %s\nstderr %s", r.code, r.stdout, r.stderr)
	}
	// a known policy of off prints no cue
	off := yubikeytest.New("uif")
	pkg2 := filepath.Join(dir, "inc2.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg2, "--signer", cardSigner(t, off), "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	if r = runYubiKey(dir, off, &pin, "key", "sign", "--package", pkg2, "--yubikey", "--out", filepath.Join(dir, "s2.sig"), "--json"); r.code != ExitOK || strings.Contains(r.stderr, "touch the card now") {
		t.Fatalf("touch off: %d %s", r.code, r.stderr)
	}
}

// TestYubiKeyInterruptWaitsForTheCard: an interrupt while the card waits for a touch closes the card and then waits
// for the request to end, so the disconnect (with its reset) is done by this command; the message says the card
// answered. Nothing is written. The fake holds the request until closed, as a card holds it until its touch timeout.
func TestYubiKeyInterruptWaitsForTheCard(t *testing.T) {
	card := yubikeytest.New("held")
	card.Touch, card.HoldTouch = 1, true
	signer := cardSigner(t, card)
	store := drillStore(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "inc.pkg")
	if r := runIn(store, nil, "identity", "new", "--prepare", pkg, "--signer", signer, "--json"); r.code != ExitOK {
		t.Fatal(r.stdout)
	}
	var o, e strings.Builder
	env := &Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return dir, nil },
		Build: Build{Version: "test", Commit: "0000000"}, ReadPIN: func(string) ([]byte, error) { return []byte("123456"), nil }}
	env.YubiKey = func(string) (smartcard.Card, string, error) { card.Reopen(); return card, "Fake YubiKey", nil }
	env.Interrupt = func() (<-chan string, func()) {
		ch := make(chan string, 1)
		ch <- "SIGINT" // arrives while the card holds the request
		return ch, func() {}
	}
	out := filepath.Join(dir, "s.sig")
	code := Main([]string{"key", "sign", "--package", pkg, "--yubikey", "--out", out, "--json"}, env)
	if code != ExitCouldNot || !strings.Contains(o.String(), "yubikey-interrupted") || !strings.Contains(o.String(), "the card answered, and its connection was closed with a reset") {
		t.Fatalf("interrupted: %d\n%s", code, o.String())
	}
	if !strings.Contains(e.String(), "waiting for the card to give up the request") {
		t.Fatalf("no waiting note: %s", e.String())
	}
	if exists(out) || card.Signed != 0 {
		t.Fatalf("a signature was made or written (signed %d)", card.Signed)
	}
}
