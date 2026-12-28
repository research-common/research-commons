package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/ledger/ledgertest"
	"github.com/research-common/research-commons/internal/wire"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// rc-signing-package/2, key events (the note's §4): revoke --prepare and rotate --prepare run the planning step on the
// store's machine, key sign signs the package where the key is, and --complete checks the reviewed tips, runs the
// plan again and commits the prepared line, byte for byte the one revoke --key (and revoke --ledger) signs.

const keTS = "2026-11-21T00:00:00Z"

// keHome is an extHome with helpers for a key's log: lines signed directly with the key file.
type keHome struct{ *extHome }

func newKeHome(t *testing.T, alg string) *keHome { return &keHome{newExtHome(t, alg)} }

// line signs one describes line directly on store (prev named when given) and returns its id.
func (h *keHome) line(store, note string, prev ...string) string {
	h.t.Helper()
	args := []string{"publish", "--kind", "describes", "--about", strings.Repeat("a", 64), "--note", note, "--key", h.keyF, "--json"}
	if len(prev) > 0 {
		args = append(args, "--prev", prev[0])
	}
	r := runIn(store, nil, args...)
	if r.code != ExitOK {
		h.t.Fatalf("line %q: %d %s", note, r.code, r.stdout)
	}
	return firstID(h.t, jsonOf(h.t, r))
}

// signDev signs the package at pp with key sign on a machine with no store, and returns the signature file.
func (h *keHome) signDev(pp string) string {
	h.t.Helper()
	dev := newSigningMachine(h.t)
	sig := filepath.Join(dev.dir, filepath.Base(pp)+".sig")
	if r := dev.run("key", "sign", "--package", pp, "--key", h.keyF, "--out", sig, "--json"); r.code != ExitOK {
		h.t.Fatalf("key sign: %d %s", r.code, r.stdout)
	}
	return sig
}

// file2 writes a file in the test's directory.
func (h *keHome) file2(name, data string) string {
	p := h.path(name)
	os.WriteFile(p, []byte(data), 0o644)
	return p
}

// stopCounting is the ids a key event's output lists in stop_counting.
func stopCounting(t *testing.T, o *canon.Object) []string {
	t.Helper()
	var ids []string
	if a, ok := o.Members["stop_counting"].(canon.Array); ok {
		for _, x := range a {
			ids = append(ids, string(x.(*canon.Object).Members["statement"].(canon.String)))
		}
	}
	return ids
}

// TestPackage2Revoke: C-core-161 (PKG-20). A key held apart revokes itself with key_compromise and --last-good L on a
// forked log: --prepare prints the plan (every tip, the lines that stop counting, read from the unsigned statement)
// and writes a /2 package whose log_tips are the tips and whose summary carries reason_class hard and last_good; key
// sign signs it with no store; --complete commits the line revoke --key signs on a twin store for the same plan and
// --ts; fsck is clean; the lines outside L's history stop counting. Both algorithms, plus revoke --ledger (the fake
// device) for eip191.
func TestPackage2Revoke(t *testing.T) {
	conformance.Covers(t, "C-core-161")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			h := newKeHome(t, alg)
			l0 := h.line(h.store, "zero")
			l1 := h.line(h.store, "one")
			thief := h.line(h.store, "thief", l0) // a branch beside l1
			args := []string{"revoke", "--reason", "key_compromise", "--last-good", l1, "--prev", l1, "--ts", keTS}
			twin := copyStore(t, h.store)
			pr := h.run(append(args, "--prepare", h.path("r.pkg"), "--signer", h.signer)...)
			if pr.code != ExitOK {
				t.Fatalf("revoke --prepare: %d %s", pr.code, pr.stdout)
			}
			po := jsonOf(t, pr)
			if got := stopCounting(t, po); len(got) != 1 || got[0] != thief {
				t.Fatalf("--prepare does not list the thief's line as stopping: %v %s", got, pr.stdout)
			}
			if po.Members["tips"] == nil || po.Members["format"] != canon.String(SigningPackageFormat2) {
				t.Fatalf("--prepare does not print the plan and the format: %s", pr.stdout)
			}
			pkg := readPkg(t, h.path("r.pkg"))
			if string(canon.Encode(pkg.Members["log_tips"])) != string(canon.Encode(tipsValue([]string{l1, thief}))) {
				t.Fatalf("log_tips: %s", canon.Encode(pkg.Members["log_tips"]))
			}
			sum := pkg.Members["summary"].(*canon.Object)
			if sum.Members["reason_class"] != canon.String("hard") || sum.Members["last_good"] != canon.String(l1) || sum.Members["action"] != canon.String("revoke") {
				t.Fatalf("summary: %s", canon.Encode(sum))
			}
			sig := h.signDev(h.path("r.pkg"))
			r := h.complete([]string{"revoke"}, h.path("r.pkg"), sig)
			if r.code != ExitOK {
				t.Fatalf("revoke --complete: %d %s", r.code, r.stdout)
			}
			id := string(pkg.Members["statement"].(canon.String))
			d := runIn(twin, nil, append(args, "--key", h.keyF, "--json")...)
			if d.code != ExitOK || firstID(t, jsonOf(t, d)) != id || lineOf(t, h.store, id) != lineOf(t, twin, id) {
				t.Fatalf("the package's revocation is not revoke --key's:\n%s\n%s", lineOf(t, h.store, id), d.stdout)
			}
			if got := stopCounting(t, jsonOf(t, r)); len(got) != 1 || got[0] != thief {
				t.Fatalf("--complete does not list the thief's line as stopping: %v", got)
			}
			if f := runIn(h.store, nil, "fsck", "--json"); f.code != ExitOK {
				t.Fatalf("fsck: %d %s", f.code, f.stdout)
			}
			if s := jsonOf(t, runIn(h.store, nil, "show", thief, "--json")); !strings.Contains(string(canon.Encode(s)), "revoke") {
				t.Fatalf("the thief's line does not read as cut: %s", canon.Encode(s))
			}
		})
	}
	t.Run("ledger", func(t *testing.T) {
		dev := ledgertest.New("pkg2-revoke")
		e := newLedgerHome(t, dev)
		h := &keHome{e}
		l0 := h.line(h.store, "zero")
		args := []string{"revoke", "--reason", "key_compromise", "--last-good", l0, "--ts", keTS}
		twin := copyStore(t, h.store)
		pp, pkg := h.prepare("r.pkg", args...)
		machine := newSigningMachine(t)
		sig := filepath.Join(machine.dir, "r.sig")
		if r := runLedger(machine.dir, dev.Opener(nil), machine.env, "key", "sign", "--package", pp, "--ledger", "--ledger-path", ledgerTestPath, "--out", sig); r.code != ExitOK {
			t.Fatalf("key sign --ledger: %d %s%s", r.code, r.stdout, r.stderr)
		}
		if r := h.complete([]string{"revoke"}, pp, sig); r.code != ExitOK {
			t.Fatalf("--complete: %d %s", r.code, r.stdout)
		}
		id := string(pkg.Members["statement"].(canon.String))
		lr := runLedger(twin, dev.Opener(nil), nil, append(args, "--ledger", "--ledger-path", ledgerTestPath, "--json")...)
		if lr.code != ExitOK || lineOf(t, h.store, id) != lineOf(t, twin, id) {
			t.Fatalf("the package's revocation is not revoke --ledger's: %d %s", lr.code, lr.stdout)
		}
	})
}

// TestPackage2Rotate: C-core-162 (PKG-21). As C-core-161 for a rotation: the package's line is rotate --key's for the
// same plan and --ts; the successor checks run at --prepare (the signer as its own successor: exit 2; a successor
// whose log carries a key event: successor-retired, exit 1, no package) and again at --complete.
func TestPackage2Rotate(t *testing.T) {
	conformance.Covers(t, "C-core-162")
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		t.Run(alg, func(t *testing.T) {
			h := newKeHome(t, alg)
			h.line(h.store, "zero")
			succF, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
			args := []string{"rotate", "--successor", succ, "--ts", keTS}
			twin := copyStore(t, h.store)
			pp, pkg := h.prepare("o.pkg", args...)
			if s := pkg.Members["summary"].(*canon.Object); s.Members["action"] != canon.String("rotate") || s.Members["successor"] != canon.String(succ) {
				t.Fatalf("summary: %s", canon.Encode(s))
			}
			sig := h.signDev(pp)
			if r := h.complete([]string{"rotate"}, pp, sig); r.code != ExitOK {
				t.Fatalf("rotate --complete: %d %s", r.code, r.stdout)
			}
			id := string(pkg.Members["statement"].(canon.String))
			d := runIn(twin, nil, append(args, "--key", h.keyF, "--json")...)
			if d.code != ExitOK || lineOf(t, h.store, id) != lineOf(t, twin, id) {
				t.Fatalf("the package's rotation is not rotate --key's: %d %s", d.code, d.stdout)
			}
			if f := runIn(h.store, nil, "fsck", "--json"); f.code != ExitOK {
				t.Fatalf("fsck: %d %s", f.code, f.stdout)
			}
			// the successor checks at --prepare
			h2 := newKeHome(t, alg)
			h2.line(h2.store, "zero")
			if r := h2.run("rotate", "--successor", h2.signer, "--prepare", h2.path("self.pkg"), "--signer", h2.signer); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "succeed itself") {
				t.Fatalf("a self-successor prepared: %d %s", r.code, r.stdout)
			}
			if r := runIn(h2.store, nil, "revoke", "--reason", "superseded", "--key", succF, "--json"); r.code != ExitOK {
				t.Fatal(r.stdout)
			}
			np := h2.path("retired.pkg")
			if r := h2.run("rotate", "--successor", succ, "--prepare", np, "--signer", h2.signer); r.code != exitWriterRefused || !strings.Contains(r.stdout, "successor-retired") {
				t.Fatalf("a retired successor prepared: %d %s", r.code, r.stdout)
			}
			if _, err := os.Stat(np); err == nil {
				t.Fatal("a package was written for a retired successor")
			}
		})
	}
}

// keStale prepares a key event on h's store, signs it, applies change (which delivers lines to h's store), and
// checks --complete is refused with exit and the words, appending nothing, and that the refusal of a stale key event
// says the signature file outlives it.
func keStale(t *testing.T, h *keHome, cmd []string, change func(), exit int, words ...string) {
	t.Helper()
	pp, _ := h.prepare("k.pkg", slices.Clone(cmd)...)
	sig := h.signDev(pp)
	change()
	before := storeBytes(t, h.store)
	r := h.complete([]string{cmd[0]}, pp, sig)
	if r.code != exit {
		t.Fatalf("%v --complete after the change: exit %d, want %d: %s", cmd, r.code, exit, r.stdout)
	}
	for _, w := range words {
		if !strings.Contains(r.stdout, w) {
			t.Fatalf("%v --complete does not say %q: %s", cmd, w, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "stale-prepare") && !strings.Contains(r.stdout, "escrowed revocation") {
		t.Fatalf("a stale key event does not say what its signature file can still do: %s", r.stdout)
	}
	if storeBytes(t, h.store) != before {
		t.Fatal("a refused key event changed the store")
	}
}

// deliverLines commits signed lines straight into a store, as a pull delivers them (a gap left open stays open).
func deliverLines(t *testing.T, dir string, lines ...[]byte) {
	t.Helper()
	if _, err := mustStore(t, dir).Commit("publish", lines, nil); err != nil {
		t.Fatal(err)
	}
}

// TestPackage2KeyEventStale: C-core-163 (PKG-22), C-core-164 (PKG-23), C-core-165 (PKG-24). Between --prepare and
// --complete of a key event: a new line extends the prepared head (the log moved); a new branch arrives below the
// prepared head with the head unchanged (the statement would rebuild byte for byte, but the tips are not the
// reviewed ones: refused, naming the new tip); a detached line of the key fills its gap and chains, changing the
// tips. Each is stale-prepare, exit 1, nothing appended, for a hard revocation, a soft one and a rotation.
func TestPackage2KeyEventStale(t *testing.T) {
	conformance.Covers(t, "C-core-163", "C-core-164", "C-core-165")
	succ := func(t *testing.T) string { _, s := newKeyFile(t, t.TempDir(), wire.AlgEd25519); return s }
	for name, cmd := range map[string]func(t *testing.T, l string) []string{
		"hard": func(t *testing.T, l string) []string {
			return []string{"revoke", "--reason", "key_compromise", "--last-good", l, "--ts", keTS}
		},
		"soft": func(t *testing.T, l string) []string {
			return []string{"revoke", "--reason", "superseded", "--ts", keTS}
		},
		"rotate": func(t *testing.T, l string) []string { return []string{"rotate", "--successor", succ(t), "--ts", keTS} },
	} {
		t.Run(name+"/extends the head", func(t *testing.T) {
			h := newKeHome(t, wire.AlgEd25519)
			l0 := h.line(h.store, "zero")
			keStale(t, h, cmd(t, l0), func() { h.line(h.store, "one") }, exitWriterRefused, "stale-prepare")
		})
		t.Run(name+"/new branch, head unchanged", func(t *testing.T) {
			h := newKeHome(t, wire.AlgEd25519)
			l0 := h.line(h.store, "zero")
			l1 := h.line(h.store, "one")
			c := cmd(t, l1)
			var branch string
			keStale(t, h, c, func() {
				// a line forking from l0 (below the prepared head l1), signed elsewhere and delivered here
				other := copyStore(t, h.store)
				branch = h.line(other, "branch", l0)
				if r := runIn(h.store, nil, "pull", other, "--json"); r.code != ExitOK {
					t.Fatal(r.stdout)
				}
			}, exitWriterRefused, "stale-prepare", "new tip")
			if branch == "" {
				t.Fatal("no branch was made")
			}
		})
		t.Run(name+"/a detached line chains", func(t *testing.T) {
			h := newKeHome(t, wire.AlgEd25519)
			l0 := h.line(h.store, "zero")
			// a branch of two lines signed elsewhere; only its second line is here when the package is prepared
			other := copyStore(t, h.store)
			b1 := h.line(other, "b1", l0)
			b2 := h.line(other, "b2", b1)
			deliverLines(t, h.store, []byte(lineOf(t, other, b2)))
			keStale(t, h, cmd(t, l0), func() { deliverLines(t, h.store, []byte(lineOf(t, other, b1))) }, exitWriterRefused, "stale-prepare", b2)
		})
	}
}

// TestPackage2KeyEventPlanRefused: C-core-166 (PKG-25), C-core-167 (PKG-26). Between --prepare and --complete, the
// key's log gains a branch whose tip carries another key event (signed elsewhere: a rotate_key from l0, and a line
// after it), so a soft revocation would merge that tip. --complete is refused, appending nothing, and direct signing
// on a twin store in the same state refuses the plan itself (C-core-127c: a soft merge of a tip carrying a key
// event). On this route the tips check (§4.2 step 1) refuses first: a branch that brings a key event always adds a
// tip, so the plan never runs over an unreviewed tip; the refusal names the new tip. A rotation whose successor's
// log gains a key event is refused by the plan (successor-retired, exit 1), as rotate --key is.
func TestPackage2KeyEventPlanRefused(t *testing.T) {
	conformance.Covers(t, "C-core-166", "C-core-167")
	t.Run("soft revocation, key event on a branch it would merge", func(t *testing.T) {
		h := newKeHome(t, wire.AlgEd25519)
		l0 := h.line(h.store, "zero")
		l1 := h.line(h.store, "one")
		_, s2 := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
		rot, rid := wire.Sign(wire.Draft{Kind: "rotate_key", Seq: 1, Prev: l0, TS: "2026-11-20T00:00:00Z", Body: objOf("successor", canon.String(s2))}, h.key)
		cmd := []string{"revoke", "--reason", "superseded", "--ts", keTS}
		var twin string
		keStale(t, h, cmd, func() {
			deliverLines(t, h.store, rot)
			twin = copyStore(t, h.store)
		}, exitWriterRefused, "stale-prepare", rid)
		d := runIn(twin, nil, append(slices.Clone(cmd), "--prev", l1, "--key", h.keyF, "--json")...)
		if d.code != exitWriterRefused || !strings.Contains(d.stdout, "key event on a tip a soft revocation would merge") {
			t.Fatalf("direct signing in the same state is not refused by the plan: %d %s", d.code, d.stdout)
		}
	})
	t.Run("rotation, successor retired", func(t *testing.T) {
		h := newKeHome(t, wire.AlgEd25519)
		h.line(h.store, "zero")
		succF, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
		cmd := []string{"rotate", "--successor", succ, "--ts", keTS}
		keStale(t, h, cmd, func() {
			if r := runIn(h.store, nil, "revoke", "--reason", "superseded", "--key", succF, "--json"); r.code != ExitOK {
				t.Fatal(r.stdout)
			}
		}, exitWriterRefused, "successor-retired")
	})
}

// TestPackage2Escrowed: C-core-168 (PKG-27), C-core-169 (PKG-28). A hard revocation prepared at seq n (last_good the
// line at n-1) and signed is kept; the log then reaches n+5. revoke --complete without --escrowed is stale-prepare;
// with --escrowed it is appended at its own place, the output lists the five lines that stop counting and says the
// tips and plan were not checked again, and fsck is clean. --escrowed is refused (exit 2, nothing appended) on a
// rotation, on a bare-key package given to revoke, without --complete, and on --prepare.
func TestPackage2Escrowed(t *testing.T) {
	conformance.Covers(t, "C-core-168", "C-core-169")
	h := newKeHome(t, wire.AlgEd25519)
	l0 := h.line(h.store, "zero")
	pp, pkg := h.prepare("esc.pkg", "revoke", "--reason", "key_compromise", "--last-good", l0, "--ts", keTS)
	sig := h.signDev(pp)
	var later []string
	for i := 0; i < 5; i++ {
		later = append(later, h.line(h.store, "later "+itoa(i)))
	}
	before := storeBytes(t, h.store)
	if r := h.complete([]string{"revoke"}, pp, sig); r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || storeBytes(t, h.store) != before {
		t.Fatalf("without --escrowed: %d %s", r.code, r.stdout)
	}
	r := h.run("revoke", "--complete", pp, "--signature", sig, "--escrowed")
	if r.code != ExitOK {
		t.Fatalf("--escrowed: %d %s", r.code, r.stdout)
	}
	o := jsonOf(t, r)
	got := stopCounting(t, o)
	slices.Sort(got)
	want := slices.Clone(later)
	slices.Sort(want)
	if !slices.Equal(got, want) || !strings.Contains(r.stdout, "not checked again") {
		t.Fatalf("--escrowed does not list the five lines that stop counting: %v\n%s", got, r.stdout)
	}
	id := string(pkg.Members["statement"].(canon.String))
	if lineOf(t, h.store, id) == "" {
		t.Fatal("the escrowed revocation is not committed")
	}
	if f := runIn(h.store, nil, "fsck", "--json"); f.code != ExitOK {
		t.Fatalf("fsck: %d %s", f.code, f.stdout)
	}
	// completing it a second time appends nothing and says so, instead of reporting a commit
	before = storeBytes(t, h.store)
	if r := h.run("revoke", "--complete", pp, "--signature", sig, "--escrowed"); r.code != exitWriterRefused || !strings.Contains(r.stdout, "already-held") || storeBytes(t, h.store) != before {
		t.Fatalf("a second --escrowed completion: %d %s", r.code, r.stdout)
	}

	// PKG-28: --escrowed on anything but a revoke --complete
	h2 := newKeHome(t, wire.AlgEd25519)
	h2.line(h2.store, "zero")
	_, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	op, opkg := h2.prepare("o.pkg", "rotate", "--successor", succ, "--ts", keTS)
	osig := h2.sign("o.sig", opkg)
	b2 := &bareHome{h2.extHome}
	_, edition := rc1Collection(t, b2)
	ep, epkg := h2.prepare("e.pkg", "publish", "--draft", edition("e.json", "a"), "--ts", keTS)
	esig := h2.sign("e.sig", epkg)
	before = storeBytes(t, h2.store)
	for name, args := range map[string][]string{
		"rotate --complete --escrowed":               {"rotate", "--complete", op, "--signature", osig, "--escrowed"},
		"revoke --complete of an edition --escrowed": {"revoke", "--complete", ep, "--signature", esig, "--escrowed"},
		"publish --complete --escrowed":              {"publish", "--complete", ep, "--signature", esig, "--escrowed"},
		"revoke --escrowed (no package)":             {"revoke", "--reason", "superseded", "--key", h2.keyF, "--escrowed"},
		"revoke --prepare --escrowed":                {"revoke", "--reason", "superseded", "--prepare", h2.path("x.pkg"), "--signer", h2.signer, "--escrowed"},
	} {
		if r := h2.run(args...); r.code != ExitDidNotStart {
			t.Fatalf("%s: exit %d, want 2: %s", name, r.code, r.stdout)
		}
	}
	if storeBytes(t, h2.store) != before {
		t.Fatal("a refused --escrowed changed the store")
	}
	if _, err := os.Stat(h2.path("x.pkg")); err == nil {
		t.Fatal("revoke --prepare --escrowed wrote a package")
	}
}

// TestPackage2KeyNotHeld: C-core-170 (PKG-29). revoke --prepare for a key this store holds no line of writes the
// package (seq 0) with warning_key_not_held; key sign --ledger at a path whose address is another key, and key sign
// --yubikey with a card holding another key, refuse before signing (key-not-signer, exit 2); no device is asked to sign.
func TestPackage2KeyNotHeld(t *testing.T) {
	conformance.Covers(t, "C-core-170")
	dev := ledgertest.New("pkg2-notheld")
	h := &keHome{newExtHome(t, wire.AlgEIP191)} // a key the device does not hold
	pp, pkg := h.prepare("r.pkg", "revoke", "--reason", "key_compromise", "--last-good", "none", "--ts", keTS)
	r := h.run("revoke", "--reason", "key_compromise", "--last-good", "none", "--ts", keTS, "--prepare", h.path("r2.pkg"), "--signer", h.signer)
	if r.code != ExitOK || !strings.Contains(r.stdout, "warning_key_not_held") {
		t.Fatalf("--prepare for a key not held: %d %s", r.code, r.stdout)
	}
	if pkg.Members["log_head"] != canon.String("genesis") || string(canon.Encode(pkg.Members["log_tips"])) != "[]" {
		t.Fatalf("a first-line key event: log_head %s log_tips %s", canon.Encode(pkg.Members["log_head"]), canon.Encode(pkg.Members["log_tips"]))
	}
	machine := newSigningMachine(t)
	out := filepath.Join(machine.dir, "r.sig")
	lr := runLedger(machine.dir, dev.Opener(nil), machine.env, "key", "sign", "--package", pp, "--ledger", "--ledger-path", ledgerTestPath, "--out", out, "--json")
	if lr.code != ExitDidNotStart || !strings.Contains(lr.stdout, "key-not-signer") || dev.Signed != 0 {
		t.Fatalf("key sign --ledger with another key: %d %s (signed %d)", lr.code, lr.stdout, dev.Signed)
	}
	card := yubikeytest.New("pkg2-notheld")
	yout := filepath.Join(machine.dir, "y.sig")
	yr := runYubiKey(machine.dir, card, nil, "key", "sign", "--package", pp, "--yubikey", "--out", yout, "--json")
	if yr.code != ExitDidNotStart || !strings.Contains(yr.stdout, "key-not-signer") || card.Asked != 0 {
		t.Fatalf("key sign --yubikey with another key: %d %s (asked %d)", yr.code, yr.stdout, card.Asked)
	}
	if _, err := os.Stat(yout); err == nil {
		t.Fatal("key sign --yubikey with another key wrote a signature file")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a signature file was written")
	}
}

// TestPackage2KeyEventOptions: the /1 option rules for revoke and rotate (§4.1): --prepare takes no --key, no
// --ledger, no --dry-run and no --expect-signer; --complete takes its inputs from the package (a --reason or
// --successor beside it is refused, and so is a --prev naming another line than the one it was prepared on: a key
// event is never re-placed); a key-event package is completed only by its own command. Every refusal is exit 2 and
// writes nothing.
func TestPackage2KeyEventOptions(t *testing.T) {
	h := newKeHome(t, wire.AlgEd25519)
	l0 := h.line(h.store, "zero")
	h.line(h.store, "one")
	rp, rpkg := h.prepare("r.pkg", "revoke", "--reason", "superseded", "--ts", keTS)
	rsig := h.sign("r.sig", rpkg)
	_, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	before := storeBytes(t, h.store)
	np := h.path("n.pkg")
	for name, args := range map[string][]string{
		"--prepare --key":                {"revoke", "--reason", "superseded", "--prepare", np, "--signer", h.signer, "--key", h.keyF},
		"--prepare --dry-run":            {"rotate", "--successor", succ, "--prepare", np, "--signer", h.signer, "--dry-run"},
		"--prepare --ledger":             {"revoke", "--reason", "superseded", "--prepare", np, "--signer", h.signer, "--ledger", "--ledger-path", ledgerTestPath},
		"--prepare --expect-signer":      {"rotate", "--successor", succ, "--prepare", np, "--signer", h.signer, "--expect-signer", h.signer},
		"--complete --reason":            {"revoke", "--complete", rp, "--signature", rsig, "--reason", "key_compromise"},
		"rotate --complete revoke":       {"rotate", "--complete", rp, "--signature", rsig},
		"identity cut --complete revoke": {"identity", "cut", "--complete", rp, "--signature", rsig},
		"publish --complete revoke":      {"publish", "--complete", rp, "--signature", rsig},
	} {
		if r := h.run(args...); r.code != ExitDidNotStart {
			t.Fatalf("%s: exit %d, want 2: %s", name, r.code, r.stdout)
		}
	}
	if storeBytes(t, h.store) != before {
		t.Fatal("a refused option changed the store")
	}
	if _, err := os.Stat(np); err == nil {
		t.Fatal("a refused --prepare wrote a package")
	}
	// --prev beside a key-event package names the line it was prepared on, or is refused (and never re-places it)
	for _, prev := range []string{strings.Repeat("e", 64), l0} { // not held; held but not the prepared prev
		if r := h.run("revoke", "--complete", rp, "--signature", rsig, "--prev", prev); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "prepared on") {
			t.Fatalf("--complete --prev %s: exit %d, want 2: %s", prev[:8], r.code, r.stdout)
		}
	}
	if storeBytes(t, h.store) != before {
		t.Fatal("a refused --prev changed the store")
	}
	if r := h.run("revoke", "--complete", rp, "--signature", rsig, "--prev", prevOf(rpkg.Members["envelope"].(*canon.Object))); r.code != ExitOK {
		t.Fatalf("--complete --prev of the prepared line: %d %s", r.code, r.stdout)
	}
}

// editTips rewrites a key-event package's unsigned log_tips (and the summary's tips, which display it) to ids: a
// package edited after it was prepared. Nothing signed changes.
func editTips(t *testing.T, pp string, ids ...string) {
	t.Helper()
	pkg := readPkg(t, pp)
	pkg.Members["log_tips"] = tipsValue(ids)
	pkg.Members["summary"].(*canon.Object).Members["tips"] = tipsValue(ids)
	writePkg(t, pp, pkg)
}

// TestPackage2KeyEventHead: C-core-210 (PKG-58). A key event's package is completed only while the line its signed
// envelope extends is still a tip of the signer's log here, whatever the package's unsigned log_tips say (§3.3). A
// hard revocation prepared at l0 and signed, with two lines published since and log_tips (and the summary's tips)
// edited to the new tip, is refused stale-prepare (exit 1, nothing appended) without --escrowed; --escrowed
// --dry-run lists the lines it would cut and writes nothing; --escrowed completes and lists them. A soft revocation
// and a rotation with log_tips edited the same way are still refused, appending nothing.
func TestPackage2KeyEventHead(t *testing.T) {
	conformance.Covers(t, "C-core-210")
	h := newKeHome(t, wire.AlgEd25519)
	l0 := h.line(h.store, "zero")
	pp, pkg := h.prepare("k.pkg", "revoke", "--reason", "key_compromise", "--last-good", l0, "--ts", keTS)
	sig := h.signDev(pp)
	l1 := h.line(h.store, "one")
	l2 := h.line(h.store, "two")
	editTips(t, pp, l2)
	before := storeBytes(t, h.store)
	r := h.complete([]string{"revoke"}, pp, sig)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || !strings.Contains(r.stdout, "not the head of your log") || storeBytes(t, h.store) != before {
		t.Fatalf("an edited log_tips completes a hard revocation on a moved log: %d %s", r.code, r.stdout)
	}
	if !strings.Contains(r.stdout, "escrowed revocation") || !strings.Contains(r.stdout, "--escrowed") {
		t.Fatalf("the refusal does not say what the signature file can still do: %s", r.stdout)
	}
	want := []string{l1, l2}
	slices.Sort(want)
	cut := func(r result) []string {
		got := stopCounting(t, jsonOf(t, r))
		slices.Sort(got)
		return got
	}
	// --escrowed --dry-run: the lines it would cut, nothing written
	d := h.run("revoke", "--complete", pp, "--signature", sig, "--escrowed", "--dry-run")
	if d.code != ExitOK || !slices.Equal(cut(d), want) || !strings.Contains(d.stdout, `"dry_run":true`) || storeBytes(t, h.store) != before {
		t.Fatalf("--escrowed --dry-run: %d %s", d.code, d.stdout)
	}
	// the statement was signed elsewhere and came in the package: the note must not say a key file signed it here
	if note := jsonOf(t, d).Members["note"]; note == nil || string(note.(canon.String)) != dryRunNoteExternal || strings.Contains(string(note.(canon.String)), "key file") {
		t.Fatalf("--complete --dry-run note: %s", canon.Encode(note))
	}
	e := h.run("revoke", "--complete", pp, "--signature", sig, "--escrowed")
	if e.code != ExitOK || !slices.Equal(cut(e), want) || lineOf(t, h.store, string(pkg.Members["statement"].(canon.String))) == "" {
		t.Fatalf("--escrowed does not complete and list the cut lines: %d %s", e.code, e.stdout)
	}

	succ := func(t *testing.T) string { _, s := newKeyFile(t, t.TempDir(), wire.AlgEd25519); return s }
	for name, cmd := range map[string][]string{
		"soft":   {"revoke", "--reason", "superseded", "--ts", keTS},
		"rotate": {"rotate", "--successor", succ(t), "--ts", keTS},
	} {
		t.Run(name, func(t *testing.T) {
			h := newKeHome(t, wire.AlgEd25519)
			h.line(h.store, "zero")
			pp, _ := h.prepare("k.pkg", cmd...)
			sig := h.signDev(pp)
			h.line(h.store, "one")
			editTips(t, pp, h.line(h.store, "two"))
			before := storeBytes(t, h.store)
			if r := h.complete([]string{cmd[0]}, pp, sig); r.code != exitWriterRefused || storeBytes(t, h.store) != before {
				t.Fatalf("%s with an edited log_tips on a moved log: %d %s", name, r.code, r.stdout)
			}
		})
	}
}

// TestPackage2KeyEventHeadHonest: C-core-210 (PKG-58, the first-line half), C-core-211 (PKG-59, the honest half). An unedited package on a log that did not move completes byte for byte as before
// the head check (the line revoke --key or rotate --key signs on a twin store), for a hard revocation on a forked
// log (prev one of two tips), a soft one and a rotation; a first-line key event (log_tips [], no prev) completes on a
// store holding no line of the key, and is refused stale-prepare once a line of the key is held, even with log_tips
// edited to it.
func TestPackage2KeyEventHeadHonest(t *testing.T) {
	conformance.Covers(t, "C-core-210", "C-core-211")
	succ := func(t *testing.T) string { _, s := newKeyFile(t, t.TempDir(), wire.AlgEd25519); return s }
	for name, mk := range map[string]func(t *testing.T, l1 string) []string{
		"hard on a fork": func(t *testing.T, l1 string) []string {
			return []string{"revoke", "--reason", "key_compromise", "--last-good", l1, "--prev", l1, "--ts", keTS}
		},
		"soft": func(t *testing.T, l1 string) []string {
			return []string{"revoke", "--reason", "superseded", "--ts", keTS}
		},
		"rotate": func(t *testing.T, l1 string) []string {
			return []string{"rotate", "--successor", succ(t), "--ts", keTS}
		},
	} {
		t.Run(name, func(t *testing.T) {
			h := newKeHome(t, wire.AlgEd25519)
			l0 := h.line(h.store, "zero")
			l1 := h.line(h.store, "one")
			if name == "hard on a fork" {
				h.line(h.store, "branch", l0)
			}
			cmd := mk(t, l1)
			twin := copyStore(t, h.store)
			pp, pkg := h.prepare("k.pkg", cmd...)
			sig := h.signDev(pp)
			if r := h.complete([]string{cmd[0]}, pp, sig); r.code != ExitOK {
				t.Fatalf("honest %s: %d %s", name, r.code, r.stdout)
			}
			id := string(pkg.Members["statement"].(canon.String))
			d := runIn(twin, nil, append(slices.Clone(cmd), "--key", h.keyF, "--json")...)
			if d.code != ExitOK || firstID(t, jsonOf(t, d)) != id || lineOf(t, h.store, id) != lineOf(t, twin, id) {
				t.Fatalf("honest %s is not byte for byte the direct line: %d %s", name, d.code, d.stdout)
			}
		})
	}
	t.Run("first line", func(t *testing.T) {
		h := newKeHome(t, wire.AlgEd25519)
		pp, pkg := h.prepare("k.pkg", "revoke", "--reason", "key_compromise", "--last-good", "none", "--ts", keTS)
		if string(canon.Encode(pkg.Members["log_tips"])) != "[]" {
			t.Fatalf("log_tips: %s", canon.Encode(pkg.Members["log_tips"]))
		}
		sig := h.signDev(pp)
		other := copyStore(t, h.store)
		if r := h.complete([]string{"revoke"}, pp, sig); r.code != ExitOK {
			t.Fatalf("a first-line key event: %d %s", r.code, r.stdout)
		}
		// the same package on a store that now holds a line of the key, log_tips edited to that line
		h.store = other
		l0 := h.line(other, "zero")
		editTips(t, pp, l0)
		before := storeBytes(t, other)
		if r := h.complete([]string{"revoke"}, pp, sig); r.code != exitWriterRefused || !strings.Contains(r.stdout, "first line") || storeBytes(t, other) != before {
			t.Fatalf("a first-line key event over a held line: %d %s", r.code, r.stdout)
		}
	})
}

// TestPackage2KeyEventMalformedTips: a key-event package whose log_tips is not an array of statement ids is refused
// at --complete (exit 2, nothing appended), never a crash. The package is read once; keyEventFromPackage checks the
// types of what it reads itself, reached directly here because the package check refuses first on the command route.
func TestPackage2KeyEventMalformedTips(t *testing.T) {
	h := newKeHome(t, wire.AlgEd25519)
	h.line(h.store, "zero")
	pp, pkg := h.prepare("k.pkg", "revoke", "--reason", "superseded", "--ts", keTS)
	sig := h.sign("k.sig", pkg)
	before := storeBytes(t, h.store)
	bads := map[string]canon.Value{
		"an object": objOf("a", canon.String("b")),
		"numbers":   canon.Array{canon.Int(1)},
		"a string":  canon.String(strings.Repeat("a", 64)),
		"not an id": canon.Array{canon.String("x")},
	}
	for name, v := range bads {
		bad := readPkg(t, pp)
		bad.Members["log_tips"] = v
		p := h.path("bad.pkg")
		writePkg(t, p, bad)
		if r := h.complete([]string{"revoke"}, p, sig); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "log_tips") {
			t.Fatalf("log_tips %s: %d %s", name, r.code, r.stdout)
		}
		if name == "not an id" {
			continue // a string, so a type check passes; the shape check above refused it
		}
		c := &Ctx{Flags: map[string]string{}}
		if prob := keyEventFromPackage(c, &extSign{complete: p, pkg: bad}); prob == nil || prob.Exit != ExitDidNotStart {
			t.Fatalf("keyEventFromPackage with log_tips %s: %v", name, prob)
		}
	}
	if storeBytes(t, h.store) != before {
		t.Fatal("a refused package changed the store")
	}
}

// TestPackage2KeyEventGaps: the package checks of every format reached through revoke --complete and rotate
// --complete (PKG-03: a /1-tagged key-event package is package-format-mismatch, exit 2, nothing appended), and key
// sign --expect-pae-sha256 on a /2 key-event package (the prepared digest signs; another refuses, exit 1, writing no
// signature file).
func TestPackage2KeyEventGaps(t *testing.T) {
	h := newKeHome(t, wire.AlgEd25519)
	h.line(h.store, "zero")
	_, succ := newKeyFile(t, t.TempDir(), wire.AlgEd25519)
	for _, cmd := range [][]string{{"revoke", "--reason", "superseded", "--ts", keTS}, {"rotate", "--successor", succ, "--ts", keTS}} {
		_, pkg := h.prepare(cmd[0]+".pkg", cmd...)
		sig := h.sign(cmd[0]+".sig", pkg)
		pkg.Members["format"] = canon.String(SigningPackageFormat)
		delete(pkg.Members, "log_tips")
		pkg.Keys = slices.DeleteFunc(slices.Clone(pkg.Keys), func(k string) bool { return k == "log_tips" })
		p1 := h.path(cmd[0] + "-1.pkg")
		writePkg(t, p1, pkg)
		before := storeBytes(t, h.store)
		if r := h.complete([]string{cmd[0]}, p1, sig); r.code != ExitDidNotStart || !strings.Contains(r.stdout, "package-format-mismatch") || storeBytes(t, h.store) != before {
			t.Fatalf("%s --complete of a /1-tagged key event: %d %s", cmd[0], r.code, r.stdout)
		}
	}
	pp, pkg := h.prepare("e.pkg", "revoke", "--reason", "superseded", "--ts", keTS)
	sum := sha256.Sum256(paeOf(t, pkg))
	dev := newSigningMachine(t)
	out := filepath.Join(dev.dir, "e.sig")
	if r := dev.run("key", "sign", "--package", pp, "--key", h.keyF, "--expect-pae-sha256", strings.Repeat("0", 64), "--out", out, "--json"); r.code != ExitWrong {
		t.Fatalf("key sign of a /2 package with another digest: %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a refused key sign wrote a signature file")
	}
	if r := dev.run("key", "sign", "--package", pp, "--key", h.keyF, "--expect-pae-sha256", hex.EncodeToString(sum[:]), "--out", out, "--json"); r.code != ExitOK {
		t.Fatalf("key sign of a /2 package with its digest: %d %s", r.code, r.stdout)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal("key sign with the prepared digest wrote no signature file")
	}
	if r := dev.run("package", "show", pp, "--expect-pae-sha256", hex.EncodeToString(sum[:]), "--json"); r.code != ExitOK || !strings.Contains(r.stdout, "matches expected") {
		t.Fatalf("package show of a /2 package with its digest: %d %s", r.code, r.stdout)
	}
}

// TestPackage2KeyEventNewTipEdited: C-core-211 (PKG-59). The case the head check and the tips check together still let through. A hard
// revocation is prepared on a one-tip log (prev l1) and signed; a branch from l0 arrives, so l1 is still a tip and a
// new second tip is held; the package's log_tips are edited to list both. The signed statement is byte for byte the
// one an honest package prepared on that forked log carries (a hard revocation's envelope names its place, merges
// and last_good, not the tips it was reviewed against), so no rule over the signed bytes and the store can refuse
// it without refusing the honest package too: it completes and lists the branch among the lines that stop counting.
// This test records that behaviour (see the signing-package note §3.1); it is not a check that it is wanted.
func TestPackage2KeyEventNewTipEdited(t *testing.T) {
	conformance.Covers(t, "C-core-211")
	h := newKeHome(t, wire.AlgEd25519)
	l0 := h.line(h.store, "zero")
	l1 := h.line(h.store, "one")
	cmd := []string{"revoke", "--reason", "key_compromise", "--last-good", l1, "--ts", keTS}
	pp, edited := h.prepare("k.pkg", cmd...)
	sig := h.signDev(pp)
	other := copyStore(t, h.store)
	branch := h.line(other, "branch", l0)
	deliverLines(t, h.store, []byte(lineOf(t, other, branch)))
	// the honest package on the forked log: same signed statement
	_, honest := h.prepare("h.pkg", append(slices.Clone(cmd), "--prev", l1)...)
	if string(canon.Encode(honest.Members["envelope"])) != string(canon.Encode(edited.Members["envelope"])) {
		t.Fatal("the honest package on the forked log signs another statement: a rule over the signed bytes could tell them apart")
	}
	// unedited: the tips check refuses, naming the new tip
	before := storeBytes(t, h.store)
	if r := h.complete([]string{"revoke"}, pp, sig); r.code != exitWriterRefused || !strings.Contains(r.stdout, "new tip") || storeBytes(t, h.store) != before {
		t.Fatalf("unedited: %d %s", r.code, r.stdout)
	}
	editTips(t, pp, l1, branch)
	r := h.complete([]string{"revoke"}, pp, sig)
	if r.code != ExitOK {
		t.Fatalf("edited: %d %s", r.code, r.stdout)
	}
	if got := stopCounting(t, jsonOf(t, r)); len(got) != 1 || got[0] != branch {
		t.Fatalf("the cut branch is not listed: %v", got)
	}
}

// TestPackage2KeyEventBelowTip: a hard revocation prepared on purpose below the tip of a log that never moves
// (--prev an earlier line) is signed bytes the store cannot tell from a revocation overtaken by later lines, so the
// head check refuses it (stale-prepare, nothing appended) and --escrowed publishes it, listing the line it cuts.
// The package is unedited: this is the one honest package the check turns away, and the note says so (§4.2 step 0).
func TestPackage2KeyEventBelowTip(t *testing.T) {
	h := newKeHome(t, wire.AlgEd25519)
	l0 := h.line(h.store, "zero")
	l1 := h.line(h.store, "one")
	pp, pkg := h.prepare("k.pkg", "revoke", "--reason", "key_compromise", "--last-good", l0, "--prev", l0, "--ts", keTS)
	sig := h.signDev(pp)
	before := storeBytes(t, h.store)
	r := h.complete([]string{"revoke"}, pp, sig)
	if r.code != exitWriterRefused || !strings.Contains(r.stdout, "stale-prepare") || !strings.Contains(r.stdout, "--escrowed") || storeBytes(t, h.store) != before {
		t.Fatalf("a hard revocation prepared below the tip: %d %s", r.code, r.stdout)
	}
	e := h.run("revoke", "--complete", pp, "--signature", sig, "--escrowed")
	if e.code != ExitOK || !slices.Contains(stopCounting(t, jsonOf(t, e)), l1) || lineOf(t, h.store, string(pkg.Members["statement"].(canon.String))) == "" {
		t.Fatalf("--escrowed does not publish it and list the cut line: %d %s", e.code, e.stdout)
	}
}
