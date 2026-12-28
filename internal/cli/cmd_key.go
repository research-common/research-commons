package cli

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/research-common/research-commons/internal/wire"
)

// key new, key show: first-run setup (claims-model note §11: "Generating a key is part of first-run setup")
// and the one way to see which signer a key file is. Neither reads a store; neither prints key material.

func init() {
	Register(&Command{Name: "key new", Examples: []string{"commons key new --out \"$HOME/commons-signing.key\""}, Summary: "generate a signing key into a new file (mode 0600, never overwritten)",
		Flags: []Flag{
			{Name: "out", Value: "file", Help: "the key file to create; its directory must exist; an existing file is never overwritten"},
			{Name: "alg", Value: "alg", Help: "ed25519 (default) or eip191-secp256k1", Check: checkAlg},
		},
		Help: "Writes the key as a small JSON file (format " + KeyFormat + ") holding the 32-byte Ed25519 seed or the secp256k1 scalar, mode 0600. The tool keeps no copy and uses no default location: name the file with --key or " + KeyEnv + " on every signing command. Back it up once, somewhere only you can read; never reuse a payment key as a Commons key (wire-format note §4.1). Seed-phrase derivation is not built. Keep the file outside any git checkout and outside the store: when --out is inside one, the key is written and a warning says so.",
		Run:  keyNewCmd})
	Register(&Command{Name: "key show", Summary: "print the signer and algorithm of a key file (never the key), or of a Ledger device's key",
		Args:  []Arg{{Name: "file", Shape: ShapeText, Optional: true}},
		Flags: []Flag{ledgerFlag, ledgerPathFlag, ledgerDeviceFlag, ledgerTimeoutFlag, ledgerConfirmFlag, yubikeyFlag, yubikeyReaderFlag, yubikeyLastTryFlag},
		Help: "With a key file: its signer and algorithm. With --ledger --ledger-path <path> (no file): the address of a Ledger device's key at that path, " +
			"read from the Ethereum app, with the app's name and version, the path and the device; --ledger-confirm also shows the address on the device " +
			"and waits for you to confirm it there (a refusal on the device is exit 1, and no signer is printed)." + ledgerHelp + yubikeyHelp,
		Run: keyShowCmd})
}

// bareKeyRecovery is the onboarding label (Gate W3) printed by key new and init: a bare key has no recovery, and an
// identity is how authority outlives one key.
const bareKeyRecovery = "a bare key is unrecoverable: if this file is lost, nothing can sign as it again, and if it is stolen, the thief signs as you until you revoke it; " +
	"what it signed stays attributed to this key alone. For authority that survives losing a working key, create an identity " +
	"(commons identity new with a separate root key kept offline) and act for it with publish --as; a cut grant leaves the identity's earlier acts counting"

func checkAlg(v string) error {
	if _, ok := secretField[v]; !ok {
		return errors.New("the algorithm must be " + wire.AlgEd25519 + " or " + wire.AlgEIP191)
	}
	return nil
}

func keyNewCmd(c *Ctx) (*Obj, int, error) {
	out, ok := c.Flag("out")
	if !ok || out == "" {
		return nil, 0, usage("missing-argument", "the key file path is missing", "give --out <file>; nothing was done",
			"option --out", "commons key new --out <file>", "")
	}
	alg, ok := c.Flag("alg")
	if !ok {
		alg = wire.AlgEd25519
	}
	if abs, err := filepath.Abs(out); err == nil {
		out = abs
	}
	if _, err := os.Lstat(out); err == nil {
		return nil, 0, usage("key-file-unwritable", "the key file was not written",
			"a file already exists at that path; a key file is never overwritten; nothing was written", "option --out",
			"choose another path; to retire the old key, rotate or revoke it first", out)
	}
	k, secret, err := newKey(alg)
	if err != nil {
		return nil, 0, failed(errors.New("the random source failed"), "invocation", false, "run the command again")
	}
	signer := k.Signer() // before the secret is cleared: k shares its bytes
	b := keyFileBytes(alg, secret)
	clear(secret)
	if p := writeKeyFile(out, b); p != nil {
		clear(b)
		return nil, 0, p
	}
	clear(b)
	o := newObj().set("signer", refV(signer)).set("alg", textV(alg)).set("file", peerV(out)).
		set("mode", textV("0600")).set("format", textV(KeyFormat)).
		set("recovery", textV(bareKeyRecovery))
	if w := keyFileInsideTree(out); w != "" {
		o.set("warnings", texts(w))
	}
	return o.set("next", textV("back the file up once, somewhere only you can read; sign with --key <file> or "+KeyEnv+"=<file>")), ExitOK, nil
}

// keyFileInsideTree is the warning for a key file written inside a git checkout or a store: the two places a
// later `git add` or a copy of the tree would carry it away from. It looks only at names (.git, rc-store) in the
// file's directory and each parent, and reads nothing. The directory is taken where it really is, links followed,
// so a path that reaches a checkout through a symlinked directory is seen as inside it. A warning, never a
// refusal: the file is written, and where a key lives is the holder's call.
func keyFileInsideTree(path string) string {
	start := filepath.Dir(path)
	if real, err := filepath.EvalSymlinks(start); err == nil {
		start = real
	}
	for dir := start; ; dir = filepath.Dir(dir) {
		for _, m := range []struct{ name, what string }{{".git", "a git checkout"}, {"rc-store", "a store"}} {
			if _, err := os.Lstat(filepath.Join(dir, m.name)); err == nil {
				return "the key file is inside " + m.what + ": a commit, a push or a copy of that tree could carry the key with it. " +
					"Move the file out, or make sure the tree ignores it (a .gitignore line) before you add anything. The key was written; this warning changes nothing"
			}
		}
		if filepath.Dir(dir) == dir {
			return ""
		}
	}
}

func keyShowCmd(c *Ctx) (*Obj, int, error) {
	// --yubikey first: it refuses --ledger beside it, before either device is opened
	yk, reader, prob := yubikeyOptions(c)
	if prob != nil {
		return nil, 0, prob
	}
	o, prob := ledgerOptions(c)
	if prob != nil {
		return nil, 0, prob
	}
	if o != nil {
		return keyShowLedger(c, o)
	}
	if yk {
		return keyShowYubiKey(c, reader)
	}
	if c.Args["file"] == "" {
		return nil, 0, usage("missing-argument", "a required argument is missing", "name the key file, or give --ledger --ledger-path <path>; nothing was done",
			"argument file", "see commons help key show", "")
	}
	lk, p := loadKey(c.Args["file"], "argument file")
	if p != nil {
		return nil, 0, p
	}
	return newObj().set("signer", refV(lk.Key.Signer())).set("alg", textV(lk.Key.Alg())).set("file", peerV(lk.Path)).
		set("format", textV(KeyFormat)), ExitOK, nil
}
