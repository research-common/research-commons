package cli

import (
	"errors"
	"io"
	"strings"
	"time"

	"github.com/research-common/research-commons/internal/ledger"
	"github.com/research-common/research-commons/internal/wire"
)

// recovery commitment, recovery new, recovery check: the recovery key of a recoverable-root identity
// (recoverable-root note §7). The tool makes one kind of recovery key: an eip191-secp256k1 key at the fixed path
// RecoveryPath under a 24-word BIP-39 phrase with no passphrase (§7.1). None of these commands signs or writes
// anything. The commitment (§4) is the only thing about the key that leaves them, unless the holder named the key
// with --signer.

// RecoveryPath is the one path the tool derives a recovery key at (recoverable-root note §7.1, decided).
const RecoveryPath = "m/44'/60'/1581'/0/0"

// recoveryPath is RecoveryPath parsed.
var recoveryPath = func() ledger.Path {
	p, err := ledger.ParsePath(RecoveryPath)
	if err != nil {
		panic("cli: the recovery path does not parse: " + err.Error())
	}
	return p
}()

// recoveryNoRecord is the help text's statement of where the phrase must not be shown (recoverable-root note §7.2).
const recoveryNoRecord = "Do not run it in a session that is recorded or relayed: a remote shell with logging, a screen share, a terminal driven by an AI agent " +
	"or an automation service. Anything shown there is disclosed. Run it yourself, on a machine you trust, and hand only the commitment to whoever creates the identity."

func init() {
	Register(&Command{Name: "recovery commitment", Summary: "print the commitment of a recovery key (typed at the terminal, from a Ledger device, or a signer string); signs and writes nothing",
		Flags: []Flag{
			{Name: "ledger", Help: "read the recovery key from a Ledger device running the Ethereum app, at the fixed path " + RecoveryPath + "; the device shows the address and you confirm it there"},
			ledgerDeviceFlag, ledgerTimeoutFlag,
			{Name: "signer", Value: "signer", Check: checkCanonicalSigner,
				Help: "a key made another way, as its signer string (ed25519: plus 64 lowercase hex, or 0x plus 40 lowercase hex); a checksummed or upper-case address is refused"},
			{Name: "show-signer", Help: "with a typed phrase: also show the key's address, on the terminal only (never on standard output). For the moment of recovery, on a machine that is offline for the purpose, when the address written down with the words is lost"},
		},
		NoStoreHint: "drop --store: recovery commitment reads no store",
		Help: "Prints the commitment of a recovery key: lowercase hex SHA-256 of PAE(\"" + wire.RecoveryCommitmentType + "\", JCS({\"alg\":<algorithm>,\"signer\":<signer string>})) " +
			"(recoverable-root note §4). The algorithm is the one the key's form belongs to: eip191-secp256k1 for 0x…, ed25519 for ed25519:…. With neither --ledger nor --signer, the recovery phrase (24 words) is typed at the terminal with echo off; it is never taken as an argument or an environment variable, and --json is refused. The commitment hides the key until it is used, so the key's " +
			"address is not printed for a device or a phrase; with --signer you named it yourself, and it is printed back. " +
			"--show-signer is the one exception, for a holder of a phrase who needs the address to prepare a recovery (identity recover --prepare --signer) and no longer has it on paper: the address is shown on the terminal only, after the phrase is typed, and standard output must be a terminal too (exit 2 otherwise, and with --ledger or --signer). A key from a phrase or a device is " +
			"derived at " + RecoveryPath + " with no BIP-39 passphrase. Nothing is signed, written or kept.",
		Run: recoveryCommitmentCmd})
}

// checkCanonicalSigner accepts a signer string in the wire format's canonical form only: a commitment is computed
// over exact bytes, so a checksummed or upper-case address would commit to a key no reader ever names.
func checkCanonicalSigner(v string) error {
	if isKeyRef(v) {
		return nil
	}
	if isKeyRef(strings.ToLower(v)) {
		return errors.New("a signer string is lowercase (ed25519: plus 64 lowercase hex, or 0x plus 40 lowercase hex); a checksummed or upper-case address is not one, and its commitment would match no key: lowercase it yourself, after checking it")
	}
	return errors.New("not a signer string: ed25519: plus 64 lowercase hex, or 0x plus 40 lowercase hex")
}

// recoverySources reads which of --ledger and --signer was given (the commands that accept them): at most one; with
// neither, the source is the phrase typed at the terminal.
func recoverySources(c *Ctx) (string, *Problem) {
	var given []string
	for _, s := range []string{"ledger", "signer"} {
		if _, ok := c.Flag(s); ok {
			given = append(given, s)
		}
	}
	if len(given) > 1 {
		return "", conflicting(given[1], "--"+given[0]+" and --"+given[1]+" are two recovery keys", "give one of them", "drop one of --"+strings.Join(given, ", --"))
	}
	if _, ok := c.Flag("ledger"); !ok {
		for _, f := range []string{"ledger-device", "ledger-timeout"} {
			if _, has := c.Flag(f); has {
				return "", conflicting(f, "--"+f+" goes with --ledger", "it names the device or how long it waits", "add --ledger, or drop --"+f)
			}
		}
	}
	if len(given) == 0 {
		return "phrase", nil
	}
	return given[0], nil
}

// recoveryLedgerOpts is the device read of a recovery key: the fixed path, always confirmed on the device.
func recoveryLedgerOpts(c *Ctx) (*ledgerOpts, *Problem) {
	dev, hasDev := c.Flag("ledger-device")
	if !hasDev {
		dev = c.Env.Getenv(LedgerDeviceEnv)
		if dev != "" {
			if err := ledger.CheckSpec(dev); err != nil {
				return nil, usage("malformed-argument", "$"+LedgerDeviceEnv+" is not a device", err.Error()+"; nothing was done",
					"environment "+LedgerDeviceEnv, "fix or unset it, or give --ledger-device", dev)
			}
		}
	}
	wait := ledger.UserTimeout
	if s, ok := c.Flag("ledger-timeout"); ok {
		wait, _ = time.ParseDuration(s) // checked by the flag
	}
	return &ledgerOpts{path: recoveryPath, device: dev, confirm: true, wait: wait}, nil
}

// recoveryFromLedger reads the device's address at the recovery path, confirmed by the holder on the device, and
// returns it lowercased (recoverable-root note §4: a device's address is lowercased before the commitment).
func recoveryFromLedger(c *Ctx, what string) (string, *Obj, *Problem) {
	o, prob := recoveryLedgerOpts(c)
	if prob != nil {
		return "", nil, prob
	}
	if c.Env.Stderr != nil {
		io.WriteString(c.Env.Stderr, "commons: the device shows the address of its key at "+RecoveryPath+"; confirm it there\n")
	}
	s, prob := openLedger(c, o, true, what)
	if prob != nil {
		return "", nil, prob
	}
	defer s.close()
	return strings.ToLower(s.address), deviceObj(o, s), nil
}

func recoveryCommitmentCmd(c *Ctx) (*Obj, int, error) {
	src, prob := recoverySources(c)
	if prob != nil {
		return nil, 0, prob
	}
	out := newObj()
	var signer string
	_, show := c.Flag("show-signer")
	if show && src != "phrase" {
		return nil, 0, conflicting("show-signer", "--show-signer goes with a typed phrase", "a device shows its address on its own screen, and with --signer you named the key yourself", "drop --show-signer, or drop --"+src)
	}
	var term Terminal
	if show {
		// checked before the phrase is asked for: the address goes to the terminal or nowhere
		t, prob := needTerminal(c, true, "--show-signer shows the recovery key's address on a terminal only")
		if prob != nil {
			return nil, 0, prob
		}
		term = t
	}
	switch src {
	case "signer":
		signer, _ = c.Flag("signer")
	case "ledger":
		var dev *Obj
		signer, dev, prob = recoveryFromLedger(c, "no commitment is printed")
		if prob != nil {
			return nil, 0, prob
		}
		out.set("device", dev)
	case "phrase":
		var p *Problem
		signer, p = recoveryFromPhrase(c, "no commitment is printed")
		if p != nil {
			return nil, 0, p
		}
	}
	commitment := wire.KeyCommitment(signer)
	if show {
		if err := term.Show("\nAddress of this recovery key: " + signer + "\n  It signs nothing. Give it as --signer where the recovery is prepared (commons identity recover --prepare <file> --signer <address>).\n  Until the recovery is published it names the key that recovers the identity: show it to nobody else.\n\n"); err != nil {
			return nil, 0, usage("terminal-required", "this needs an interactive terminal", "standard output is not a terminal; the address was not shown and no commitment is printed", "invocation",
				"run the command yourself at a terminal, with neither input nor output redirected", "")
		}
		out.set("signer_shown", textV("on the terminal only"))
	}
	out.set("commitment", refV(commitment)).set("source", textV(src))
	if src == "signer" {
		out.set("signer", refV(signer))
	} else {
		out.set("path", textV(RecoveryPath))
	}
	return out.set("written", boolV(false)).
		set("next", textV("hand only this commitment to whoever creates the identity (commons identity new --recovery "+commitment+"); keep the key's backup apart from the root's")), ExitOK, nil
}
