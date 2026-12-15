package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// The typed-phrase route for a recovery key (recoverable-root note §7.3, the fallback when no hardware wallet is
// available): key sign --package <recovery package> --phrase reads the recovery key's 24-word phrase at the
// terminal with echo off (the reckeys terminal reader), derives the key at RecoveryPath, signs the package's PAE
// bytes once, and zeroes the key. The phrase is never an argument, an environment variable or a file.
//
// It attaches to key sign, not to identity recover: key sign reads no store, so it runs on the offline machine the
// note asks for, with only the package carried in and only the signature carried out; identity recover reads the
// store, which lives on the online machine. The package must be an identity_recovery: the phrase signs that one
// statement and nothing else.
//
// The tool warns, and never refuses, when it can see a live network interface (§7.3: it cannot tell reliably).

// phraseFlag is key sign's --phrase: the recovery key is typed at the terminal.
var phraseFlag = Flag{Name: "phrase", Help: "sign an identity_recovery package with the recovery key typed as its 24-word phrase at this terminal (echo off; never an argument, an environment variable or a file); the key exists in memory for this one signature. Not with --key or --ledger. Use an offline machine: a live network interface is warned about"}

// liveInterfaces lists the network interfaces that look live; a variable so a test can stand in a machine with or
// without one. The CLI links nothing that touches the network (C-core-122), so it does not ask the network stack: it
// reads the kernel's interface list under sysNet (Linux), an interface counting as live when it is not loopback and
// its operstate is "up", or "unknown" with a carrier (tunnels report that). Where that list cannot be read (another
// system) the second result is false: the check did not run, and key sign says so instead of staying silent (the
// warning is advisory, and §7.3 says the tool cannot tell reliably).
var liveInterfaces = func() ([]string, bool) { return sysLiveInterfaces(sysNet) }

// sysNet is where Linux lists the network interfaces.
const sysNet = "/sys/class/net"

func sysLiveInterfaces(root string) ([]string, bool) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, false
	}
	read := func(name, file string) string {
		b, err := os.ReadFile(filepath.Join(root, name, file))
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	var out []string
	for _, e := range ents {
		n := e.Name()
		if n == "lo" || read(n, "type") == "772" { // 772: ARPHRD_LOOPBACK
			continue
		}
		switch read(n, "operstate") {
		case "up":
			out = append(out, n)
		case "unknown":
			if read(n, "carrier") == "1" {
				out = append(out, n)
			}
		}
	}
	slices.Sort(out)
	return out, true
}

// networkCheckNotRun is the warning given where the interface list cannot be read.
const networkCheckNotRun = "the live network check did not run (it reads the kernel's interface list, which only Linux has): make sure this machine is offline before typing the phrase (this is a warning: signing continues)"

// networkWarning is the warning for live interfaces, or for a check that could not run ("" for a check that ran and
// saw none).
func networkWarning() string {
	live, checked := liveInterfaces()
	if !checked {
		return networkCheckNotRun
	}
	if len(live) == 0 {
		return ""
	}
	return "this machine has a live network connection (" + strings.Join(live, ", ") + "): the recovery phrase is the one key a thief of the root needs to retire the identity for good; type it on a machine that is offline for the purpose (this is a warning: signing continues)"
}

// keySignPhrase is key sign --phrase: the package checked (as for a key file), the phrase read and the key
// derived, the signer compared, one signature made and checked, the key zeroed.
func keySignPhrase(c *Ctx, st *pkgView, path, out string, dry bool) (*Obj, int, error) {
	if _, ok := c.Flag("key"); ok {
		return nil, 0, conflicting("phrase", "--phrase and --key both name the key", "--phrase reads the recovery key at the terminal", "drop one of them")
	}
	if st.Kind != kindRecovery || !recoveryPackageKind(st.Statement) {
		return nil, 0, usage("phrase-not-recovery", "--phrase signs a recovery package only",
			"the package prepares an "+st.RC+" "+st.Kind+"; the typed phrase is the recovery key, which signs one identity_recovery and nothing else; nothing was read or signed",
			"option --phrase", "sign this package with its own key (--key or --ledger)", path)
	}
	if st.Alg != wire.AlgEIP191 {
		return nil, 0, usage("phrase-not-recovery", "the package's signer is not a phrase-derived key",
			"a recovery key made from a phrase signs as eip191-secp256k1; this package is prepared for "+st.Signer+" ("+st.Alg+"); nothing was read or signed",
			"option --phrase", "sign it with the key it was prepared for", path)
	}
	warn := networkWarning()
	if warn != "" && c.Env.Stderr != nil {
		io.WriteString(c.Env.Stderr, "warning: "+warn+"\n")
	}
	k, prob := recoveryKeyFromPhrase(c, "nothing was signed or written")
	if prob != nil {
		return nil, 0, prob
	}
	scalar := k.Private()
	k.Zero()
	defer func() {
		zeroBytes(scalar)
		if phraseKeyUsed != nil {
			phraseKeyUsed(allZero(scalar, 32))
		}
	}()
	key := wire.EIP191Key{Scalar: scalar}
	if key.Signer() != st.Signer {
		return nil, 0, &Problem{Slug: "key-not-signer", Title: "the typed phrase is not the package's signer", Class: refusal.Intrinsic, Scope: "recovery phrase",
			// The typed key's own address is not printed: a commitment hides the recovery key until use (note §4),
			// and a phrase typed for the wrong identity is some other identity's unused recovery key.
			Detail: "the package is prepared for " + st.Signer + "; the phrase's recovery key (path " + RecoveryPath + ") is another key; nothing was signed or written",
			Next:   "check the words against the backup of THIS identity's recovery key (recovery check --identity <I> compares a phrase with the commitment in force), then run again", Exit: ExitDidNotStart}
	}
	res := packageObj(newObj(), path, st).set("key_from", textV("the typed recovery phrase (path "+RecoveryPath+")"))
	if warn != "" {
		res.set("warnings", texts(warn))
	}
	if dry {
		return res.set("dry_run", boolV(true)).set("signed", boolV(false)).set("written", boolV(false)).
			set("would", textV("sign the "+itoa(len(st.SignedString))+" PAE bytes above with "+st.Signer+" and write the signature")), ExitOK, nil
	}
	if !c.JSON && c.Env.Stderr != nil {
		io.WriteString(c.Env.Stderr, human(packageObj(newObj(), path, st).set("signing", textV("the PAE bytes above, with the recovery key "+st.Signer))))
		res = newObj()
		if warn != "" {
			res.set("warnings", texts(warn))
		}
	}
	sig := key.Sign(st.SignedString)
	env := envelopeOf(st.Statement).(*canon.Object)
	if why := verifyOver(env, st.Statement, sig); why != "" {
		return nil, 0, failed(errors.New("the signature made does not verify: "+why), "recovery phrase", false, "report the bug with the package")
	}
	res.set("statement", refV(st.ID)).set("signature", refV(sig)).set("signed", boolV(true)).set("dry_run", boolV(false)).
		set("signs_once", textV("this key signs one recovery: if it is not completed, destroy the signature file and every copy"))
	return writeSignature(c, res, st.Statement, out, sig)
}

// phraseKeyUsed, when a test sets it, is told whether the key's scalar was zeroed after key sign --phrase signed:
// a bool, never the bytes, so no hook can carry key material out of the signing path.
var phraseKeyUsed func(zeroed bool)

// allZero reports whether b is n bytes long and every byte is zero.
func allZero(b []byte, n int) bool {
	if len(b) != n {
		return false
	}
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
