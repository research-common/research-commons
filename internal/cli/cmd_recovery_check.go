package cli

import (
	"maps"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// recovery check: the possession check (recoverable-root note §7.3). It derives the recovery key from the phrase
// typed at the terminal, or reads it from a device, and compares its commitment with the one in force for the
// identity (reckeys_inforce.go). It signs nothing and writes nothing.

func init() {
	Register(&Command{Name: "recovery check", Summary: "check that a recovery phrase or device holds the recovery key an identity commits to now; signs and writes nothing",
		Store: true,
		Flags: []Flag{
			{Name: "identity", Value: "id", Help: "the identity (its inception id); its inception and recoveries must be held here", Check: checkIDFlag},
			{Name: "ledger", Help: "read the recovery key from a Ledger device running the Ethereum app, at " + RecoveryPath + "; the device shows the address and you confirm it there"},
			ledgerDeviceFlag, ledgerTimeoutFlag,
		},
		Help: "Compares the commitment of your recovery key with the one in force for --identity: the inception's, or the next commitment of the last complete recovery this store's statements show (recoverable-root note §7.3). " +
			"Without --ledger, the recovery phrase (24 words) is typed at the terminal with echo off and derived at " + RecoveryPath + " with no passphrase; it is never taken as an argument or an environment variable, and --json is refused. " +
			"Exit 0: the key is the one in force. Exit 1: it is not, and the output says which generation's commitment was compared and whether the key is an earlier generation's (a spent recovery key, which can no longer recover). " +
			"Refused (exit 1) for a fixed-root identity, a closed one, and one retired for good; exit 3 when the identity is not held here or its recoveries cannot be read to the end. " +
			"It warns when the key behind the commitment in force has signed a line this store holds: such a key can never recover, because its one statement must be its first. When that key has signed its recovery of this identity, it says instead that the recovery is held and the handover completes it, and counts any other lines of the key beside it. " +
			"When that line is the key's own identity_recovery of this identity (after identity recover, before identity handover) it says instead, under notes, that a recovery by this key is held and the current root's handover completes it. " +
			"Run it once after setup, from the backup and not from memory, then yearly. " + recoveryNoRecord,
		Prepare: prepareRecoveryCheck,
		Run:     recoveryCheckCmd})
}

func prepareRecoveryCheck(c *Ctx) *Problem {
	if _, ok := c.Flag("identity"); !ok {
		return usage("missing-argument", "--identity is missing", "name the identity to check against; nothing was done", "option --identity",
			"commons recovery check --identity <identity>", "")
	}
	src, prob := recoverySources(c)
	if prob != nil {
		return prob
	}
	if src == "phrase" {
		if _, prob := needTerminal(c, false, "the recovery phrase is typed at a terminal, never given as an argument or an environment variable"); prob != nil {
			return prob
		}
	}
	return nil
}

// recoveryRefused is a check the identity's held statements decide cannot be made: exit 1, nothing read.
func recoveryRefused(slug, title, detail, next, peer string) *Problem {
	return &Problem{Slug: slug, Title: title, Class: refusal.Policy, Scope: "option --identity", Detail: detail + "; no key was read",
		Next: next, Peer: peer, Exit: ExitWrong}
}

func recoveryCheckCmd(c *Ctx) (*Obj, int, error) {
	id, _ := c.Flag("identity")
	lines, err := c.Store.Statements()
	if err != nil {
		return nil, 0, failed(err, "store", false, "run commons fsck")
	}
	r, err := reckeysReadInForce(lines, id)
	if err != nil {
		return nil, 0, failed(err, "identity", false, "run the command again; if it recurs, run commons fsck")
	}
	switch {
	case r.Profile == "" && len(r.Unresolved) == 0:
		return nil, 0, identityNotHeld("the identity is not held here", "no identity_inception with that id is held in this store; nothing was checked", "option --identity",
			"fetch the identity's inception and its recoveries (pull from its root's store), then run again", id)
	case r.Profile == "": // held but not verified (reckeysReadInForce): unresolved, its profile unknown
		return nil, 0, recoveryUnresolved(r, id)
	case r.Profile == wire.FixedRootProfile:
		return nil, 0, recoveryRefused("identity-not-recoverable", "refused: the identity has no recovery key",
			"its profile is "+wire.FixedRootProfile+", which commits to no recovery key", "nothing to check; a fixed-root identity cannot be recovered", id)
	case r.Profile != wire.RecoverableRootProfile:
		return nil, 0, &Problem{Slug: "unsupported-identity-profile", Title: "this reader does not know the identity's profile", Class: refusal.Operational,
			Scope: "option --identity", Detail: "the inception names a profile this reader does not implement; nothing was checked", Next: "use a release that reads it",
			Peer: r.Profile, Exit: ExitCouldNot}
	case len(r.Retired) > 0:
		return nil, 0, recoveryRefused("identity-retired", "refused: the identity is retired for good",
			"two complete recoveries of one root differ (recoverable-root note §2 rule 5): no recovery key can act for it again ("+strings.Join(r.Retired, "; ")+")",
			"nothing to check; create a new identity", id)
	case r.Closed:
		return nil, 0, recoveryRefused("identity-closed", "refused: the identity is closed",
			"its last recovery named no successor, so no commitment is in force", "nothing to check", id)
	case !r.Settled:
		return nil, 0, recoveryUnresolved(r, id)
	}
	inForce, _ := r.InForce()
	gen := len(r.Used) - 1

	out := newObj().set("identity", refV(id)).set("generation", intV(int64(gen))).set("commitment_in_force", refV(inForce))
	var signer string
	if _, ok := c.Flag("ledger"); ok {
		var dev *Obj
		var prob *Problem
		signer, dev, prob = recoveryFromLedger(c, "nothing was checked")
		if prob != nil {
			return nil, 0, prob
		}
		out.set("source", textV("ledger")).set("device", dev)
	} else {
		var prob *Problem
		signer, prob = recoveryFromPhrase(c, "nothing was checked")
		if prob != nil {
			return nil, 0, prob
		}
		out.set("source", textV("phrase"))
	}
	got := wire.KeyCommitment(signer)
	out.set("path", textV(RecoveryPath)).set("commitment", refV(got)).set("match", boolV(got == inForce))

	var warnings []string
	var notes []string
	if logged := reckeysLoggedSigners(lines, inForce); len(logged) > 0 {
		v, err := viewOf(c)
		if err != nil {
			return nil, 0, err
		}
		kl, other := v.idnewKeyLines(logged[0].signer)
		if rec, others := heldRecoveryAmong(kl, other, id); rec != "" {
			// mid-recovery: the key signed this identity's recovery, exactly what it signs
			notes = append(notes, heldRecoveryNote(id, rec)+heldOtherLinesNote(others))
		} else {
			warnings = append(warnings, "the key behind the commitment in force has signed "+itoa(logged[0].n)+
				" line(s) this store holds: it can never recover the identity, because its one statement must be its first line (recoverable-root note §7.2); recover now with a fresh next key, or create a new identity")
		}
	}
	if len(notes) > 0 {
		out.set("notes", texts(notes...))
	}
	if len(r.RootRetired) > 0 {
		warnings = append(warnings, "the current root has a raw key event on its lineage ("+strings.Join(r.RootRetired, "; ")+"): the identity's acts are denied until it is recovered")
	}
	if len(warnings) > 0 {
		out.set("warnings", texts(warnings...))
	}
	out.set("written", boolV(false))
	if got == inForce {
		return out.set("result", textV("this key is the recovery key generation "+itoa(gen)+" commits to: keep the backup apart from the root's, and check again yearly")), ExitOK, nil
	}
	if g := r.Generation(got); g >= 0 {
		return out.set("spent_generation", intV(int64(g))).
			set("result", textV("not the recovery key in force: this key is the one generation "+itoa(g)+" committed to, spent by a recovery; it can no longer recover the identity. Destroy it and every copy (recoverable-root note §2 rule 5); the key in force is generation "+itoa(gen)+"'s")), ExitWrong, nil
	}
	return out.set("result", textV("not the recovery key in force (generation "+itoa(gen)+"'s commitment was compared), nor any earlier generation's: check the words and the path against your backup; if the key is lost, recover the identity while its root is still yours")), ExitWrong, nil
}

// reckeysLogged is a signer whose commitment is c and the number of lines it has in the store.
type reckeysLogged struct {
	signer string
	n      int
}

// reckeysLoggedSigners lists the signers with at least one held line whose recovery commitment is c.
func reckeysLoggedSigners(lines map[string][]byte, c string) []reckeysLogged {
	count := map[string]int{}
	for _, l := range lines {
		st, err := wire.ReadStored(l)
		if err != nil {
			continue
		}
		count[st.Signer]++
	}
	var out []reckeysLogged
	for _, s := range slices.Sorted(maps.Keys(count)) {
		if wire.KeyCommitment(s) == c {
			out = append(out, reckeysLogged{s, count[s]})
		}
	}
	return out
}

// recoveryUnresolved is recovery check's exit-3 answer when the identity's recoveries cannot be read to the end.
func recoveryUnresolved(r reckeysInForce, id string) *Problem {
	return &Problem{Slug: "recovery-unresolved", Title: "the identity's recoveries cannot be read to the end", Class: refusal.Operational,
		Scope: "option --identity", Detail: strings.Join(r.Unresolved, "; ") + "; so the commitment in force is not established and nothing was checked",
		Next: "fetch the statements named (pull from the identity's stores), then run again", Peer: id, Exit: ExitCouldNot}
}
