package cli

import (
	"regexp"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/wire"
)

// identity new under the recoverable-root identity profile (docs/DESIGN-notes-recoverable-root-identity.md §4,
// §7.2 step 2): --recovery <commitment> signs a recoverable-root-v1 inception whose body commits to one recovery
// key, {profile, recovery:{commitments:[c], rule:{any_one:true}}}, exactly the shape the identity reader reads valid.

// reCommitmentFlag is a recovery commitment as the command line takes it: 64 lowercase hex digits.
var reCommitmentFlag = regexp.MustCompile(`^[0-9a-f]{64}$`)

// idnewProfiles are the profiles --profile names.
var idnewProfiles = []string{wire.RecoverableRootProfile, wire.FixedRootProfile}

// idnewGetCommitment is the next step that says where a commitment comes from (recoverable-root note §7.2 step 1).
const idnewGetCommitment = "make the recovery key where nobody watches and print its commitment with commons recovery new (a phrase) or commons recovery commitment --ledger (a device)"

// idnewFlags are the options identity new adds to the writer's and external signing's.
var idnewFlags = []Flag{
	{Name: "profile", Value: "profile", Help: "the identity profile: " + wire.RecoverableRootProfile + " (the default; needs --recovery) or " + wire.FixedRootProfile + " (no recovery key: a lost or stolen root is never recovered; takes no --recovery)", Check: func(v string) error {
		for _, p := range idnewProfiles {
			if v == p {
				return nil
			}
		}
		return errString("not a profile this command writes (" + strings.Join(idnewProfiles, " or ") + ")")
	}},
	{Name: "recovery", Value: "commitment", Help: "the commitment to the identity's recovery key (64 lowercase hex): signs a " + wire.RecoverableRootProfile + " inception that commits to that key", Check: func(v string) error {
		if !reCommitmentFlag.MatchString(v) {
			return errString("not a recovery commitment (64 lowercase hex)")
		}
		return nil
	}},
}

// idnewRecoveryBody is the recovery member of a recoverable-root-v1 inception: one commitment under any_one
// (recoverable-root note §4, "One recovery key").
func idnewRecoveryBody(commitment string) *canon.Object {
	return objOf("commitments", canon.Array{canon.String(commitment)}, "rule", objOf("any_one", canon.Bool(true)))
}

// idnewInceptionBody is the body identity new signs, before the identity marker is added: the fixed-root body when
// commitment is "", else the recoverable-root body.
func idnewInceptionBody(commitment string) *canon.Object {
	if commitment == "" {
		return objOf("profile", canon.String(wire.FixedRootProfile))
	}
	return objOf("profile", canon.String(wire.RecoverableRootProfile), "recovery", idnewRecoveryBody(commitment))
}

// idnewProfile is the profile token identity new signs for commitment.
func idnewProfile(commitment string) string {
	if commitment == "" {
		return wire.FixedRootProfile
	}
	return wire.RecoverableRootProfile
}

// idnewResolve reads --profile and --recovery: the commitment to sign ("" for fixed-root-v1), or the refusal. With no
// --profile the profile is recoverable-root-v1 and --recovery is required (recoverable-root note §9: "identity new
// creates a recoverable identity by default"); --profile fixed-root-v1 takes no --recovery.
func idnewResolve(c *Ctx) (string, *Problem) {
	profile, named := c.Flag("profile")
	commitment, hasRec := c.Flag("recovery")
	switch {
	case named && profile == wire.FixedRootProfile && hasRec:
		return "", usage("conflicting-options", "--recovery does not go with --profile "+wire.FixedRootProfile,
			"a "+wire.FixedRootProfile+" identity commits to no recovery key, and an extra member in its inception would be read as nothing by every reader; nothing was done",
			"option --recovery", "drop --profile to create a recoverable identity, or drop --recovery to create a fixed-root one", commitment)
	case named && profile == wire.FixedRootProfile:
		return "", nil
	case !hasRec:
		why := "identity new creates a " + wire.RecoverableRootProfile + " identity by default, whose inception commits to a recovery key that can replace a lost or stolen root"
		if named {
			why = "a " + wire.RecoverableRootProfile + " inception commits to a recovery key"
		}
		return "", usage("missing-argument", "--recovery is required", why+"; nothing was done", "option --recovery",
			idnewGetCommitment+", then run again with --recovery <commitment>; or, to create an identity with no recovery, run again with --profile "+wire.FixedRootProfile, "")
	}
	return commitment, nil
}

// idnewFlagsFromEnvelope sets --profile and, for a recoverable-root-v1 inception, --recovery from a prepared
// inception's body, so --complete rebuilds the statement from exactly the prepared inputs.
func idnewFlagsFromEnvelope(body *canon.Object, setFlag func(k, v string)) {
	p, _ := body.Members["profile"].(canon.String)
	setFlag("profile", string(p))
	if c := idnewCommitmentOf(body); c != "" {
		setFlag("recovery", c)
	}
}

// idnewCommitmentOf is the one commitment of an inception body's recovery member, "" when it has none.
func idnewCommitmentOf(body *canon.Object) string {
	r, _ := body.Members["recovery"].(*canon.Object)
	if r == nil {
		return ""
	}
	cs, _ := r.Members["commitments"].(canon.Array)
	if len(cs) != 1 {
		return ""
	}
	c, _ := cs[0].(canon.String)
	return string(c)
}

// idnewCheckCommitment refuses a commitment the tool can see is no usable recovery key (recoverable-root note §7.2):
// the root's own key, or any key this store holds a line of. nil when commitment is "" (fixed-root-v1).
func (v *view) idnewCheckCommitment(commitment, root string) *Problem {
	if commitment == "" {
		return nil
	}
	if commitment == wire.KeyCommitment(root) {
		return identityRefused("recovery-key-is-root", "refused: the commitment is to the root key itself",
			"--recovery is the commitment to "+root+", the key signing this inception; a recovery key is no root of the identity, and a root that is its own recovery key could sign both halves of a recovery alone",
			"option --recovery", idnewGetCommitment+" (a new key, not the root), then run again", root)
	}
	if key, ok := v.idnewStoreCommitments()[commitment]; ok {
		return identityRefused("recovery-key-has-log", "refused: the recovery key already has a log",
			"--recovery is the commitment to "+key+", a key this store holds a line of; a recovery key signs its one statement at seq 0, so a key with any line can never recover",
			"option --recovery", idnewGetCommitment+" (a key that has signed nothing), then run again", key)
	}
	return nil
}

// idnewCommitmentWarning is the warning identity new prints when a held recoverable-root identity already commits to
// commitment (in force or used), "" otherwise. A warning and not a refusal, for idnewRootWarning's reason: an
// inception's commitment is public, and anyone can copy it into an inception of their own, so refusing would let a
// stranger stop the key's holder from creating the identity wherever theirs is held.
func (v *view) idnewCommitmentWarning(commitment string) string {
	if commitment == "" {
		return ""
	}
	ident, ok := v.idnewHeldCommitments()[commitment]
	if !ok {
		return ""
	}
	return "the identity " + ident + " held here already commits to this recovery commitment (in force, or used by a recovery). " +
		"If that identity is yours, a recovery key signs one statement, so one key committed by two identities can recover at most one of them through this store's writers: " + idnewGetCommitment + " (a new key for this identity alone). " +
		"If it is not yours, nothing follows for this identity: a commitment is public and anyone can copy it"
}

// idnewRootWarning is the warning identity new prints when a held recoverable-root identity commits to the root key
// as its recovery key (in force or used), "" otherwise. It is a warning and not a refusal: a commitment is made
// without the key (anyone who knows a key's address can commit to it), so refusing would let a stranger's inception
// stop a key's holder from creating an identity wherever that inception is held. When the other identity is the
// holder's own, the inception spends its recovery key; --dry-run and --prepare show the warning before any signature.
func (v *view) idnewRootWarning(root string) string {
	ident, ok := v.idnewHeldCommitments()[wire.KeyCommitment(root)]
	if !ok {
		return ""
	}
	return "the identity " + ident + " held here commits to this root key as its recovery key (in force, or used by a recovery). " +
		"If that identity is yours, this inception is the key's first line, and this store's writers will not sign a recovery by a key with a line: use a fresh root (commons key new --out <file>) and keep the recovery key for its recovery. " +
		"If it is not yours, nothing follows for this identity: a commitment needs only a key's address, not its holder's consent"
}

// External signing of a recoverable-root-v1 inception is refused until the package format for it is decided. The
// rc-signing-package/1 summary of an inception is frozen at {action, identity, root, profile}: it does not carry the
// commitment, so a reviewer of a /1 package would sign a commitment they were never shown, and a 1.0.0-rc.1 signing
// machine reads the profile as unsupported and refuses the package anyway. The signing-package note's recovery
// packages (§5) are rc-signing-package/2 actions and do not include the inception. Direct signing (--key, or a key
// file on the root's machine) is unaffected.

// idnewNoPackageRoute is the --prepare refusal for a recoverable-root-v1 inception.
func idnewNoPackageRoute(commitment string) *Problem {
	return usage("inception-package-unsupported", "a "+wire.RecoverableRootProfile+" inception has no external-signing package yet",
		"the "+SigningPackageFormat+" summary of an inception names its root and profile but not its recovery commitment, so the reviewer at the signing machine would not see what they commit to; no package format carries this inception yet; nothing was done",
		"option --prepare", "sign the inception with the root's key file on this machine (--key), or create a "+wire.FixedRootProfile+" identity with --profile "+wire.FixedRootProfile+" if the root must stay on a device", commitment)
}

// idnewUnpackagedInception is why a checked package's envelope is an inception no package format carries: any
// profile but fixed-root-v1. "" for every other envelope.
func idnewUnpackagedInception(st *wire.Statement) string {
	if st.Kind != "identity_inception" {
		return ""
	}
	if p, _ := st.Body.Members["profile"].(canon.String); string(p) != wire.FixedRootProfile {
		return "a " + SigningPackageFormat + " package carries an inception of profile " + wire.FixedRootProfile + " only; this envelope's profile is " + string(p) + ", whose recovery commitment the summary does not show"
	}
	return ""
}

// idnewRecoverableCustody is the custody text of a recoverable-root-v1 identity (recoverable-root note §7.4). The
// fixed-root sentence "has no recovery" is never printed for one.
const idnewRecoverableCustody = "keep the root key offline and use it only for identity grant and identity cut (one ordinary statement by it ends the identity; this store's writers refuse one). " +
	"Keep a backup of the root and a backup of the recovery key, and never in one place: one theft must not yield both keys. " +
	"The recovery key's seed is not the root's seed: a recovery key derived from the phrase that derives the root is one secret, not two. " +
	"Recovery is not prevention: until a recovery is published and has reached a reader, a stolen root acts as the identity for that reader. " +
	"Use a root key generated for this purpose, one that has signed nothing anywhere: this check sees only this store's log of the key"

// idnewCustody is the custody text identity new prints for an identity of profile commitment ("" for fixed-root-v1).
func idnewCustody(commitment string) string {
	if commitment == "" {
		return rootCustody
	}
	return idnewRecoverableCustody
}

// idnewShowIdentity is what show prints beside a valid identity inception: its profile, its recovery commitment
// (recoverable-root-v1) and the custody text for the profile. For a recoverable-root-v1 identity it warns when the
// key behind the commitment has a line in this store (§7.2: such a key can never recover).
func (v *view) idnewShowIdentity(st *wire.Statement) *Obj {
	p, _ := st.Body.Members["profile"].(canon.String)
	o := newObj().set("profile", textV(string(p)))
	switch string(p) {
	case wire.FixedRootProfile:
		return o.set("custody", textV(rootCustody))
	case wire.RecoverableRootProfile:
		c := wire.InceptionCommitment(st)
		o.set("recovery_commitment", refV(c)).set("custody", textV(idnewRecoverableCustody))
		if key, ok := v.idnewStoreCommitments()[c]; ok {
			lines, other := v.idnewKeyLines(key)
			if rec, others := heldRecoveryAmong(lines, other, st.ID); rec != "" {
				if h := v.recflowCompletedBy(st.ID, rec); h != "" {
					o.set("notes", texts("the recovery key behind this commitment signed the recovery "+rec+", which the handover "+h+" completes: this key is spent"+heldOtherLinesNote(others)))
				} else {
					o.set("notes", texts(heldRecoveryNote(st.ID, rec)+heldOtherLinesNote(others)))
				}
			} else {
				o.set("warnings", texts("the recovery key behind this commitment, "+key+", has a line in this store: a recovery key signs its one statement at seq 0, so this key can never recover the identity"))
			}
		}
		return o
	}
	return nil
}
