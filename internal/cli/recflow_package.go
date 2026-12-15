package cli

import (
	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// The recovery statements in an rc-signing-package/2 package (signing-package note §5, recoverable-root note §4):
// identity_succession (the new root's seq-0 line), identity_recovery (the recovery key's one statement) and
// identity_handover (the current root's line carrying the signed recovery). Each is a single-signer rc/2
// statement with the identity marker and no actor, so each fits the /2 envelope as it stands: no new member and no
// package-level marker; the envelope's kind names the statement and the summary's action token is what a reviewer
// reads (§6).
//
// The store-free checks (§5.2), run by the one package check (inspectPackageFormat) for package show, key sign and
// --complete:
//
//   - a recovery whose signer is the successor it names is malformed (exit 2): the profile voids it (RR-30);
//   - a handover's carried statement is checked in the profile's own order: its commitment is computed first (the
//     summary carries it); a carried algorithm this build cannot verify stops key sign and --complete (exit 3,
//     nothing signed) and makes package show exit 3 after printing the commitment (carriedUnverifiable); a carried
//     signature that does not verify, a carried statement that is not an identity_recovery at seq 0, or one naming
//     another identity is malformed (exit 2); and a carried statement signed by the handover's signer or by the
//     successor it names is malformed (exit 2, RR-30).

// The recovery kinds.
const (
	kindSuccession = "identity_succession"
	kindRecovery   = "identity_recovery"
	kindHandover   = "identity_handover"
)

// The summary's action tokens for the recovery statements.
const (
	actionSuccession = "succession"
	actionRecovery   = "recovery"
	actionHandover   = "handover"
)

// recoveryKind reports whether kind is one of the three recovery statements.
func recoveryKind(kind string) bool {
	return kind == kindSuccession || kind == kindRecovery || kind == kindHandover
}

// recoveryPackageKind reports whether st is a recovery statement a /2 package carries: rc/2, no actor.
func recoveryPackageKind(st *wire.Statement) bool {
	return st.Actor == nil && st.RC == "rc/"+itoa(wire.CandidateMajor) && recoveryKind(st.Kind)
}

// recoveryFields reads a recovery body's members as summary values: last_good (null when null or absent),
// successor and successor_inception (null when the identity is closed), next_commitment (the one commitment of
// body.next, null when absent).
func recoveryFields(b *canon.Object) (lastGood, successor, successorInception, nextCommitment canon.Value) {
	lastGood, successor, successorInception, nextCommitment = canon.Null{}, canon.Null{}, canon.Null{}, canon.Null{}
	if b == nil {
		return
	}
	if v, ok := b.Members["last_good"]; ok {
		lastGood = v
	}
	if so, ok := b.Members["successor"].(*canon.Object); ok {
		if v, ok := so.Members["key"]; ok {
			successor = v
		}
		if v, ok := so.Members["inception"]; ok {
			successorInception = v
		}
	}
	if no, ok := b.Members["next"].(*canon.Object); ok {
		if a, ok := no.Members["commitments"].(canon.Array); ok && len(a) == 1 {
			nextCommitment = a[0]
		}
	}
	return
}

// carriedObject is a handover envelope's body.recovery: the whole signed recovery statement (nil when absent).
func carriedObject(st *wire.Statement) *canon.Object {
	if st.Body == nil {
		return nil
	}
	o, _ := st.Body.Members["recovery"].(*canon.Object)
	return o
}

// carriedString is a string member of the carried statement's envelope ("" when absent).
func carriedString(st *wire.Statement, k string) string {
	o := carriedObject(st)
	if o == nil {
		return ""
	}
	s, _ := o.Members[k].(canon.String)
	return string(s)
}

// carriedBody is the carried statement's body, read from the handover's bytes (also when the carried algorithm is
// one this build cannot verify, so the reader did not interpret it).
func carriedBody(st *wire.Statement) *canon.Object {
	o := carriedObject(st)
	if o == nil {
		return nil
	}
	b, _ := o.Members["body"].(*canon.Object)
	return b
}

// summaryOfRecovery is the summary of a recovery statement (§6), nil for any other. Every /2 summary carries major.
//
//	succession: action, major, identity, root (the signer: the new root)
//	recovery:   action, major, identity, last_good, successor (key), successor_inception, next_commitment
//	handover:   action, major, identity, recovery (the carried statement's id), recovery_signer,
//	            recovery_commitment (computed from the carried signer), and the carried statement's last_good,
//	            successor, successor_inception, next_commitment
func summaryOfRecovery(st *wire.Statement, get func(string) canon.Value) *canon.Object {
	if !recoveryPackageKind(st) {
		return nil
	}
	major := canon.String(st.RC)
	switch st.Kind {
	case kindSuccession:
		return objOf("action", canon.String(actionSuccession), "major", major, "identity", get("identity"), "root", canon.String(st.Signer))
	case kindRecovery:
		lg, succ, inc, next := recoveryFields(st.Body)
		return objOf("action", canon.String(actionRecovery), "major", major, "identity", get("identity"), "last_good", lg,
			"successor", succ, "successor_inception", inc, "next_commitment", next)
	}
	var rid, rsigner, rcommit canon.Value = canon.Null{}, canon.Null{}, canon.Null{}
	if st.Carried != nil {
		rid = canon.String(st.Carried.ID)
	}
	if s := carriedString(st, "signer"); s != "" {
		rsigner, rcommit = canon.String(s), canon.String(wire.RecoveryCommitment(carriedString(st, "alg"), s))
	}
	lg, succ, inc, next := recoveryFields(carriedBody(st))
	return objOf("action", canon.String(actionHandover), "major", major, "identity", get("identity"), "recovery", rid,
		"recovery_signer", rsigner, "recovery_commitment", rcommit,
		"last_good", lg, "successor", succ, "successor_inception", inc, "next_commitment", next)
}

// reviewOfRecovery is the prose beside a recovery statement's summary, rendered at display time (§6); nil for any
// other action.
func reviewOfRecovery(sum *canon.Object, signer string) listV {
	str := func(k string) string {
		s, _ := sum.Members[k].(canon.String)
		return string(s)
	}
	switch str("action") {
	case actionSuccession:
		return texts("make " + signer + " the next root of identity " + str("identity") + "; this is " + signer + "'s first line, and a key is an identity's root at most once; from this line on the key signs only identity statements, whether or not a recovery names it")
	case actionRecovery:
		var l listV
		if _, closed := sum.Members["successor"].(canon.Null); closed {
			l = texts("as the recovery key of identity "+str("identity")+": close the identity: its kept history counts; nothing new can be administered",
				keptLine(sum))
		} else {
			l = texts("as the recovery key of identity "+str("identity")+": replace its root with "+str("successor")+", keep the current root's lines up to "+lastGoodText(sum)+" and void every other one, whenever signed",
				"the next recovery key is the one whose commitment is "+str("next_commitment"))
		}
		return append(l, textV("this key signs one recovery: if this one is not completed, destroy the signature file and every copy"))
	case actionHandover:
		l := texts("as the current root of identity "+str("identity")+": hand it over under the recovery "+str("recovery")+" signed by "+str("recovery_signer"),
			"compare recovery_commitment ("+str("recovery_commitment")+") with the commitment recorded at setup: a recovery by any other key is void")
		if _, closed := sum.Members["successor"].(canon.Null); closed {
			l = append(l, textV("the recovery closes the identity: "+keptLine(sum)))
		} else {
			l = append(l, textV("the recovery names "+str("successor")+" as the next root and keeps the current root's lines up to "+lastGoodText(sum)))
		}
		return append(l, textV("a second, different recovery of this root retires the identity for good"))
	}
	return nil
}

func lastGoodText(sum *canon.Object) string {
	if s, ok := sum.Members["last_good"].(canon.String); ok {
		return string(s)
	}
	return "its first line (last_good is null)"
}

func keptLine(sum *canon.Object) string {
	return "the current root's lines up to " + lastGoodText(sum) + " keep counting"
}

// recoveryPackageCheck is the store-free check of a recovery statement's package (§5.2), after the envelope was read
// and found valid unsigned: nil when it passes, or when the statement is no recovery statement. A carried algorithm
// this build cannot verify is not refused here: steps 3 and 4 are not run, and the caller refuses with exit 3
// (carriedUnverifiable).
func recoveryPackageCheck(st *wire.Statement, scope, path string) *Problem {
	if !recoveryPackageKind(st) {
		return nil
	}
	bad := func(title, detail string) *Problem {
		return badPackageAt(scope, title, detail, path, "do not sign: the profile reads this statement as void (recoverable-root note §5); prepare the right statement again")
	}
	switch st.Kind {
	case kindRecovery:
		_, succ, _, _ := recoveryFields(st.Body)
		if succ == canon.String(st.Signer) {
			return bad("the recovery's signer is the successor it names",
				"the recovery key is never a root of the identity, so every reader voids this recovery (RR-30); signing it would spend the recovery key's one signature on nothing")
		}
		return nil
	case kindHandover:
	default:
		return nil
	}
	c := st.Carried
	if c == nil {
		return bad("the handover carries no readable recovery statement", "body.recovery is not a signed statement")
	}
	if c.Status == wire.Unsupported && c.Alg != wire.AlgEIP191 && c.Alg != wire.AlgEd25519 {
		return nil // step 2: the caller stops with exit 3
	}
	commit := wire.RecoveryCommitment(c.Alg, c.Signer)
	switch {
	case !c.Verified:
		return bad("the handover's carried recovery does not verify", "the signature of the carried statement (signer "+c.Signer+", commitment "+commit+") does not verify over its bytes: "+c.Why)
	case c.Kind != kindRecovery || c.RC != "rc/"+itoa(wire.CandidateMajor):
		return bad("the handover does not carry a recovery statement", "the carried statement is an "+c.RC+" "+c.Kind+", not an rc/2 identity_recovery")
	case c.Seq != 0:
		return bad("the handover's carried recovery is not its key's first line", "the carried identity_recovery is at seq "+itoa(int(c.Seq))+"; a recovery key signs once, at seq 0")
	case c.Status != wire.Valid:
		return bad("the handover's carried recovery is not valid", "the carried identity_recovery reads "+string(c.Status)+": "+c.Why)
	}
	if ci, hi := carriedIdentity(c), recflowString(st.Body, "identity"); ci != hi {
		return bad("the handover's carried recovery names another identity", "the handover is for identity "+hi+"; the carried recovery is for identity "+ci)
	}
	_, succ, _, _ := recoveryFields(c.Body)
	switch {
	case c.Signer == st.Signer:
		return bad("the handover's carried recovery is signed by the handover's signer",
			"the recovery key is never a root of the identity, so every reader voids this handover (RR-30): "+c.Signer+" signs both")
	case succ == canon.String(c.Signer):
		return bad("the handover's carried recovery is signed by the successor it names",
			"the recovery key is never a root of the identity, so every reader voids this handover (RR-30): "+c.Signer+" is both")
	}
	return nil
}

func carriedIdentity(c *wire.Statement) string { return recflowString(c.Body, "identity") }

// recflowString is a string member of o ("" when o is nil or the member is no string).
func recflowString(o *canon.Object, k string) string {
	if o == nil {
		return ""
	}
	s, _ := o.Members[k].(canon.String)
	return string(s)
}

// carriedUnverifiable is the exit-3 stop of §5.2 step 2: a handover whose carried statement is under an algorithm
// this build cannot verify. A reader holding such a handover by the committed key reads the identity as unknown, so
// the root must not sign one blind. nil for any other statement.
func carriedUnverifiable(st *wire.Statement, scope, path string) *Problem {
	if !recoveryPackageKind(st) || st.Kind != kindHandover || st.Carried == nil {
		return nil
	}
	c := st.Carried
	if c.Status != wire.Unsupported || c.Alg == wire.AlgEIP191 || c.Alg == wire.AlgEd25519 {
		return nil
	}
	return &Problem{Slug: "carried-signature-unchecked", Title: "the handover's carried recovery is under an algorithm this build cannot verify",
		Class: refusal.Operational, Scope: scope,
		Detail: "the carried statement is signed with " + c.Alg + " by " + c.Signer + " (recovery_commitment " + wire.RecoveryCommitment(c.Alg, c.Signer) +
			"); its signature could not be checked, and a reader holding such a handover reads the identity as unknown; nothing was signed or appended",
		Next: "compare recovery_commitment with the commitment recorded at setup; check the carried signature with a release that verifies " + c.Alg + ", and sign there",
		Peer: path, Exit: ExitCouldNot}
}

// recoveryDraft is a recovery statement's draft as the writer signs it: rc/2, crit [x_identity_v1], the body marker
// {} added to a copy of body, no actor (the recovery statements are raw-key statements, recoverable-root note §4).
func recoveryDraft(kind string, seq int64, prev, ts string, body *canon.Object) wire.Draft {
	b := &canon.Object{Members: map[string]canon.Value{}}
	for _, k := range body.Keys {
		b.Keys = append(b.Keys, k)
		b.Members[k] = body.Members[k]
	}
	b.Keys = append(b.Keys, wire.IdentityCrit)
	b.Members[wire.IdentityCrit] = &canon.Object{Members: map[string]canon.Value{}}
	return wire.Draft{RC: "rc/" + itoa(wire.CandidateMajor), Kind: kind, Seq: seq, Prev: prev, TS: ts, Crit: []string{wire.IdentityCrit}, Body: b}
}

// commitmentsValue is {commitments: [c], rule: {any_one: true}}, the one form this reader reads (recoverable-root
// note §4, "One recovery key").
func commitmentsValue(c string) *canon.Object {
	return objOf("commitments", canon.Array{canon.String(c)}, "rule", objOf("any_one", canon.Bool(true)))
}
