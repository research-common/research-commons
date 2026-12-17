// Package refusal holds the typed refusal every gate returns: a class, a named reason, and a detail.
//
// The classes and reasons are the vocabulary of the claims-model note §11 and the wire-format note. A test
// asserts on Class and Reason, never on the rendered string, so wording can improve without breaking the
// conformance record.
package refusal

import "fmt"

// Class is the refusal class of claims-model note §11.
type Class string

const (
	// Intrinsic: the object is wrong for every reader (bad signature, malformed statement, hash mismatch).
	Intrinsic Class = "intrinsic"
	// Operational: a documented limit of this reader was reached (size, depth). Another reader may accept it.
	Operational Class = "operational"
	// Policy: the reader's (or, at write time, the writer's) own policy refused it (trust floor, admission rule,
	// the future-ts bound).
	Policy Class = "reader policy"
)

// Reasons used across the wire layer. Each is a stable token; Detail carries the specifics.
const (
	MalformedStatement = "malformed statement"
	BadSignature       = "bad signature"
	DepthLimit         = "depth limit"
	SizeLimit          = "size limit"
	// WrongLog: a line whose signer is not the key the log is named for (wire-format note §7, ownership rule).
	WrongLog = "line in another key's log"
	// InvalidAnchor: an `anchors` statement whose `covered` is a line of its signer's own log that is not in the
	// anchor line's own prefix (bitcoin-time note §4 check 2, C-btc-09). Scoped to the statement.
	InvalidAnchor = "invalid-anchor"
	// UpgradeRootedElsewhere: a calendar's answer to an upgrade, or a proof merged with another, that does not root
	// at a pending attestation's node (or at the proof's file digest) (bitcoin-time note §2 "Upgrade"). Scoped to
	// the calendar that answered.
	UpgradeRootedElsewhere = "upgrade rooted elsewhere"
)

// Refusal is an error that names its class, its reason and what it applies to.
type Refusal struct {
	Class  Class
	Reason string
	Detail string
	// Size and Limit are set on a SizeLimit refusal that measured the object: the bytes it has and the bytes
	// allowed. Both are zero when the refusal is of another reason, or the object was refused unmeasured.
	Size, Limit int
}

func (r *Refusal) Error() string {
	if r.Detail == "" {
		return fmt.Sprintf("%s: %s", r.Class, r.Reason)
	}
	return fmt.Sprintf("%s: %s (%s)", r.Class, r.Reason, r.Detail)
}

// Oversize is the operational refusal of what, measured at size bytes against limit. The detail keeps the
// leading "size limit <limit>" every size refusal carries and adds the measure and the excess.
func Oversize(what string, size, limit int) *Refusal {
	return &Refusal{Class: Operational, Reason: SizeLimit, Size: size, Limit: limit,
		Detail: fmt.Sprintf("size limit %d: %s is %d bytes, %d over", limit, what, size, size-limit)}
}

// Malformed is shorthand for an intrinsic malformed-statement refusal.
func Malformed(format string, args ...any) *Refusal {
	return &Refusal{Class: Intrinsic, Reason: MalformedStatement, Detail: fmt.Sprintf(format, args...)}
}

// BadSig is shorthand for an intrinsic bad-signature refusal.
func BadSig(format string, args ...any) *Refusal {
	return &Refusal{Class: Intrinsic, Reason: BadSignature, Detail: fmt.Sprintf(format, args...)}
}
