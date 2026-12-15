package cli

import (
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// An identity's root key is dedicated (fixed-root note, "Root vocabulary on the pinned I lineage is closed"): on
// the identity's lineage it signs its inception, grants, cuts, describes, anchors and key events, and nothing else.
// Any other line there reads unsupported_root_event to every reader that holds it, which leaves every act of the
// identity's delegates unknown, earlier ones included. The writer refuses such a line with no override: nothing
// useful is gained by signing it.
//
// The check sits where every signed line passes before it is appended or packaged (commitUnit, commitUnitFrom,
// gc --release), and asks one question of the store: does it hold a valid identity_inception signed by this key?
// It can only see this store: a root key used with a store that does not hold its inception is not refused.

// rootLineGuard is off only in the test that shows the refusal is what keeps the line out (the mutation check).
var rootLineGuard = true

// keyRoot is one identity a key is a root of, as far as the key's own first lines say: it signed the identity's
// inception (inception set), or its own identity_succession for it (a successor root, or a key offered as one).
type keyRoot struct {
	identity   string
	inception  *wire.Statement // nil for a successor
	succession string          // a successor's identity_succession, its first line; "" for an inception's signer
}

// keyRoots lists the identities signer is a root of by its own first lines held in the store: the valid
// identity inceptions it signed, sorted, then the identities its valid identity_succession lines name, sorted.
// Both are lines of signer's own log, so nobody else can make a key a root here.
func keyRoots(s *store.Store, signer string) ([]keyRoot, error) {
	sts, err := s.SignerStatements(signer)
	if err != nil {
		return nil, err
	}
	var incs, succs []keyRoot
	for id, st := range sts {
		if st.Kind == "identity_inception" && st.Seq == 0 && st.Verified && st.Status == wire.Valid {
			incs = append(incs, keyRoot{identity: id, inception: st})
		} else if ident, ok := identity.SuccessionOf(st); ok {
			succs = append(succs, keyRoot{identity: ident, succession: id})
		}
	}
	byID := func(a, b keyRoot) int { return strings.Compare(a.identity, b.identity) }
	slices.SortFunc(incs, byID)
	slices.SortFunc(succs, byID)
	return append(incs, succs...), nil
}

// outside reports whether st is outside this root's vocabulary. The vocabulary is the identity's own: by its
// inception's profile for the inception's signer (identity.InIdentityRootVocabulary: a recoverable-root identity's
// root may sign its handover, a fixed-root one's may not), and the recoverable root's for a successor.
func (r keyRoot) outside(st *wire.Statement) bool {
	if r.inception == nil {
		return !identity.InRecoverableRootVocabulary(st)
	}
	return !identity.InIdentityRootVocabulary(r.inception, st)
}

// rootLineRefused refuses a unit holding a line outside the root vocabulary signed by a root of an identity: a key
// whose inception of it the store holds, or whose identity_succession for it the store holds. none says what was
// not done ("nothing was appended", "no package was written").
//
// A successor is refused from its succession on, before any recovery names it: the line would be in the lineage a
// reader scans from the day a handover makes the key the root, and by then it may have left this store.
func rootLineRefused(s *store.Store, sts []*wire.Statement, none string) *Problem {
	if !rootLineGuard {
		return nil
	}
	for _, st := range sts {
		if st.Kind == "identity_inception" || identity.InRootVocabulary(st) {
			continue // an inception is identity new's, which refuses a key that already has a log
		}
		all, err := keyRoots(s, st.Signer)
		if err != nil {
			return failed(err, "store", false, "run status, then fsck")
		}
		var roots []keyRoot
		for _, r := range all {
			if r.outside(st) { // a recoverable root's handover is in its vocabulary
				roots = append(roots, r)
			}
		}
		if len(roots) == 0 {
			continue
		}
		ids := make([]string, len(roots))
		for i, r := range roots {
			ids[i] = r.identity
		}
		what := "identity " + ids[0]
		if len(ids) > 1 {
			what = "identities " + strings.Join(ids, ", ")
		}
		held := "this store holds the inception of " + what + ", signed by this key"
		effect := "one ordinary statement by an identity's root stops the identity's delegates' acts from counting, earlier acts included"
		if roots[0].inception == nil {
			held = "this store holds this key's identity_succession, its first line, which offers it as a root of " + what
			effect = "from the handover that makes this key the identity's root, one ordinary statement in its log stops the identity's delegates' acts from counting, earlier acts included, " +
				"and the key is refused from its succession on because the line may have left this store by then"
		}
		title := "refused: this key is an identity's root; it signs only identity statements"
		if roots[0].inception == nil {
			title = "refused: this key signed its succession as an identity's root; it signs only identity statements"
		}
		return &Problem{Slug: "root-ordinary-line", Title: title,
			Class: refusal.Policy, Scope: "this key's log",
			Detail: held + "; a line of kind " + st.Kind +
				" by an identity's root is outside the closed root vocabulary (inception, grants, cuts, describes, anchors, key events): " + effect + "; " + none,
			Next: "sign it with another key (a delegate of the identity with commons publish --as, or a key of its own: commons key new --out <file>)",
			Peer: ids[0], Exit: exitWriterRefused}
	}
	return nil
}

func signedStatements(sts []signed) []*wire.Statement {
	out := make([]*wire.Statement, len(sts))
	for i, s := range sts {
		out[i] = s.st
	}
	return out
}

// scannedRoot is the root whose whole lineage a reader scans for ident, and that lineage's first line: the root of
// the last generation read, when no handover of it was followed (the inception's signer for a fixed-root identity
// or one never recovered; the successor after a recovery). ok is false when the identity is not held, or when its
// last root was itself replaced by a recovery that names no successor (closed): a replaced root's lines outside
// the kept prefix are void and change no answer, so there is nothing to point at.
func (v *view) scannedRoot(ident string) (root, pin string, ok bool) {
	ch, held := recflowChain(viewHeld{v}, ident)
	if !held || len(ch.gens) == 0 {
		return "", "", false
	}
	g := ch.gens[len(ch.gens)-1]
	if g.handover != "" {
		return "", "", false
	}
	return g.root, g.pin, true
}

// rootLinesObj is the reader's pointer (issue #271): the held lines outside the closed root vocabulary signed by the
// root a reader scans for the identity whose inception is ident (scannedRoot). Every one of them reads
// unsupported_root_event, which leaves the identity's acts unknown; nil when there is none, so a sound identity's
// output is unchanged. only, when set, keeps the answer for that key alone (show <key>).
// The vocabulary is the identity's own (identity.InIdentityRootVocabulary): a recoverable-root identity's handover is
// in it, so a complete recovery lists nothing here; a fixed-root identity's handover is not. A root that a recovery
// replaced is not listed: the reader ignores its lines outside the kept prefix, and a prefix holding one voids the
// handover, which leaves that root the one scanned.
func (v *view) rootLinesObj(ident, only string) *Obj {
	root, pin, ok := v.scannedRoot(ident)
	if !ok || (only != "" && root != only) {
		return nil
	}
	var inc *wire.Statement
	if pl, ok := v.r.Statement(ident); ok {
		inc = pl.St
	}
	l := listV{}
	for _, ln := range v.logs.Log(root).View().Lines {
		st := ln.St
		if st.ID == pin || st.Kind == "identity_inception" && st.Seq == 0 || identity.InRootVocabulary(st) ||
			identity.InIdentityRootVocabulary(inc, st) {
			continue
		}
		l = append(l, newObj().set("statement", refV(st.ID)).set("kind", peerV(st.Kind)).set("seq", intV(st.Seq)))
	}
	if len(l) == 0 {
		return nil
	}
	way := "if a line never left the store it was written in, removing it there restores the identity; once another store holds it, treat the identity as one whose root is lost"
	if inc != nil && recflowString(inc.Body, "profile") == wire.RecoverableRootProfile {
		way = "if a line never left the store it was written in, removing it there restores the identity; once another store holds it, a recovery whose last good line is before it restores the identity (commons identity recover)"
	}
	return newObj().set("identity", refV(ident)).set("lines", l).
		set("effect", textV("these lines by the identity's root are outside the closed root vocabulary (inception, grants, cuts, describes, anchors, key events): every reader that holds one reads the identity's acts unknown, earlier acts included")).
		set("recovery", textV(way))
}

// rootLinesFor is rootLinesObj for every identity this store holds that key is the scanned root of: by an inception
// it signed, or by its own identity_succession once a recovery has made it the root.
func (v *view) rootLinesFor(key string) listV {
	roots, err := keyRoots(v.st, key)
	if err != nil {
		return nil
	}
	l := listV{}
	seen := map[string]bool{}
	for _, r := range roots {
		if seen[r.identity] {
			continue
		}
		seen[r.identity] = true
		if o := v.rootLinesObj(r.identity, key); o != nil {
			l = append(l, o)
		}
	}
	return l
}
