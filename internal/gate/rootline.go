package gate

import (
	"bytes"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/wire"
)

// LabelRootOrdinaryLine: hub check, an admitted statement signed by the root of an identity whose inception the
// evaluated set holds, of a kind outside the closed root vocabulary (fixed-root note, "Root vocabulary on the
// pinned I lineage is closed"). Every reader that holds it reads the identity's acts unknown
// (unsupported_root_event). A label only (I8): the hub admits, readers count; it is raised where the mistake can
// still be undone cheaply, before the line spreads.
const LabelRootOrdinaryLine = "identity root: ordinary line"

// rootOf is one identity a signer is a root of by its own first line in the evaluated set: the inception it signed
// (inception set), or its identity_succession for it (a successor root; identity.SuccessionOf).
type rootOf struct {
	identity  string
	inception *wire.Statement // nil for a successor
}

// rootLineLabels labels each admitted candidate that is an ordinary line by an identity's root, over the evaluated
// set. The vocabulary is the identity's own, by its inception's profile (identity.InIdentityRootVocabulary, the
// rule the reader's root walk, show and the writer share): a recoverable-root identity's handover carries no label,
// a fixed-root identity's does. A successor root is known by its own identity_succession, as the writer knows it,
// and its vocabulary is the recoverable root's.
func rootLineLabels(results []Result, cands []int, evaluated map[string][]byte) {
	var roots map[string][]rootOf // signer -> the identities it is a root of, built on first need
	for _, i := range cands {
		r := &results[i]
		if r.Verdict != Admitted || r.st == nil || !r.st.Verified || r.st.Kind == "identity_inception" || identity.InRootVocabulary(r.st) {
			continue
		}
		if roots == nil {
			roots = rootsBySigner(evaluated)
		}
		// A root by its inception and a key that has only offered itself (its succession) are said differently: anyone
		// can sign a succession naming any identity, so the label must not say that key is the identity's root.
		var ids, offered []string
		for _, ro := range roots[r.st.Signer] {
			if ro.inception != nil {
				if !identity.InIdentityRootVocabulary(ro.inception, r.st) {
					ids = append(ids, ro.identity)
				}
			} else if !identity.InRecoverableRootVocabulary(r.st) {
				offered = append(offered, ro.identity)
			}
		}
		if len(ids) > 0 {
			r.label(LabelRootOrdinaryLine, "line "+r.st.ID+" ("+r.st.Kind+") is signed by the root of identity "+strings.Join(ids, ", identity ")+
				": this line stops the identity's delegates' acts from counting (outside the closed root vocabulary); while it has not left this change, dropping it restores the identity")
		}
		if len(offered) > 0 {
			r.label(LabelRootOrdinaryLine, "line "+r.st.ID+" ("+r.st.Kind+") is signed by a key whose first line is its identity_succession for identity "+strings.Join(offered, ", identity ")+
				": if a recovery of that identity names this key, the line stops the identity's delegates' acts from counting from the handover on (outside the closed root vocabulary); "+
				"it changes nothing for an identity that has not named the key, and while it has not left this change, dropping it removes the risk")
		}
	}
}

// rootsBySigner maps each signer of a verified, valid identity inception or identity_succession in lines to the
// identities it is a root of: its inceptions sorted by id, then the identities its successions name, sorted.
func rootsBySigner(lines map[string][]byte) map[string][]rootOf {
	incs, succs := map[string][]rootOf{}, map[string][]rootOf{}
	for _, l := range lines {
		inception := bytes.Contains(l, []byte(`"identity_inception"`))
		if !inception && !bytes.Contains(l, []byte(`"identity_succession"`)) {
			continue
		}
		st, err := wire.ReadStored(l)
		if err != nil {
			continue
		}
		if st.Verified && st.Status == wire.Valid && st.Kind == "identity_inception" && st.Seq == 0 {
			incs[st.Signer] = append(incs[st.Signer], rootOf{identity: st.ID, inception: st})
		} else if id, ok := identity.SuccessionOf(st); ok {
			succs[st.Signer] = append(succs[st.Signer], rootOf{identity: id})
		}
	}
	byID := func(a, b rootOf) int { return strings.Compare(a.identity, b.identity) }
	out := map[string][]rootOf{}
	for _, m := range []map[string][]rootOf{incs, succs} {
		for k, v := range m {
			slices.SortFunc(v, byID)
			out[k] = append(out[k], v...)
		}
	}
	return out
}
