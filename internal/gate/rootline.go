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

// rootLineLabels labels each admitted candidate that is an ordinary line by an identity's root, over the evaluated
// set. The vocabulary is the identity's own, by its inception's profile (identity.InIdentityRootVocabulary, the
// rule the reader's root walk, show and the writer share): a recoverable-root identity's handover carries no label,
// a fixed-root identity's does.
func rootLineLabels(results []Result, cands []int, evaluated map[string][]byte) {
	var roots map[string][]*wire.Statement // signer -> inceptions it signed, built on first need
	for _, i := range cands {
		r := &results[i]
		if r.Verdict != Admitted || r.st == nil || !r.st.Verified || r.st.Kind == "identity_inception" || identity.InRootVocabulary(r.st) {
			continue
		}
		if roots == nil {
			roots = inceptionsBySigner(evaluated)
		}
		var ids []string
		for _, inc := range roots[r.st.Signer] {
			if !identity.InIdentityRootVocabulary(inc, r.st) {
				ids = append(ids, inc.ID)
			}
		}
		if len(ids) == 0 {
			continue
		}
		r.label(LabelRootOrdinaryLine, "line "+r.st.ID+" ("+r.st.Kind+") is signed by the root of identity "+strings.Join(ids, ", identity ")+
			": this line stops the identity's delegates' acts from counting (outside the closed root vocabulary); while it has not left this change, dropping it restores the identity")
	}
}

// inceptionsBySigner maps each signer of a verified, valid identity inception in lines to its inceptions, sorted by id.
func inceptionsBySigner(lines map[string][]byte) map[string][]*wire.Statement {
	out := map[string][]*wire.Statement{}
	for _, l := range lines {
		if !bytes.Contains(l, []byte(`"identity_inception"`)) {
			continue
		}
		st, err := wire.ReadStored(l)
		if err != nil || !st.Verified || st.Status != wire.Valid || st.Kind != "identity_inception" || st.Seq != 0 {
			continue
		}
		out[st.Signer] = append(out[st.Signer], st)
	}
	for _, sts := range out {
		slices.SortFunc(sts, func(a, b *wire.Statement) int { return strings.Compare(a.ID, b.ID) })
	}
	return out
}
