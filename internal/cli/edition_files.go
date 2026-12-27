package cli

import (
	"errors"
	"io/fs"
	"slices"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/resolve"
	"github.com/research-common/research-commons/internal/store"
)

func noLocalSelection() *Obj {
	return newObj().set("checked", boolV(false)).set("why", textV("no authorized edition selected; no file check performed"))
}

// localFiles reports possession, not endorsement or an edition's completeness claim.
// Inspect every direct content entry even when an ingest rule cannot be evaluated.
func (v *view) localFiles(rr resourceRef) *Obj {
	e := rr.edition
	if e == nil {
		e, _ = rr.res.Edition(rr.res.Current)
	}
	if e == nil || e.State != resolve.Authorized {
		return noLocalSelection()
	}
	roles := map[string][]string{}
	other := 0
	for _, entry := range e.Members {
		m, ok := entry.(*canon.Object)
		if !ok || m == nil {
			return newObj().set("checked", boolV(false)).set("why", textV("unrecognized edition member; no file check performed"))
		}
		d := bodyString(m, "content")
		if d == "" {
			other++
			continue
		}
		roles[d] = append(roles[d], bodyString(m, "role"))
	}
	problems := listV{}
	counts := map[string]int{}
	for _, d := range sortedMapKeys(roles) {
		f, err := v.st.OpenBlob(store.Digest(d))
		if err == nil {
			f.Close()
			counts["present"]++
			continue
		}
		reason := "unreadable"
		var refusalErr *refusal.Refusal
		if errors.Is(err, fs.ErrNotExist) {
			reason = "missing"
		} else if errors.As(err, &refusalErr) && refusalErr.Reason == store.CorruptBlob {
			reason = "corrupt"
		}
		counts[reason]++
		names := listV{}
		slices.Sort(roles[d])
		for _, r := range slices.Compact(roles[d]) {
			names = append(names, peerV(r))
		}
		problems = append(problems, newObj().set("content", refV(d)).set("roles", names).set("reason", textV(reason)))
	}
	o := newObj().set("checked", boolV(true)).set("edition", refV(e.ID)).set("distinct", intV(len(roles))).set("non_content_entries", intV(other))
	for _, k := range []string{"present", "missing", "corrupt", "unreadable"} {
		o.set(k, intV(counts[k]))
	}
	return o.set("all_listed_content_present", boolV(len(problems) == 0)).set("problems", problems)
}
