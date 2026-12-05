package cli

import "github.com/research-common/research-commons/internal/wire"

// idnewStoreCommitments is the recovery commitment (wire.RecoveryCommitment) of every key with at least one line
// in this store, placed, retained or refused, mapped to that key's signer string. A recovery key must be a key with
// no log (recoverable-root note §7.2: it signs its one statement at seq 0), so a commitment found here is one the
// tool can see is unusable: the root, an earlier root, a successor, a delegate, a key of another identity. The tool
// sees this store only; a key with lines elsewhere is not found.
func (v *view) idnewStoreCommitments() map[string]string {
	out := map[string]string{}
	for _, k := range v.logs.Keys() {
		if lv := v.logs.Log(k).View(); len(lv.Lines) > 0 || len(lv.Retained) > 0 || len(lv.Refused) > 0 {
			out[wire.KeyCommitment(k)] = k
		}
	}
	return out
}

// heldRecoveryAmong returns the id of key's valid identity_recovery of ident at seq 0 when it is among its placed
// lines, and how many other lines of the key the store holds (placed, retained or refused); "" when it holds no such
// recovery. Mid-recovery, between identity recover and identity handover, the key has signed exactly what a recovery
// key signs. With others > 0 it signed something besides (a fork of its log at seq 0, or later lines): readers still
// follow the recovery, so in neither case is it a key that "can never recover" this identity.
func heldRecoveryAmong(lines []*wire.Statement, retainedOrRefused int, ident string) (rec string, others int) {
	for _, st := range lines {
		if rec == "" && st.Status == wire.Valid && st.Kind == kindRecovery && st.Seq == 0 && recflowString(st.Body, "identity") == ident {
			rec = st.ID
		}
	}
	if rec == "" {
		return "", 0
	}
	return rec, len(lines) - 1 + retainedOrRefused
}

// heldOtherLinesNote is appended to a recovery note when the recovery key has other lines here.
func heldOtherLinesNote(others int) string {
	if others == 0 {
		return ""
	}
	return "; this key also has " + itoa(others) + " other line(s) in this store, which a recovery key should not have (readers follow its recovery all the same)"
}

// heldRecoveryNote is the note show and recovery check print instead of the "can never recover" warning when the key
// in force has signed its recovery of the identity (heldRecoveryAmong).
func heldRecoveryNote(ident, rec string) string {
	return "a recovery by this key is held (" + rec + "): the recovery is not complete until the current root signs the handover carrying it " +
		"(commons identity handover --identity " + ident + " --recovery " + rec + "); keep the recovery key's backup until then"
}

// idnewKeyLines is key's placed lines in the view and the number it keeps outside its log (retained or refused).
func (v *view) idnewKeyLines(key string) ([]*wire.Statement, int) {
	lv := v.logs.Log(key).View()
	out := make([]*wire.Statement, 0, len(lv.Lines))
	for _, l := range lv.Lines {
		out = append(out, l.St)
	}
	return out, len(lv.Retained) + len(lv.Refused)
}

// recflowCompletedBy returns the handover that completes recovery rec of identity ident in this view's reading of its
// generations, or "" when none does (not yet handed over, or the handover is void or unresolved).
func (v *view) recflowCompletedBy(ident, rec string) string {
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok {
		return ""
	}
	for _, g := range ch.gens {
		if g.handover == "" {
			continue
		}
		if h, ok := v.r.Statement(g.handover); ok && h.St.Carried != nil && h.St.Carried.ID == rec {
			return g.handover
		}
	}
	return ""
}

// idnewHeldCommitments maps every recovery commitment a recoverable-root identity this store holds has committed to
// (the inception's, and the next of each recovery its generations followed: in force or used) to that identity's id
// (the smallest id when two commit to one). A key behind any of them is reserved for that identity's recovery: it may
// sign one identity_recovery of it, and nothing else should make it a root or commit to it again (recoverable-root
// note §4, §7.2). The walk is the recovery commands' (recflowChain); the store's view only.
func (v *view) idnewHeldCommitments() map[string]string {
	out := map[string]string{}
	for _, k := range v.logs.Keys() {
		for _, l := range v.logs.Log(k).View().Lines {
			st := l.St
			if st.Kind != "identity_inception" || st.Seq != 0 || st.Status != wire.Valid {
				continue
			}
			ch, ok := recflowChain(viewHeld{v}, st.ID)
			if !ok || !ch.recover {
				continue
			}
			for c := range ch.used {
				if id, seen := out[c]; !seen || st.ID < id {
					out[c] = st.ID
				}
			}
		}
	}
	return out
}
