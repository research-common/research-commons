package cli

import (
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/keylog"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// Key events through an external-signing package (rc-signing-package/2 §4): revoke --prepare and rotate --prepare
// run the command's whole planning step over the store and write the package instead of signing; --complete checks
// the tips the plan was reviewed against, runs the plan again, and commits only the prepared envelope.
// revoke --complete --escrowed publishes an escrowed revocation over whatever the log has become (§4.3).

// keyEventFlags are the options revoke and rotate gain for a package: --prepare, --signer, --complete, --signature;
// revoke also --escrowed.
var escrowedFlag = Flag{Name: "escrowed", Help: "with --complete, revoke only: publish an escrowed revocation (signed early, kept offline) over whatever your log has become: the tips and the plan are not checked again, the signature and the line are; every line that stops counting is listed"}

// beginKeyEvent reads --prepare / --complete for revoke or rotate (kind revoke_key or rotate_key). With --complete it
// checks the package and the signature (beginExternal) and sets the command's own options from the package's
// envelope, so the command's Prepare and planning step run on exactly the prepared inputs.
func beginKeyEvent(c *Ctx, kind string) *Problem {
	_, esc := c.Flag("escrowed")
	_, comp := c.Flag("complete")
	if esc && !comp {
		return usage("conflicting-options", "--escrowed goes with --complete", "an escrowed revocation is a package completed late; nothing was done",
			"option --escrowed", "prepare the revocation with --prepare, sign it, keep the package and the signature, and complete it with --complete --escrowed", "")
	}
	if esc && kind != "revoke_key" {
		return usage("conflicting-options", "--escrowed applies to a revocation only", "only a revoke_key is meant to be published over a log that moved; nothing was done",
			"option --escrowed", "drop --escrowed", "")
	}
	if !comp {
		if _, prep := c.Flag("prepare"); prep {
			if _, ok := c.Flag("ledger"); ok {
				return conflicting("ledger", "--prepare takes no device", "preparing signs nothing; the device signs the package with key sign --ledger", "drop --ledger and give --signer <key>")
			}
			if _, ok := c.Flag("expect-signer"); ok {
				return conflicting("expect-signer", "--prepare names the signer with --signer", "the signing side refuses any key but the package's signer", "drop --expect-signer")
			}
		}
		return beginExternal(c, kind)
	}
	if esc {
		delete(c.Flags, "escrowed") // beginExternal's allow-list knows nothing of it; kept on the extSign below
	}
	if prob := beginExternal(c, kind); prob != nil {
		return prob
	}
	x := extOf(c)
	x.escrowed = esc
	if esc {
		c.Flags["escrowed"] = ""
	}
	return keyEventFromPackage(c, x)
}

// keyEventFromPackage sets revoke's or rotate's options from a checked key-event package and records its log_tips.
func keyEventFromPackage(c *Ctx, x *extSign) *Problem {
	pkg, prob := readJSONFile(x.complete, "option --complete")
	if prob != nil {
		return prob
	}
	if pkg.Members["format"] != canon.String(SigningPackageFormat2) {
		return badPackage("the package is not for this command", "a key event is packaged as "+SigningPackageFormat2, x.complete, "prepare the key event again with this release")
	}
	for _, v := range pkg.Members["log_tips"].(canon.Array) {
		x.pkgTips = append(x.pkgTips, string(v.(canon.String)))
	}
	x.format = 2
	if id, ok := pkg.Members["statement"].(canon.String); ok {
		x.pkgID = string(id)
	}
	env := x.key.env
	body, _ := env.Members["body"].(*canon.Object)
	str := func(k string) (string, bool) {
		s, ok := body.Members[k].(canon.String)
		return string(s), ok
	}
	set := func(k, v string) { c.Flags[k] = v }
	set("ts", string(env.Members["ts"].(canon.String)))
	// the plan extends the line the package was prepared on: with the tips checked equal, this is the prepared choice
	// (a forked log's tip, or the one tip). A --prev given beside the package must be that line: a key event is never
	// re-placed at --complete, since its place decides what it cuts (§4.2; the deliberate-fork route of an ordinary
	// line does not apply). An escrowed revocation takes its place from the package too.
	if named, ok := c.Flags["prev"]; ok && named != prevOf(env) {
		return usage("conflicting-options", "--prev beside a key-event package must name the line it was prepared on",
			"the package extends "+listOrNone([]string{prevOf(env)})+"; a key event's place decides what it cuts, so it is not moved at --complete; nothing was done",
			"option --prev", "drop --prev, or prepare the key event again with --prev <id>", named)
	}
	if p := prevOf(env); p != "" {
		set("prev", p)
	}
	switch env.Members["kind"] {
	case canon.String("revoke_key"):
		r, _ := str("reason")
		set("reason", r)
		if revokeHard(r) {
			lg, ok := str("last_good")
			if !ok {
				lg = lastGoodNone
			}
			set("last-good", lg)
			if m, ok := env.Members["merges"].(canon.Array); ok && len(m) > 0 {
				var ids []string
				for _, v := range m {
					ids = append(ids, string(v.(canon.String)))
				}
				set("merge", strings.Join(ids, ","))
			}
		}
		if n, ok := str("note"); ok {
			set("note", n)
		}
	case canon.String("rotate_key"):
		s, _ := str("successor")
		set("successor", s)
	}
	return nil
}

// keyEventPrepared records, when preparing, the signer's tips in the view the plan is made from: the package's
// log_tips (§4.1: log_head and log_tips from the same view the plan was made from).
func keyEventPrepared(c *Ctx, lv keylog.View) {
	if x := extOf(c); x != nil && x.prepare != "" {
		x.tips = slices.Clone(lv.Tips)
	}
}

// escrowedPlan is the plan of an escrowed revocation: the package's own place and merges, with the history they
// give over the lines held now (§4.3). The line it extends must be a chained line of the key's log here: a
// revocation whose prev is not held would be appended detached, its effect unlisted, so it is refused (prev-not-held,
// exit 3).
func escrowedPlan(x *extSign, lv keylog.View, chained map[string]*wire.Statement) (revokePlan, *Problem) {
	env := x.key.env
	// published already: completing it again would report a commit that appends nothing, and list the revocation
	// itself among the tips it cuts
	for _, ln := range lv.Lines {
		if x.pkgID != "" && ln.St.ID == x.pkgID {
			return revokePlan{}, &Problem{Slug: "already-held", Title: "refused: this escrowed revocation is already in your log here",
				Class: refusal.Policy, Scope: "this key's log",
				Detail: "the store holds the revocation " + x.pkgID + " that the package carries; nothing was appended",
				Next:   "nothing to do: commons show " + x.pkgID + " shows it", Peer: x.pkgID, Exit: exitWriterRefused}
		}
	}
	plan := revokePlan{h: head{seq: int64(env.Members["seq"].(canon.Int)), prev: prevOf(env)}}
	if m, ok := env.Members["merges"].(canon.Array); ok {
		for _, v := range m {
			plan.merges = append(plan.merges, string(v.(canon.String)))
		}
	}
	for _, id := range append([]string{plan.h.prev}, plan.merges...) {
		if id != "" && chained[id] == nil {
			return plan, &Problem{Slug: "prev-not-held", Title: "the escrowed revocation extends a line that is not a chained line of your log here",
				Class: refusal.Policy, Scope: "this key's log",
				Detail: "the revocation names " + id + " (prev or a merge), which this store does not hold chained; appended here it would be detached and what it cuts could not be listed; nothing was appended",
				Next:   "fetch the key's lines the revocation was signed over, then complete it again", Peer: id, Exit: ExitCouldNot}
		}
	}
	plan.history = map[string]bool{}
	for _, id := range append([]string{plan.h.prev}, plan.merges...) {
		if id == "" {
			continue
		}
		plan.history[id] = true
		for a := range ancestors(id, chained) {
			plan.history[a] = true
		}
	}
	return plan, nil
}

// checkKeyEventTips is §4.2 step 1: the tips of the signer's log held now must be the package's log_tips. A new line,
// a new branch, or a detached line that now chains changes them; each is stale-prepare, exit 1, naming what changed.
// Nothing for --prepare, an escrowed revocation, or a command not completing a package.
func checkKeyEventTips(c *Ctx, lv keylog.View) *Problem {
	x := extOf(c)
	if x == nil || x.complete == "" || x.escrowed {
		return nil
	}
	now := slices.Clone(lv.Tips)
	slices.Sort(now)
	if slices.Equal(now, x.pkgTips) {
		return nil
	}
	var added, gone []string
	for _, t := range now {
		if !slices.Contains(x.pkgTips, t) {
			added = append(added, t)
		}
	}
	for _, t := range x.pkgTips {
		if !slices.Contains(now, t) {
			gone = append(gone, t)
		}
	}
	var what []string
	if len(added) > 0 {
		what = append(what, "new tip "+strings.Join(added, ", "))
	}
	if len(gone) > 0 {
		what = append(what, "no longer a tip: "+strings.Join(gone, ", "))
	}
	return &Problem{Slug: "stale-prepare", Title: "refused: your log's tips are not the ones the key event was reviewed against",
		Class: refusal.Policy, Scope: "this key's log",
		Detail: "the package was prepared against tips " + listOrNone(x.pkgTips) + "; this store holds " + listOrNone(now) + " (" + strings.Join(what, "; ") +
			"); a key event cuts every line outside its history, so a tip the holder did not review would be cut, or kept, unseen; nothing was appended",
		Next: "prepare the key event again over the statements held now and sign the new package; delete the signature file of this one unless you keep it on purpose as an escrowed revocation (a key event signed on an old head, published later, cuts the lines signed since)",
		Peer: strings.Join(added, ","), Exit: exitWriterRefused}
}

func listOrNone(ids []string) string {
	if len(ids) == 0 {
		return "(none)"
	}
	return strings.Join(ids, ", ")
}

// keyEventStaleNote is added to a stale-prepare refusal of a key event: the signature file outlives the refusal.
const keyEventStaleNote = "; delete the signature file of this key event unless you keep it on purpose as an escrowed revocation: a key event signed on an old head, published later by anyone holding the signature, cuts the lines signed since"

// keyEventStale makes a stale-prepare refusal of a key event say what the signature file can still do. The tips
// check (checkKeyEventTips) refuses every moved log first (a new line at the head is a new tip), so this is the
// backstop for the rebuild's own comparison (signExternal), which then only finds a differing body or merges.
func keyEventStale(p *Problem) *Problem {
	if p != nil && p.Slug == "stale-prepare" && !strings.Contains(p.Next, "escrowed") {
		p.Next += keyEventStaleNote
	}
	return p
}

// keyEventSigned signs or prepares the key event d. Preparing, it returns the unsigned statement (signExternal), so
// the plan's effect (the lines that stop counting) is read from the unsigned envelope (§4.1). Completing, it checks
// the rebuilt statement is the prepared envelope (§4.2 step 2); an escrowed revocation is signed at the package's own
// place, whatever the plan would pick now (§4.3). Otherwise it signs with the key or the device (signKeyEvent).
func keyEventSigned(c *Ctx, d wire.Draft, k wire.Key) (signed, *Obj, error) {
	x := extOf(c)
	if x == nil {
		return signKeyEvent(c, d, k)
	}
	h := head{seq: d.Seq, prev: d.Prev}
	if x.escrowed {
		// the prepared envelope is published as signed: its place, merges and body are the package's
		env := x.key.env
		d.Seq, d.Prev = int64(env.Members["seq"].(canon.Int)), prevOf(env)
		d.Merges = nil
		if m, ok := env.Members["merges"].(canon.Array); ok {
			for _, v := range m {
				d.Merges = append(d.Merges, string(v.(canon.String)))
			}
		}
		d.Body = env.Members["body"].(*canon.Object)
		h = head{seq: d.Seq, prev: d.Prev}
	}
	sts, err := signExternal(x.key, h, d.TS, []wire.Draft{d})
	if err != nil {
		if p, ok := err.(*Problem); ok {
			return signed{}, nil, keyEventStale(p)
		}
		return signed{}, nil, err
	}
	if x.prepare != "" {
		// the unsigned statement and its envelope bytes, so revokeCut can read the plan's effect
		sts[0].line = canon.Encode(envelopeOf(sts[0].st))
	}
	return sts[0], nil, nil
}
