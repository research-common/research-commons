package cli

import (
	"slices"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/wire"
)

// Keep-and-cut (signing-package note §5.1 step 4; recoverable-root note §7.3, RR-29): when a recovery keeps grants
// the owner does not want, the new root R′ cuts them, and no state the store can publish holds the handover without
// those cuts.
//
//   - identity cut --prepare --signer R′ --under <handover package> reads the identity as it would be with that
//     handover held, without appending it: R′ is the root, the kept prefix is the recovery's, and the grant to cut
//     must be one that prefix keeps. The handover package may be signed or not. It writes an ordinary /1 package
//     bound to R′'s log tip; --after <cut package> binds the next cut to the one before it (the cuts chain).
//   - identity handover --complete (or direct signing) takes --cut <package> --cut-signature <file> pairs, checks
//     each cut again against the identity as the handover makes it, and appends the handover and the cuts in one
//     write. A failure of any part appends nothing.
//
// The same reading lets identity cut sign an ordinary cut for a recoverable-root identity once its handover is
// held: the signer must be the current root, and the grant a line of one of the identity's roots that its
// generation's recovery (if any) kept.

// rfCut is one signed cut given to a handover: its package, the envelope read unsigned, and the signed line.
type rfCut struct {
	path string
	st   *wire.Statement
	line []byte
}

// recflowCutFlags checks identity cut's --under and --after before the store is opened: both go with --prepare,
// --after with --under.
func recflowCutFlags(c *Ctx) *Problem {
	_, under := c.Flag("under")
	_, after := c.Flag("after")
	switch {
	case (under || after) && !hasFlag(c, "prepare"):
		name := "under"
		if !under {
			name = "after"
		}
		return conflicting(name, "--"+name+" goes with --prepare", "a cut under a handover is prepared now and appended by the handover's --complete, in one write with it",
			"add --prepare <file> --signer <new root>, or drop --"+name)
	case after && !under:
		return conflicting("after", "--after goes with --under", "it chains this cut after another cut prepared under the same handover", "add --under <handover package>")
	}
	return nil
}

// recflowCutsFlags reads identity handover's --cut / --cut-signature pairs before the store is opened: each cut
// package read, its signature read and verified over the recomputed bytes (exit 2 on any failure), all by one key.
func recflowCutsFlags(c *Ctx) ([]rfCut, *Problem) {
	pkgs, sigs := c.Repeated["cut"], c.Repeated["cut-signature"]
	if len(pkgs) == 0 && len(sigs) == 0 {
		return nil, nil
	}
	switch {
	case hasFlag(c, "prepare"):
		return nil, conflicting("cut", "--cut goes with --complete or direct signing", "the cuts are appended with the handover; preparing the handover appends nothing",
			"prepare the handover alone, then give the cuts to its --complete")
	case len(pkgs) != len(sigs):
		return nil, usage("missing-argument", "each --cut needs its --cut-signature", "give one --cut-signature per --cut, in the same order; nothing was done",
			"option --cut-signature", "commons identity handover --complete <package> --signature <file> --cut <package> --cut-signature <file> …", "")
	}
	var out []rfCut
	for i, path := range pkgs {
		pkg, prob := readJSONFile(path, "option --cut")
		if prob != nil {
			return nil, prob
		}
		st, mm, prob := inspectPackage(pkg, path, "option --cut")
		if prob != nil {
			return nil, prob
		}
		if len(mm) > 0 {
			return nil, mm[0].problem(mm, path, ExitDidNotStart)
		}
		if st.Kind != "identity_cut" {
			return nil, badPackageAt("option --cut", "the --cut package is not a cut", "it prepares a "+st.Kind+"; --cut takes the packages of identity cut --prepare --under", path,
				"give the cut packages prepared under this handover")
		}
		if i > 0 && st.Signer != out[0].st.Signer {
			return nil, badPackageAt("option --cut", "the cuts are signed by different keys", "every cut under a handover is the new root's; this one is by "+st.Signer+", the first by "+out[0].st.Signer, path,
				"give the new root's cuts only")
		}
		sig, prob := readSignature(c, sigs[i], st.Alg)
		if prob != nil {
			prob.Scope = "option --cut-signature"
			return nil, prob
		}
		env := pkg.Members["envelope"].(*canon.Object)
		if why := verifyOver(env, st, sig); why != "" {
			return nil, &Problem{Slug: "signature-does-not-verify", Title: "a cut's signature does not verify over its prepared bytes", Class: refusal.Intrinsic,
				Scope:  "option --cut-signature",
				Detail: "cut " + itoa(i+1) + " (" + path + "), checked over the PAE recomputed from its envelope under signer " + st.Signer + " (" + st.Alg + "): " + why + "; nothing was appended, the handover included",
				Next:   "sign that cut's pae bytes with " + st.Signer + " again (or prepare it and every later cut again), then run again", Peer: sig, Exit: ExitDidNotStart}
		}
		full := &canon.Object{Keys: append(slices.Clone(env.Keys), "sig"), Members: map[string]canon.Value{"sig": canon.String(sig)}}
		for k, v := range env.Members {
			full.Members[k] = v
		}
		out = append(out, rfCut{path: path, st: st, line: canon.Encode(full)})
	}
	return out, nil
}

// rfScope is the identity as identity cut reads it for a recoverable-root identity: its generations (with a
// handover given by --under applied), and the root that administers it in the last one.
type rfScope struct {
	gens  []rfGen
	root  string
	under bool
}

// recflowUnder reads the identity as the handover in the package at path would make it, without appending it: the
// handover's carried recovery judged as every reader judges it, then the generation it ends replaced, and the
// successor's generation added. The package may be signed or not: the cut depends only on the recovery's effect.
func (v *view) recflowUnder(path, ident string) (*rfScope, *Problem) {
	pkg, prob := readJSONFile(path, "option --under")
	if prob != nil {
		return nil, prob
	}
	st, mm, prob := inspectPackage(pkg, path, "option --under")
	if prob != nil {
		return nil, prob
	}
	if len(mm) > 0 {
		return nil, mm[0].problem(mm, path, ExitDidNotStart)
	}
	if p := carriedUnverifiable(st, "option --under", path); p != nil {
		return nil, p
	}
	if st.Kind != kindHandover || recflowString(st.Body, "identity") != ident {
		return nil, badPackageAt("option --under", "the --under package is not a handover of this identity",
			"it prepares a "+st.Kind+" for identity "+recflowString(st.Body, "identity"), path, "give the handover package of identity "+ident)
	}
	ch, gen, prob := v.recflowHandoverGen(ident, st.Signer)
	if prob != nil {
		return nil, prob
	}
	gi, roots, used := ch.rootGeneration(st.Signer)
	cr := st.Carried
	if wire.RecoveryCommitment(cr.Alg, cr.Signer) != gen.commitment {
		return nil, identityRefused("recovery-key-not-committed", "refused: the handover's recovery is not signed by the identity's recovery key in force",
			"every reader voids that handover, so a cut under it would never count", "option --under", "prepare the cuts under the handover of the identity's recovery", path)
	}
	vd := recflowEffect(viewHeld{v}, gen, cr.Signer, cr.Body, used, roots)
	switch {
	case vd.unresolved:
		return nil, identityNotHeld("the handover's recovery cannot be checked here", vd.why, "option --under", "fetch the missing lines, then run again", vd.peer)
	case !vd.complete:
		return nil, identityRefused("recovery-void", "refused: every reader reads the --under handover as void", vd.why, "option --under",
			"a cut under a void handover never counts", vd.peer)
	case vd.eff.successor == "":
		return nil, identityRefused("recovery-closes", "refused: the --under handover closes the identity",
			"a recovery that names no successor leaves no root to cut with; its kept history keeps counting", "option --under", "", path)
	}
	succ, _ := viewHeld{v}.statement(vd.eff.successor)
	gens := slices.Clone(ch.gens[:gi+1])
	last := &gens[gi]
	last.handover, last.lastGood = st.ID, vd.eff.lastGood
	last.keep = recflowKept(viewHeld{v}, last.root, last.pin, vd.eff.lastGood)
	gens = append(gens, rfGen{root: succ.Signer, pin: succ.ID, commitment: vd.eff.next})
	return &rfScope{gens: gens, root: succ.Signer, under: true}, nil
}

// recflowCutScope is identity cut's reading of the identity when it is recoverable-root (or --under is given):
// recov is false for any other identity, which identity cut reads as before.
func (v *view) recflowCutScope(c *Ctx, ident, signer string) (*rfScope, *Problem) {
	if path, ok := c.Flag("under"); ok {
		sc, prob := v.recflowUnder(path, ident)
		if prob != nil {
			return nil, prob
		}
		if signer != sc.root {
			return nil, identityRefused("not-successor-root", "refused: your key is not the new root the handover names",
				"under that handover the identity's root is "+sc.root+"; a cut by any other key does nothing", "option --signer", "prepare the cut with --signer "+sc.root, signer)
		}
		return sc, nil
	}
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok || !ch.recover {
		return nil, nil
	}
	_, cur, prob := v.recflowIdentity(ident)
	if prob != nil {
		return nil, prob
	}
	if signer != cur.root {
		return nil, identityRefused("not-identity-root", "refused: your key is not the identity's current root",
			"the identity's current root is "+cur.root+"; a cut by any other key does nothing (before a handover is held, the new root's cuts are prepared with --under and appended by the handover's --complete)",
			"this key's log", "sign with the current root's key", signer)
	}
	return &rfScope{gens: ch.gens, root: cur.root}, nil
}

// recflowGrantRoot is identity grant's root check. A recoverable-root identity is administered by its current
// root: the inception's key until a handover is held, then the successor each complete recovery names. A root a
// recovery replaced is refused (its new grants are outside the kept prefix, so every reader voids them), and so is
// any grant of a closed or retired identity. Any other identity is read as before (rootOf). The warning is for a
// grant signed while a recovery by the key in force is held and not handed over: unless that recovery's last good
// line is moved, the handover voids the grant.
func (v *view) recflowGrantRoot(ident, signer string) ([]string, *Problem) {
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok || !ch.recover {
		return nil, v.rootOf(ident, signer)
	}
	_, cur, prob := v.recflowIdentity(ident)
	if prob != nil {
		return nil, prob
	}
	if signer != cur.root {
		detail := "the identity's current root is " + cur.root + "; a grant by any other key has no effect"
		next := "sign with the current root's key"
		if ch.roots[signer] {
			detail = "a recovery replaced this key: the identity's current root is " + cur.root + ", and every reader voids a grant the replaced root signs now (it is outside the recovery's kept prefix)"
		}
		return nil, identityRefused("not-identity-root", "refused: your key is not the identity's current root", detail, "this key's log", next, signer)
	}
	if key, ok := v.idnewStoreCommitments()[cur.commitment]; ok {
		lines, other := v.idnewKeyLines(key)
		if rec, _ := heldRecoveryAmong(lines, other, ident); rec != "" {
			return []string{"a recovery of this identity is held and not handed over (" + rec + "): its handover keeps this root's lines up to the recovery's last good line and voids every later one, this grant included; have the new root issue the grant after the handover"}, nil
		}
	}
	return nil, nil
}

// grant checks that grant is a grant of ident by one of the scope's roots, kept by that root's recovery when a
// recovery replaced it: a grant the recovery voids has nothing to cut (exit 1).
func (sc *rfScope) grant(v *view, ident, grant, scope string) *Problem {
	g, ok := v.r.Statement(grant)
	if !ok || g.St.Kind != "identity_grant" {
		return identityNotHeld("the grant is not held here", "no identity_grant with that id is placed in this store", scope,
			"name a grant of this identity (commons show <id>)", grant)
	}
	if recflowString(g.St.Body, "identity") != ident {
		return identityRefused("grant-not-of-identity", "refused: the grant is not this identity's", "it names identity "+recflowString(g.St.Body, "identity"),
			scope, "name a grant of identity "+ident, grant)
	}
	for _, gen := range sc.gens {
		if gen.root != g.St.Signer {
			continue
		}
		if gen.handover != "" && !gen.keep[grant] {
			return identityRefused("grant-voided-by-recovery", "refused: the recovery already voids this grant",
				"the grant is outside the kept prefix of the root the recovery replaces ("+gen.root+", last good line "+orNone(gen.lastGood)+"): every act under it already counts toward nothing, so there is nothing to cut",
				scope, "cut only grants the kept prefix keeps", grant)
		}
		return nil
	}
	return identityRefused("grant-not-of-identity", "refused: the grant is not this identity's", "it is signed by "+g.St.Signer+", which is no root of the identity",
		scope, "name a grant one of the identity's roots signed", grant)
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// recflowCutHead is where a cut goes: after the cut in --after's package (the cuts under one handover chain), else
// the signer's next line.
func (v *view) recflowCutHead(c *Ctx, signer, ident string) (head, *Problem) {
	path, ok := c.Flag("after")
	if !ok {
		return v.nextLine(c, signer, "identity_cut")
	}
	pkg, prob := readJSONFile(path, "option --after")
	if prob != nil {
		return head{}, prob
	}
	st, mm, prob := inspectPackage(pkg, path, "option --after")
	if prob != nil {
		return head{}, prob
	}
	if len(mm) > 0 {
		return head{}, mm[0].problem(mm, path, ExitDidNotStart)
	}
	if st.Kind != "identity_cut" || st.Signer != signer || recflowString(st.Body, "identity") != ident {
		return head{}, badPackageAt("option --after", "the --after package is not a cut of this identity by your key",
			"it prepares a "+st.Kind+" by "+st.Signer, path, "give the cut package prepared just before this one")
	}
	return head{seq: st.Seq + 1, prev: st.ID}, nil
}

// recflowHandoverCuts checks the cuts given to a handover against the identity as the handover makes it: by the
// successor, chained from its log's tip in the order given, each grant kept by the recovery, each last_good a held
// line of the grant's delegate. It returns them as signed lines to append with the handover.
func (v *view) recflowHandoverCuts(cuts []rfCut, ident string, ch *rfChain, gi int, handover string, eff rfEffect) ([]signed, listV, *Problem) {
	if len(cuts) == 0 {
		return nil, nil, nil
	}
	if eff.successor == "" {
		return nil, nil, identityRefused("recovery-closes", "refused: this recovery closes the identity", "a closed identity has no root to cut with; the cuts were not appended, nor the handover",
			"option --cut", "complete the handover without --cut", cuts[0].path)
	}
	h := viewHeld{v}
	succ, _ := h.statement(eff.successor)
	gens := slices.Clone(ch.gens[:gi+1])
	gens[gi].handover, gens[gi].lastGood = handover, eff.lastGood
	gens[gi].keep = recflowKept(h, gens[gi].root, gens[gi].pin, eff.lastGood)
	gens = append(gens, rfGen{root: succ.Signer, pin: succ.ID})
	sc := &rfScope{gens: gens, root: succ.Signer, under: true}
	tips := v.logs.Log(succ.Signer).View().Tips
	if len(tips) != 1 {
		return nil, nil, identityRefused("log-fork", "refused: the new root's log has no single tip here", "the cuts chain from its tip; nothing was appended, the handover included",
			"option --cut", "", succ.Signer)
	}
	tip, _ := h.statement(tips[0])
	at := head{seq: tip.Seq + 1, prev: tip.ID}
	var out []signed
	l := listV{}
	for i, cut := range cuts {
		st := cut.st
		where := "cut " + itoa(i+1) + " (" + cut.path + ")"
		if st.Signer != succ.Signer {
			return nil, nil, identityRefused("cut-not-by-successor", "refused: a cut is not signed by the new root", where+" is signed by "+st.Signer+"; the recovery's new root is "+succ.Signer+"; nothing was appended, the handover included",
				"option --cut", "give the new root's cuts only", st.Signer)
		}
		if recflowString(st.Body, "identity") != ident {
			return nil, nil, identityRefused("grant-not-of-identity", "refused: a cut is not this identity's", where+" names identity "+recflowString(st.Body, "identity")+"; nothing was appended, the handover included",
				"option --cut", "give the cuts prepared under this handover", cut.path)
		}
		if st.Seq != at.seq || st.Prev != at.prev {
			return nil, nil, &Problem{Slug: "stale-prepare", Title: "refused: the cuts do not chain from the new root's log", Class: refusal.Policy, Scope: "option --cut",
				Detail: where + " was prepared at seq " + itoa(int(st.Seq)) + " after " + orNone(st.Prev) + "; in the order given it goes at seq " + itoa(int(at.seq)) + " after " + at.prev +
					"; nothing was appended, the handover included",
				Next: "give the cuts in the order they were prepared; a cut prepared again means preparing every later one again (--after the one before it)", Peer: cut.path, Exit: exitWriterRefused}
		}
		grant := recflowString(st.Body, "grant")
		if prob := sc.grant(v, ident, grant, "option --cut"); prob != nil {
			prob.Detail += "; nothing was appended, the handover included"
			return nil, nil, prob
		}
		if lg := recflowString(st.Body, "last_good"); lg != "" {
			g, _ := v.r.Statement(grant)
			delegate := ""
			if d, ok := g.St.Body.Members["delegate"].(*canon.Object); ok {
				delegate = recflowString(d, "key")
			}
			if l, ok := v.r.Statement(lg); !ok || l.St.Signer != delegate {
				return nil, nil, identityRefused("last-good-other-key", "refused: a cut's last_good is not a held line of the grant's delegate",
					where+" keeps up to "+lg+"; nothing was appended, the handover included", "option --cut", "prepare the cut again", lg)
			}
		}
		read, err := wire.NewIdentityReader().Read(cut.line)
		if err != nil || !read.Verified || read.Status != wire.Valid {
			return nil, nil, badPackageAt("option --cut", "a signed cut does not read valid", where+" reads "+string(read.Status)+"; nothing was appended, the handover included",
				cut.path, "prepare the cut again")
		}
		out = append(out, signed{read, read.Line()})
		l = append(l, newObj().set("statement", refV(read.ID)).set("grant", refV(grant)).set("seq", intV(read.Seq)))
		at = head{seq: read.Seq + 1, prev: read.ID}
	}
	return out, l, nil
}

// recflowCutSigner is the key the cuts given to a handover are signed by ("" when none): the writer locks its log too.
func recflowCutSigner(cuts []rfCut) string {
	if len(cuts) == 0 {
		return ""
	}
	return cuts[0].st.Signer
}

// recflowCutOptions are identity cut's options for a cut under a handover.
var recflowCutOptions = []Flag{
	{Name: "under", Value: "file", Help: "with --prepare: read the identity as the handover in this package (signed or not) would make it, without appending it: the new root it names is the root, and the grant must be one its recovery keeps"},
	{Name: "after", Value: "file", Help: "with --under: chain this cut after the cut in this package (the cuts under one handover chain on the new root's log)"},
}

// recflowCutHelp is the sentence identity cut's help gains.
const recflowCutHelp = " For a " + wire.RecoverableRootProfile + " identity the signer is its current root, and the grant may be one an earlier root signed if that root's recovery kept it (a grant the recovery voids is refused, exit 1: there is nothing to cut). " +
	"Keep-and-cut: before a recovery's handover is held, the new root prepares its cuts with --prepare --signer <new root> --under <handover package> (and --after <the previous cut's package> for each later one); the handover's --complete appends the handover and the cuts in one write."
