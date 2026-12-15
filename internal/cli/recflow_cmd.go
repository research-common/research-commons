package cli

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// identity succession and identity recover: the first two of the three statements of a recovery
// (recoverable-root note §4, §7.3; signing-package note §5.1 steps 1 and 2, §5.3, §5.4).

var reCommitment = regexp.MustCompile(`^[0-9a-f]{64}$`)

func init() {
	sflags := append(slices.Clone(writerFlags), extFlags...)
	sflags = append(sflags,
		Flag{Name: "identity", Value: "id", Help: "the recoverable-root identity (its inception id) your key is to become the next root of", Check: checkIDFlag})
	Register(&Command{Name: "identity succession", Summary: "sign a successor root's first line: the first step of a recovery",
		Store: true, Writes: true, Flags: sflags, Prepare: prepareIdentitySuccession, Run: identitySuccessionCmd,
		Help: "Signs an identity_succession (rc/2) with --key (or $" + KeyEnv + "), the new root R′ of a " + wire.RecoverableRootProfile + " identity, as the first line of that key's log. " +
			"It is the first of the three statements of a recovery: then the recovery key signs the identity_recovery naming this line (commons identity recover), then the current root signs the handover carrying it (commons identity handover). " +
			"Held alone it changes no answer: R′ is no root until a handover naming it is held. " +
			"It dedicates the key all the same: from this line on the key signs only identity statements, and this store's writers refuse an ordinary statement by it (root-ordinary-line), whether or not a recovery ever names it, " +
			"because a recovery can name this line at any later time and an ordinary statement in the new root's log stops the identity's delegates' acts from counting. The output says so (dedicated). Use a key made for this purpose. " +
			"The key must be fresh (a key with any line in this store is refused, exit 1), and it must not be a key the identity has committed to as a recovery key (RR-31, exit 1). A key that another identity held here commits to as its recovery key is signed with a warning naming that identity: a commitment needs only a key's address, so it is no reason to refuse. " +
			"The identity must be held and be a recoverable-root identity (exit 3 when it is not held, exit 1 when it is not recoverable)." + extHelp})
	rflags := append(slices.Clone(writerFlags), extFlags...)
	rflags = append(rflags,
		Flag{Name: "identity", Value: "id", Help: "the recoverable-root identity (its inception id)", Check: checkIDFlag},
		Flag{Name: "last-good", Value: "id|none", Help: "the current root's last line that keeps counting (its ancestors are kept with it); none keeps only the root's first line. Every other line of the current root stops counting, whenever it was signed", Check: func(v string) error {
			if v == lastGoodNone {
				return nil
			}
			return checkIDFlag(v)
		}},
		Flag{Name: "successor", Value: "key", Help: "the new root R′ (ed25519:<64 hex> or 0x<40 hex>); its identity_succession must be held. Not with --close", Check: func(v string) error {
			if !reGrantee.MatchString(v) {
				return errString("not a key (ed25519: + 64 lowercase hex, or 0x + 40 lowercase hex)")
			}
			return nil
		}},
		Flag{Name: "successor-inception", Value: "id", Help: "the id of R′'s identity_succession (its seq-0 line); default: the one held here", Check: checkIDFlag},
		Flag{Name: "next", Value: "key", Help: "the next recovery key, by its public form: the recovery commits to it (its commitment is computed over the lowercase form). Or --next-commitment", Check: func(v string) error {
			if !reGrantee.MatchString(v) {
				return errString("not a key (ed25519: + 64 lowercase hex, or 0x + 40 lowercase hex)")
			}
			return nil
		}},
		Flag{Name: "next-commitment", Value: "hex", Help: "the next recovery key's commitment (64 lowercase hex), when the key itself is not at hand", Check: func(v string) error {
			if !reCommitment.MatchString(v) {
				return errString("not a commitment (64 lowercase hex)")
			}
			return nil
		}},
		Flag{Name: "close", Help: "name no successor: the identity is closed; its kept history keeps counting, nothing new can be administered"},
		Flag{Name: "backed-up", Help: "confirm that the new root and the next recovery key are backed up (asked at a terminal otherwise): after the recovery key signs, losing them leaves only bad choices"},
		Flag{Name: "discard-prepared", Help: "discard the recovery prepared earlier for this identity and generation, which the recovery key has not signed (an unsigned package binds nobody)"},
	)
	Register(&Command{Name: "identity recover", Summary: "sign the recovery key's one statement: replace or close a recoverable-root identity's root",
		Store: true, Writes: true, Flags: rflags, Prepare: prepareIdentityRecover, Run: identityRecoverCmd,
		Help: "Signs an identity_recovery (rc/2) with the identity's recovery key C, as that key's first and only line: it names the successor root R′ (whose identity_succession must be held), the current root's last good line, and the commitment to the next recovery key; or, with --close, no successor. " +
			"Held alone it changes no answer: the current root's handover carrying it completes the recovery (commons identity handover). " +
			"Before anything is signed, it refuses (exit 1, nothing written) every recovery a reader would read as void: the key's commitment is not the one in force for the identity's current generation (a wrong derivation path, an earlier generation's key), the kept prefix holds a raw key event or a root line outside the vocabulary (RR-19, RR-25), the successor is or was a root (RR-26), the recovery key is or was a root or is the successor (RR-30), the successor is a key the identity has committed to as a recovery key, its own next one included (RR-31), the next commitment repeats a used one (RR-15). " +
			"It also refuses, the same way, a next commitment to a key this store holds a line of (recovery-key-has-log): no reader voids that recovery, but a recovery key signs at seq 0, so the identity would be left with a recovery key that can never recover. With --complete the recovery key has signed already, so the same finding is a warning and the recovery is published. " +
			"And it refuses a new root whose log this store holds any line of beside its identity_succession (successor-has-log, naming the lines): a reader scans the new root's whole log from the handover on, " +
			"so an ordinary statement there, or a line whose earlier lines are not held, leaves the identity's acts unknown, and a key event denies them; a new root is a key made for the purpose that has signed its succession and nothing else. " +
			"Lines that only claim the key and cannot be verified here are not counted. The check sees this store only. With --complete it is a warning, as above. " +
			"It lists every line of the current root that would stop counting and, beside each grant, how many acts held here depend on it. " +
			"A recovery key signs once: with --prepare the package is recorded in this store, and preparing again for the same identity and generation gives back the same package for the same inputs and refuses different ones (exit 1) until --discard-prepared; signing directly with a key file (--key; a device or a typed phrase signs the package, with commons key sign) while a package is recorded is held to the same rule: the recorded inputs go ahead, different ones are refused until --discard-prepared; once the recovery key's statement is held, nothing discards it and no other recovery is prepared. " +
			"Before the recovery key signs it asks for confirmation that the new root and the next recovery key are backed up (--backed-up; refused, exit 2, when it cannot ask)." + extHelp})
}

// recflowPrep is what identity succession and identity recover read before the store is opened.
type recflowPrep struct {
	pubPrep
	identity, lastGood, successor, successorInception, next string
	close, backedUp, discard                                bool
	recovery                                                string // identity handover: the carried recovery's id
	retire                                                  bool   // identity handover --retire-on-rival
	cuts                                                    []rfCut
}

func prepareIdentitySuccession(c *Ctx) *Problem {
	if prob := beginExternal(c, kindSuccession); prob != nil {
		return prob
	}
	f, prob := needFlags(c, "commons identity succession --identity <id>", "identity")
	if prob != nil {
		return prob
	}
	p := &recflowPrep{identity: f["identity"]}
	if prob := prepareCommon(c, &p.pubPrep); prob != nil {
		return prob
	}
	c.Prep = p
	return nil
}

func prepareIdentityRecover(c *Ctx) *Problem {
	if prob := beginExternal(c, kindRecovery); prob != nil {
		return prob
	}
	f, prob := needFlags(c, "commons identity recover --identity <id> --last-good <id|none> (--successor <key> --next <key> | --close)", "identity", "last-good")
	if prob != nil {
		if prob.Scope == "option --last-good" {
			prob.Title = "a recovery needs --last-good"
			prob.Detail = "the current root's lines up to last_good keep counting and every other one stops; the tool does not pick it for you; nothing was done"
			prob.Next = "give --last-good <id> (the current root's last line you vouch for) or --last-good none (keep only its first line)"
		}
		return prob
	}
	p := &recflowPrep{identity: f["identity"], lastGood: f["last-good"]}
	p.successor, _ = c.Flag("successor")
	p.successorInception, _ = c.Flag("successor-inception")
	next, hasNext := c.Flag("next")
	nextC, hasNextC := c.Flag("next-commitment")
	_, p.close = c.Flag("close")
	_, p.backedUp = c.Flag("backed-up")
	_, p.discard = c.Flag("discard-prepared")
	switch {
	case hasNext && hasNextC:
		return conflicting("next-commitment", "give one of --next and --next-commitment", "both name the next recovery key", "drop one of them")
	case p.close && (p.successor != "" || hasNext || hasNextC || p.successorInception != ""):
		return conflicting("close", "--close names no successor", "a closed identity has no next root and no next recovery key", "drop --close, or drop --successor, --successor-inception, --next and --next-commitment")
	case !p.close && p.successor == "":
		return usage("missing-argument", "a recovery names a successor, or closes the identity", "give --successor <key> (with --next <key>), or --close; nothing was done",
			"option --successor", "commons identity recover --identity <id> --last-good <id|none> --successor <key> --next <key>", "")
	case !p.close && !hasNext && !hasNextC:
		return usage("missing-argument", "a recovery that names a successor commits to the next recovery key", "give --next <key> or --next-commitment <hex>; nothing was done",
			"option --next", "generate the next recovery key and back it up first, then give its public form with --next", "")
	case p.discard && hasFlag(c, "complete"):
		return conflicting("discard-prepared", "--discard-prepared does not go with --complete", "completing a package signs nothing new; the option discards a package prepared earlier, before another recovery is prepared or signed", "drop --discard-prepared")
	}
	if hasNext {
		p.next = wire.KeyCommitment(next)
	} else {
		p.next = nextC
	}
	if prob := prepareCommon(c, &p.pubPrep); prob != nil {
		return prob
	}
	c.Prep = p
	return nil
}

func hasFlag(c *Ctx, name string) bool { _, ok := c.Flag(name); return ok }

// recflowIdentity reads the identity for a recovery statement: held, a valid recoverable-root inception, with a
// generation that is current (not closed, retired or unresolved).
func (v *view) recflowIdentity(ident string) (*rfChain, *rfGen, *Problem) {
	pl, ok := v.r.Statement(ident)
	if !ok || pl.St.Kind != "identity_inception" {
		return nil, nil, identityNotHeld("the identity is not held here", "no identity_inception with that id is placed in this store", "option --identity",
			"fetch the identity's inception and every recovery since (pull from its root's store), then run again", ident)
	}
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok {
		return nil, nil, identityRefused("identity-unusable", "refused: the identity's inception is not valid", "it reads "+string(pl.St.Status)+": "+pl.St.Why,
			"option --identity", "check the identity's id", ident)
	}
	if !ch.recover {
		return nil, nil, identityRefused("identity-not-recoverable", "refused: the identity has no recovery key",
			"its inception's profile is "+recflowString(pl.St.Body, "profile")+", not "+wire.RecoverableRootProfile+" with a recovery commitment; no recovery of it is ever read",
			"option --identity", "a fixed-root identity is not recovered: create a new identity", ident)
	}
	cur := ch.current()
	switch {
	case ch.closed:
		return nil, nil, identityRefused("identity-closed", "refused: the identity is closed",
			"a held recovery closed it ("+ch.gens[len(ch.gens)-1].handover+"); nothing new is administered", "option --identity", "", ident)
	case len(ch.retired) > 0:
		return nil, nil, identityRefused("identity-retired", "refused: the identity is retired for good",
			"two complete recoveries of one root differ ("+strings.Join(ch.retired, ", ")+"); no recovery follows (profile rule 5)", "option --identity", "", ident)
	case cur == nil:
		return nil, nil, identityNotHeld("the identity's recoveries cannot be read to their end here",
			"a held handover ("+strings.Join(ch.unresolved, ", ")+") could not be judged: a line it needs is not held, or its recovery key's algorithm is not supported", "option --identity",
			"fetch the missing lines, then run again", ident)
	}
	if prob := v.recflowReaderCommitments(ch, len(ch.gens)-1, true); prob != nil {
		return nil, nil, prob
	}
	return ch, &ch.gens[len(ch.gens)-1], nil
}

// --- identity succession ---------------------------------------------------------------------------------------

// successionDedicated is what identity succession says about the key that signs it (recoverable-root note §7.4): the
// writers refuse an ordinary statement by it from this line on (rootLineRefused), and the holder is told when the
// line is signed, not at the first refusal.
const successionDedicated = "from this line on this key signs only identity statements: this store's writers refuse an ordinary statement by it (authored, holds, retracts and the like), " +
	"whether or not a recovery ever names it, because a recovery can name this line at any later time and one ordinary statement in the new root's log stops the identity's delegates' acts from counting. " +
	"For ordinary statements use another key. Until a handover makes this key the identity's root, sign nothing else with it at all: " +
	"identity recover refuses a new root whose log holds any line beside this one (successor-has-log)"

func identitySuccessionCmd(c *Ctx) (*Obj, int, error) {
	p := c.Prep.(*recflowPrep)
	signer := p.key.Key.Signer()
	wl := lockFor(c, signer)
	defer wl.Unlock()
	v, err := viewOf(c)
	if err != nil {
		return nil, 0, err
	}
	ch, _, prob := v.recflowIdentity(p.identity)
	if prob != nil {
		return nil, 0, prob
	}
	switch {
	case ch.roots[signer]:
		return nil, 0, identityRefused("successor-was-root", "refused: this key is or was a root of the identity",
			"a key is an identity's root at most once (RR-26): a recovery naming it is void", "this key's log", "use a fresh key for the new root (commons key new --out <file>)", signer)
	case ch.used[wire.KeyCommitment(signer)]:
		// The key is not named: it may be a recovery key that has not signed yet, and its address beside the
		// identity is the link the commitment exists to hide (recoverable-root note §4).
		return nil, 0, identityRefused("successor-committed-recovery-key", "refused: the key given is one the identity has committed to as a recovery key",
			"a committed recovery key never becomes the identity's root (RR-31): a recovery naming it is void", "this key's log", "use a fresh key for the new root (commons key new --out <file>)", "")
	}
	if done, out := recflowAlreadyHeld(c, v, signer); done {
		return out, ExitOK, nil
	}
	if prob := v.checkPrepared(c, signer); prob != nil {
		return nil, 0, prob
	}
	if prob := recflowFresh(v, signer, "the new root's first line is its identity_succession (§3.3: its log must be empty)"); prob != nil {
		return nil, 0, prob
	}
	afterHead()
	sts, prob := recflowSign(&p.pubPrep, head{}, kindSuccession, objOf("identity", canon.String(p.identity)))
	if prob != nil {
		return nil, 0, prob
	}
	out := newObj().set("identity", refV(p.identity)).set("successor", refV(signer)).set("succession", refV(sts[0].st.ID)).
		set("dedicated", textV(successionDedicated)).
		set("next", textV("the recovery key signs the recovery naming it: commons identity recover --identity "+p.identity+" --last-good <id|none> --successor "+signer+" --successor-inception "+sts[0].st.ID+" --next <key>"))
	// A key that ANOTHER held identity commits to as its recovery key: a warning, not a refusal, because a commitment
	// needs only the key's address (recoverable-root note §7.2). The identity's own commitments are refused above:
	// those are its own statements, and no stranger can make one.
	if other, ok := v.idnewHeldCommitments()[wire.KeyCommitment(signer)]; ok && other != p.identity {
		out.set("warnings", texts("the identity "+other+" held here commits to this key as its recovery key (in force, or used by a recovery). "+
			"If that identity is yours, this succession is the key's first line, and this store's writers will not sign a recovery by a key with a line: use a fresh key for the new root (commons key new --out <file>) and keep the recovery key for its recovery. "+
			"If it is not yours, nothing follows for this identity: a commitment needs only a key's address, not its holder's consent"))
	}
	noteLock(out, wl)
	return commitUnit(c, out, "publish", sts, nil, "", head{})
}

// recflowFresh refuses a key whose log holds any line here: a recovery statement is its key's seq-0 line.
func recflowFresh(v *view, signer, why string) *Problem {
	lv := v.logs.Log(signer).View()
	n := len(lv.Lines) + len(lv.Retained) + len(lv.Refused)
	if n == 0 {
		return nil
	}
	held := ""
	if len(lv.Lines) > 0 {
		held = lv.Lines[0].St.ID
	}
	return &Problem{Slug: "stale-prepare", Title: "refused: this key already has a line here", Class: refusal.Policy, Scope: "this key's log",
		Detail: "this store holds " + itoa(n) + " line(s) of this key (" + held + "); " + why + "; nothing was signed or appended",
		Next:   "use a fresh key; for a recovery key, a held line is a recovery it already signed: complete that one (commons identity handover)", Peer: held, Exit: exitWriterRefused}
}

// recflowAlreadyHeld is --complete of a seq-0 recovery statement this store already holds, byte for byte the same
// statement: it changes nothing (RR-07) and says so.
func recflowAlreadyHeld(c *Ctx, v *view, signer string) (bool, *Obj) {
	x := extOf(c)
	if x == nil || x.key.env == nil {
		return false, nil
	}
	st, err := wire.CheckUnsigned(x.key.env)
	if err != nil {
		return false, nil
	}
	pl, ok := v.r.Statement(st.ID)
	if !ok || pl.St.Signer != signer {
		return false, nil
	}
	return true, newObj().set("statement", refV(st.ID)).set("kind", peerV(st.Kind)).set("signer", refV(signer)).set("committed", boolV(false)).
		set("already_held", boolV(true)).set("note", textV("this statement is already held here: signing the same package again gives the same statement, and completing it again changes nothing"))
}

// recflowSign signs one recovery statement at h: rc/2, crit [x_identity_v1], the marker, no actor.
func recflowSign(p *pubPrep, h head, kind string, body *canon.Object) ([]signed, *Problem) {
	d := recoveryDraft(kind, h.seq, h.prev, p.ts, body)
	sts, err := signAll(p.key.Key, h, p.ts, []wire.Draft{d})
	if err != nil {
		return nil, writeRefused(err)
	}
	return sts, nil
}

// --- identity recover ------------------------------------------------------------------------------------------

func identityRecoverCmd(c *Ctx) (*Obj, int, error) {
	p := c.Prep.(*recflowPrep)
	signer := p.key.Key.Signer()
	wl := lockFor(c, signer)
	defer wl.Unlock()
	v, err := viewOf(c)
	if err != nil {
		return nil, 0, err
	}
	h := viewHeld{v}
	ch, cur, prob := v.recflowIdentity(p.identity)
	if prob != nil {
		return nil, 0, prob
	}
	if wire.KeyCommitment(signer) != cur.commitment {
		// Neither the key given nor its commitment is printed: it may be another identity's unused recovery key,
		// and its address or commitment beside this refusal ties it to that identity (recoverable-root note §4).
		return nil, 0, identityRefused("recovery-key-not-committed", "refused: the key given is not the identity's recovery key in force",
			"the identity's current generation commits to "+cur.commitment+
				"; the key given has another commitment, and a recovery signed by any other key is void (a wrong derivation path, an earlier generation's recovery key, a different key)",
			"option --signer", "sign with the recovery key whose commitment was recorded at setup (or at the last recovery); recovery check --identity <I> compares a key with the commitment in force", "")
	}
	// the recovery key's log: empty, or holding exactly this statement (completing it again changes nothing)
	if done, out := recflowAlreadyHeld(c, v, signer); done {
		return out, ExitOK, nil
	}
	if prob := recflowFresh(v, signer, "a recovery key signs one statement, its identity_recovery, at seq 0; the held line is a second recovery by the same key"); prob != nil {
		return nil, 0, prob
	}
	// A successor that every reader voids whatever its first line says (the recovery key itself, RR-30; a key that is
	// or was a root, RR-26; a committed recovery key, RR-31) is refused exit 1 before the store is asked for that
	// first line: its absence is not what is wrong (exit 3 would send the user to have the key sign a succession).
	if !p.close && p.successor != "" {
		probe := objOf("identity", canon.String(p.identity), "last_good", canon.Null{},
			"successor", objOf("inception", canon.String(""), "key", canon.String(p.successor)), "next", commitmentsValue(p.next))
		if vd := recflowEffect(noLines{h}, cur, signer, probe, ch.used, ch.roots); !vd.complete && !vd.unresolved {
			return nil, 0, identityRefused("recovery-void", "refused: every reader reads this recovery as void", vd.why, "this recovery",
				"change the recovery's inputs (recoverable-root note §7.3: which last good line to name)", vd.peer)
		}
	}
	// The next recovery key must be a key with no log (recoverable-root note §7.2), as identity new --recovery
	// requires of the first: it signs its one statement at seq 0. No reader voids a recovery for this (a reader
	// cannot know which key a commitment hides), so the recovery would complete and leave the identity with a
	// recovery key that can never recover, at the cost of this key's one signature. Asked after the void checks
	// above, so a commitment the identity has used (RR-15) or the successor's own (RR-31) keeps its own refusal.
	//
	// With --complete the recovery key has signed already, and it signs once: refusing now would leave the owner
	// with a signed recovery this tool will not publish and no second one to sign (a different recovery by the same
	// key retires the identity, rule 5). So the completed recovery is published with a warning instead. This is
	// reached only when the key got its line between --prepare, which refuses, and --complete.
	var nextWarn string
	if prob := v.recflowCheckNext(p.next); prob != nil {
		if x := extOf(c); x == nil || x.key.env == nil {
			return nil, 0, prob
		}
		nextWarn = "the next commitment is the commitment to " + prob.Peer + ", a key this store now holds a line of: a recovery key signs its one statement at seq 0, " +
			"so after this recovery the identity has no recovery key that works. The recovery key has signed, and it signs once, so this recovery is completed all the same: " +
			"once it is handed over, a stolen or lost root cannot be replaced, and the identity's holder should plan for that (cut and re-grant under a new identity while the root is still held)"
	}
	body, prob := v.recflowRecoveryBody(p)
	if prob != nil {
		return nil, 0, prob
	}
	vd := recflowEffect(h, cur, signer, body, ch.used, ch.roots)
	switch {
	case vd.unresolved:
		return nil, 0, identityNotHeld("the recovery cannot be checked here", vd.why, "this recovery", "fetch the missing lines, then run again", vd.peer)
	case !vd.complete:
		return nil, 0, identityRefused("recovery-void", "refused: every reader reads this recovery as void", vd.why, "this recovery",
			"change the recovery's inputs (recoverable-root note §7.3: which last good line to name)", vd.peer)
	}
	// The new root must be a key with nothing in its log but its succession (recoverable-root note §4: "R′ must be a
	// fresh key"). A reader scans the root in force over its whole log from that line (rootScans), so a line already
	// there is judged from the handover on: an ordinary statement or one whose ancestry is not held leaves the
	// identity's acts unknown, a key event or a line the key's log refuses denies them, and only a further recovery repairs it. No reader voids the
	// recovery for this, so it is asked here, before the recovery key's one signature. With --complete the key has
	// signed already: a warning, for the reason given at the next-key check above.
	var succWarn string
	if !p.close && recflowSuccessorCheck {
		if extra := v.recflowSuccessorLines(p.successor, vd.eff.successor); len(extra) > 0 {
			if x := extOf(c); x == nil || x.key.env == nil {
				return nil, 0, identityRefused("successor-has-log", "refused: the new root's log holds lines beside its succession",
					"this store holds "+recflowLineList(extra)+" by "+p.successor+" beside its identity_succession "+vd.eff.successor+
						". From the handover on a reader scans the new root's whole log from its succession: an ordinary statement there, or a line whose earlier lines are not held, leaves the identity's acts unknown, "+
						"and a key event, or a line the key's log refuses, denies them. The recovery would complete all the same and spend the recovery key's one signature on it",
					"option --successor", "make a key for this purpose (commons key new), have it sign its succession and nothing else (commons identity succession --identity "+p.identity+"), and name it as --successor", extra[0])
			}
			succWarn = recflowSuccessorWarning(p.successor, vd.eff.successor, extra) +
				" The recovery key has signed, and it signs once, so this recovery is completed all the same"
		}
	}
	if prob := v.checkPrepared(c, signer); prob != nil {
		return nil, 0, prob
	}
	keep := recflowKept(h, cur.root, cur.pin, vd.eff.lastGood)
	stop := v.recflowStopListing(p.identity, recflowStopCounting(h, cur.root, keep))
	var warns []string
	tipNote := v.recflowLastGoodNote(cur.root, vd.eff.lastGood)
	if tipNote != "" {
		warns = append(warns, tipNote)
	}
	if nextWarn != "" {
		warns = append(warns, nextWarn)
	}
	if succWarn != "" {
		warns = append(warns, succWarn)
	}
	gen := len(ch.gens) - 1
	x := extOf(c)
	completing := x != nil && x.key.env != nil
	var rec *recflowRecord
	if preparing(c) {
		r, out, prob := recflowPrepared(c, p, gen, cur.pin, signer, body)
		if prob != nil || out != nil {
			return out, ExitOK, probErr(prob)
		}
		rec = r
	}
	// signing directly (--key: a device or a typed phrase signs the package, with key sign) is held to the same
	// one-prepared-recovery rule
	var discarded string
	if !preparing(c) && !completing {
		d, prob := recflowDirect(c, p, gen, cur.pin, signer, body)
		if prob != nil {
			return nil, 0, prob
		}
		discarded = d
	}
	// before the recovery key signs: the backup confirmation, and the listing confirmed when last_good is not a tip
	if !completing {
		if !p.close && !p.backedUp {
			if prob := askConfirm(c, "The recovery key signs once. Are the new root ("+p.successor+") and the next recovery key backed up, from the backup and not from memory? (yes/no) ",
				"backup-not-confirmed", "the new root and the next recovery key are not confirmed backed up",
				"after the recovery key signs, losing the new root leaves only bad choices (publish anyway and freeze the identity, or sign a second, different recovery); nothing was signed or written",
				"option --backed-up", "back them up and check the backup, then run again with --backed-up"); prob != nil {
				return nil, 0, prob
			}
		}
		if tipNote != "" && c.Env != nil && c.Env.Interactive {
			if prob := askConfirm(c, recflowStopPrompt(stop, tipNote), "recovery-not-confirmed", "the recovery was not confirmed",
				"the lines listed would stop counting; nothing was signed or written", "option --last-good", "run again with the last good line you mean"); prob != nil {
				return nil, 0, prob
			}
		}
	}
	afterHead()
	sts, prob := recflowSign(&p.pubPrep, head{}, kindRecovery, body)
	if prob != nil {
		return nil, 0, prob
	}
	out := newObj().set("identity", refV(p.identity)).set("generation", intV(int64(gen))).set("commitment_in_force", refV(cur.commitment)).
		set("recovery", refV(sts[0].st.ID))
	if p.close {
		out.set("successor", textV("none: the identity is closed"))
	} else {
		out.set("successor", refV(p.successor)).set("successor_inception", refV(string(body.Members["successor"].(*canon.Object).Members["inception"].(canon.String)))).
			set("next_commitment", refV(p.next))
	}
	if vd.eff.lastGood == "" {
		out.set("last_good", textV("none: only the root's first line is kept"))
	} else {
		out.set("last_good", refV(vd.eff.lastGood))
	}
	out.set("stop_counting", stop)
	if len(warns) > 0 {
		out.set("warnings", texts(warns...))
	}
	out.set("signs_once", textV("this key signs one recovery: if this one is not completed, destroy the signature file and every copy, on the offline machine too"))
	if !preparing(c) {
		out.set("next", textV("the current root signs the handover carrying it: commons identity handover --identity "+p.identity+" --recovery "+sts[0].st.ID))
	}
	noteLock(out, wl)
	if discarded != "" {
		out.set("discarded_prepared", peerV(discarded))
	}
	res, code, rerr := commitUnit(c, out, "publish", sts, nil, "", head{})
	if _, dry := c.Flag("dry-run"); rerr == nil && discarded != "" && !dry {
		// the recovery just committed replaces the discarded one's record; the held line now refuses any other
		os.Remove(recflowRecordPath(c, p.identity, gen))
	}
	if rerr == nil && rec != nil {
		if prob := rec.write(c, x.prepare); prob != nil {
			os.Remove(x.prepare)
			return nil, 0, prob
		}
	}
	return res, code, rerr
}

// recflowSuccessorCheck is off only in the test that shows what the refusal prevents (the mutation check).
var recflowSuccessorCheck = true

// recflowSuccessorLines returns the ids of the lines this store holds by successor beside its succession succID,
// sorted: placed lines (a line vouched for by a verified line of the key among them) and lines its log refuses. These
// are the authenticated lines a reader's root scan reads. A line that only claims the key and cannot be verified here
// (retained) is not counted: no reader scans it, and anyone could deliver one to block a recovery.
func (v *view) recflowSuccessorLines(successor, succID string) []string {
	lv := v.logs.Log(successor).View()
	var out []string
	for _, l := range lv.Lines {
		if l.St.ID != succID {
			out = append(out, l.St.ID)
		}
	}
	for _, r := range lv.Refused {
		if r.St.ID != succID {
			out = append(out, r.St.ID)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// recflowLineList names up to three line ids and counts the rest.
func recflowLineList(ids []string) string {
	if len(ids) == 1 {
		return "the line " + ids[0]
	}
	if len(ids) <= 3 {
		return "the lines " + strings.Join(ids, ", ")
	}
	return "the lines " + strings.Join(ids[:3], ", ") + " and " + itoa(len(ids)-3) + " more"
}

// recflowSuccessorWarning is what identity recover --complete and identity handover say when the new root's log holds
// lines beside its succession: by then the recovery key has signed, so it is said and not refused. It names the
// lines, what a reader does with them, where to look, and the way back.
func recflowSuccessorWarning(successor, succID string, extra []string) string {
	return "the new root " + successor + " has " + recflowLineList(extra) + " in this store beside its identity_succession " + succID +
		": from the handover on a reader scans the new root's whole log, so an ordinary statement there, or a line whose earlier lines are not held, leaves the identity's acts unknown, and a key event, or a line the key's log refuses, denies them. " +
		"After the handover, commons show <identity> says what the identity reads; if its acts no longer count, what restores it is a further recovery, replacing this root, whose last good line is before the line " +
		"(--last-good none when the line follows the succession directly), which uses the next recovery key."
}

// recflowCheckNext refuses a next commitment that matches a key this store holds a line of: the identity's root or
// an earlier root, a delegate, a key of another identity (idnewCheckCommitment's rule for the commitment a recovery
// writes). nil when next is "" (--close names none). The key is named: it has a log here, so nothing is disclosed.
func (v *view) recflowCheckNext(next string) *Problem {
	if next == "" {
		return nil
	}
	key, ok := v.idnewStoreCommitments()[next]
	if !ok {
		return nil
	}
	return identityRefused("recovery-key-has-log", "refused: the next recovery key already has a log",
		"the next commitment is the commitment to "+key+", a key this store holds a line of; a recovery key signs its one statement at seq 0, so a key with any line can never recover: "+
			"from this recovery on the identity would have no recovery key that works, and the recovery key in force signs once",
		"option --next", idnewGetCommitment+" (a key that has signed nothing), then run again with it as --next or --next-commitment", key)
}

// probErr is a *Problem as an error, nil for nil (a nil *Problem in an error interface is not nil).
func probErr(p *Problem) error {
	if p == nil {
		return nil
	}
	return p
}

// recflowRecoveryBody builds the recovery body from the options: identity, last_good, and either the successor
// (key, inception) and next, or successor null.
func (v *view) recflowRecoveryBody(p *recflowPrep) (*canon.Object, *Problem) {
	var lg canon.Value = canon.Null{}
	if p.lastGood != lastGoodNone {
		if _, ok := v.r.Statement(p.lastGood); !ok {
			return nil, identityNotHeld("the --last-good line is not held here", "the kept prefix cannot be checked against the root's log", "option --last-good",
				"pull the root's lines, then run again (or --last-good none to keep only its first line)", p.lastGood)
		}
		lg = canon.String(p.lastGood)
	}
	if p.close {
		return objOf("identity", canon.String(p.identity), "last_good", lg, "successor", canon.Null{}), nil
	}
	inc := p.successorInception
	if inc == "" {
		lv := v.logs.Log(p.successor).View()
		for _, l := range lv.Lines {
			if l.St.Seq == 0 && l.St.Kind == kindSuccession && recflowString(l.St.Body, "identity") == p.identity {
				inc = l.St.ID
			}
		}
		if inc == "" {
			return nil, identityNotHeld("the successor's identity_succession is not held here",
				"a recovery names the new root's first line by id, and the store must hold it to check it", "option --successor",
				"have the new root sign it first (commons identity succession --identity "+p.identity+"), then run again", p.successor)
		}
	}
	return objOf("identity", canon.String(p.identity), "last_good", lg,
		"successor", objOf("inception", canon.String(inc), "key", canon.String(p.successor)),
		"next", commitmentsValue(p.next)), nil
}

// recflowStopListing lists each line of the current root that would stop counting and, beside each grant, how many
// acts held here depend on it.
func (v *view) recflowStopListing(ident string, stop []*wire.Statement) listV {
	acts := map[string]int{}
	for _, pl := range v.r.All() {
		if a := pl.St.Actor; a != nil && a.Identity == ident {
			acts[a.Grant]++
		}
	}
	l := listV{}
	for _, st := range stop {
		o := newObj().set("statement", refV(st.ID)).set("seq", intV(st.Seq)).set("kind", peerV(st.Kind))
		if st.Kind == "identity_grant" {
			o.set("acts_held", intV(int64(acts[st.ID])))
		}
		l = append(l, o)
	}
	return l
}

// recflowLastGoodNote is "" when last_good is a tip of the root's log, else what naming it does (recoverable-root
// note §7.3, "which last good line to name"): the writer lists and asks, it does not refuse.
func (v *view) recflowLastGoodNote(root, lastGood string) string {
	tips := v.logs.Log(root).View().Tips
	if lastGood != "" && slices.Contains(tips, lastGood) {
		return ""
	}
	return "last_good is not a tip of the current root's log: every later line of it stops counting, the owner's own later grants and every act under them included (RR-29); when the unwanted lines are grants, keeping them and cutting them keeps the owner's history whole"
}

func recflowStopPrompt(stop listV, note string) string {
	var b strings.Builder
	b.WriteString(note + "\nThese lines of the current root would stop counting:\n")
	for _, e := range stop {
		o := e.(*Obj)
		b.WriteString("  " + strings.TrimSpace(o.text(0)) + "\n")
	}
	b.WriteString("Sign this recovery? (yes/no) ")
	return b.String()
}

// askConfirm asks a yes/no question at a terminal: nil on yes; a usage refusal (exit 2) on anything else or
// when it cannot ask.
func askConfirm(c *Ctx, prompt, slug, title, detail, scope, next string) *Problem {
	if c.Env == nil || !c.Env.Interactive || c.Env.Stdin == nil {
		return usage(slug, title+" (and it cannot be asked here: standard input is not a terminal)", detail, scope, next, "")
	}
	if c.Env.Stderr != nil {
		io.WriteString(c.Env.Stderr, prompt)
	}
	line, _ := bufio.NewReader(io.LimitReader(c.Env.Stdin, 64)).ReadString('\n')
	if strings.TrimSpace(strings.ToLower(line)) == "yes" {
		return nil
	}
	return usage(slug, title, detail, scope, next, "")
}

// --- the prepared recovery's record (signing-package note §5.4) -------------------------------------------------

// recflowRecordDir is where a store records the recovery prepared for each identity and generation. It is local to
// the store: never pushed or pulled, and a store rebuilt from its published statements has none (an unsigned
// package binds nobody).
func recflowRecordDir(c *Ctx) string {
	return filepath.Join(c.Store.Root(), store.LocalDir, "recovery-prepared")
}

// recflowRecord is one prepared recovery: the identity, the generation (and its root's first line, so a record of
// an earlier generation never matches), the inputs that fix the recovery's effect, and the package's bytes.
type recflowRecord struct {
	path   string
	inputs *canon.Object
	pkg    []byte
}

func recflowRecordPath(c *Ctx, ident string, gen int) string {
	return filepath.Join(recflowRecordDir(c), ident+"."+itoa(gen)+".json")
}

// recflowInputs are the inputs a recorded recovery is compared on: everything in the statement but its ts.
func recflowInputs(gen int, pin, signer string, body *canon.Object) *canon.Object {
	return objOf("generation", canon.Int(gen), "pin", canon.String(pin), "signer", canon.String(signer), "body", body)
}

// recflowPrepared applies the one-prepared-recovery rule before a recovery is prepared: with a record for this
// identity and generation, the same inputs give back the recorded package (out set, nothing signed) and different
// ones are refused unless --discard-prepared. rec is the record to write once the package is written.
func recflowPrepared(c *Ctx, p *recflowPrep, gen int, pin, signer string, body *canon.Object) (rec *recflowRecord, out *Obj, prob *Problem) {
	path := recflowRecordPath(c, p.identity, gen)
	in := recflowInputs(gen, pin, signer, body)
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, nil, failed(err, "store", false, "check the store's local directory, then run again")
	default:
		v, perr := canon.Parse(bytes.TrimRight(b, "\n"))
		o, ok := v.(*canon.Object)
		if perr != nil || !ok {
			return nil, nil, failed(errors.New("the prepared recovery's record is unreadable: "+path), "store", false, "move the record aside, then run again")
		}
		rpkg, _ := o.Members["package"].(*canon.Object)
		rprep, _ := o.Members["prepared"].(canon.String)
		same := bytes.Equal(canon.Encode(o.Members["inputs"]), canon.Encode(in))
		switch {
		case same && rpkg != nil:
			x := extOf(c)
			if prob := writeNewFileMode(x.prepare, append(canon.Encode(rpkg), '\n'), 0o600, "option --prepare", "package-exists", "a package is never overwritten"); prob != nil {
				return nil, nil, prob
			}
			st, _ := wire.CheckUnsigned(rpkg.Members["envelope"].(*canon.Object))
			res := newObj().set("prepared", peerV(x.prepare)).set("format", textV(SigningPackageFormat2)).set("statement", refV(st.ID)).
				set("kind", peerV(kindRecovery)).set("signer", refV(signer)).set("summary", rawV{rpkg.Members["summary"]}).
				set("recorded", peerV(string(rprep))).set("committed", boolV(false)).
				set("note", textV("this identity's recovery for this generation was prepared before with the same inputs: this is that package, byte for byte (its ts included), so the recovery key never signs two different recoveries"))
			return nil, res, nil
		case !p.discard:
			return nil, nil, identityRefused("recovery-already-prepared", "refused: another recovery is prepared for this identity and generation",
				"a recovery package with other inputs was prepared at "+string(rprep)+" and recorded in this store; the recovery key signs one recovery, and two different signed ones retire the identity for good if both reach a handover",
				"option --prepare", "complete the recorded package, or, if the recovery key has NOT signed it, run again with --discard-prepared (and destroy that package)", string(rprep))
		}
	}
	return &recflowRecord{path: path, inputs: in}, nil, nil
}

// recflowDirect applies the one-prepared-recovery rule to a recovery signed directly: with a package recorded for
// this identity and generation whose inputs differ, the recovery key is about to sign a second, different
// recovery while the first may already be signed on another machine, so it is refused unless --discard-prepared.
// The same inputs go ahead (the same effect: RR-07 and rule 5 compare effects, not ids). discarded is the
// recorded package's path when the option set it aside.
func recflowDirect(c *Ctx, p *recflowPrep, gen int, pin, signer string, body *canon.Object) (discarded string, prob *Problem) {
	path := recflowRecordPath(c, p.identity, gen)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", failed(err, "store", false, "check the store's local directory, then run again")
	}
	v, perr := canon.Parse(bytes.TrimRight(b, "\n"))
	o, ok := v.(*canon.Object)
	if perr != nil || !ok {
		return "", failed(errors.New("the prepared recovery's record is unreadable: "+path), "store", false, "move the record aside, then run again")
	}
	rprep, _ := o.Members["prepared"].(canon.String)
	if bytes.Equal(canon.Encode(o.Members["inputs"]), canon.Encode(recflowInputs(gen, pin, signer, body))) {
		return "", nil
	}
	if !p.discard {
		return "", identityRefused("recovery-already-prepared", "refused: another recovery is prepared for this identity and generation",
			"a recovery package with other inputs was prepared at "+string(rprep)+" and recorded in this store; the recovery key signs one recovery, and two different signed ones retire the identity for good if both reach a holder of the current root",
			"this recovery", "complete the recorded package, or sign this recovery with the recorded inputs, or, if the recovery key has NOT signed that package, run again with --discard-prepared (and destroy that package)", string(rprep))
	}
	return string(rprep), nil
}

// write records the package just written to pkgPath (the record replaces a discarded one).
func (r *recflowRecord) write(c *Ctx, pkgPath string) *Problem {
	b, err := os.ReadFile(pkgPath)
	if err != nil {
		return failed(err, "option --prepare", false, "run again")
	}
	v, err := canon.Parse(bytes.TrimRight(b, "\n"))
	if err != nil {
		return failed(err, "option --prepare", false, "run again")
	}
	abs, _ := filepath.Abs(pkgPath)
	rec := objOf("inputs", r.inputs, "package", v, "prepared", canon.String(abs))
	// 0700 / 0600: the record names the package of a recovery that may be signed and not yet published, which is as
	// sensitive as the recovery key (recoverable-root note §7.3)
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return failed(err, "store", false, "check the store's directory, then run again")
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, append(canon.Encode(rec), '\n'), 0o600); err != nil {
		return failed(err, "store", false, "check free space, then run again")
	}
	if err := os.Rename(tmp, r.path); err != nil {
		os.Remove(tmp)
		return failed(err, "store", false, "run again")
	}
	return nil
}

// recoveryFlagsFromPackage sets a recovery command's options from its package's body at --complete, so the
// command builds the same statement again (signExternal compares it byte for byte with the package's envelope).
func recoveryFlagsFromPackage(st *wire.Statement, set func(k, v string)) {
	b := st.Body
	set("identity", recflowString(b, "identity"))
	switch st.Kind {
	case kindRecovery:
		lg, succ, inc, _ := recoveryFields(b)
		if s, ok := lg.(canon.String); ok {
			set("last-good", string(s))
		} else {
			set("last-good", lastGoodNone)
		}
		if s, ok := succ.(canon.String); ok {
			set("successor", string(s))
			set("successor-inception", string(inc.(canon.String)))
			if no, ok := b.Members["next"].(*canon.Object); ok {
				if a, ok := no.Members["commitments"].(canon.Array); ok && len(a) == 1 {
					c, _ := a[0].(canon.String)
					set("next-commitment", string(c))
				}
			}
		} else {
			set("close", "")
		}
	case kindHandover:
		if st.Carried != nil {
			set("recovery", st.Carried.ID)
		}
	}
}

// --- identity handover -----------------------------------------------------------------------------------------

func init() {
	hflags := append(slices.Clone(writerFlags), extFlags...)
	hflags = append(hflags,
		Flag{Name: "identity", Value: "id", Help: "the recoverable-root identity (its inception id); your key must be its current root", Check: checkIDFlag},
		Flag{Name: "recovery", Value: "id", Help: "the identity_recovery the handover carries: signed by the identity's recovery key and held here", Check: checkIDFlag},
		Flag{Name: "retire-on-rival", Help: "append even when another complete handover of this root with a different effect is held: the identity is then retired for good (profile rule 5)"},
		Flag{Name: "cut", Value: "file", Repeat: true, Help: "keep-and-cut: a cut package the new root prepared with identity cut --prepare --under <this handover's package>, in the order prepared; appended with the handover in one write (repeatable)"},
		Flag{Name: "cut-signature", Value: "file", Repeat: true, Help: "the new root's signature over the matching --cut package's pae bytes (one per --cut, same order)"},
	)
	Register(&Command{Name: "identity handover", Summary: "sign the current root's handover carrying a signed recovery: complete a recovery",
		Store: true, Writes: true, Flags: hflags, Prepare: prepareIdentityHandover, Run: identityHandoverCmd,
		Help: "Signs an identity_handover (rc/2) with the identity's current root, carrying the whole signed identity_recovery held here: the last of the three statements of a recovery. " +
			"Once it is held, every reader reads the identity at its next generation: the successor administers it, the current root's lines after last_good stop counting (or, for a recovery that closes it, the identity is closed). " +
			"The carried recovery is checked as every reader checks it before anything is signed (its commitment against the one in force, its signature, its identity, its successor, the kept prefix): one a reader would read as void is refused (exit 1). " +
			"The handover is prepared at the root's tip (or --prev). Its --complete appends it where it was prepared even when the root's log moved since (a thief extending the root's log cannot block a recovery): the line is then a fork of the root's log and the output says so. " +
			"When this store holds a line by the new root beside its identity_succession, the output warns and names it (warnings): identity recover refuses such a new root before the recovery key signs, " +
			"but here the recovery is signed and cannot be signed again, so the handover is appended and the warning says what a reader will read and the way back (a further recovery). " +
			"When another complete handover of this root with a different effect is held, it is refused (exit 1, naming it) unless --retire-on-rival: two different recoveries of one root retire the identity for good. A held handover every reader reads as void is reported and is no rival. " +
			"Keep-and-cut: with --cut <package> --cut-signature <file> (repeated, in the order prepared) the new root's cuts prepared under this handover are checked again against the identity as the handover makes it and appended with it in one write; a failure of any part appends nothing, the handover included." + extHelp})
}

func prepareIdentityHandover(c *Ctx) *Problem {
	if prob := beginExternal(c, kindHandover); prob != nil {
		return prob
	}
	f, prob := needFlags(c, "commons identity handover --identity <id> --recovery <id>", "identity", "recovery")
	if prob != nil {
		return prob
	}
	p := &recflowPrep{identity: f["identity"], recovery: f["recovery"]}
	_, p.retire = c.Flag("retire-on-rival")
	cuts, prob := recflowCutsFlags(c)
	if prob != nil {
		return prob
	}
	p.cuts = cuts
	if prob := prepareCommon(c, &p.pubPrep); prob != nil {
		return prob
	}
	c.Prep = p
	return nil
}

func identityHandoverCmd(c *Ctx) (*Obj, int, error) {
	p := c.Prep.(*recflowPrep)
	signer := p.key.Key.Signer()
	wl := lockFor(c, signer)
	defer wl.Unlock()
	if cs := recflowCutSigner(p.cuts); cs != "" && cs != signer {
		cl := lockFor(c, cs) // the cuts land on the new root's log in the same write
		defer cl.Unlock()
	}
	v, err := viewOf(c)
	if err != nil {
		return nil, 0, err
	}
	h := viewHeld{v}
	ch, cur, prob := v.recflowHandoverGen(p.identity, signer)
	if prob != nil {
		return nil, 0, prob
	}
	gi, roots, used := ch.rootGeneration(signer)
	rpl, ok := v.r.Statement(p.recovery)
	if !ok || rpl.St.Kind != kindRecovery {
		return nil, 0, identityNotHeld("the recovery is not held here", "no identity_recovery with that id is placed in this store", "option --recovery",
			"complete the recovery first (commons identity recover --complete), or pull it, then run again", p.recovery)
	}
	rec := rpl.St
	// the carried statement, judged as every reader judges it (the commitment check first: §5.1 step 3)
	if got := wire.RecoveryCommitment(rec.Alg, rec.Signer); got != cur.commitment {
		return nil, 0, identityRefused("recovery-key-not-committed", "refused: the recovery is not signed by the identity's recovery key in force",
			"the commitment of its signer "+rec.Signer+" is "+got+"; the identity's current generation commits to "+cur.commitment+"; every reader voids a handover carrying it",
			"option --recovery", "carry the recovery signed by the committed recovery key", p.recovery)
	}
	if rec.Status != wire.Valid || rec.Seq != 0 || recflowString(rec.Body, "identity") != p.identity {
		return nil, 0, identityRefused("recovery-void", "refused: every reader reads this handover as void",
			"the carried statement is not a valid identity_recovery of this identity at seq 0", "option --recovery", "carry the identity's recovery", p.recovery)
	}
	vd := recflowEffect(h, cur, rec.Signer, rec.Body, used, roots)
	switch {
	case vd.unresolved:
		return nil, 0, identityNotHeld("the recovery cannot be checked here", vd.why, "option --recovery", "fetch the missing lines, then run again", vd.peer)
	case !vd.complete:
		return nil, 0, identityRefused("recovery-void", "refused: every reader reads this handover as void", vd.why, "option --recovery",
			"a void recovery cannot be completed; the recovery key has signed it, so destroy it and every copy", vd.peer)
	}
	// held handovers of this root: a rival (complete, another effect) refuses; a void one is reported
	var voids listV
	for _, vh := range cur.voids {
		voids = append(voids, newObj().set("statement", refV(vh.id)).set("why", textV(vh.v.why)))
	}
	var rivals []string
	for _, x := range cur.completes {
		if x.v.eff != vd.eff {
			rivals = append(rivals, x.id)
		}
	}
	if len(rivals) > 0 && !p.retire {
		return nil, 0, identityRefused("rival-recovery", "refused: another recovery of this root is held",
			"the held handover "+strings.Join(rivals, ", ")+" completes a recovery with a different effect; appending this one makes two, and two different recoveries of one root retire the identity for good (profile rule 5)",
			"this identity", "if that recovery is a thief's and retiring the identity is the only answer left, run again with --retire-on-rival", rivals[0])
	}
	// the place: at --complete, where the package was prepared (a moved root log makes it a fork, disclosed)
	hd, moved, prob := v.recflowHandoverHead(c, signer)
	if prob != nil {
		return nil, 0, prob
	}
	afterHead()
	full, _ := canon.Parse(rec.Line())
	body := objOf("identity", canon.String(p.identity), "recovery", full)
	sts, prob := recflowSign(&p.pubPrep, hd, kindHandover, body)
	if prob != nil {
		return nil, 0, prob
	}
	cutLines, cutList, prob := v.recflowHandoverCuts(p.cuts, p.identity, ch, gi, sts[0].st.ID, vd.eff)
	if prob != nil {
		return nil, 0, prob
	}
	keep := recflowKept(h, cur.root, cur.pin, vd.eff.lastGood)
	out := newObj().set("identity", refV(p.identity)).set("generation", intV(int64(gi))).set("handover", refV(sts[0].st.ID)).
		set("recovery", refV(p.recovery)).set("recovery_commitment", refV(wire.RecoveryCommitment(rec.Alg, rec.Signer)))
	if vd.eff.successor == "" {
		out.set("successor", textV("none: the identity is closed"))
	} else {
		succ, _ := h.statement(vd.eff.successor)
		out.set("successor", refV(succ.Signer)).set("successor_inception", refV(vd.eff.successor))
	}
	out.set("stop_counting", v.recflowStopListing(p.identity, recflowStopCounting(h, cur.root, keep)))
	if vd.eff.successor != "" && cur.handover == "" {
		// Only while no handover of this root is followed yet: once one is, the successor is the root in force and
		// its later lines (grants, cuts) are its work, so a handover run again says nothing about them. Asked before
		// this handover and its cuts are appended: the cuts are the new root's lines, and wanted.
		succ, _ := h.statement(vd.eff.successor)
		if extra := v.recflowSuccessorLines(succ.Signer, vd.eff.successor); len(extra) > 0 {
			out.set("warnings", texts(recflowSuccessorWarning(succ.Signer, vd.eff.successor, extra)+
				" The recovery is signed and cannot be signed again with another new root, so the handover is appended all the same"))
		}
	}
	if len(voids) > 0 {
		out.set("void_handovers", voids)
	}
	if len(cutList) > 0 {
		out.set("cuts", cutList).set("one_write", textV("the handover and its cuts are appended in one write: no state of this store holds the handover without them"))
	}
	if len(rivals) > 0 {
		out.set("retires", texts("the identity is retired for good: this handover and "+strings.Join(rivals, ", ")+" complete two different recoveries of one root"))
	}
	if moved {
		out.set("fork_note", textV("the root's log moved since the handover was prepared: it is appended where it was prepared, as a fork of the root's log, and every read command discloses the fork; the handover is read by its signature and the recovery it carries, not by its place"))
	}
	if !preparing(c) {
		out.set("after", textV("destroy the used recovery key and every backup of it: it can still sign a rival recovery"))
	}
	noteLock(out, wl)
	return v.scopedResult(commitUnit(c, out, "publish", append(sts, cutLines...), nil, "", hd))
}

// recflowHandoverGen reads the identity for a handover by signer: held, recoverable, signer one of its roots, and
// that root's generation read to its end (its held handovers judged). The generation need not be the current one:
// a held complete handover of the same root makes this one the same recovery (RR-07) or a rival, which the caller
// decides; a closed or retired identity is not refused here for the same reason.
func (v *view) recflowHandoverGen(ident, signer string) (*rfChain, *rfGen, *Problem) {
	pl, ok := v.r.Statement(ident)
	if !ok || pl.St.Kind != "identity_inception" {
		return nil, nil, identityNotHeld("the identity is not held here", "no identity_inception with that id is placed in this store", "option --identity",
			"fetch the identity's inception and every recovery since (pull from its root's store), then run again", ident)
	}
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok || !ch.recover {
		return nil, nil, identityRefused("identity-not-recoverable", "refused: the identity has no recovery key",
			"its inception is not a valid "+wire.RecoverableRootProfile+" inception with a recovery commitment; no handover of it is ever read",
			"option --identity", "a fixed-root identity is not recovered: create a new identity", ident)
	}
	gi, _, _ := ch.rootGeneration(signer)
	switch {
	case gi < 0:
		return nil, nil, identityRefused("not-identity-root", "refused: your key is not a root of the identity",
			"the identity's root in its latest generation read here is "+ch.gens[len(ch.gens)-1].root+"; a handover by any other key is not read as this identity's", "this key's log",
			"sign with the current root's key", signer)
	case gi == len(ch.gens)-1 && len(ch.unresolved) > 0:
		return nil, nil, identityNotHeld("a held handover of this root cannot be judged here",
			"the held handover "+strings.Join(ch.unresolved, ", ")+" could be a rival recovery: a line it needs is not held, or its recovery key's algorithm is not supported", "option --identity",
			"fetch the missing lines, then run again", ch.unresolved[0])
	}
	if prob := v.recflowReaderCommitments(ch, gi, false); prob != nil {
		return nil, nil, prob
	}
	return ch, &ch.gens[gi], nil
}

// recflowHandoverHead is where the handover goes: at --prepare and on direct signing, the root's tip (or --prev);
// at --complete, where the package was prepared, also when that line is no longer a tip (moved is then true: the
// handover forks the root's log, §5.3).
func (v *view) recflowHandoverHead(c *Ctx, signer string) (head, bool, *Problem) {
	x := extOf(c)
	if x == nil || x.key.env == nil {
		h, prob := v.placeLine(c, signer)
		return h, false, prob
	}
	ph := head{seq: int64(x.key.env.Members["seq"].(canon.Int)), prev: prevOf(x.key.env)}
	lv := v.logs.Log(signer).View()
	held := false
	for _, l := range lv.Lines {
		if l.St.ID == ph.prev {
			held = l.St.Seq+1 == ph.seq
		}
	}
	if ph.prev != "" && !held {
		return head{}, false, &Problem{Slug: "prev-not-held", Title: "the line the handover was prepared on is not held here",
			Class: refusal.Policy, Scope: "this key's log", Detail: "the package extends " + ph.prev + "; nothing was appended",
			Next: "complete it in the store it was prepared in", Peer: ph.prev, Exit: ExitCouldNot}
	}
	moved := !slices.Contains(lv.Tips, ph.prev)
	ph.fork = moved
	return ph, moved, nil
}

// noLines is an rfHeld that holds no statement: recflowEffect over it reports what is void by the body and the
// generation alone, and "unresolved" for anything that needs a held line.
type noLines struct{ rfHeld }

func (noLines) statement(string) (*wire.Statement, bool) { return nil, false }
