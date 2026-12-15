package cli

import (
	"sort"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/keylog"
	"github.com/research-common/research-commons/internal/wire"
)

// The writer's reading of a recoverable-root identity's generations (recoverable-root note §5 step 1, §7.3): which
// root administers it now, which recovery commitment is in force, which keys are or were its roots, which
// commitments it has used, and how each held handover of the current root reads (complete, void, or unresolved).
// The package commands refuse, before a key signs, what the reader would read as void; this walk applies the
// reader's rules in the reader's order (identitymodel's judgeHandover) over the statements this store holds.
//
// It is the writer's mirror of the reader's walk, not the reader: the identity evaluator does not export its
// generation chain. Where the two could disagree the writer refuses (an unresolved chain is not extended).

// rfHeld is what the walk reads: a statement by id, and the chained lines of a key's log.
type rfHeld interface {
	statement(id string) (*wire.Statement, bool)
	lines(signer string) []keylog.Line
}

// viewHeld reads the view's placed statements and logs.
type viewHeld struct{ v *view }

func (h viewHeld) statement(id string) (*wire.Statement, bool) {
	pl, ok := h.v.r.Statement(id)
	if !ok {
		return nil, false
	}
	return pl.St, true
}

func (h viewHeld) lines(signer string) []keylog.Line { return h.v.logs.Log(signer).View().Lines }

// rfGen is one generation: its root, the root's seq-0 line on the identity (the inception, or the successor's
// succession), the commitment in force, and, once replaced, the handover that ended it and its kept prefix.
type rfGen struct {
	root, pin, commitment string
	handover, lastGood    string
	keep                  map[string]bool
	// the root's held handovers of this identity, as read: complete ones (one, or rivals) and void ones
	completes, voids []rfHandover
}

// rfEffect is what a complete recovery does; two complete handovers of one root with different effects are rivals.
type rfEffect struct{ successor, lastGood, next string }

// rfVerdict is one handover's reading: complete (eff), void (why), or unresolved (why).
type rfVerdict struct {
	complete, unresolved bool
	eff                  rfEffect
	why                  string
	peer                 string // the line or key the verdict names
}

// rfHandover is a held handover of the current root with its reading.
type rfHandover struct {
	id string
	v  rfVerdict
}

// rfChain is the identity read through its generations.
type rfChain struct {
	identity   string
	recover    bool // the profile is recoverable-root-v1
	gens       []rfGen
	roots      map[string]bool // keys that are or were roots
	used       map[string]bool // commitments the identity has used
	closed     bool
	retired    []string // the rival complete handovers of the last root read, when there are several
	unresolved []string // handovers of the last root read that could not be judged
	voids      []rfHandover
	completes  []rfHandover // complete handovers of the last generation read (one, or the rivals)
}

// current is the generation whose root administers the identity now: nil when it is closed, retired or unresolved.
func (c *rfChain) current() *rfGen {
	if c.closed || len(c.retired) > 0 || len(c.unresolved) > 0 || len(c.gens) == 0 {
		return nil
	}
	return &c.gens[len(c.gens)-1]
}

// recflowChain reads identity's generations. ok is false when the identity is not a held, valid inception.
func recflowChain(h rfHeld, ident string) (*rfChain, bool) {
	c, ok := recflowChainWalk(h, ident)
	if ok && recflowWalkHook != nil {
		recflowWalkHook(c)
	}
	return c, ok
}

// recflowWalkHook, when a test sets it, sees (and may alter) each walk before it is used.
var recflowWalkHook func(*rfChain)

func recflowChainWalk(h rfHeld, ident string) (*rfChain, bool) {
	inc, ok := h.statement(ident)
	if !ok || inc.Kind != "identity_inception" || inc.Status != wire.Valid || inc.Seq != 0 {
		return nil, false
	}
	c := &rfChain{identity: ident, roots: map[string]bool{inc.Signer: true}, used: map[string]bool{}}
	prof := recflowString(inc.Body, "profile")
	cur := rfGen{root: inc.Signer, pin: ident, commitment: wire.InceptionCommitment(inc)}
	if prof != wire.RecoverableRootProfile || cur.commitment == "" {
		c.gens = []rfGen{cur}
		return c, true
	}
	c.recover = true
	c.used[cur.commitment] = true
	for {
		effects := map[rfEffect]string{}
		var order []rfEffect
		c.voids, c.completes, c.unresolved = nil, nil, nil
		for _, l := range h.lines(cur.root) {
			st := l.St
			if st.Kind != kindHandover || recflowString(st.Body, "identity") != ident {
				continue
			}
			v := recflowJudge(h, &cur, st, ident, c.used, c.roots)
			switch {
			case v.unresolved:
				c.unresolved = append(c.unresolved, st.ID)
			case !v.complete:
				c.voids = append(c.voids, rfHandover{st.ID, v})
			default:
				c.completes = append(c.completes, rfHandover{st.ID, v})
				if _, seen := effects[v.eff]; !seen {
					effects[v.eff] = st.ID
					order = append(order, v.eff)
				}
			}
		}
		cur.completes, cur.voids = c.completes, c.voids
		if len(effects) > 1 {
			for _, e := range order {
				c.retired = append(c.retired, effects[e])
			}
			c.gens = append(c.gens, cur)
			return c, true
		}
		if len(c.unresolved) > 0 || len(effects) == 0 || len(c.gens) >= rootGensLimit {
			c.gens = append(c.gens, cur)
			return c, true
		}
		eff := order[0]
		cur.handover, cur.lastGood = effects[eff], eff.lastGood
		cur.keep = recflowKept(h, cur.root, cur.pin, eff.lastGood)
		c.gens = append(c.gens, cur)
		if eff.successor == "" {
			c.closed = true
			return c, true
		}
		c.used[eff.next] = true
		succ, _ := h.statement(eff.successor)
		c.roots[succ.Signer] = true
		cur = rfGen{root: succ.Signer, pin: succ.ID, commitment: eff.next}
	}
}

// recflowJudge reads one handover of the generation's root in the reader's order: (a) the carried commitment
// against the one in force, (b) its algorithm, (c) a valid identity_recovery of this identity at seq 0, (d) its
// signer against the roots and its own successor; then the successor, the next commitment and the kept prefix.
func recflowJudge(h rfHeld, cur *rfGen, st *wire.Statement, ident string, used, roots map[string]bool) rfVerdict {
	void := func(why string) rfVerdict { return rfVerdict{why: why} }
	if st.Status != wire.Valid || st.Carried == nil {
		return void("handover not understood")
	}
	c := st.Carried
	if wire.RecoveryCommitment(c.Alg, c.Signer) != cur.commitment {
		return void("carried statement is not by the committed recovery key")
	}
	if c.Status == wire.Unsupported && c.Alg != wire.AlgEIP191 && c.Alg != wire.AlgEd25519 {
		return rfVerdict{unresolved: true, why: "carried statement's algorithm is not supported by this reader"}
	}
	if !c.Verified || c.Status != wire.Valid || c.Kind != kindRecovery || c.Seq != 0 || len(c.Merges) != 0 || recflowString(c.Body, "identity") != ident {
		return void("carried statement is not a valid identity_recovery for this identity at seq 0")
	}
	return recflowEffect(h, cur, c.Signer, c.Body, used, roots)
}

// recflowEffect checks a recovery body by signer against the generation (the "also void" list) and returns its
// effect: used by the reader's mirror for a held handover and by identity recover before the recovery key signs.
func recflowEffect(h rfHeld, cur *rfGen, signer string, b *canon.Object, used, roots map[string]bool) rfVerdict {
	void := func(why, peer string) rfVerdict { return rfVerdict{why: why, peer: peer} }
	lg, succ, inc, next := recoveryFields(b)
	succKey, _ := succ.(canon.String)
	nextC, _ := next.(canon.String)
	incID, _ := inc.(canon.String)
	switch {
	case roots[signer]:
		return void("the recovery key is or was a root of the identity, and a recovery key is never one (RR-30)", signer)
	case string(succKey) == signer:
		// not named: the key is the recovery key in force, which has not signed yet
		return void("the recovery key is the successor it names, and a recovery key is never a root (RR-30)", "")
	case (succKey == "") != (nextC == ""):
		return void("a successor and a next commitment go together", "")
	}
	var succID string
	if succKey != "" {
		if used[string(nextC)] {
			return void("the next commitment repeats one the identity has used (RR-15)", string(nextC))
		}
		if roots[string(succKey)] {
			return void("the successor is or was a root of the identity, and a key is an identity's root at most once (RR-26)", string(succKey))
		}
		if sc := wire.KeyCommitment(string(succKey)); used[sc] || sc == string(nextC) {
			// not named: it may be the next recovery key, which has not signed yet
			return void("the successor is a key the identity has committed to as a recovery key, and such a key never becomes its root (RR-31)", "")
		}
		sf, ok := h.statement(string(incID))
		if !ok {
			return rfVerdict{unresolved: true, why: "the successor's first line is not held", peer: string(incID)}
		}
		if sf.Status != wire.Valid || sf.Kind != kindSuccession || sf.Seq != 0 || sf.Signer != string(succKey) || recflowString(sf.Body, "identity") != recflowString(b, "identity") {
			return void("the successor's first line is not its identity_succession for this identity", string(incID))
		}
		succID = sf.ID
	}
	lgID, _ := lg.(canon.String)
	if lgID != "" {
		if why, peer, unresolved := recflowPrefixCheck(h, cur.root, cur.pin, string(lgID)); why != "" {
			return rfVerdict{unresolved: unresolved, why: why, peer: peer}
		}
	}
	return rfVerdict{complete: true, eff: rfEffect{successor: succID, lastGood: string(lgID), next: string(nextC)}}
}

// recflowPrefixCheck checks the kept prefix ending at lastGood on root's lineage from pin: every line held and the
// root's, none a raw key event (RR-19), none outside the recoverable root's vocabulary (RR-25). why is "" when it
// passes; unresolved when a line of it is not held.
func recflowPrefixCheck(h rfHeld, root, pin, lastGood string) (why, peer string, unresolved bool) {
	seen := map[string]bool{}
	todo := []string{lastGood}
	reachesPin := false
	for len(todo) > 0 {
		id := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if seen[id] {
			continue
		}
		seen[id] = true
		st, ok := h.statement(id)
		if !ok {
			return "the last good line or an ancestor of it is not held", id, true
		}
		if st.Signer != root {
			return "last_good is a line of another key or another lineage", id, false
		}
		if id == pin {
			reachesPin = true
			continue
		}
		switch {
		case st.Kind == "rotate_key" || st.Kind == "revoke_key":
			return "the kept prefix holds a raw key event of the root (RR-19)", id, false
		case !recflowRootVocabulary(st):
			return "the kept prefix holds a root line outside the closed vocabulary (RR-25)", id, false
		}
		if st.Prev != "" {
			todo = append(todo, st.Prev)
		}
		todo = append(todo, st.Merges...)
	}
	if !reachesPin {
		return "last_good is not on the root's lineage on this identity", lastGood, false
	}
	return "", "", false
}

// recflowRootVocabulary is the recoverable root's vocabulary: the fixed root's, plus the handover.
func recflowRootVocabulary(st *wire.Statement) bool {
	return st.Kind == kindHandover || st.Kind == "identity_inception" || identity.InRootVocabulary(st)
}

// recflowKept is the kept prefix: lastGood and its prev+merges closure, plus the pin ("" keeps only the pin).
func recflowKept(h rfHeld, root, pin, lastGood string) map[string]bool {
	keep := map[string]bool{pin: true}
	todo := []string{}
	if lastGood != "" {
		todo = append(todo, lastGood)
	}
	for len(todo) > 0 {
		id := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if keep[id] {
			continue
		}
		st, ok := h.statement(id)
		if !ok || st.Signer != root {
			continue
		}
		keep[id] = true
		if st.Prev != "" {
			todo = append(todo, st.Prev)
		}
		todo = append(todo, st.Merges...)
	}
	return keep
}

// recflowStopCounting lists the root's lines outside the kept prefix, sorted by seq then id: what a recovery
// with this kept prefix makes stop counting.
func recflowStopCounting(h rfHeld, root string, keep map[string]bool) []*wire.Statement {
	var out []*wire.Statement
	for _, l := range h.lines(root) {
		if !keep[l.St.ID] {
			out = append(out, l.St)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Seq != out[j].Seq {
			return out[i].Seq < out[j].Seq
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// rootGeneration is the generation whose root is key (-1 when key is no root of the identity), and the roots and
// commitments the identity had used by then: what a reader judges a handover of that root against.
func (c *rfChain) rootGeneration(key string) (gi int, roots, used map[string]bool) {
	gi = -1
	for i, g := range c.gens {
		if g.root == key {
			gi = i
		}
	}
	roots, used = map[string]bool{}, map[string]bool{}
	for i := 0; i <= gi; i++ {
		roots[c.gens[i].root] = true
		used[c.gens[i].commitment] = true
	}
	return gi, roots, used
}

// recflowReaderCommitments takes the commitments of the identity's generations 0..upto from the identity reader
// (reckeysReadInForce, the one helper for "the commitment in force and the commitments used"), and sets them on the
// walk: ch.gens[i].commitment = Used[i] and ch.used = the set of Used. The walk computes them as well, to judge
// handovers; where its values differ from the reader's, or the reader does not establish them, it refuses (exit 3)
// before anything is signed: the writer never acts on a reading of the identity the reader does not share. live says
// generation upto is the identity's current one, whose commitment must also be the reader's commitment in force.
func (v *view) recflowReaderCommitments(ch *rfChain, upto int, live bool) *Problem {
	lines, err := v.st.Statements()
	if err != nil {
		return failed(err, "store", false, "run commons fsck")
	}
	r, err := reckeysReadInForce(lines, ch.identity)
	if err != nil {
		return failed(err, "identity", false, "run the command again; if it recurs, run commons fsck")
	}
	differs := func(why string) *Problem {
		return identityNotHeld("the identity's recoveries read differently here", "the recovery commands' reading of the identity's generations and the identity reader's differ ("+why+"); nothing was signed or appended",
			"option --identity", "run commons fsck, then report the identity's lines with this message", ch.identity)
	}
	if len(r.Used) <= upto {
		return differs("the reader establishes " + itoa(len(r.Used)) + " generation(s), the walk " + itoa(upto+1))
	}
	for i := 0; i <= upto; i++ {
		if ch.gens[i].commitment != r.Used[i] {
			return differs("generation " + itoa(i) + " commits to " + r.Used[i] + " for the reader, " + ch.gens[i].commitment + " for the walk")
		}
	}
	if live {
		if in, ok := r.InForce(); !ok || in != r.Used[upto] {
			return differs("the reader establishes no commitment in force at generation " + itoa(upto))
		}
	}
	used := map[string]bool{}
	for i, c := range r.Used {
		used[c] = true
		if i <= upto {
			ch.gens[i].commitment = c
		}
	}
	ch.used = used
	return nil
}
