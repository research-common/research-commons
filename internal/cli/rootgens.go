package cli

import "strings"

// Root generations: what show says about a recoverable-root identity whose root a recovery has replaced, and about a
// key that is, was, or has offered itself as such a root (recoverable-root note §5, §7.4). It is the reading
// ordinary_root_lines rests on (scannedRoot), printed: which key administers the identity now, which keys did, and
// what a replaced root's lines still do. The word is "replaced", never "rotated": a rotate_key is a raw key event,
// and one on a root's lineage retires the identity.

// rootGensReading is printed with every root_generations block: what a replacement changes, and the limit of the
// answer (it is the reading of the held statements, like every identity answer).
const rootGensReading = "a recovery replaces the key that administers the identity and never the identity's id: delegates' acts under grants in a kept prefix count as before, " +
	"under the same identity. This is the reading of the statements held here: a reader that does not hold a handover still reads the earlier root as in force, " +
	"and a recovery this store does not hold is not ruled out"

// rootGensLimit is the number of generations the recovery commands' walk follows before it stops (recflowChainWalk).
const rootGensLimit = 65

// rootGensChain returns ident's generations when a recovery has done something to it: replaced or closed a root,
// retired it, or left a handover of its root that cannot be judged here. ok is false for an identity not held, a
// fixed-root one, and a recoverable one with no such handover (its output is unchanged). A void handover is nothing
// here: it changes no answer. Every case rests on a handover the identity's own root signed, so no stranger can
// make an identity print this.
func (v *view) rootGensChain(ident string) (*rfChain, bool) {
	ch, ok := recflowChain(viewHeld{v}, ident)
	if !ok || !ch.recover || len(ch.gens) == 0 {
		return nil, false
	}
	if len(ch.gens) == 1 && ch.gens[0].handover == "" && len(ch.retired) == 0 && len(ch.unresolved) == 0 {
		return nil, false
	}
	return ch, true
}

// rootGenObj is generation i of ch: its root, the root's first line on the identity, and what the root is now.
func rootGenObj(ch *rfChain, i int) *Obj {
	g := ch.gens[i]
	o := newObj().set("generation", intV(int64(i))).set("root", refV(g.root)).set("first_line", refV(g.pin))
	last := i == len(ch.gens)-1
	switch {
	case g.handover != "":
		o.set("replaced_by", refV(g.handover))
		kept := "its lines up to last_good still count (a grant it issued there stays a grant of the identity, and the root in force can cut it)"
		if g.lastGood == "" {
			o.set("last_good", textV("none: only the root's first line is kept"))
			kept = "only its first line still counts (no grant it issued is kept)"
		} else {
			o.set("last_good", refV(g.lastGood))
		}
		if last && ch.closed {
			o.set("meaning", textV("closed: the handover replaced_by names no successor. Of this root, "+kept+"; nothing new is administered for the identity, by any key"))
		} else {
			o.set("meaning", textV("replaced: the handover replaced_by handed the identity to the next generation's root. Of this root, "+kept+
				"; any other line it signs counts for nothing, and it issues no grant and no cut"))
		}
	case len(ch.retired) > 0:
		o.set("meaning", textV("retired for good: two complete recoveries of this root differ ("+strings.Join(ch.retired, ", ")+"); nothing counts as the identity, at any generation"))
	case len(ch.unresolved) > 0:
		o.set("meaning", textV("not established here: a handover of this root could not be judged ("+strings.Join(ch.unresolved, ", ")+
			": a line it needs is not held, or its recovery key's algorithm is not supported), so the identity reads unknown until it can be"))
	case len(ch.gens) > rootGensLimit:
		o.set("meaning", textV("not read further: this reading stops after "+itoa(rootGensLimit)+" recoveries, so whether this root is in force is not established here"))
	default:
		o.set("meaning", textV("in force: the held recoveries end at this key, which administers the identity now: only it issues grants and cuts. Readers scan its whole log from first_line, "+
			"so an ordinary statement or a raw key event in it changes the identity's answers (show lists such lines beside this, when any is held)"))
	}
	return o
}

// rootGensObj is show <identity>'s root_generations: every generation read, oldest first; nil when no recovery has
// replaced or closed a root, so such an identity's output is unchanged.
func (v *view) rootGensObj(ident string) *Obj {
	ch, ok := v.rootGensChain(ident)
	if !ok {
		return nil
	}
	l := listV{}
	for i := range ch.gens {
		l = append(l, rootGenObj(ch, i))
	}
	return newObj().set("identity", refV(ident)).set("generations", l).set("reading", textV(rootGensReading))
}

// rootOfFor is show <key>'s root_of: for each identity key is or was a root of and a recovery has touched, key's own
// generation; and for each identity key's first line offers it to as a root with no handover held naming it, the
// offer, which makes it no root and dedicates it all the same (rootLineRefused). Empty for any other key.
func (v *view) rootOfFor(key string) listV {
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
		ch, held := recflowChain(viewHeld{v}, r.identity)
		if held && ch.roots[key] {
			if _, ok := v.rootGensChain(r.identity); !ok {
				continue
			}
			for i, g := range ch.gens {
				if g.root == key {
					l = append(l, rootGenObj(ch, i).set("identity", refV(r.identity)).set("reading", textV(rootGensReading)))
				}
			}
			continue
		}
		if r.succession == "" {
			continue
		}
		l = append(l, newObj().set("identity", refV(r.identity)).set("offered_by", refV(r.succession)).
			set("meaning", textV("offered: this key's first line, offered_by, offers it as a root of the identity, and no handover held here names it. It is no root of the identity: it grants and cuts nothing, "+
				"and the line changes no answer. The key is dedicated all the same: this store's writers refuse an ordinary statement by it, because a recovery can name the line at any later time")))
	}
	return l
}
