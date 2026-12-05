package cli

import (
	"crypto/rand"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/identity"
	"github.com/research-common/research-commons/internal/wire"
)

// The recovery commitment in force for an identity, and every commitment it has used (recoverable-root note §5):
// the inception's, then the `next` of each complete recovery the reader followed, in order. Read through the
// identity reader the rest of the tool uses, so this answer and every eligibility answer come from one walk.
//
// The model keeps its generation walk unexported, and it reports the recoveries it followed (Result.Recoveries) only
// as part of evaluating an act for the identity. So this asks it about one: a probe line, signed here by a throwaway
// key that is never written or shown, acting for the identity. The probe adds no evidence about the identity (it is
// signed by no key of it and names no grant of it); the walk over the identity's roots and handovers is the same
// one every act gets.

// reckeysInForce is what the reader establishes about an identity's recovery commitments.
type reckeysInForce struct {
	Identity string
	Profile  string // the inception's profile ("" when the inception is not held)
	// Used lists the commitments in the order they were in force: Used[g] is generation g's. The last one is in
	// force unless Closed (then none is) or Settled is false (then it is not established).
	Used []string
	// Recoveries are the complete handovers the reader followed, in order (Used[g+1] is the next of Recoveries[g]).
	Recoveries []string
	Closed     bool
	// Settled: the walk reached its end. False with a reason in Unresolved (a handover the reader cannot judge, a
	// cap) or in Retired (two complete recoveries that differ).
	Settled    bool
	Retired    []string // the reasons, "code: detail", when the identity is retired for good
	Unresolved []string // the reasons, "code: detail", when the walk could not be read to its end
	// RootRetired lists the reasons, when the current root has a raw key event in its lineage (root_retired).
	RootRetired []string
}

// InForce returns the commitment in force and true, or "" and false when none is established (closed, retired,
// unresolved, not recoverable-root).
func (r reckeysInForce) InForce() (string, bool) {
	if r.Profile != wire.RecoverableRootProfile || r.Closed || !r.Settled || len(r.Used) == 0 {
		return "", false
	}
	return r.Used[len(r.Used)-1], true
}

// Generation returns the generation whose commitment c is (0 for the inception's), or -1.
func (r reckeysInForce) Generation(c string) int { return slices.Index(r.Used, c) }

// reckeysProbe signs the probe line for identity id with a fresh random key.
func reckeysProbe(id string) ([]byte, string, error) {
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, "", err
	}
	k := wire.Ed25519Key{Seed: seed}
	body := &canon.Object{Keys: []string{"content", "type"}, Members: map[string]canon.Value{
		"content": &canon.Object{Keys: []string{"digest", "size"}, Members: map[string]canon.Value{
			"digest": canon.String("sha256:" + id), "size": canon.Int(0)}},
		"type": canon.String("dataset")}}
	d, err := wire.IdentityDraft(wire.Draft{Kind: "authored", TS: "2000-01-01T00:00:00Z", Body: body}, &wire.Actor{Identity: id, Grant: id}, nil)
	if err != nil {
		return nil, "", err
	}
	line, pid := wire.Sign(d, k)
	clear(seed)
	return line, pid, nil
}

// reckeysReadInForce reads the commitments of identity id over the held lines (keyed by id, as Store.Statements
// returns them).
func reckeysReadInForce(lines map[string][]byte, id string) (reckeysInForce, error) {
	out := reckeysInForce{Identity: id}
	rd := wire.NewIdentityReader()
	read := func(sid string) *wire.Statement {
		l, ok := lines[sid]
		if !ok {
			return nil
		}
		st, err := rd.Read(l)
		if err != nil {
			return nil
		}
		return st
	}
	inc := read(id)
	if inc == nil || inc.Kind != "identity_inception" {
		return out, nil
	}
	if inc.Body == nil {
		// read but not verified (an algorithm or a major this build does not know): its body is not read, so its
		// profile and commitments are unknown here; it is held and nothing about it is settled
		out.Unresolved = append(out.Unresolved, "the inception's signature is not verified here")
		return out, nil
	}
	if p, ok := inc.Body.Get("profile"); ok {
		if s, ok := p.(canon.String); ok {
			out.Profile = string(s)
		}
	}
	if out.Profile != wire.RecoverableRootProfile {
		return out, nil
	}
	if c := wire.InceptionCommitment(inc); c != "" {
		out.Used = append(out.Used, c)
	}
	probe, pid, err := reckeysProbe(id)
	if err != nil {
		return out, errors.New("the random source failed")
	}
	all := make([][]byte, 0, len(lines)+1)
	for _, k := range slices.Sorted(maps.Keys(lines)) {
		all = append(all, lines[k])
	}
	a, err := identity.NewActors(append(all, probe))
	if err != nil {
		return out, err
	}
	res := a.Snapshot().Evaluate(pid)
	out.Settled = true
	for _, x := range res.Reasons {
		why := x.Code
		if x.Detail != "" {
			why += ": " + x.Detail
		}
		switch x.Code {
		case "retired_for_good":
			out.Retired, out.Settled = append(out.Retired, why), false
		case "recovery_unresolved", "model_limit", "unsupported_identity_profile", "invalid_identity_inception":
			out.Unresolved, out.Settled = append(out.Unresolved, why), false
		case "missing_evidence":
			if string(x.Related) == id {
				out.Unresolved, out.Settled = append(out.Unresolved, why), false
			}
		case "root_retired":
			out.RootRetired = append(out.RootRetired, why)
		}
	}
	if !a.Snapshot().Authenticated(id) {
		out.Unresolved, out.Settled = append(out.Unresolved, "the inception's signature is not verified here"), false
	}
	for _, h := range res.Recoveries {
		out.Recoveries = append(out.Recoveries, string(h))
		hs := read(string(h))
		if hs == nil || hs.Carried == nil || hs.Carried.Body == nil {
			return out, fmt.Errorf("the followed handover %s does not read back", h)
		}
		next, closed := reckeysNext(hs.Carried.Body)
		if closed {
			out.Closed = true
			break
		}
		out.Used = append(out.Used, next)
	}
	return out, nil
}

// reckeysNext reads a recovery body's next commitment; closed when it names no successor.
func reckeysNext(b *canon.Object) (string, bool) {
	if sv, ok := b.Get("successor"); !ok {
		return "", true
	} else if _, null := sv.(canon.Null); null {
		return "", true
	}
	nv, _ := b.Get("next")
	no, _ := nv.(*canon.Object)
	if no == nil {
		return "", false
	}
	cv, _ := no.Get("commitments")
	arr, _ := cv.(canon.Array)
	if len(arr) != 1 {
		return "", false
	}
	s, _ := arr[0].(canon.String)
	return string(s), false
}
