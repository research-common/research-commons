package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/resolve"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// gc: local garbage collection (storage note §6.1, §6.2) through store.GC and store.Release. A dry run by
// default: it prints what it would delete, with hashes and sizes, what it keeps and why, and states its side
// effects ("no deletion; no registry change"); --apply deletes, re-checking each candidate at deletion.
// --grace <d> sets the window for this run only and is printed in the plan. --release <hash> is the one way to
// remove a blob the operator's own serving `holds` pins: it signs a `holds` with withdrawn:true and deletes the
// blob in one operation, so it acts at once and takes the signing key (--key <file>, else $COMMONS_KEY_FILE;
// never printed). It does not combine with --apply or --grace.
//
// The store-root policy's `series.source_profiles` pin their blobs: `pull` reads its source profiles from this
// store, so gc keeps each pinned digest, named in the plan as pinned by the policy. The policy is the one every
// store command loads before work starts (policy.go): a policy file that cannot be used stops gc with exit 2,
// so a run never proceeds with no pins because the file could not be read.

func init() {
	Register(&Command{Name: "gc", Summary: "list (default) or delete unreferenced blobs outside the grace window; release a blob this store serves",
		Flags: []Flag{
			{Name: "apply", Help: "delete the candidates (default: a dry run that deletes nothing)"},
			{Name: "grace", Value: "duration", Help: "the grace window for this run only (Go duration, e.g. 10m, 48h); default the policy window",
				Check: func(v string) error {
					d, err := time.ParseDuration(v)
					if err != nil || d < 0 {
						return errors.New("a non-negative duration such as 10m or 48h")
					}
					return nil
				}},
			{Name: "release", Value: "digest", Help: "withdraw this store's serving holds for the blob and delete it, as one operation (signs; acts at once)",
				Check: func(v string) error {
					if !isDigest(v) {
						return errors.New("a content digest (sha256: + 64 lowercase hex)")
					}
					return nil
				}},
			{Name: "key", Value: "file", Help: "the signing key file for --release (default: $" + KeyEnv + "); a key file written by commons key new; never printed"},
		},
		Store: true, Before: gcBefore,
		Help: "Exit 0 the plan was made (dry run) or carried out; 2 did not start (an unusable hub-policy.json at the store root, a malformed duration or digest, --release with --apply or --grace, --key without --release, no usable key for --release, --release of a source profile the policy pins); 3 the operation failed after work started (the output says whether anything was committed).",
		Run:  gcCmd})
}

func gcBefore(c *Ctx) *Problem {
	_, rel := c.Flag("release")
	_, apply := c.Flag("apply")
	_, grace := c.Flag("grace")
	keyPath, keyGiven := c.Flag("key")
	switch {
	case rel && (apply || grace):
		return usage("conflicting-options", "--release does not combine with --apply or --grace",
			"a release acts at once on the one blob it names; nothing was done", "option --release", "run gc --release <digest> on its own", "")
	case keyGiven && !rel:
		return usage("conflicting-options", "--key applies only to --release", "nothing else gc does signs; nothing was done",
			"option --key", "drop --key, or add --release <digest>", "")
	case !rel:
		return nil
	}
	if d, _ := c.Flag("release"); c.Policy != nil && c.Policy.Hub != nil && slices.Contains(c.Policy.Hub.SourceProfiles, d) {
		return policyProblem("pinned-by-policy", "the blob is a source profile "+PolicyFile+" pins", "blob "+d,
			"pull reads its source profiles from this store, so releasing a pinned one would stop every later pull; remove the entry from series.source_profiles first, then release", "")
	}
	if keyPath == "" && c.Env.Getenv(KeyEnv) == "" {
		return policyProblem("no-key", "--release needs a signing key", "option --key",
			"create a key with commons key new --out <file> (first-run setup), then give --key <file> or set "+KeyEnv+"; a release that cannot sign deletes nothing", "")
	}
	k, prob := signingKey(c)
	if prob != nil {
		return prob
	}
	c.state = k.Key
	return nil
}

func gcCmd(c *Ctx) (*Obj, int, error) {
	if d, ok := c.Flag("release"); ok {
		return releaseCmd(c, store.Digest(d), c.state.(wire.Key))
	}
	cfg := gcConfig(c.Policy, c.Store)
	if g, ok := c.Flag("grace"); ok {
		d, _ := time.ParseDuration(g)
		cfg.PerRun = &d
	}
	_, apply := c.Flag("apply")
	plan, err := c.Store.GC(cfg, apply)
	if err != nil {
		committed := plan != nil && len(plan.Deleted) > 0
		return nil, 0, failed(err, "store", committed, "run gc again (it re-checks everything); if it recurs, fsck")
	}
	o := newObj().set("grace_window", textV(plan.Grace.String())).set("grace_source", textV(plan.GraceSource))
	rows := func(bs []store.GCBlob, why bool) listV {
		l := listV{}
		for _, b := range bs {
			r := rowObj().set("digest", refV(string(b.Digest))).set("size", intV(b.Size))
			if why {
				r.set("why", textV(b.Why))
			}
			l = append(l, r)
		}
		return l
	}
	if plan.Applied {
		o.set("deleted", rows(plan.Deleted, false))
		if len(plan.Skipped) > 0 {
			o.set("kept_at_recheck", rows(plan.Skipped, true))
		}
	} else {
		o.set("would_delete", rows(plan.Candidates, false))
	}
	o.set("kept", rows(plan.Kept, true))
	if len(plan.Strays) > 0 {
		st := listV{}
		for _, s := range plan.Strays {
			st = append(st, peerV(s))
		}
		o.set("strays_left_alone", st)
	}
	o.set("side_effects", textV(plan.SideEffects()))
	if !plan.Applied {
		o.set("next", textV("re-run with --apply to delete the listed blobs"))
	}
	return o, ExitOK, nil
}

// gcConfig is the gc configuration the store-root policy implies: its source profile pins, and the response layout
// each pinned profile this store holds cites (collecting it would leave the profile's layout reads unchecked).
func gcConfig(p *Policy, st *store.Store) store.GCConfig {
	cfg := store.GCConfig{PolicyPinSource: PolicyFile + " series.source_profiles"}
	if p != nil && p.Hub != nil {
		for _, d := range p.Hub.SourceProfiles {
			cfg.PolicyPins = append(cfg.PolicyPins, store.Digest(d))
			cfg.PolicyPins = append(cfg.PolicyPins, profileLayoutPins(st, d)...)
		}
	}
	return cfg
}

// profileLayoutPins is the response layout the profile d (as this store holds it) cites, if any. A cited document
// whose held copy is corrupt is kept too: which document is the layout cannot be read from a corrupt copy, and the
// copy is to be refetched, not collected (the read commands name it the same way, resolve.ErrHeldCorrupt).
func profileLayoutPins(st *store.Store, d string) []store.Digest {
	if st == nil {
		return nil
	}
	b, err := storeBlobCapped(st, d)
	if err != nil || b == nil {
		return nil
	}
	p, err := resolve.ParseSourceProfile(b)
	if err != nil {
		return nil
	}
	var corrupt []store.Digest
	p.AttachLayouts(func(x string) ([]byte, error) {
		if !st.HasBlob(store.Digest(x)) {
			return nil, nil
		}
		f, err := st.OpenBlob(store.Digest(x)) // re-hashes: a corrupt copy is refused, never read
		var r *refusal.Refusal
		switch {
		case errors.As(err, &r) && r.Reason == store.CorruptBlob:
			corrupt = append(corrupt, store.Digest(x))
			return nil, resolve.ErrHeldCorrupt
		case err != nil:
			return nil, nil
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, resolve.MaxLayoutBytes+1))
		if err != nil || int64(len(b)) > resolve.MaxLayoutBytes {
			return nil, nil // not a layout this reader reads: an ordinary document
		}
		return b, nil
	})
	if len(corrupt) > 0 {
		return corrupt
	}
	if p.Layout == nil {
		return nil
	}
	return []store.Digest{store.Digest(p.Layout.Digest)}
}

func releaseCmd(c *Ctx, d store.Digest, k wire.Key) (*Obj, int, error) {
	// a release signs a holds (withdrawn: true): refused for an identity's root like every other ordinary line
	if prob := rootLineRefused(c.Store, []*wire.Statement{{Kind: "holds", Signer: k.Signer(), Status: wire.Valid}}, "nothing was signed or deleted"); prob != nil {
		return nil, 0, prob
	}
	res, err := c.Store.Release(d, store.SignerFromKey(k, nil))
	committed := res != nil && res.Withdrawal != ""
	if err != nil {
		next := "nothing was deleted; see the detail"
		scope := "blob " + string(d)
		if committed {
			scope = "operation " + res.Op
			next = "the withdrawal is committed; run gc --release again to finish the removal"
		}
		return nil, 0, failed(err, scope, committed, next)
	}
	o := newObj().set("blob", refV(string(d))).set("signer", refV(k.Signer()))
	if res.Withdrawal != "" {
		o.set("withdrawal", refV(res.Withdrawal)).set("operation", refV(res.Op))
	}
	o.set("blob_removed", boolV(res.BlobRemoved))
	if res.Completed {
		o.set("note", textV("an earlier release had committed the withdrawal; this run removed the blob"))
	}
	if res.NeedsRepair != nil {
		o.set("store_state", tokV(tok("committed, needs repair")))
	}
	se := "committed one operation: a holds with withdrawn: true"
	if res.Withdrawal == "" {
		se = "no statement committed"
	}
	o.set("side_effects", textV(fmt.Sprintf("%s; blob file %s under blobs/; no other statement or registry entry changed", se, map[bool]string{true: "deleted", false: "not deleted"}[res.BlobRemoved])))
	return o, ExitOK, nil
}
