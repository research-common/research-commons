package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/research-common/research-commons/internal/btctime"
	"io"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/gate"
	"github.com/research-common/research-commons/internal/keylog"
	"github.com/research-common/research-commons/internal/rctime"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/resolve"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// publish: the writer path (claims-model note §8, §11, §13; storage note §3.1, §3.2). One invocation signs one
// atomic unit with the invocation's key and commits it through the store's journal: `authored` or `observed`
// (+ `holds` when this store keeps the bytes; holdsFor) with the blob, or a `holds`, `describes` or `retracts`, or a draft of any
// kind §5 lists. `publish task` is genesis + first edition, or a new edition of a task the key controls.
//
// Order: every input checked (exit 2, nothing done) → the key's log read from the store (seq, prev; a fork
// is refused, never rebased) → the pre-pin check `intended_for` names (refuses on fail, records ok or
// unchecked) → signed through wire.Write (future ts refused; the line read back through the one validation
// core) → --dry-run stops here → the blob installed, then the statements committed as one journal record.

// Now is the writer's clock (the ts default and the future-skew bound). Tests replace it.
var Now = time.Now

// ruleDialects are the rule dialects the publisher's pre-pin check compiles edition rules with. No dialect
// ships (none is specified, claims-model note §8): a rule in an unknown dialect evaluates to unchecked, so
// production records `unchecked`, never `ok`, for any edition with rules. Tests add one.
var ruleDialects []resolve.Dialect

// maxScan bounds the bytes the pre-pin content reader reads from a blob that is not an archive; past it the unit is
// unscanned (I15). It is the archive bound at the default scan limits (store.MaxArchiveFileBytes), the same memory
// class as an archive the reader walks, so a plain capture of that size is checked by its publisher as it is by
// a hub. A variable so tests can lower it.
var maxScan = store.MaxArchiveFileBytes(store.DefaultLimits())

// publishDisclosures maps each `authored` disclosure (run.Disclosure, wire §5) to its flag and value shape.
// intended_for is the pre-pin request (--intended-for <resource>/<edition>), not a value.
var publishDisclosures = []struct{ Field, Shape string }{
	{"attribution", "text"}, {"availability", "object"}, {"comparator", "digest"}, {"description", "text"},
	{"extends", "digest"}, {"fulfills", "object"}, {"intended_for", "pre-pin"}, {"licence", "text"},
	{"licence_texts", "object"}, {"pre_registration", "text"}, {"replication", "text"}, {"sampling", "object"},
	{"shelf_life_days", "integer"}, {"supersedes", "digest"},
}

func flagOf(field string) string { return strings.ReplaceAll(field, "_", "-") }

// disclosureFlag is the option for one disclosure, built from publishDisclosures: `publish` uses it as is and
// `run --publish` wraps it per output (cmd_run.go), so the two commands accept one set (C-exec-05).
func disclosureFlag(field, shape string) Flag {
	f := Flag{Name: flagOf(field), Value: shape, Help: "authored disclosure " + field}
	switch shape {
	case "object":
		f.Value, f.Check = "json", checkJSONObject
	case "digest":
		f.Check = checkDigestFlag
	case "integer":
		f.Check = checkInt
	case "pre-pin":
		f.Value, f.Check = "resource/edition", checkIntendedFor
		f.Help = "run the edition's rules on the bytes before they are pinned (your own policy, chosen by naming the edition); fail refuses, ok or unchecked is recorded"
	}
	return f
}

// disclosureValue is a checked disclosure option value as the body member it becomes (not for pre-pin).
func disclosureValue(shape, v string) canon.Value {
	switch shape {
	case "integer":
		n, _ := strconv.ParseInt(v, 10, 64)
		return canon.Int(n)
	case "object":
		o, _ := canon.Parse([]byte(v))
		return o
	}
	return canon.String(v)
}

func checkJSONObject(v string) error {
	o, err := canon.Parse([]byte(v))
	if err != nil {
		return errors.New("not strict JSON")
	}
	if _, ok := o.(*canon.Object); !ok {
		return errors.New("not a JSON object")
	}
	return nil
}

func checkDigestFlag(v string) error {
	if !isDigest(v) {
		return errors.New("not a content digest (sha256:<64 lowercase hex>)")
	}
	return nil
}

func checkIDFlag(v string) error {
	if !isID(v) {
		return errors.New("not a statement id (64 lowercase hex)")
	}
	return nil
}

func checkInt(v string) error {
	if _, err := strconv.ParseInt(v, 10, 64); err != nil {
		return errors.New("not an integer")
	}
	return nil
}

func checkTS(v string) error {
	if _, err := rctime.ParseUTC(v); err != nil {
		return errors.New("not an RFC 3339 UTC time (…Z)")
	}
	return nil
}

func checkIntendedFor(v string) error {
	r, e, ok := strings.Cut(v, "/")
	if !ok || !isID(r) || !isID(e) {
		return errors.New("not <resource id>/<edition id>")
	}
	return nil
}

var writerFlags = []Flag{
	{Name: "key", Value: "file", Help: "the signing key file (else $" + KeyEnv + "); there is no default"},
	{Name: "prev", Value: "id", Help: "the line of your log to extend; needed when your log has a FORK, and makes a fork when it is not a tip", Check: checkIDFlag},
	{Name: "ts", Value: "time", Help: "the signer-declared time (RFC 3339 UTC); default now; more than 300 s ahead is refused", Check: checkTS},
	{Name: "dry-run", Help: dryRunFlagHelp},
}

// The one account of a dry run, used by the option's help, the commands' long help and the dry run's own note
// (a test holds that they agree). A statement id is the hash of the signed string, which holds the signer, seq
// and prev but not the signature; a key file's dry run still signs, in memory, because it builds the line
// through the same path as a real run and reads it back, so the preview is the line a real run would write.
const (
	dryRunFlagHelp = "print what would be signed and committed; write nothing (a key file signs in memory and the signature is discarded)"
	dryRunSigns    = "--dry-run writes nothing and publishes nothing. With a key file it signs in memory, so the statement printed is the one a real run would write, and discards the signature"
	// dryRunNoSign is the option's help on a command whose dry run stops before a statement is built.
	dryRunNoSign = "print what would be done; contact nothing, sign nothing, write nothing"
	// dryRunNoteExternal is the note when the statement was signed elsewhere and given in a package.
	dryRunNoteExternal = "dry run: nothing was written; the statement above is the one the package carries, with the signature given: nothing was signed here"
	dryRunNote         = "dry run: nothing was written; the statements above were signed in memory with the key file and the signatures discarded"
)

func init() {
	flags := slices.Clone(writerFlags)
	flags = append(flags,
		Flag{Name: "draft", Value: "file", Help: "a JSON draft {\"kind\":…,\"body\":{…}}; the tool fills signer, seq, prev, ts and sig"},
		Flag{Name: "kind", Value: "kind", Help: "authored, holds, describes or retracts (without --draft)", Check: func(v string) error {
			if !slices.Contains([]string{"authored", "holds", "describes", "retracts"}, v) {
				return errors.New("publish builds authored, holds, describes or retracts from flags; use --draft for another kind")
			}
			return nil
		}},
		Flag{Name: "content", Value: "file", Help: "the bytes the statement is about; installed in the store with the statements"},
		Flag{Name: "media-type", Value: "type", Help: "content.media_type"},
		Flag{Name: "type", Value: "type", Help: "authored type: dataset, workflow, skill, synthesis, report or other (default dataset, with a warning that it was not stated)"},
		Flag{Name: "provenance", Value: "json", Help: "authored provenance object {workflow, inputs[, environment]}", Check: checkJSONObject},
		Flag{Name: "no-holds", Help: "authored or observed only: keep the bytes in the store but write no holds (a withheld artifact)"},
		Flag{Name: "about", Value: "digest|id", Help: "describes: the blob or statement described", Check: func(v string) error {
			if !isDigest(v) && !isID(v) {
				return errors.New("not a digest or a statement id")
			}
			return nil
		}},
		Flag{Name: "note", Value: "text", Help: "describes: the note"},
		Flag{Name: "of", Value: "id", Help: "retracts: the statement retracted", Check: checkIDFlag},
		Flag{Name: "reason", Value: "text", Help: "retracts: the reason"},
		Flag{Name: "as", Value: "identity", Help: "act for a fixed-root identity (its inception id): the statement is written rc/2 with x_actor_v1 {identity, grant}; needs --grant", Check: checkIDFlag},
		Flag{Name: "grant", Value: "id", Help: "with --as: the grant (its statement id) your key acts under", Check: checkIDFlag},
		Flag{Name: "amends", Value: "id[,id…]", Help: "with --as, authored or observed only: the identity's earlier claims this one amends (identity profile §5)", Check: func(v string) error {
			for _, x := range strings.Split(v, ",") {
				if !isID(x) {
					return errors.New("not a comma-separated list of statement ids")
				}
			}
			return nil
		}},
	)
	for _, d := range publishDisclosures {
		flags = append(flags, disclosureFlag(d.Field, d.Shape))
	}
	flags = append(flags, extFlags...)
	Register(&Command{Name: "publish", Examples: []string{"commons publish --store store --key \"$HOME/commons-signing.key\" --kind authored --type dataset --content data.csv --media-type text/csv"}, Summary: "sign and commit a statement (authored with its bytes, holds, describes, retracts, or a draft)",
		Store: true, Writes: true, Flags: flags, Prepare: preparePublish, Run: publishCmd,
		Help: "Signs with --key (or $" + KeyEnv + ") and commits through the store's journal: the blob and its statements land together or not at all. A draft is never stored unsigned. Your log's next seq and prev come from the statements this store holds; a FORK in your log is refused until you name --prev. --intended-for runs the named edition's rules first and refuses on fail. With availability withheld and content under " + strconv.Itoa(WithheldWarnBelow) + " bytes it warns that short content may be enumerable against its hash (a heuristic; include a nonce) and proceeds; the warning is not recorded. " + dryRunSigns + "; with the same --ts its id is the id a real run signs only while your log has not moved, because the id commits to your log's prev and seq. A rotate_key draft is signed as written: none of `commons rotate`'s checks run (successor, key events already held, merged tips), so the way out after a compromise stays open; it warns and proceeds. With --as <identity> --grant <id> the statement acts for a fixed-root identity (rc/2, the actor in the signed envelope): it is refused, nothing signed, unless the identity evaluator over the statements this store holds plus this line reads the act eligible (exit 2 when it is denied, naming why; exit 3 when it cannot decide, e.g. the grant or the identity is not held). A collection's genesis (a draft) may name typed controllers ({key: K} and/or {identity: I}): it is then signed rc/2 (body marker {}, no actor) from a bare key, and refused with nothing signed unless it reads valid (sorted and duplicate-free, a rule its controllers can satisfy). Controllers that are all plain keys stay rc/1. A bare key's edition (or withdraw_approval) of a resource whose genesis is rc/2 is written rc/2, marker only, so it shares the edition id with an identity's approval of the same body; the genesis must be held (exit 3 otherwise), and an edition of a resource whose genesis is rc/1 stays rc/1. An edition naming an identity controller is written for a resource whose genesis is rc/2, and refused for a key-controlled one (KNOWN-LIMITS L-21), and an act for an identity on an edition (--as) needs a grant carrying `edition` for a resource that already exists. A holds is written beside an authored or observed whose bytes this store keeps (--no-holds withholds it); it stays your key's own (rc/1): your key holds the bytes." + extHelp + " An act (--as) is prepared as " + SigningPackageFormat + "; an authored act needs --no-holds, and its eligibility is read at --complete. " +
			"Without --as, only an edition or a withdraw_approval is prepared, as " + SigningPackageFormat2 + " (a controller key held apart approves through the package), in the major direct signing would pick; any other bare kind is refused at --prepare."})
	tflags := append(slices.Clone(writerFlags),
		Flag{Name: "name", Value: "text", Help: "a new task's name"},
		Flag{Name: "task", Value: "id", Help: "an existing task (its genesis id): publish a new edition after its current one", Check: checkIDFlag},
		Flag{Name: "contract", Value: "file", Help: "the edition's contract, a JSON object: profile " + resolve.TaskContractV1Profile + " (or the provisional profile, read under its own name); any other profile or an unknown field leaves readiness unchecked"},
	)
	Register(&Command{Name: "publish task", Summary: "create a task (genesis + first edition) or publish a new edition of one",
		Store: true, Writes: true, Flags: tflags, Prepare: preparePublishTask, Run: publishTaskCmd,
		Help: "A new task: --name and --contract; your key is its one controller (any one approves). A new edition: --task and --contract. Prints how the edition will be settled: by counting (its quorum), or by review when the contract has no quorum predicate, or readiness unchecked when this reader cannot read the contract. This reader evaluates no rubric and verifies no independence: a counted contract with a rubric reads readiness unchecked, and one with independence required reads unknown, so neither reaches ready by counting; settle such work by review (no quorum, the beneficiary's decide). A deadline is checked only against a header chain this reader has synced (anchor headers sync; KNOWN-LIMITS L-01, L-02), and is unchecked without one. counting_unit identity needs an rc/2 task edition (task_roles), which this command does not write: under this contract placement it reads unknown."})
}

// pubPrep is what Prepare read.
type pubPrep struct {
	key *loadedKey
	// ledger, set by revoke and rotate with --ledger: the device signs, and key is nil until the device is open
	ledger  *ledgerOpts
	kind    string
	body    *canon.Object // the draft body, without content when --content fills it
	content string        // the content file, "" when none
	ts      string
	// intended is the pre-pin request: resource and edition ids.
	resource, edition string
	holds             bool
	// acting for an identity (--as, --grant), and the claims it amends; nil when the statement is bare-key
	actor  *wire.Actor
	amends []string
	// typeDefaulted: --kind authored without --type, so the body's type is the default (publishCmd warns)
	typeDefaulted bool
	// task
	taskName, taskID string
	contract         *canon.Object
}

func readJSONFile(path, scope string) (*canon.Object, *Problem) {
	f, err := os.Open(path)
	if err != nil {
		return nil, usage("unreadable-file", "a file named on the command line cannot be read", "nothing was done", scope, "check the path", path)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil || len(b) > 1<<20 {
		return nil, usage("unreadable-file", "a file named on the command line cannot be read or is over 1 MiB", "nothing was done", scope, "check the file", path)
	}
	v, err := canon.Parse(bytes.TrimRight(b, "\n"))
	o, ok := v.(*canon.Object)
	if err != nil || !ok {
		return nil, usage("malformed-file", "a file named on the command line is not a strict JSON object", "nothing was done", scope,
			"fix the file (strict JSON: no duplicate keys, integers only)", path)
	}
	return o, nil
}

func newBody() *canon.Object { return &canon.Object{Members: map[string]canon.Value{}} }

func setMember(o *canon.Object, k string, v canon.Value) {
	if _, ok := o.Members[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.Members[k] = v
}

// prepareCommon loads the key and the ts: the inputs every writer has.
func prepareCommon(c *Ctx, p *pubPrep) *Problem {
	if x := extOf(c); x != nil {
		p.key = &loadedKey{Key: x.key} // external signing: the tool holds no key
	} else if o, prob := ledgerOptions(c); prob != nil {
		return prob
	} else if o != nil {
		p.ledger = o // revoke and rotate --ledger: the device is opened when the command runs
	} else {
		k, prob := signingKey(c)
		if prob != nil {
			return prob
		}
		p.key = k
	}
	ts, given := c.Flag("ts")
	if !given {
		ts = Now().UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z")
	}
	p.ts = ts
	// the write-time bound (wire §2, C-core-105), checked before any work; wire.Write checks it again at signing
	t, _ := rctime.ParseUTC(ts)
	limit := Now().Add(wire.MaxFutureSkew)
	if rctime.Compare(t, rctime.Time{Sec: limit.Unix(), Nanos: int32(limit.Nanosecond())}) > 0 {
		return &Problem{Slug: "future-timestamp", Title: "refused: future timestamp", Class: refusal.Policy, Scope: "this statement",
			Detail: "ts is more than 300 s ahead of the writer's clock (writer policy: max future skew 300 s); nothing was signed or appended",
			Next:   "give a ts no later than now, or check the system clock", Peer: ts, Exit: ExitDidNotStart}
	}
	return nil
}

func preparePublish(c *Ctx) *Problem {
	p := &pubPrep{}
	if prob := beginExternal(c, ""); prob != nil {
		return prob
	}
	_, hasDraft := c.Flag("draft")
	kind, hasKind := c.Flag("kind")
	var bodyFlags []string
	for _, f := range c.Cmd.Flags {
		if _, ok := c.Flags[f.Name]; ok && !slices.ContainsFunc(writerFlags, func(w Flag) bool { return w.Name == f.Name }) &&
			!slices.Contains([]string{"draft", "kind", "content", "intended-for", "no-holds", "as", "grant", "amends", "prepare", "signer", "complete", "signature"}, f.Name) {
			bodyFlags = append(bodyFlags, f.Name)
		}
	}
	switch {
	case hasDraft == hasKind:
		return usage("missing-argument", "give exactly one of --draft and --kind", "nothing was done", "invocation",
			"commons publish --kind authored --content <file> --key <file>, or commons publish --draft <file> --key <file>", "")
	case hasDraft && len(bodyFlags) > 0:
		return usage("malformed-argument", "a draft carries its own body", "body options cannot be combined with --draft; nothing was done",
			"option --"+bodyFlags[0], "put the field in the draft, or publish from options without --draft", "")
	}
	if hasDraft {
		path, _ := c.Flag("draft")
		var d *canon.Object
		if x := extOf(c); x != nil && x.draft != nil {
			d = x.draft // --complete: the act's kind and body from the package
		} else {
			var prob *Problem
			if d, prob = readJSONFile(path, "option --draft"); prob != nil {
				return prob
			}
		}
		for _, k := range d.Keys {
			if k != "kind" && k != "body" {
				return usage("malformed-draft", "a draft carries kind and body only",
					"the tool fills signer, alg, seq, prev, ts and sig at signing (and ts comes from --ts); nothing was done", "draft field "+k,
					"remove the field from the draft", k)
			}
		}
		kv, ok1 := d.Members["kind"].(canon.String)
		bv, ok2 := d.Members["body"].(*canon.Object)
		if !ok1 || !ok2 {
			return usage("malformed-draft", "a draft needs a kind (string) and a body (object)", "nothing was done", "option --draft",
				"fix the draft", path)
		}
		kind, p.body = string(kv), bv
		if !wireKind(kind) {
			return usage("malformed-draft", "the draft's kind is not a kind the format lists",
				"a statement of an unknown kind grants nothing; this writer does not sign one; nothing was done", "draft field kind",
				"use a kind of wire-format note §5", kind)
		}
		if slices.Contains([]string{"genesis", "edition"}, kind) {
			if t, ok := bv.Members["type"].(canon.String); kind == "genesis" && ok && t == "task" {
				return usage("malformed-draft", "use publish task for a task", "a task's genesis and first edition are one unit; nothing was done",
					"draft field kind", "commons publish task --name <name> --contract <file>", "")
			}
		}
		if iv, ok := bv.Get("intended_for"); ok {
			io, ok := iv.(*canon.Object)
			r, _ := io.Members["resource"].(canon.String)
			e, _ := io.Members["edition"].(canon.String)
			if !ok || !isID(string(r)) || !isID(string(e)) {
				return usage("malformed-draft", "intended_for needs resource and edition ids", "nothing was done", "draft field intended_for",
					"name the resource and edition", "")
			}
			p.resource, p.edition = string(r), string(e)
		}
	} else {
		p.body = newBody()
		switch kind {
		case "authored":
			t, ok := c.Flag("type")
			if !ok {
				t, p.typeDefaulted = "dataset", true
			}
			setMember(p.body, "type", canon.String(t))
			for _, d := range publishDisclosures {
				v, ok := c.Flag(flagOf(d.Field))
				if !ok || d.Shape == "pre-pin" {
					continue
				}
				setMember(p.body, d.Field, disclosureValue(d.Shape, v))
			}
			if v, ok := c.Flag("provenance"); ok {
				o, _ := canon.Parse([]byte(v))
				setMember(p.body, "provenance", o)
			}
			if _, ok := c.Flag("content"); !ok {
				return usage("missing-argument", "authored needs the bytes", "give --content <file>; nothing was done", "option --content",
					"commons publish --kind authored --content <file>", "")
			}
		case "holds":
			if _, ok := c.Flag("content"); !ok {
				return usage("missing-argument", "holds needs the bytes", "give --content <file>; nothing was done", "option --content",
					"commons publish --kind holds --content <file>", "")
			}
		case "describes":
			about, ok := c.Flag("about")
			if !ok {
				return usage("missing-argument", "describes needs --about", "nothing was done", "option --about", "name a digest or a statement id", "")
			}
			k := "statement"
			if isDigest(about) {
				k = "content"
			}
			setMember(p.body, "about", &canon.Object{Keys: []string{k}, Members: map[string]canon.Value{k: canon.String(about)}})
			if n, ok := c.Flag("note"); ok {
				setMember(p.body, "note", canon.String(n))
			}
		case "retracts":
			of, ok := c.Flag("of")
			if !ok {
				return usage("missing-argument", "retracts needs --of", "nothing was done", "option --of", "name the statement retracted", "")
			}
			setMember(p.body, "of", canon.String(of))
			if r, ok := c.Flag("reason"); ok {
				setMember(p.body, "reason", canon.String(r))
			}
		}
		// options that belong to another kind are refused, not ignored
		own := map[string][]string{"authored": {"type", "provenance", "media-type", "no-holds"}, "holds": {"media-type"},
			"describes": {"about", "note"}, "retracts": {"of", "reason"}}
		for _, f := range bodyFlags {
			if !slices.Contains(own[kind], f) && !(kind == "authored" && slices.ContainsFunc(publishDisclosures, func(d struct{ Field, Shape string }) bool { return flagOf(d.Field) == f })) {
				return usage("malformed-argument", "an option does not apply to this kind", "nothing was done", "option --"+f,
					"drop it, or publish the kind it belongs to", kind)
			}
		}
		if _, ok := c.Flag("no-holds"); ok && !holdsFor(kind) {
			return usage("malformed-argument", "an option does not apply to this kind", "nothing was done", "option --no-holds", "drop it", kind)
		}
	}
	p.kind = kind
	if v, ok := c.Flag("intended-for"); ok {
		if kind != "authored" && kind != "observed" {
			return usage("malformed-argument", "intended_for applies to authored and observed only", "nothing was done", "option --intended-for",
				"drop it", kind)
		}
		p.resource, p.edition, _ = strings.Cut(v, "/")
	}
	if path, ok := c.Flag("content"); ok {
		if kind != "authored" && kind != "holds" && kind != "observed" && kind != "reproduced" {
			return usage("malformed-argument", "this kind is not about bytes", "--content applies to authored, holds, observed and reproduced; nothing was done",
				"option --content", "drop --content", kind)
		}
		fi, err := os.Stat(path)
		if err != nil || !fi.Mode().IsRegular() {
			return usage("unreadable-file", "the content file cannot be read", "nothing was done", "option --content", "check the path", path)
		}
		f, err := os.Open(path)
		if err != nil {
			return usage("unreadable-file", "the content file cannot be read", "nothing was done", "option --content", "check its permissions", path)
		}
		f.Close()
		p.content = path
	}
	if _, ok := c.Flag("no-holds"); ok && !holdsFor(kind) {
		return usage("malformed-argument", "an option does not apply to this kind", "--no-holds applies to authored and observed; nothing was done", "option --no-holds", "drop it", kind)
	}
	_, noHolds := c.Flag("no-holds")
	p.holds = holdsFor(kind) && !noHolds
	if p.resource != "" && preparing(c) {
		return usage("conflicting-options", "--intended-for is not prepared for external signing",
			"the pre-pin check's outcome would be recorded at prepare time and not run again at --complete; nothing was done", "option --intended-for",
			"sign directly, or drop --intended-for (or intended_for from the draft)", "")
	}
	if p.holds && preparing(c) && (kind == "authored" || p.content != "") {
		return holdsPrepared(kind)
	}
	if _, hasAs := c.Flag("as"); preparing(c) && !hasAs {
		if prob := bareNotPrepared(kind); prob != nil {
			return prob
		}
	}
	if prob := prepareActor(c, p); prob != nil {
		return prob
	}
	if prob := prepareCommon(c, p); prob != nil {
		return prob
	}
	c.Prep = p
	return nil
}

// holdsFor is the one rule for which kinds a writer adds its own `holds` beside, in `publish` and in
// `run --publish` alike: `authored` and `observed`, whose bytes the signer installs and serves (for an `observed`
// the `holds` is the only statement of the signer that pins the capture's bytes as served). A `reproduced` gets
// none: its bytes are either the held `authored`'s (a match) or a divergence the statement itself names. --no-holds
// (publish) withholds it.
func holdsFor(kind string) bool { return kind == "authored" || kind == "observed" }

// holdsDraft is the `holds` a writer signs beside a claim: the claim's content, nothing else.
func holdsDraft(body *canon.Object) wire.Draft {
	return wire.Draft{Kind: "holds", Body: &canon.Object{Keys: []string{"content"}, Members: map[string]canon.Value{"content": body.Members["content"]}}}
}

// holdsPrepared refuses an external-signing package for a claim that would write a holds beside it.
func holdsPrepared(kind string) *Problem {
	return usage("conflicting-options", "an external-signing package carries one statement",
		kind+" writes a holds beside it, a second statement to sign; nothing was done", "option --prepare",
		"add --no-holds (publish the holds separately, with your key), or sign directly", "")
}

// wireKind reports whether kind is a statement kind wire-format note §5 lists (the writer signs no other).
func wireKind(kind string) bool {
	return slices.Contains([]string{"authored", "observed", "holds", "describes", "reproduced", "corroborates", "refutes", "retracts",
		"anchors", "genesis", "edition", "intent", "withdraw", "progress", "submit", "decide", "grant", "withdraw_approval", "rotate_key", "revoke_key"}, kind)
}

func preparePublishTask(c *Ctx) *Problem {
	p := &pubPrep{kind: "task"}
	name, hasName := c.Flag("name")
	task, hasTask := c.Flag("task")
	if hasName == hasTask {
		return usage("missing-argument", "give exactly one of --name (a new task) and --task (a new edition)", "nothing was done", "invocation",
			"commons publish task --name <name> --contract <file>", "")
	}
	path, ok := c.Flag("contract")
	if !ok {
		return usage("missing-argument", "a task edition needs its contract", "give --contract <file>; nothing was done", "option --contract",
			"write the contract as a JSON object", "")
	}
	ct, prob := readJSONFile(path, "option --contract")
	if prob != nil {
		return prob
	}
	p.taskName, p.taskID, p.contract = name, task, ct
	if prob := prepareCommon(c, p); prob != nil {
		return prob
	}
	c.Prep = p
	return nil
}

// --- the key's log -------------------------------------------------------------------------------------------

// head is where the next line of the signer's log goes.
type head struct {
	seq  int64
	prev string
	fork bool // the chosen prev is not a tip: this line makes a fork
}

// nextLine places the next line of signer's log, for a statement of kind. Unless kind is itself a key event, it
// refuses when the log holds a key event of the key: a line counts only inside the history of every in-force
// rotation or revocation of its key (claims-model note §4.1), and a new line is in none of them, wherever it is
// placed, so it would count toward nothing. A detached key event counts too, since it is in force once its gap
// fills. A key event signed later counts only where it is stricter, so key-event drafts are left to that rule.
func (v *view) nextLine(c *Ctx, signer, kind string) (head, *Problem) {
	h, prob := v.placeLine(c, signer)
	if prob != nil || kind == "rotate_key" || kind == "revoke_key" {
		return h, prob
	}
	if prob := v.keyRetired(signer); prob != nil {
		return head{}, prob
	}
	return h, nil
}

// keyRetired refuses a new line (other than a key event) when signer's log holds a key event: such a line counts
// toward nothing on any branch (nextLine).
func (v *view) keyRetired(signer string) *Problem {
	if evs := v.logs.Log(signer).View().KeyState().Events; len(evs) > 0 {
		return &Problem{Slug: "key-already-retired", Title: "refused: your key already has a key event",
			Class: refusal.Policy, Scope: "this key's log",
			Detail: "this store holds " + eventList(evs) + " in your key's log; a line signed after a rotation or revocation counts toward nothing, on any branch; nothing was signed or appended",
			Next:   "sign with the key that is current (the successor a rotation names, or a new key: commons key new --out <file>); if the event is not yours, revoke with --reason key_compromise and --last-good",
			Peer:   evs[0].St.ID, Exit: exitWriterRefused}
	}
	return nil
}

// placeLine is nextLine's placement: the head named by --prev, the one tip, or a refusal for a fork or a detached log.
func (v *view) placeLine(c *Ctx, signer string) (head, *Problem) {
	lv := v.logs.Log(signer).View()
	placed := map[string]keylog.Line{}
	for _, l := range lv.Lines {
		placed[l.St.ID] = l
	}
	if prev, ok := c.Flag("prev"); ok {
		l, held := placed[prev]
		if !held || l.State != keylog.Chained {
			return head{}, &Problem{Slug: "prev-not-held", Title: "the line named by --prev is not a chained line of your log here",
				Class: refusal.Policy, Scope: "option --prev", Detail: "nothing was signed or appended",
				Next: "name a chained line of this key's log (commons show <id>), or omit --prev", Peer: prev, Exit: ExitCouldNot}
		}
		return head{seq: l.St.Seq + 1, prev: prev, fork: !slices.Contains(lv.Tips, prev)}, nil
	}
	switch {
	case len(lv.Lines) == 0 && len(lv.Retained) == 0:
		return head{}, nil
	case len(lv.Tips) == 1:
		return head{seq: placed[lv.Tips[0]].St.Seq + 1, prev: lv.Tips[0]}, nil
	case len(lv.Tips) > 1:
		return head{}, &Problem{Slug: "log-fork", Title: "your log has a FORK", Class: refusal.Policy, Scope: "this key's log",
			Detail: "this store holds " + strconv.Itoa(len(lv.Tips)) + " tips of this key's log (" + shortList(lv.Tips) +
				"); the writer does not pick one or merge them silently; nothing was signed or appended",
			Next: "name the line to extend with --prev <id> (commons show <id> for each tip)", Exit: ExitCouldNot}
	}
	return head{}, &Problem{Slug: "log-detached", Title: "your log's first line is not held here", Class: refusal.Policy, Scope: "this key's log",
		Detail: "this store holds lines of this key, none chained to the first; the next seq is unknown; nothing was signed or appended",
		Next:   "fetch the key's earlier lines, or name --prev <id>", Exit: ExitCouldNot}
}

func shortList(ids []string) string {
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = keylog.Short(id)
	}
	return strings.Join(s, ", ")
}

// --- content ------------------------------------------------------------------------------------------------

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

// prepinContent gives edition rules the bytes: the draft's own file for its digest (not installed yet: a refused
// draft leaves nothing behind), the store's blobs otherwise. An archive is walked member by member by the store's
// scanner (gate.ScanReader, C-core-95); any other blob is one unit.
type prepinContent struct {
	st     *store.Store
	digest string
	file   string
}

func (p prepinContent) Units(d string) ([]resolve.ContentUnit, bool) {
	var r io.ReadCloser
	if d == p.digest && p.file != "" {
		f, err := os.Open(p.file)
		if err != nil {
			return nil, false
		}
		r = f
	} else {
		f, err := p.st.OpenBlob(store.Digest(d))
		if err != nil {
			return nil, false
		}
		r = f
	}
	defer r.Close()
	// An archive is walked member by member by the store's scanner (C-core-95); any other blob is one unit.
	units, err := gate.ScanReader(keylog.Short(strings.TrimPrefix(d, "sha256:")), r, store.DefaultLimits(), maxScan, "size limit="+strconv.FormatInt(maxScan, 10))
	if err != nil {
		return nil, false
	}
	return units, true
}

// --- run ----------------------------------------------------------------------------------------------------

// signed is one statement ready to commit.
type signed struct {
	st   *wire.Statement
	line []byte
}

func signAll(k wire.Key, h head, ts string, drafts []wire.Draft) ([]signed, error) {
	if x, ok := k.(*externalKey); ok {
		return signExternal(x, h, ts, drafts)
	}
	var out []signed
	prev, seq := h.prev, h.seq
	for _, d := range drafts {
		d.Seq, d.Prev, d.TS = seq, prev, ts
		st, err := wire.Write(d, k, Now())
		if err != nil {
			return nil, err
		}
		if st.Status != wire.Valid {
			return nil, &refusal.Refusal{Class: refusal.Intrinsic, Reason: "not valid", Detail: "the signed line reads back as " + string(st.Status)}
		}
		out = append(out, signed{st, st.Line()})
		prev, seq = st.ID, seq+1
	}
	return out, nil
}

// writeRefused is a refusal from signing (the body fails §5, a future ts): nothing appended.
func writeRefused(err error) *Problem {
	var pr *Problem
	if errors.As(err, &pr) {
		return pr
	}
	p := &Problem{Slug: "refused", Title: "the statement was not signed", Class: refusal.Intrinsic, Scope: "this statement",
		Detail: "the body or envelope fails a rule every reader applies; its text is in peer_text; nothing was signed or appended",
		Next:   "fix the named field and run the command again", Peer: err.Error(), Exit: ExitDidNotStart}
	var r *refusal.Refusal
	if errors.As(err, &r) {
		p.Class = r.Class
		p.Title = "refused: " + r.Reason
		if r.Reason == refusal.SizeLimit && r.Limit > 0 {
			// the bound is on one statement's signed string (wire-format note §1), not on a blob: no policy raises it
			p.Size, p.Limit = r.Size, r.Limit
			p.Detail = "the statement is too large to sign: its signed string is " + strconv.Itoa(r.Size) + " bytes and every reader refuses one over " +
				strconv.Itoa(r.Limit) + " (" + strconv.Itoa(r.Size-r.Limit) + " over); nothing was signed or appended"
			p.Next = "make the statement smaller (for an edition, fewer members; a long list belongs in a blob the statement names); no policy raises this limit"
		}
	}
	return p
}

func publishCmd(c *Ctx) (*Obj, int, error) {
	p := c.Prep.(*pubPrep)
	var opts []resolve.Option
	for _, d := range ruleDialects {
		opts = append(opts, resolve.WithDialect(d))
	}
	digest, size := "", int64(0)
	if p.content != "" {
		var err error
		if digest, size, err = hashFile(p.content); err != nil {
			return nil, 0, failed(err, "option --content", false, "check the file and run the command again")
		}
	}
	opts = append(opts, resolve.WithContent(gate.NewMemoContent(prepinContent{st: c.Store, digest: digest, file: p.content}, 0)))
	signer := p.key.Key.Signer()
	wl := lockFor(c, signer)
	defer wl.Unlock()
	v, err := loadView(c.Store, nil, opts...)
	if err != nil {
		return nil, 0, failed(err, "store", false, "run status, then fsck")
	}
	if prob := v.checkPrepared(c, signer); prob != nil {
		return nil, 0, prob
	}
	h, prob := v.nextLine(c, signer, p.kind)
	if prob != nil {
		return nil, 0, prob
	}
	afterHead()
	body := p.body
	if digest != "" {
		co := &canon.Object{Keys: []string{"digest", "size"}, Members: map[string]canon.Value{"digest": canon.String(digest), "size": canon.Int(size)}}
		if mt, ok := c.Flag("media-type"); ok {
			setMember(co, "media_type", canon.String(mt))
		}
		if have, ok := body.Get("content"); ok {
			ho, _ := have.(*canon.Object)
			if ho == nil || ho.Members["digest"] != canon.String(digest) {
				return nil, 0, usage("content-mismatch", "the draft's content digest is not the digest of --content", "nothing was signed or appended",
					"draft field content", "give the file the draft names, or drop content from the draft", digest)
			}
		} else {
			setMember(body, "content", co)
		}
	} else if d := contentOf(&wire.Statement{Body: body}); d != "" && (p.kind == "authored" || p.kind == "holds") && !c.Store.HasBlob(store.Digest(d)) {
		return nil, 0, usage("content-not-held", "the bytes the draft names are not in this store",
			"publishing authored or holds installs the bytes with the statements (storage note §3.2); nothing was signed or appended",
			"draft field content", "give the bytes with --content <file>", d)
	}
	if d := contentOf(&wire.Statement{Body: body}); d != "" {
		digest = d
	}
	out := newObj()
	noteLock(out, wl)
	// the pre-pin check (claims-model note §8): the publisher's own policy, chosen by naming the edition
	if p.resource != "" {
		pp, err := v.r.CheckIntendedFor(body, p.resource, p.edition)
		if err != nil {
			return nil, 0, prepinRefused(err, p)
		}
		body = pp.Body
		pin := newObj().set("resource", refV(pp.Resource)).set("edition", refV(pp.Edition)).set("state", tokV(tok(string(pp.Outcome))))
		if len(pp.Evals) > 0 {
			pin.set("evaluations", evalsObj(pp.Evals))
		}
		if pp.Outcome == resolve.RuleUnchecked {
			pin.set("note", textV("a rule could not finish; the statement records unchecked, never ok, and a reader re-applies the rules itself"))
		}
		out.set("intended_for", pin)
	}
	var warns []string
	if p.typeDefaulted {
		warns = append(warns, typeDefaultWarning)
	}
	if w := withheldWarning(body); w != "" {
		warns = append(warns, w)
	}
	if p.kind == "authored" && digest != "" {
		if w := v.r.FulfillsDropWarning(signer, digest, body); w != "" {
			warns = append(warns, w)
		}
	}
	if p.kind == "rotate_key" {
		warns = append(warns, draftRotateWarning)
	}
	if p.kind == "edition" {
		warns = append(warns, predecessorWarnings(v, body)...)
	}
	if len(warns) > 0 {
		out.set("warnings", texts(warns...))
	}
	drafts := []wire.Draft{{Kind: p.kind, Body: body}}
	if p.actor != nil {
		d, err := wire.IdentityDraft(drafts[0], p.actor, amendsMarker(p.amends))
		if err != nil {
			return nil, 0, writeRefused(err)
		}
		drafts[0] = d
	} else if p.kind == "genesis" && typedControllers(body) {
		// a genesis naming an identity (or any typed {key|identity} subject) as controller is written rc/2 with the
		// body marker {} and no actor (identity profile §2.1, §2.3: a raw-key statement); key-only controllers stay rc/1
		d, err := wire.TypedGenesisDraft(drafts[0])
		if err != nil {
			return nil, 0, writeRefused(err)
		}
		drafts[0] = d
	} else if p.kind == "edition" || p.kind == "withdraw_approval" {
		// a bare key's approval (or withdrawal) about a resource whose genesis is rc/2 is written rc/2, marker only, no
		// actor (identity profile §2.3), so it shares the edition id with an identity's approval of the same body
		// (§2.2); a resource whose genesis is rc/1 stays rc/1, byte for byte
		typed, prob := v.typedResource(body)
		if prob != nil {
			return nil, 0, prob
		}
		if typed && !keyControllerChange(body) {
			d, err := wire.MarkerOnlyDraft(drafts[0])
			if err != nil {
				return nil, 0, writeRefused(err)
			}
			drafts[0] = d
		}
	}
	if prob := markerOnRC1(drafts[0]); prob != nil {
		return nil, 0, prob
	}
	// the holds beside the claim: only for bytes this unit installs or this store already keeps (an observed whose
	// bytes this store does not keep has nothing to serve)
	if haveBytes := digest != "" && (p.content != "" || c.Store.HasBlob(store.Digest(digest))); p.holds && haveBytes {
		if preparing(c) {
			return nil, 0, holdsPrepared(p.kind)
		}
		drafts = append(drafts, holdsDraft(body))
	}
	sts, err := signAll(p.key.Key, h, p.ts, drafts)
	if err != nil {
		return nil, 0, writeRefused(err)
	}
	if p.actor != nil && preparing(c) {
		// an unsigned line is no evidence: the evaluator reads the act at --complete, before anything is appended
		out.set("actor", newObj().set("identity", refV(p.actor.Identity)).set("grant", refV(p.actor.Grant)).
			set("state", textV("not evaluated: an unsigned statement is not evidence; --complete reads the signed act and refuses it unless it is eligible")))
	} else if p.actor != nil {
		a, prob := actingAnswer(c, sts[0])
		if prob != nil {
			return nil, 0, prob
		}
		out.set("actor", a)
	}
	var blobs []store.Digest
	if digest != "" && (p.content != "" || c.Store.HasBlob(store.Digest(digest))) {
		blobs = append(blobs, store.Digest(digest))
	}
	if p.resource == "" {
		return commitUnit(c, out, "publish", sts, blobs, p.content, h)
	}
	// the pre-pin state was resolved from the statements this store holds: the output carries the view's scope
	return v.scopedResult(commitUnit(c, out, "publish", sts, blobs, p.content, h))
}

// markerOnRC1 refuses a draft the writer would sign rc/1 whose body carries the identity profile's body marker
// x_identity_v1: rc/1 does not register the extension, so the marker would be signed as a plain body member that no
// reader takes for an identity act (it forks a collection's editions, or names no beneficiary). The writer adds the
// marker itself on every path that writes rc/2 (publish --as, an identity-controlled genesis and its editions);
// a draft never carries it. Exit 2, nothing signed.
func markerOnRC1(d wire.Draft) *Problem {
	if d.RC != "" || d.Body == nil {
		return nil
	}
	if _, ok := d.Body.Get(wire.IdentityCrit); !ok {
		return nil
	}
	return usage("malformed-argument", "the draft body carries "+wire.IdentityCrit,
		"this "+d.Kind+" is written rc/1, which carries no identity marker: it would be signed as a plain body member that no reader takes for an identity act; nothing was signed",
		"option --draft",
		"drop "+wire.IdentityCrit+" from the body: to act for an identity give --as <identity> --grant <grant>; for a resource an identity controls, publish a genesis naming it as a controller ({\"identity\": \"<id>\"}), whose editions the writer marks itself",
		d.Kind)
}

// typedResource reports whether the resource an edition or withdraw_approval body names has an rc/2 genesis, read
// from the genesis this store holds (never from the draft). A body naming no statement id is left to the reader,
// which refuses it; a resource whose genesis is not held is refused, exit 3, nothing signed: the major cannot be
// guessed, and the wrong one would approve another edition.
func (v *view) typedResource(body *canon.Object) (bool, *Problem) {
	res, _ := body.Members["resource"].(canon.String)
	if !isID(string(res)) {
		return false, nil
	}
	pl, ok := v.r.Statement(string(res))
	if !ok || pl.St == nil || pl.St.Kind != "genesis" {
		return false, &Problem{Slug: "resource-not-held", Title: "the resource's genesis is not held here", Class: refusal.Policy, Scope: "draft field resource",
			Detail: "the major an approval is written in follows the genesis (rc/1 or rc/2), and no genesis with that id is in this store; nothing was signed or appended",
			Next:   "fetch the resource, then publish again", Peer: string(res), Exit: ExitCouldNot}
	}
	return pl.St.RC == "rc/"+strconv.Itoa(wire.CandidateMajor), nil
}

// keyControllerChange reports whether an edition body changes the controllers to plain key strings (the rc/1 form).
// The rc/2 schema reads controllers only as typed subjects, so no identity's approval can share that body: it stays
// rc/1, as it was written before rc/2 resources were routed by their genesis.
func keyControllerChange(body *canon.Object) bool {
	c, _ := body.Members["contents"].(*canon.Object)
	if c == nil {
		return false
	}
	a, ok := c.Members["controllers"].(canon.Array)
	if !ok || len(a) == 0 {
		return false
	}
	for _, e := range a {
		if _, typed := e.(*canon.Object); typed {
			return false
		}
	}
	return true
}

// typedControllers reports whether a genesis body's controllers carry a typed subject (an object member, {key: K} or
// {identity: I}) rather than only key strings. It decides only the major the writer signs in; the rc/2 reader then
// judges the whole body, so a malformed typed list is refused with nothing signed.
func typedControllers(body *canon.Object) bool {
	v, ok := body.Get("controllers")
	a, _ := v.(canon.Array)
	if !ok {
		return false
	}
	for _, e := range a {
		if _, typed := e.(*canon.Object); typed {
			return true
		}
	}
	return false
}

// draftRotateWarning is printed when a rotate_key is signed from a draft. A draft is signed as written: none of
// `commons rotate`'s checks run (the successor is not the signing key, the successor's log holds no key event, the
// history extended holds no key event in force, no tip is merged so a fork is not closed). That is deliberate: the
// owner's way out of a compromise must stay open even when this store's picture is stale or incomplete, and a
// reader applies the same rules to the line whatever tool signed it. The warning is printed only, never recorded.
const draftRotateWarning = "a rotate_key signed from a draft skips the checks `commons rotate` makes: the successor may be the signing key " +
	"or already retired, and the history extended may already hold a key event, so the rotation can count toward nothing; " +
	"no tip is merged, so lines on other branches are cut. This is deliberate (the way out after a compromise stays open); " +
	"use `commons rotate` for the checks. This warning is not recorded and changes nothing"

// typeDefaultWarning is printed when --kind authored is given without --type: the type is part of the signed body,
// so the default is a claim the signer makes. Printed only; the statement is the same with or without it.
const typeDefaultWarning = "--type was not given, so the statement says type dataset (the default). The type is part of what you sign: " +
	"give --type (dataset, workflow, skill, synthesis, report or other) to state it yourself. This warning is not recorded and changes nothing"

// WithheldWarnBelow is the content size, in bytes, under which publishing with availability withheld warns
// (claims-model note §7, "availability can be withheld"). A commitment to low-entropy content is enumerable
// against its hash; the tool cannot measure entropy, so size stands in for it. This is a heuristic, documented as
// one (I11): 64 bytes leaves room for a 128-bit nonce in hex (32 bytes) beside a short payload, and anything
// shorter is small enough that a guessable payload with no nonce is the likely case. Content at or above it can
// still be low-entropy. The warning is printed only: it is never recorded in the statement and moves no status.
const WithheldWarnBelow = 64

// withheldWarning is the warning for an authored or observed body whose availability is withheld and whose
// content is shorter than WithheldWarnBelow; "" otherwise.
// predecessorWarnings warns when an edition names a predecessor that is not an authorized edition of its resource
// in this store (issue #285): the new edition is then contested or an orphan for every reader holding the same
// evidence, and the writer used to commit it silently. A warning only: another reader may hold what this store
// lacks, so the writer does not refuse.
func predecessorWarnings(v *view, body *canon.Object) []string {
	rid := bodyString(body, "resource")
	res, ok := v.r.Resource(rid)
	if !ok {
		return nil
	}
	pv, _ := body.Get("predecessors")
	pa, _ := pv.(canon.Array)
	var out []string
	for _, x := range pa {
		pid, _ := x.(canon.String)
		if string(pid) == rid {
			continue
		}
		state := "not held"
		for _, e := range res.Editions {
			if e.ID == string(pid) {
				state = string(e.State)
			}
		}
		if state == string(resolve.Authorized) {
			continue
		}
		cur := "none (FORK)"
		if res.Current != "" {
			cur = res.Current
		}
		out = append(out, fmt.Sprintf("predecessor %s is not an authorized edition of %s in this store (%s): this edition will not be current for a reader holding the same evidence. The resource's current edition is %s",
			string(pid), rid, state, cur))
	}
	return out
}

func withheldWarning(body *canon.Object) string {
	av, ok := body.Get("availability")
	ao, _ := av.(*canon.Object)
	if !ok || ao == nil || ao.Members["redistribution"] != canon.String("withheld") {
		return ""
	}
	cv, _ := body.Get("content")
	co, _ := cv.(*canon.Object)
	if co == nil {
		return ""
	}
	size, ok := co.Members["size"].(canon.Int)
	if !ok || size >= WithheldWarnBelow {
		return ""
	}
	return fmt.Sprintf("availability withheld for content of %d bytes, under the warning threshold of %d bytes: short content may be "+
		"enumerable against its hash (a seed, a one-line rule), so the commitment may not stay withheld; include a random nonce "+
		"in the content. The threshold is a heuristic (size stands in for entropy); this warning is not recorded and changes nothing",
		size, WithheldWarnBelow)
}

// scopedResult adds the view's scope footer to a command result that printed a status resolved from the
// statements held (a pre-pin state, a task edition's readiness).
func (v *view) scopedResult(o *Obj, code int, err error) (*Obj, int, error) {
	if err != nil || o == nil {
		return o, code, err
	}
	return v.scoped(o), code, nil
}

func prepinRefused(err error, p *pubPrep) *Problem {
	var r *refusal.Refusal
	if !errors.As(err, &r) {
		return failed(err, "this statement", false, "run the command again")
	}
	pr := &Problem{Slug: "refused", Title: "refused: " + r.Reason, Class: r.Class, Scope: "this statement", Peer: r.Detail}
	switch r.Reason {
	case resolve.EditionNotHeld:
		pr.Detail = "the edition --intended-for names is not held here, so its rules cannot run; the statement is never written with outcome ok; nothing was pinned or appended"
		pr.Next = "fetch resource " + p.resource + " (edition " + p.edition + "), then publish again"
		pr.Exit = ExitCouldNot
	case resolve.RuleFailed:
		pr.Detail = "the named edition's rules fail these bytes (your own policy, chosen by naming the edition); nothing was pinned or appended"
		pr.Next = "change the bytes, or drop --intended-for if they are not meant for that edition"
		pr.Exit = ExitWrong
	default:
		pr.Detail = "the pre-pin check could not run; nothing was pinned or appended"
		pr.Next = "see peer_text"
		pr.Exit = ExitCouldNot
	}
	return pr
}

// commitUnit prints a dry run, or installs the blob and commits the statements as one journal record.
func commitUnit(c *Ctx, out *Obj, op string, sts []signed, blobs []store.Digest, content string, h head) (*Obj, int, error) {
	if preparing(c) {
		if prob := rootLineRefused(c.Store, signedStatements(sts), "no package was written"); prob != nil {
			return nil, 0, prob
		}
		return preparedResult(c, out, sts[0], h)
	}
	open := func(store.Digest) (io.ReadCloser, error) { return os.Open(content) }
	return commitUnitFrom(c, out, op, sts, blobs, open, "option --content", h)
}

// commitUnitFrom is commitUnit with the bytes of each blob not yet held read from open (scope names the source
// in a failure). Every blob is installed before the one journal record that commits the statements (storage note
// §3, step 1); a failure before the commit point leaves no statement and no record, and the blobs this attempt
// installed are removed again (store.Staging), so the store is as it was.
func commitUnitFrom(c *Ctx, out *Obj, op string, sts []signed, blobs []store.Digest, open func(store.Digest) (io.ReadCloser, error), scope string, h head) (*Obj, int, error) {
	// a committed operation of this key that the store could not finish on open hides its statements, so the head
	// above may be stale: refuse before anything is written, naming the operation (degraded open)
	for _, s := range sts {
		if err := c.Store.BlockedFor(s.st.Signer); err != nil {
			pr := failed(err, "this key's log", false, replayFailedNext)
			pr.Exit = ExitCouldNot
			return nil, 0, pr
		}
	}
	if prob := rootLineRefused(c.Store, signedStatements(sts), "nothing was appended"); prob != nil {
		return nil, 0, prob
	}
	l := listV{}
	var lines [][]byte
	for _, s := range sts {
		so := newObj().set("statement", refV(s.st.ID)).set("kind", peerV(s.st.Kind)).set("signer", refV(s.st.Signer)).
			set("seq", intV(s.st.Seq)).set("ts_signer_declared", refV(s.st.TS.Text))
		if s.st.Prev != "" {
			so.set("prev", refV(s.st.Prev))
		}
		if _, dry := c.Flag("dry-run"); dry {
			so.set("body", rawV{s.st.Body})
			if n := len(s.st.SignedString); n > 0 {
				// what the size limit bounds (wire-format note §1), so a caller sees how near a statement is
				so.set("signed_bytes", intV(int64(n))).set("signed_bytes_limit", intV(wire.MaxSignedString))
			}
		}
		l = append(l, so)
		lines = append(lines, s.line)
	}
	out.set("statements", l)
	if h.fork {
		out.set("line", tokV(tok("FORK"))).set("fork_note", textV("--prev names a line that is not a tip of your log: this line makes a FORK; readers show both"))
	}
	var effects []string
	for _, b := range blobs {
		if c.Store.HasBlob(b) {
			effects = append(effects, "blob "+string(b)+" already held")
		} else {
			effects = append(effects, "install blob "+string(b))
		}
	}
	effects = append(effects, "append "+strconv.Itoa(len(sts))+" statement(s) to "+sts[0].st.Signer+"'s log in one journal record")
	if _, dry := c.Flag("dry-run"); dry {
		note := dryRunNote
		if extOf(c) != nil {
			// the statement came signed in a package: nothing was signed here
			note = dryRunNoteExternal
		}
		out.set("dry_run", boolV(true)).set("committed", boolV(false)).set("would", texts(effects...)).set("note", textV(note))
		return out, ExitOK, nil
	}
	c.Store.FaultPoint(store.BeforeBlobs)
	stage := c.Store.Stage()
	// abort undoes step 1 for a failure before the commit point: the blobs this unit installed are removed, so
	// nothing of the unit stays (all or nothing). A blob already held, or referenced meanwhile, is kept.
	abort := func(prob *Problem) (*Obj, int, error) {
		if kept, err := stage.Undo(); err != nil {
			prob.Detail += "; removing the blobs this attempt installed failed (gc removes them after the grace window): " + err.Error()
		} else if len(kept) > 0 {
			prob.Detail += "; " + strconv.Itoa(len(kept)) + " blob(s) it installed were kept because another operation uses them"
		}
		return nil, 0, prob
	}
	for _, b := range blobs {
		// a held blob is reused only after it re-hashes to its name, and reuse restarts its grace window (storage
		// note §2 step 5, §6.1.1), so gc cannot remove it before the record below names it. A held copy that no
		// longer hashes to its name is never reused: the unit's own bytes replace it (InstallBlob quarantines the
		// corrupt copy), and with no bytes to give the unit is refused, naming both hashes.
		var corrupt error
		if c.Store.HasBlob(b) {
			err := c.Store.ReuseBlob(b)
			if err == nil {
				continue
			}
			var r *refusal.Refusal
			if !errors.As(err, &r) || r.Reason != store.CorruptBlob {
				if !errors.Is(err, fs.ErrNotExist) { // removed since HasBlob: install it like a new one
					return abort(failed(err, "blob "+string(b), false, "nothing was committed; run the command again; if it recurs, run fsck"))
				}
			} else {
				corrupt = err
			}
		}
		f, err := open(b)
		if err != nil && corrupt != nil {
			return abort(failed(corrupt, "blob "+string(b), false, "fetch the bytes again (commons fetch "+string(b)+") or give them with --content, then run the command again"))
		}
		if err != nil {
			return abort(failed(err, scope, false, "check the file and run the command again"))
		}
		err = stage.Install(f, b)
		f.Close()
		if err != nil {
			return abort(failed(err, scope, false, "the file changed while publishing? run the command again"))
		}
	}
	if err := beforeCommit(); err != nil {
		return abort(failed(err, "store", false, "nothing was committed; run the command again"))
	}
	res, err := c.Store.Commit(op, lines, blobs)
	c.Store.FaultPoint(store.AfterCommitBeforeOutput)
	if err != nil {
		if res.Committed {
			ids := make([]string, len(sts))
			for i, s := range sts {
				ids[i] = s.st.ID
			}
			if res.Installed {
				// steps 3 done: the statements are installed and visible; only the journal's bookkeeping (step 4 or
				// 5) failed, so this is not "pending install"
				return nil, 0, &Problem{Slug: "committed-finish-failed", Title: "committed and installed, journal record not finished", Class: refusal.Operational,
					Scope: "operation " + res.Op, Committed: true,
					Detail: "the operation reached its commit point (journal record " + res.Op + ", statements " + strings.Join(ids, ", ") +
						") and its statements are installed; finishing the journal record failed; the next open of this store finishes it; the error is in peer_text",
					Next: "fix the cause in peer_text, then run commons repair " + res.Op + " (or let the next open finish it; commons status shows the record until then); check the installed statements before retrying: publishing again can append new statements",
					Peer: err.Error(), Exit: ExitCouldNot}
			}
			return nil, 0, &Problem{Slug: "committed-pending-install", Title: "committed, pending install", Class: refusal.Operational,
				Scope: "operation " + res.Op, Committed: true,
				Detail: "the operation reached its commit point (journal record " + res.Op + ", statements " + strings.Join(ids, ", ") +
					") and installing its statements failed; the record is kept and the next open of this store replays it; the error is in peer_text",
				Next: "fix the cause in peer_text, then run commons repair " + res.Op + " (every open of the store replays the record too; if the replay keeps failing, status names it and the error); check the installed statements before retrying: publishing again can append new statements",
				Peer: err.Error(), Exit: ExitCouldNot}
		}
		return abort(failed(err, "store", false, "nothing was committed; run the command again"))
	}
	out.set("committed", boolV(true)).set("operation", refV(res.Op)).set("did", texts(effects...))
	if res.NeedsRepair != nil {
		out.set("store_state", tokV(tok("committed, needs repair"))).set("repair", peerV(res.NeedsRepair.Error()))
	}
	return out, ExitOK, nil
}

// --- publish task -------------------------------------------------------------------------------------------

func publishTaskCmd(c *Ctx) (*Obj, int, error) {
	p := c.Prep.(*pubPrep)
	signer := p.key.Key.Signer()
	wl := lockFor(c, signer)
	defer wl.Unlock()
	v, err := viewOf(c)
	if err != nil {
		return nil, 0, err
	}
	h, prob := v.nextLine(c, signer, "task")
	if prob != nil {
		return nil, 0, prob
	}
	afterHead()
	contents := &canon.Object{Keys: []string{"contract"}, Members: map[string]canon.Value{"contract": p.contract}}
	var drafts []wire.Draft
	if p.taskName != "" {
		g := &canon.Object{Members: map[string]canon.Value{"type": canon.String("task"), "name": canon.String(p.taskName),
			"controllers": canon.Array{canon.String(signer)}, "rule": &canon.Object{Keys: []string{"any_one"}, Members: map[string]canon.Value{"any_one": canon.Bool(true)}}},
			Keys: []string{"controllers", "name", "rule", "type"}}
		drafts = append(drafts, wire.Draft{Kind: "genesis", Body: g})
	} else {
		t, ok := v.r.Task(p.taskID)
		switch {
		case !ok:
			return nil, 0, &Problem{Slug: "task-not-held", Title: "the task is not held here", Class: refusal.Policy, Scope: "option --task",
				Detail: "no task genesis with that id is in this store; nothing was signed or appended", Next: "fetch the task, then publish again",
				Peer: p.taskID, Exit: ExitCouldNot}
		case t.Current == "":
			return nil, 0, &Problem{Slug: "task-fork", Title: "the task has no current edition", Class: refusal.Policy, Scope: "option --task",
				Detail: "its editions FORK (" + shortList(t.Tips) + "); a new edition after one tip would not settle that; nothing was signed or appended",
				Next:   "merge the tips by an edition naming them all (a draft), then publish again", Exit: ExitCouldNot}
		}
	}
	// the first edition's predecessor is the genesis; its id is known only after signing, so sign in two steps
	sts, err := signAll(p.key.Key, h, p.ts, drafts)
	if err != nil {
		return nil, 0, writeRefused(err)
	}
	task, pred := p.taskID, ""
	if p.taskName != "" {
		task, pred = sts[0].st.ID, sts[0].st.ID
	} else {
		t, _ := v.r.Task(p.taskID)
		pred = t.Current
	}
	eb := &canon.Object{Keys: []string{"contents", "predecessors", "resource"}, Members: map[string]canon.Value{
		"resource": canon.String(task), "predecessors": canon.Array{canon.String(pred)}, "contents": contents}}
	eh := h
	if len(sts) > 0 {
		eh = head{seq: sts[0].st.Seq + 1, prev: sts[0].st.ID, fork: h.fork}
	}
	es, err := signAll(p.key.Key, eh, p.ts, []wire.Draft{{Kind: "edition", Body: eb}})
	if err != nil {
		return nil, 0, writeRefused(err)
	}
	sts = append(sts, es...)
	edition := resolve.EditionID(eb)

	// how the edition will be settled: the reader's own resolution of the store plus these lines
	out := newObj().set("task", refV(task)).set("edition", refV(edition))
	noteLock(out, wl)
	rd, state, why := v.readinessWith(c, sts, task, edition)
	if state != string(resolve.Authorized) {
		return nil, 0, &Problem{Slug: "edition-not-authorized", Title: "the edition would not be authorized", Class: refusal.Policy,
			Scope: "this statement", Detail: "resolved with the statements this store holds, the new edition's state is " + strconv.Quote(state) +
				" (only a controller's approval authorizes an edition); nothing was signed or appended",
			Next: "publish with a controller's key", Peer: why, Exit: ExitCouldNot}
	}
	out.set("readiness", rd)
	return v.scopedResult(commitUnit(c, out, "publish", sts, nil, "", h))
}

// readinessWith resolves the task with the new lines added and reports the new edition's readiness: how it will
// be settled (by counting a quorum, by review, or unchecked when the contract cannot be read).
func (v *view) readinessWith(c *Ctx, sts []signed, task, edition string) (*Obj, string, string) {
	lines, _ := c.Store.Statements()
	logs := keylog.NewStoredStore()
	add := func(l []byte) {
		if st, err := wire.ReadStored(l); err == nil {
			logs.Log(st.Signer).Add(l)
		}
	}
	for _, l := range lines {
		add(l)
	}
	for _, s := range sts {
		add(s.line)
	}
	var extra [][]byte
	for _, s := range sts {
		extra = append(extra, s.line)
	}
	ropts := []resolve.Option{resolve.WithContractReader(resolve.ContractProfiles{}), resolve.WithActorEligibility(heldActors(lines, extra...))}
	if v.timeV.View != nil {
		// the view's time verifier, over the persisted chain: a deadline reads its tip and verified bounds. With no
		// chain the resolver keeps its default, so the answer is the one it was before the header database existed.
		ropts = append(ropts, resolve.WithTimeVerifier(btctime.TimeVerifier{V: v.timeV}))
	}
	r := resolve.New(logs, ropts...)
	t, ok := r.Task(task)
	if !ok {
		return nil, "not held", "the task does not resolve"
	}
	b, ok := t.Bindings[edition]
	if !ok {
		for _, e := range t.Editions {
			if e.ID == edition {
				return nil, string(e.State), strings.Join(e.Explain, "; ")
			}
		}
		return nil, "not held", "the edition does not resolve"
	}
	o := newObj()
	for _, rd := range t.Readiness {
		if rd.Edition != edition {
			continue
		}
		switch {
		case b.Terms == nil:
			o.set("state", tokV(tok("unchecked"))).set("why", textV("readiness unchecked: the contract is not read by this reader: "+b.TermsWhy))
		case b.Terms.Quorum == nil:
			o.set("state", tokV(tok(resolve.ByReview))).set("why", textV("no quorum predicate: "+resolve.ByReview))
		default:
			o.set("state", tokV(tok(rd.Token))).set("quorum", intV(int64(rd.K))).set("counted", textV(resolve.CountedAs)).
				set("why", textV("settled by counting: "+strconv.Itoa(rd.K)+" distinct signing keys"))
			if len(rd.Why) > 0 {
				o.set("explain", texts(rd.Why...))
			}
		}
		if b.Terms != nil {
			o.set("contract_profile", textV(contractProfile(b.Terms)))
		}
	}
	return o, b.State, ""
}

// replayFailedNext is the next step for a committed operation the store could not finish (its replay failed on
// open, or under repair): fix the cause, then repair.
const replayFailedNext = "fix the cause in peer_text (a permission, a full disk), then run commons repair; every open of the store replays the operation too, and status and fsck name it until it is finished"

// beforeCommit is a test seam called once every blob of a unit is installed and before its record is written:
// a test returns an error to abort the unit there. It returns nil in production.
var beforeCommit = func() error { return nil }

// storeOptions are the options every command opens its store with. A test seam: production code never sets it
// (the zero value is the shipped store); a test sets Fault to crash a command at a named point.
var storeOptions store.Options

// afterHead is a test seam called once the head is resolved and before the line is signed: tests widen the
// window the writer lock exists to close. It is nil in production.
var afterHead = func() {}

// noteLock records, on a write whose writer lock could not be taken, that it proceeded without it (storage
// note §4.3: the lock is an optimization; the write is never refused for it). A held lock prints nothing.
func noteLock(out *Obj, l *store.WriterLock) {
	if l != nil && !l.Held {
		out.set("writer_lock", textV("not held: "+l.Why+"; proceeded without it, so a concurrent writer of this key may fork its log"))
	}
}

// withDryRunHelp is flags with the --dry-run option's help replaced: for a command whose dry run differs from the
// writers' (writerFlags).
func withDryRunHelp(flags []Flag, help string) []Flag {
	out := slices.Clone(flags)
	for i := range out {
		if out[i].Name == "dry-run" {
			out[i].Help = help
		}
	}
	return out
}

// lockFor takes the writer lock for a command that may write. A dry run writes nothing, so it takes none (a nil lock is a held one for Unlock and noteLock).
func lockFor(c *Ctx, signer string) *store.WriterLock {
	if _, dry := c.Flag("dry-run"); dry || preparing(c) {
		return nil
	}
	return c.Store.LockKey(signer)
}
