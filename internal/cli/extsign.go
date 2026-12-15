package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/keylog"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/resolve"
	"github.com/research-common/research-commons/internal/wire"
)

// External signing (identity profile §8): identity new, identity grant, identity cut and publish --as can stop
// before the signature and write an external-signing package instead (--prepare), and later commit a package
// with a signature made elsewhere, on a device or another machine (--complete). The tool never needs the key.
//
//   - --prepare resolves every reference exactly as the signing path does (the identity, the grant, the delegate's
//     first line, --last-good, the signer's log head), builds the unsigned envelope the signature will cover, checks
//     that every reader would hold it valid once signed (wire.CheckUnsigned), and writes one package file: the
//     envelope, the exact PAE bytes, the algorithm, the signer, the proposed statement id, the log head it was
//     prepared at and a summary (tokens and envelope values; the prose is rendered at display time). Nothing is appended. An existing file is never overwritten.
//   - --complete re-reads the package and trusts none of its derived fields: the PAE and the id are recomputed from
//     the envelope and must equal the package's, as must the alg, signer, log head and summary (each mismatch is
//     named). The signature is verified over the recomputed PAE under the envelope's signer. The command then runs
//     as if invoked directly with the envelope's inputs: every eligibility and admission check runs again, the
//     signer's log must still be at the prepared head (else stale-prepare, exit 1), and the statement the command
//     builds must be the prepared envelope byte for byte. Only then is the line committed, through the same commit
//     unit as direct signing. Every refusal leaves the store unchanged.
//
// The package format is this tool's own, versioned and frozen (identity profile §8): a change that alters a
// package's bytes takes a new tag.

// SigningPackageFormat is the format tag of an external-signing package of the four identity actions (inception,
// grant, cut, an act for an identity). It is frozen: a /2 writer still writes it, byte for byte, for those actions.
const SigningPackageFormat = "rc-signing-package/1"

// SigningPackageFormat2 is the tag of a package of the actions rc-signing-package/2 adds: a bare key's edition or
// withdraw_approval, and a key event (revoke_key, rotate_key). The tag a package carries follows from its envelope
// (packageTag): one statement has one package form. The /2 vocabulary is closed; a later kind takes a new tag.
const SigningPackageFormat2 = "rc-signing-package/2"

// highestPackageFormat is the highest package format this release reads; a higher rc-signing-package/<n> is refused
// as a newer format this machine cannot read, not as a malformed file.
const highestPackageFormat = 2

// rePackageFormat is the shape of a package format tag.
var rePackageFormat = regexp.MustCompile(`^rc-signing-package/([1-9][0-9]{0,8})$`)

// packageFormat is the tag of package format n (1 or 2).
func packageFormat(n int) string {
	if n == 2 {
		return SigningPackageFormat2
	}
	return SigningPackageFormat
}

// retiredPackageFormat is the tag of the packages releases before the frozen format wrote, whose summary carried
// prose. A package is short-lived (it is completed or discarded once its signer's log moves), so no reader is kept:
// such a package is refused, naming why, and prepared again.
const retiredPackageFormat = "rc-signing-package/0"

// maxSignatureInput bounds the --signature input: the longest encoding is 132 bytes plus a line ending.
const maxSignatureInput = 256

var extFlags = []Flag{
	{Name: "prepare", Value: "file", Help: "do not sign: write an external-signing package (" + SigningPackageFormat + ", or " + SigningPackageFormat2 + " for a bare key's approval or a key event) to this new file: the unsigned statement, the exact bytes to sign (PAE, base64), the signer, the proposed id, your log's head and a summary; needs --signer, takes no --key, appends nothing; an existing file is never overwritten"},
	{Name: "signer", Value: "key", Help: "with --prepare: the public form of the key that will sign (ed25519:<64 hex> or 0x<40 hex>); the algorithm follows from the form", Check: func(v string) error {
		if !reGrantee.MatchString(v) {
			return errString("not a key (ed25519: + 64 lowercase hex, or 0x + 40 lowercase hex)")
		}
		return nil
	}},
	{Name: "complete", Value: "file", Help: "commit a package written by --prepare, with --signature: the bytes signed are recomputed from the package, the signature verified, every check of direct signing run again; refused, nothing appended, when your log moved since the package was prepared (stale-prepare)"},
	{Name: "signature", Value: "file|-", Help: "with --complete: the signature over the package's PAE bytes in the statement encoding (ed25519: 128 lowercase hex; eip191-secp256k1: 0x + 130 lowercase hex); - reads standard input"},
}

// extHelp is the sentence each command's help gains.
const extHelp = " External signing (identity profile §8): --prepare <file> --signer <key> writes an external-signing package and appends nothing; " +
	"sign its PAE bytes with the key elsewhere, then --complete <file> --signature <file|-> verifies the signature over the recomputed bytes, " +
	"runs every check again, and commits only when your log has not moved since (else stale-prepare, exit 1)."

// externalKey stands for a key the tool does not hold: its public form, and the signature given with --complete
// ("" while preparing). It signs nothing itself: Sign returns the given signature, which the reader then verifies.
type externalKey struct {
	signer, alg string
	sig         string
	// env is the prepared envelope (--complete): the statement the command builds now must be these bytes.
	env *canon.Object
}

func (k *externalKey) Alg() string        { return k.alg }
func (k *externalKey) Signer() string     { return k.signer }
func (k *externalKey) Sign([]byte) string { return k.sig }

// extSign is an invocation's external-signing mode, kept in Ctx.state from Prepare to Run.
type extSign struct {
	prepare  string // the package file to write; "" when completing
	complete string // the package file read; "" when preparing
	key      *externalKey
	// draft is the {kind, body} an act's package carries, for publish --complete (the body without its marker).
	draft *canon.Object
	// tips are the signer's tips in the view the statement is placed in (--prepare: written as a /2 package's
	// log_tips); pkgTips are the package's log_tips (--complete of a /2 package).
	tips    []string
	pkgTips []string
	// format is the package's format (--complete).
	format int
	// escrowed is revoke --complete --escrowed (rc-signing-package/2 §4.3).
	escrowed bool
	// pkgID is the id of the statement a key-event package carries (--complete; checked against the envelope).
	pkgID string
	// pkg is the package object read and checked once (--complete); a key event reads its members from it.
	pkg *canon.Object
}

func extOf(c *Ctx) *extSign {
	x, _ := c.state.(*extSign)
	return x
}

func preparing(c *Ctx) bool {
	x := extOf(c)
	return x != nil && x.prepare != ""
}

func algOfSigner(s string) string {
	if strings.HasPrefix(s, "0x") {
		return wire.AlgEIP191
	}
	return wire.AlgEd25519
}

func conflicting(flag, title, detail, next string) *Problem {
	return usage("conflicting-options", title, detail+"; nothing was done", "option --"+flag, next, "")
}

// beginExternal reads --prepare / --complete for a command whose statement kind is kind ("" for publish, whose
// prepared statement must act for an identity). With --complete it reads and checks the package and the signature
// and sets the command's own options from the envelope, so the command's Prepare runs on exactly the inputs that
// were prepared. Without either option it does nothing.
func beginExternal(c *Ctx, kind string) *Problem {
	prep, hasPrep := c.Flag("prepare")
	comp, hasComp := c.Flag("complete")
	_, hasSigner := c.Flag("signer")
	_, hasSig := c.Flag("signature")
	switch {
	case hasPrep && hasComp:
		return conflicting("complete", "--prepare and --complete are two steps", "give one of them per invocation", "prepare first, sign the PAE bytes, then complete")
	case hasSigner && !hasPrep:
		return conflicting("signer", "--signer goes with --prepare", "a key file names its own signer, and a package carries it", "drop --signer, or add --prepare <file>")
	case hasSig && !hasComp:
		return conflicting("signature", "--signature goes with --complete", "a signature is given for a prepared package", "add --complete <package>, or drop --signature")
	case !hasPrep && !hasComp:
		return nil
	}
	if hasPrep {
		if _, ok := c.Flag("key"); ok {
			return conflicting("key", "--prepare takes no key", "preparing signs nothing; the package names the signer by its public form", "drop --key and give --signer <key>")
		}
		if _, ok := c.Flag("dry-run"); ok {
			return conflicting("dry-run", "--prepare is already a dry run", "it writes the package and appends nothing", "drop --dry-run")
		}
		signer, ok := c.Flag("signer")
		if !ok {
			return usage("missing-argument", "--prepare needs --signer", "the package names the key that will sign it; nothing was done", "option --signer",
				"give --signer <key> (ed25519:<64 hex> or 0x<40 hex>; commons key show <file> prints it)", "")
		}
		// publish --prepare without --as is a bare key's statement: only an edition or a withdraw_approval has a
		// package route (rc-signing-package/2), which preparePublish checks once the draft's kind is known
		// (bareNotPrepared).
		if _, err := os.Lstat(prep); err == nil {
			return usage("package-exists", "the package file already exists", "a package is never overwritten; nothing was done", "option --prepare", "name a new file", prep)
		}
		c.state = &extSign{prepare: prep, key: &externalKey{signer: signer, alg: algOfSigner(signer)}}
		return nil
	}
	allowed := []string{"complete", "signature", "prev", "json", "store"}
	if kind == kindHandover {
		allowed = append(allowed, "cut", "cut-signature", "retire-on-rival") // keep-and-cut and the rival override (§5.1 step 4, §5.3)
	}
	if kind == "" {
		allowed = append(allowed, "content")
	}
	for name := range c.Flags {
		if !slices.Contains(allowed, name) {
			return conflicting(name, "--complete takes its inputs from the package",
				"the statement is the prepared one; only --signature, --prev (the line prepared on) and, for an act about bytes, --content are given beside it",
				"drop --"+name)
		}
	}
	sigArg, ok := c.Flag("signature")
	if !ok {
		return usage("missing-argument", "--complete needs --signature", "nothing was done", "option --signature",
			"give the signature over the package's PAE bytes: --signature <file>, or - for standard input", "")
	}
	pkg, prob := readJSONFile(comp, "option --complete")
	if prob != nil {
		return prob
	}
	st, prob := checkPackage(pkg, comp)
	if prob != nil {
		return prob
	}
	switch {
	case kind != "" && st.Kind != kind:
		return badPackage("the package is not for this command", "it prepares a "+st.Kind+"; this command completes a "+kind, comp, "run the command the package was prepared with")
	case kind == "" && st.Actor == nil && (keyEventKind(st.Kind) || recoveryKind(st.Kind) || packageTag(st) != 2):
		return badPackage("the package is not for this command", "it prepares a "+st.Kind+" that acts for no identity; publish --complete completes an act (publish --as) or a bare key's edition or withdraw_approval", comp,
			"run the command the package was prepared with")
	}
	sig, prob := readSignature(c, sigArg, st.Alg)
	if prob != nil {
		return prob
	}
	// the signature, verified over the recomputed bytes under the envelope's own signer and algorithm
	env := pkg.Members["envelope"].(*canon.Object)
	if why := verifyOver(env, st, sig); why != "" {
		return &Problem{Slug: "signature-does-not-verify", Title: "the signature does not verify over the prepared bytes", Class: refusal.Intrinsic,
			Scope: "option --signature", Detail: "checked over the PAE recomputed from the package's envelope, under signer " + st.Signer + " (" + st.Alg + "): " + why + "; nothing was appended",
			Next: "sign the package's pae bytes (base64-decoded) with the key " + st.Signer + ", unchanged, and give that signature", Peer: sig, Exit: ExitDidNotStart}
	}
	x := &extSign{complete: comp, key: &externalKey{signer: st.Signer, alg: st.Alg, sig: sig, env: env}, pkg: pkg}
	c.state = x
	var setErr *Problem
	setFlag := func(k, v string) {
		c.Flags[k] = v
		for _, f := range c.Cmd.Flags {
			if f.Name == k && f.Check != nil && setErr == nil {
				if err := f.Check(v); err != nil {
					setErr = badPackage("the package's envelope does not give a valid --"+k, err.Error(), comp, "prepare the statement again")
				}
			}
		}
	}
	setFlag("ts", st.TS.Text)
	body := st.Body
	str := func(o *canon.Object, k string) string {
		s, _ := o.Members[k].(canon.String)
		return string(s)
	}
	switch st.Kind {
	case "identity_inception":
		idnewFlagsFromEnvelope(body, setFlag)
	case "identity_grant":
		d, _ := body.Members["delegate"].(*canon.Object)
		setFlag("identity", str(body, "identity"))
		setFlag("delegate", str(d, "key"))
		setFlag("delegate-inception", str(d, "inception"))
		setFlag("permissions", string(canon.Encode(body.Members["permissions"])))
	case "identity_cut":
		setFlag("identity", str(body, "identity"))
		setFlag("grant", str(body, "grant"))
		lg := str(body, "last_good")
		if lg == "" {
			lg = lastGoodNone
		}
		setFlag("last-good", lg)
		setFlag("reason", str(body, "reason"))
	case "revoke_key", "rotate_key":
		// set by the command's own completion (keyEventFromPackage)
	case kindSuccession, kindRecovery, kindHandover:
		recoveryFlagsFromPackage(st, setFlag) // the recovery statements (rc-signing-package/2 §5)
	default: // an act, or a bare key's edition or withdraw_approval: publish with the package's body as its draft
		plain := &canon.Object{Members: map[string]canon.Value{}}
		for _, k := range body.Keys {
			if k != wire.IdentityCrit {
				plain.Keys = append(plain.Keys, k)
				plain.Members[k] = body.Members[k]
			}
		}
		x.draft = &canon.Object{Keys: []string{"kind", "body"}, Members: map[string]canon.Value{"kind": canon.String(st.Kind), "body": plain}}
		setFlag("draft", comp)
		if st.Actor == nil {
			// a bare approval: the major is decided again from the genesis held now, and the rebuilt envelope must
			// be the prepared one (signExternal)
			break
		}
		setFlag("as", st.Actor.Identity)
		setFlag("grant", st.Actor.Grant)
		if holdsFor(st.Kind) {
			setFlag("no-holds", "") // prepared without its holds (one statement per package)
		}
		if m, ok := body.Members[wire.IdentityCrit].(*canon.Object); ok {
			if a, ok := m.Members["amends"].(canon.Array); ok {
				var ids []string
				for _, v := range a {
					s, _ := v.(canon.String)
					ids = append(ids, string(s))
				}
				setFlag("amends", strings.Join(ids, ","))
			}
		}
	}
	return setErr
}

func badPackage(title, detail, path, next string) *Problem {
	return badPackageAt("option --complete", title, detail, path, next)
}

func badPackageAt(scope, title, detail, path, next string) *Problem {
	return usage("malformed-package", title, detail+"; nothing was done", scope, next, path)
}

var packageMembers = []string{"alg", "envelope", "format", "log_head", "pae", "signer", "statement", "summary"}

// packageMembers2 are a /2 package's members: /1's plus log_tips.
var packageMembers2 = []string{"alg", "envelope", "format", "log_head", "log_tips", "pae", "signer", "statement", "summary"}

// packageTag is the package format a statement's envelope determines: 1 for the four identity actions (an
// identity's inception, grant or cut; an act for an identity), 2 for a bare key's edition or withdraw_approval (rc/1,
// or rc/2 marker-only), for a key event (rc/1 revoke_key or rotate_key) and for the three rc/2 recovery statements
// (identity_succession, identity_recovery, identity_handover), 0 for every other statement (no package carries it).
func packageTag(st *wire.Statement) int {
	if packageAction(st) {
		return 1
	}
	if st.Actor != nil {
		return 0
	}
	if recoveryPackageKind(st) {
		return 2 // the recovery statements (rc-signing-package/2 §5)
	}
	switch st.Kind {
	case "edition", "withdraw_approval":
		return 2
	case "revoke_key", "rotate_key":
		if st.RC == "rc/1" {
			return 2
		}
	}
	return 0
}

// keyEventKind reports whether a statement is a key event (rotate_key, revoke_key).
func keyEventKind(kind string) bool { return kind == "revoke_key" || kind == "rotate_key" }

// packageMismatch is a package member that is not what the package's envelope gives.
type packageMismatch struct {
	member, detail string
	// title replaces the default title ("… is not what its envelope gives") for a member that is not derived from
	// the envelope (a /2 package's log_tips).
	title string
}

// problem is the refusal naming the member (and every other member that differs), with the given exit:
// --complete refuses before it starts (exit 2); package show and key sign checked the package and found it wrong
// (exit 1).
func (m packageMismatch) problem(all []packageMismatch, path string, exit int) *Problem {
	detail := m.detail
	if len(all) > 1 {
		var names []string
		for _, o := range all {
			names = append(names, o.member)
		}
		detail += " (members that differ: " + strings.Join(names, ", ") + ")"
	}
	title, why := "the package's "+m.member+" is not what its envelope gives", "the tool recomputes it from the envelope and never trusts the package's copy"
	if m.title != "" {
		title, why = m.title, "the tool checks its shape"
	}
	p := usage("package-mismatch", title, detail+"; "+why+"; nothing was done", "package member "+m.member,
		"prepare the statement again; do not edit a package", path)
	p.Exit = exit
	return p
}

// inspectPackage is the one check of a package, for --complete, package show and key sign. It checks the package's
// shape (a malformed package is a problem scoped to scope, exit 2), that its format is one this release reads and
// is the one its envelope determines (packageTag), and recomputes everything derived from its envelope: the PAE, the
// id, the alg and signer, the log head's shape and the summary; a /2 package's log_tips is checked for shape. It
// returns the envelope read unsigned, the package's format (1 or 2) and every member that differs from its
// recomputed value or shape, in a fixed order (pae, statement, alg, signer, log_head, log_tips, summary). It reads
// no store: whether the log head and tips are still the signer's is --complete's.
func inspectPackage(pkg *canon.Object, path, scope string) (*wire.Statement, []packageMismatch, *Problem) {
	st, _, mm, prob := inspectPackageFormat(pkg, path, scope)
	return st, mm, prob
}

func inspectPackageFormat(pkg *canon.Object, path, scope string) (*wire.Statement, int, []packageMismatch, *Problem) {
	bad := func(title, detail, next string) *Problem { return badPackageAt(scope, title, detail, path, next) }
	reads := SigningPackageFormat + " and " + SigningPackageFormat2
	if pkg.Members["format"] == canon.String(retiredPackageFormat) {
		return nil, 0, nil, usage("retired-package-format", "the package is of the retired format "+retiredPackageFormat,
			"this release reads "+reads+": a "+retiredPackageFormat+" package's summary carried prose, so the format was replaced; nothing was done",
			scope, "re-prepare it: run the same command again with --prepare <new file> --signer <key> and sign the new package", path)
	}
	fs, _ := pkg.Members["format"].(canon.String)
	m := rePackageFormat.FindStringSubmatch(string(fs))
	if m == nil {
		return nil, 0, nil, bad("not an external-signing package", "the format member is not "+SigningPackageFormat+" or "+SigningPackageFormat2, "name a file written by --prepare")
	}
	format, _ := strconv.Atoi(m[1])
	if format > highestPackageFormat {
		return nil, 0, nil, usage("unsupported-package-format", "the package is of a newer format, "+string(fs),
			"this release reads "+reads+" only, so it reads nothing in this package: it shows, signs and commits nothing of it; nothing was done",
			scope, "use a release that reads "+string(fs)+" on this machine", path)
	}
	want := packageMembers
	if format == 2 {
		want = packageMembers2
	}
	keys := slices.Clone(pkg.Keys)
	slices.Sort(keys)
	if !slices.Equal(keys, want) {
		return nil, 0, nil, bad("the package's members are not the format's", "a "+string(fs)+" package has exactly "+strings.Join(want, ", "), "name a file written by --prepare, unchanged")
	}
	env, ok := pkg.Members["envelope"].(*canon.Object)
	if !ok {
		return nil, 0, nil, bad("the package's envelope is not an object", "", "name a file written by --prepare, unchanged")
	}
	st, err := wire.CheckUnsigned(env)
	if err != nil {
		return nil, 0, nil, bad("the package's envelope is not a statement this tool prepares", err.Error(), "prepare the statement again")
	}
	if st.Status != wire.Valid {
		return nil, 0, nil, bad("the package's envelope would not be valid once signed", "it reads "+string(st.Status)+": "+st.Why, "prepare the statement again")
	}
	// The tag follows from the envelope, and nothing is computed for an envelope no package carries: a /1 package
	// carries the four identity actions only, a /2 package exactly the bare-key approvals and the key events.
	switch tag := packageTag(st); {
	case tag == format:
	case tag == 0 && format == 1:
		return nil, 0, nil, bad("the package's envelope is not one of the actions this format carries",
			"a "+SigningPackageFormat+" package carries an identity's inception, grant or cut, or an act for an identity; this envelope is a statement of kind "+st.Kind+" with no actor",
			"sign this statement with --key or --ledger on the store's machine; a package route for it does not exist")
	case tag == 0:
		return nil, 0, nil, usage("package-kind-unsupported", "the package's envelope is not one of the actions "+SigningPackageFormat2+" carries",
			"a "+SigningPackageFormat2+" package carries a bare key's edition or withdraw_approval, a key's revoke_key or rotate_key, or a recovery statement (identity_succession, identity_recovery, identity_handover); this envelope is an "+st.RC+" "+st.Kind+"; nothing was done",
			scope, "sign this statement with --key or --ledger on the store's machine", path)
	default:
		return nil, 0, nil, usage("package-format-mismatch", "the package's format is not the one its envelope determines",
			"an "+st.RC+" "+st.Kind+" is packaged as "+packageFormat(tag)+", and this package is tagged "+string(fs)+"; one statement has one package form; nothing was done",
			scope, "prepare the statement again with this release; do not edit a package", path)
	}
	if why := idnewUnpackagedInception(st); why != "" {
		return nil, 0, nil, bad("the package's envelope is not one of the actions this format carries", why,
			"sign this inception with the root's key file on the store's machine; a package route for it does not exist yet")
	}
	if m := unpreparedMember(env, st); m != "" {
		return nil, 0, nil, bad("the package's envelope carries what --prepare never writes", "envelope member "+m+" is not the one --prepare writes for this statement",
			"prepare the statement again; do not edit a package")
	}
	if prob := recoveryPackageCheck(st, scope, path); prob != nil {
		return nil, 0, nil, prob
	}
	var mm []packageMismatch
	add := func(member, detail string) { mm = append(mm, packageMismatch{member: member, detail: detail}) }
	paeS, _ := pkg.Members["pae"].(canon.String)
	pae, err := base64.StdEncoding.Strict().DecodeString(string(paeS))
	switch {
	case err != nil:
		add("pae", "it is not standard padded base64")
	case !bytes.Equal(pae, st.SignedString):
		add("pae", "it differs from the PAE recomputed from the envelope")
	}
	if pkg.Members["statement"] != canon.String(st.ID) {
		add("statement", "the recomputed id is "+st.ID)
	}
	if pkg.Members["alg"] != canon.String(st.Alg) {
		add("alg", "the envelope's alg is "+st.Alg)
	}
	if pkg.Members["signer"] != canon.String(st.Signer) {
		add("signer", "the envelope's signer is "+st.Signer)
	}
	if want := canon.Encode(logHead(head{seq: st.Seq, prev: st.Prev})); !bytes.Equal(canon.Encode(pkg.Members["log_head"]), want) {
		add("log_head", "the envelope extends "+string(want))
	}
	var tips canon.Value
	if format == 2 {
		tips = pkg.Members["log_tips"]
		if why := logTipsShape(tips); why != "" {
			mm = append(mm, packageMismatch{member: "log_tips", detail: why, title: "the package's log_tips is not a sorted, duplicate-free set of statement ids"})
		}
	}
	if !bytes.Equal(canon.Encode(pkg.Members["summary"]), canon.Encode(summaryOf(st, tips))) {
		add("summary", "a summary is a display of the envelope, never the signed payload")
	}
	return st, format, mm, nil
}

// logTipsShape is why a /2 package's log_tips is not a sorted, duplicate-free array of statement ids, "" when it is.
// A signing machine with no store checks this shape only; --complete compares the set with the store.
func logTipsShape(v canon.Value) string {
	a, ok := v.(canon.Array)
	if !ok {
		return "it is not an array"
	}
	prev := ""
	for i, x := range a {
		s, ok := x.(canon.String)
		switch {
		case !ok || !isID(string(s)):
			return "entry " + itoa(i) + " is not a statement id"
		case i > 0 && string(s) == prev:
			return "entry " + itoa(i) + " repeats " + prev
		case i > 0 && string(s) < prev:
			return "entry " + itoa(i) + " is out of order (the set is sorted)"
		}
		prev = string(s)
	}
	return ""
}

// tipsValue is a set of statement ids as a package's log_tips: sorted, duplicate-free.
func tipsValue(ids []string) canon.Array {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	ids = slices.Compact(ids)
	a := canon.Array{}
	for _, id := range ids {
		a = append(a, canon.String(id))
	}
	return a
}

// unpreparedMember is the first envelope member that is not what --prepare writes for the statement the envelope
// reads as: the envelope is built again from its read fields, exactly as --prepare builds one (wire.Draft.Envelope:
// no merges, the actor and crit the reader read), and compared member by member. A member a reader ignores (an
// unknown envelope member is inert) would still be signed, and --complete, which rebuilds the statement from the
// command's inputs, never commits it; so the one package check refuses it, and key sign signs only the PAE of an
// envelope the tool would prepare. "" when the envelope is exactly a prepared one.
func unpreparedMember(env *canon.Object, st *wire.Statement) string {
	d := wire.Draft{RC: st.RC, Kind: st.Kind, Seq: st.Seq, Prev: st.Prev, TS: st.TS.Text, Crit: st.Crit, Body: st.Body}
	if keyEventKind(st.Kind) {
		// a key event's merges are part of its plan (rc-signing-package/2 §4); no other prepared statement merges
		d.Merges = st.Merges
	}
	if st.Actor != nil {
		a := *st.Actor
		d.Actor = &a
	}
	want := d.Envelope(&externalKey{signer: st.Signer, alg: st.Alg})
	keys := canon.SortedKeys(env)
	for _, k := range canon.SortedKeys(want) {
		if !slices.Contains(keys, k) {
			return k
		}
	}
	for _, k := range keys {
		w, ok := want.Members[k]
		if !ok || !bytes.Equal(canon.Encode(w), canon.Encode(env.Members[k])) {
			return k
		}
	}
	return ""
}

// verifyOver checks sig over the envelope as every reader reads the signed line: verified under the envelope's own
// signer and algorithm, with the prepared id. It returns "" when it verifies, else why not.
func verifyOver(env *canon.Object, st *wire.Statement, sig string) string {
	full := &canon.Object{Keys: append(slices.Clone(env.Keys), "sig"), Members: map[string]canon.Value{"sig": canon.String(sig)}}
	for k, v := range env.Members {
		full.Members[k] = v
	}
	signedSt, err := wire.NewIdentityReader().Read(canon.Encode(full))
	switch {
	case err != nil:
		return err.Error()
	case !signedSt.Verified || signedSt.ID != st.ID:
		return "it does not verify"
	}
	return ""
}

// checkPackage is inspectPackage for --complete: the first derived member that differs refuses before any work
// (exit 2). It returns the envelope read unsigned.
func checkPackage(pkg *canon.Object, path string) (*wire.Statement, *Problem) {
	st, mm, prob := inspectPackage(pkg, path, "option --complete")
	if prob != nil {
		return nil, prob
	}
	if len(mm) > 0 {
		return nil, mm[0].problem(mm, path, ExitDidNotStart)
	}
	if prob := carriedUnverifiable(st, "option --complete", path); prob != nil {
		return nil, prob
	}
	return st, nil
}

var (
	reSigEd  = regexp.MustCompile(`^[0-9a-f]{128}$`)
	reSigEIP = regexp.MustCompile(`^0x[0-9a-f]{130}$`)
)

// readSignature reads --signature (a file, or - for standard input): one signature in the statement encoding of
// alg, optionally followed by one line ending. Anything else exits 2.
func readSignature(c *Ctx, arg, alg string) (string, *Problem) {
	var r io.Reader
	if arg == "-" {
		if c.Env.Stdin == nil {
			return "", usage("unreadable-file", "no standard input to read the signature from", "nothing was done", "option --signature", "give --signature <file>", "")
		}
		r = c.Env.Stdin
	} else {
		f, err := os.Open(arg)
		if err != nil {
			return "", usage("unreadable-file", "the signature file cannot be read", "nothing was done", "option --signature", "check the path", arg)
		}
		defer f.Close()
		r = f
	}
	b, err := io.ReadAll(io.LimitReader(r, maxSignatureInput+1))
	if err != nil || len(b) > maxSignatureInput {
		return "", usage("malformed-signature", "the signature input is unreadable or too long", "nothing was done", "option --signature", "give the signature alone", "")
	}
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	ok, want := reSigEd.MatchString(s), "128 lowercase hex (64 bytes R ‖ S), no 0x"
	if alg == wire.AlgEIP191 {
		ok, want = reSigEIP.MatchString(s), "0x + 130 lowercase hex (65 bytes r ‖ s ‖ v)"
	}
	if !ok {
		return "", usage("malformed-signature", "the signature is not in the statement encoding", "an "+alg+" signature is "+want+"; nothing was done",
			"option --signature", "give the signature in that encoding", s)
	}
	return s, nil
}

// logHead is the package's log_head: "genesis" for a seq-0 line, else the line it extends.
func logHead(h head) canon.Value {
	if h.prev == "" {
		return canon.String("genesis")
	}
	return &canon.Object{Keys: []string{"seq", "statement"}, Members: map[string]canon.Value{"seq": canon.Int(h.seq - 1), "statement": canon.String(h.prev)}}
}

// summaryOf is what a human reviews before signing: who acts, for which identity, what it grants or cuts. It is
// computed from the envelope only, both when preparing and when completing, and holds tokens and envelope-derived
// values only, never prose: a package must read the same under every release that reads its format, so the words a
// human reads are rendered at display time (reviewOf). Members by action (identity profile §8):
//
//	inception: action, identity (the statement's own id), root (its signer), profile
//	grant:     action, identity, delegate (delegate.key), delegate_inception, permissions
//	cut:       action, identity, grant, last_good (null: none), reason
//	act:       action, kind, identity, grant, and amends when the marker carries it
//
// and, for rc-signing-package/2 (§6 of its note), with major the envelope's rc throughout:
//
//	approve:   action, kind (edition or withdraw_approval), major, resource, edition (the edition id approved or
//	           withdrawn: an edition's, computed from its body under the envelope's major; a withdrawal's
//	           body.edition), predecessors (an edition's, else null), controllers and rule (an edition's contents',
//	           when it carries them, else null)
//	revoke:    action, major, reason, reason_class (hard or soft, by the reader's rule: an unknown token is hard),
//	           last_good (null when absent), merges ([] when none), tips (the package's log_tips)
//	rotate:    action, major, successor, merges, tips
//
// and the recovery statements' summaries (summaryOfRecovery: succession, recovery, handover).
//
// A member the envelope does not carry is null. tips is the package's log_tips, read only for a key event (nil for
// a /1 package).
func summaryOf(st *wire.Statement, tips canon.Value) *canon.Object {
	b := st.Body
	get := func(k string) canon.Value {
		if v, ok := b.Members[k]; ok {
			return v
		}
		return canon.Null{}
	}
	if st.Actor == nil {
		if o := summaryOfRecovery(st, get); o != nil {
			return o
		}
		if o := summaryOf2(st, tips, get); o != nil {
			return o
		}
	}
	switch st.Kind {
	case "identity_inception":
		return objOf("action", canon.String(actionInception), "identity", canon.String(st.ID), "root", canon.String(st.Signer), "profile", get("profile"))
	case "identity_grant":
		d, _ := b.Members["delegate"].(*canon.Object)
		var key, inc canon.Value = canon.Null{}, canon.Null{}
		if d != nil {
			if v, ok := d.Members["key"]; ok {
				key = v
			}
			if v, ok := d.Members["inception"]; ok {
				inc = v
			}
		}
		return objOf("action", canon.String(actionGrant), "identity", get("identity"),
			"delegate", key, "delegate_inception", inc, "permissions", get("permissions"))
	case "identity_cut":
		return objOf("action", canon.String(actionCut), "identity", get("identity"), "grant", get("grant"), "last_good", get("last_good"), "reason", get("reason"))
	}
	o := objOf("action", canon.String(actionAct), "kind", canon.String(st.Kind), "identity", canon.String(st.Actor.Identity), "grant", canon.String(st.Actor.Grant))
	if m, ok := b.Members[wire.IdentityCrit].(*canon.Object); ok {
		if a, ok := m.Members["amends"]; ok {
			o.Keys = append(o.Keys, "amends")
			o.Members["amends"] = a
		}
	}
	return o
}

// summaryOf2 is the summary of a /2 action, nil for any other statement.
func summaryOf2(st *wire.Statement, tips canon.Value, get func(string) canon.Value) *canon.Object {
	if tips == nil {
		tips = canon.Array{}
	}
	major := canon.String(st.RC)
	merges := canon.Array{}
	for _, m := range st.Merges {
		merges = append(merges, canon.String(m))
	}
	switch st.Kind {
	case "edition", "withdraw_approval":
		var edition, preds, ctrls, rule canon.Value = get("edition"), canon.Null{}, canon.Null{}, canon.Null{}
		if st.Kind == "edition" {
			edition, preds = canon.String(resolve.EditionIDOf(st)), get("predecessors")
			if c, ok := st.Body.Members["contents"].(*canon.Object); ok {
				if v, ok := c.Members["controllers"]; ok {
					ctrls = v
				}
				if v, ok := c.Members["rule"]; ok {
					rule = v
				}
			}
		}
		return objOf("action", canon.String(actionApprove), "kind", canon.String(st.Kind), "major", major, "resource", get("resource"),
			"edition", edition, "predecessors", preds, "controllers", ctrls, "rule", rule)
	case "revoke_key":
		reason, _ := get("reason").(canon.String)
		class := "soft"
		if (keylog.KeyEvent{Kind: st.Kind, Reason: string(reason)}).Hard() {
			class = "hard"
		}
		return objOf("action", canon.String(actionRevoke), "major", major, "reason", get("reason"), "reason_class", canon.String(class),
			"last_good", get("last_good"), "merges", merges, "tips", tips)
	case "rotate_key":
		return objOf("action", canon.String(actionRotate), "major", major, "successor", get("successor"), "merges", merges, "tips", tips)
	}
	return nil
}

// packageAction reports whether a statement is one of the four actions the package format carries.
func packageAction(st *wire.Statement) bool {
	switch st.Kind {
	case "identity_inception", "identity_grant", "identity_cut":
		return true
	}
	return st.Actor != nil
}

// The summary's action tokens.
const (
	actionInception = "inception"
	actionGrant     = "grant"
	actionCut       = "cut"
	actionAct       = "act"
	// rc-signing-package/2
	actionApprove = "approve"
	actionRevoke  = "revoke"
	actionRotate  = "rotate"
)

// reviewOf is the prose a human reads beside a summary, rendered at display time (--prepare, package show, key
// sign) from the summary alone. It is never part of a package, so its words may change in any release.
func reviewOf(sum *canon.Object, signer string) listV {
	str := func(k string) string {
		s, _ := sum.Members[k].(canon.String)
		return string(s)
	}
	switch str("action") {
	case actionInception:
		return texts("create a fixed-root identity whose root is "+str("root"),
			"custody: this key becomes the identity's only administrator; fixed-root-v1 has no recovery if it is lost or stolen")
	case actionGrant:
		return texts("grant the delegate key " + str("delegate") + " the right to act for the identity, with the permissions above")
	case actionCut:
		l := texts("cut the grant " + str("grant"))
		if _, none := sum.Members["last_good"].(canon.Null); none {
			l = append(l, textV("last_good is none: every act under the grant stops counting"))
		}
		return append(l, textV("a cut cannot be undone: the delegate's acts under this grant after last_good count toward nothing for the identity, for every reader that holds the cut"))
	case actionAct:
		l := texts("act for the identity under the grant " + str("grant") + ": a statement of kind " + str("kind"))
		if _, ok := sum.Members["amends"]; ok {
			l = append(l, textV("it amends the statement named in amends"))
		}
		return l
	case actionApprove:
		var l listV
		if str("kind") == "withdraw_approval" {
			l = texts("withdraw " + signer + "'s approval of edition " + str("edition") + " of resource " + str("resource") + " (" + str("major") + ")")
		} else {
			l = texts("approve edition " + str("edition") + " of resource " + str("resource") + " as the bare key " + signer + " (" + str("major") + ")")
		}
		if _, none := sum.Members["controllers"].(canon.Null); !none && sum.Members["controllers"] != nil {
			l = append(l, textV("this edition sets who controls the resource: the controllers and rule above"))
		}
		return l
	case actionRevoke:
		l := texts("revoke the key " + signer + ": every line of " + signer + " outside this revocation's history stops counting, for every reader that holds it; this cannot be undone")
		if str("reason_class") == "hard" {
			if _, none := sum.Members["last_good"].(canon.Null); none {
				l = append(l, textV("hard ("+str("reason")+"): no line of "+signer+" counts any more"))
			} else {
				l = append(l, textV("hard ("+str("reason")+"): only last_good and its history keep counting"))
			}
		} else {
			l = append(l, textV("soft ("+str("reason")+"): "+signer+"'s history keeps counting"))
		}
		return append(l, textV(tipsReview))
	case actionSuccession, actionRecovery, actionHandover:
		return reviewOfRecovery(sum, signer)
	case actionRotate:
		return texts("retire the key "+signer+" and name "+str("successor")+" as its successor: "+signer+" signs nothing more that counts; the successor inherits no claims; this cannot be undone",
			tipsReview)
	}
	return nil
}

// tipsReview is the line a key event's review carries about its tips: the signing side cannot check them.
const tipsReview = "prepared against the tips listed in tips; the store checks them: --complete refuses if they changed"

// bareNotPrepared refuses publish --prepare of a bare key's statement (no --as) that has no package route: only a
// bare key's edition and withdraw_approval are carried (rc-signing-package/2 §3.2). nil when kind has one.
func bareNotPrepared(kind string) *Problem {
	if kind == "edition" || kind == "withdraw_approval" {
		return nil
	}
	return usage("missing-argument", "publish --prepare needs --as for a "+kind,
		"external signing carries an act for an identity (--as), the identity commands, a bare key's edition or withdraw_approval, and a key's revoke or rotate; a bare "+kind+" has no package route; nothing was done",
		"option --as", "give --as <identity> --grant <grant id>, or sign the "+kind+" with --key or --ledger on this machine", kind)
}

// signExternal is signAll for a key the tool does not hold. Preparing: the one draft is placed at h and checked
// unsigned, and returned with no line. Completing: the draft placed at h must be the prepared envelope (the log has
// not moved and the inputs rebuild the same statement), then it is "signed" with the given signature and read back
// as every writer's line is.
func signExternal(k *externalKey, h head, ts string, drafts []wire.Draft) ([]signed, error) {
	if len(drafts) != 1 {
		return nil, usage("external-signing-one-statement", "an external-signing package carries one statement",
			"this invocation signs "+itoa(len(drafts))+"; nothing was done", "invocation", "for authored or observed, add --no-holds and publish the holds separately", "")
	}
	d := drafts[0]
	d.Seq, d.Prev, d.TS = h.seq, h.prev, ts
	env := d.Envelope(k)
	if k.env == nil {
		st, err := wire.CheckUnsigned(env)
		if err != nil {
			return nil, err
		}
		if st.Status != wire.Valid {
			return nil, &refusal.Refusal{Class: refusal.Intrinsic, Reason: "not valid", Detail: "the statement would read " + string(st.Status) + ": " + st.Why}
		}
		return []signed{{st: st}}, nil
	}
	ph := head{seq: int64(k.env.Members["seq"].(canon.Int)), prev: prevOf(k.env)}
	if ph.seq != h.seq || ph.prev != h.prev {
		return nil, stalePrepare(ph, h)
	}
	if got, want := canon.Encode(env), canon.Encode(k.env); !bytes.Equal(got, want) {
		member := "envelope"
		for _, m := range canon.SortedKeys(k.env) {
			if !bytes.Equal(canon.Encode(k.env.Members[m]), canon.Encode(env.Members[m])) {
				member = m
				break
			}
		}
		if member == "envelope" {
			for _, m := range env.Keys {
				if _, ok := k.env.Members[m]; !ok {
					member = m
				}
			}
		}
		return nil, &Problem{Slug: "stale-prepare", Title: "refused: the statement this store would sign now is not the prepared one",
			Class: refusal.Policy, Scope: "envelope member " + member,
			Detail: "built again from the package's inputs over the statements held now, the statement differs at " + member + "; nothing was appended",
			Next:   "prepare the statement again and sign the new package", Exit: exitWriterRefused}
	}
	st, err := wire.Write(d, k, Now())
	if err != nil {
		return nil, err
	}
	if st.Status != wire.Valid {
		return nil, &refusal.Refusal{Class: refusal.Intrinsic, Reason: "not valid", Detail: "the signed line reads back as " + string(st.Status)}
	}
	return []signed{{st, st.Line()}}, nil
}

func prevOf(env *canon.Object) string {
	p, _ := env.Members["prev"].(canon.String)
	return string(p)
}

func stalePrepare(prepared, now head) *Problem {
	at := func(h head) string {
		if h.prev == "" {
			return "genesis (no line)"
		}
		return "seq " + itoa(int(h.seq-1)) + " " + h.prev
	}
	return &Problem{Slug: "stale-prepare", Title: "refused: your log moved since the package was prepared", Class: refusal.Policy, Scope: "this key's log",
		Detail: "the package was prepared at " + at(prepared) + "; the next line here now goes after " + at(now) + "; the signature covers the old position, so it is not appended; nothing was appended",
		Next:   "prepare the statement again over the statements held now and sign the new package (or name the prepared line with --prev to fork deliberately: a fork is not a quiet retry, every read command discloses it)", Exit: exitWriterRefused}
}

// checkPrepared refuses a completion whose signer's log is not at the prepared head, before the command's own
// checks: the placement the command would use now (--prev honoured) must be the one the package was prepared at.
// Preparing, it records the signer's tips in this view, for a /2 package's log_tips.
func (v *view) checkPrepared(c *Ctx, signer string) *Problem {
	x := extOf(c)
	if x != nil && x.prepare != "" {
		x.tips = slices.Clone(v.logs.Log(signer).View().Tips)
		return nil
	}
	if x == nil || x.key.env == nil {
		return nil
	}
	ph := head{seq: int64(x.key.env.Members["seq"].(canon.Int)), prev: prevOf(x.key.env)}
	h, prob := v.placeLine(c, signer)
	if prob != nil {
		return prob
	}
	if h.seq != ph.seq || h.prev != ph.prev {
		return stalePrepare(ph, h)
	}
	return nil
}

// preparedResult writes the package for the one prepared statement s and prints what it says. Nothing is appended.
// The format follows from the statement (packageTag); a /2 package's log_tips are the signer's tips in the view the
// statement was placed in (recorded by checkPrepared).
func preparedResult(c *Ctx, out *Obj, s signed, h head) (*Obj, int, error) {
	x := extOf(c)
	format := packageTag(s.st)
	if format == 0 {
		return nil, 0, failed(errors.New("no package format carries a "+s.st.RC+" "+s.st.Kind), "option --prepare", false, "report the bug")
	}
	var tv canon.Value
	if format == 2 {
		tv = tipsValue(x.tips)
	}
	sum := summaryOf(s.st, tv)
	pkg := objOf("format", canon.String(packageFormat(format)), "envelope", envelopeOf(s.st),
		"pae", canon.String(base64.StdEncoding.EncodeToString(s.st.SignedString)), "alg", canon.String(s.st.Alg), "signer", canon.String(s.st.Signer),
		"statement", canon.String(s.st.ID), "log_head", logHead(h), "summary", sum)
	if format == 2 {
		pkg.Keys = append(pkg.Keys, "log_tips")
		pkg.Members["log_tips"] = tv
	}
	f, err := os.OpenFile(x.prepare, os.O_WRONLY|os.O_CREATE|os.O_EXCL, packageMode(s.st))
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, 0, usage("package-exists", "the package file already exists", "a package is never overwritten; nothing was done", "option --prepare", "name a new file", x.prepare)
		}
		return nil, 0, failed(err, "option --prepare", false, "check the directory, then run the command again")
	}
	_, werr := f.Write(append(canon.Encode(pkg), '\n'))
	if serr := f.Sync(); werr == nil {
		werr = serr
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		os.Remove(x.prepare)
		return nil, 0, failed(werr, "option --prepare", false, "check free space, then run the command again")
	}
	sum2 := sha256.Sum256(s.st.SignedString)
	out.set("prepared", peerV(x.prepare)).set("format", textV(packageFormat(format))).set("statement", refV(s.st.ID)).
		set("kind", peerV(s.st.Kind)).set("signer", refV(s.st.Signer)).set("alg", textV(s.st.Alg)).set("seq", intV(s.st.Seq)).
		set("ts_signer_declared", refV(s.st.TS.Text)).set("log_head", rawV{logHead(h)}).
		set("pae_sha256", refV(hex.EncodeToString(sum2[:]))).set("pae_bytes", intV(int64(len(s.st.SignedString)))).
		set("summary", rawV{sum}).set("review", reviewOf(sum, s.st.Signer)).set("committed", boolV(false)).
		set("next", textV("review the summary; sign the package's pae bytes (base64-decoded, unchanged) with "+s.st.Signer+" ("+s.st.Alg+"); then run this command with --complete "+x.prepare+" --signature <file|->"))
	return out, ExitOK, nil
}

// packageMode is the mode a statement's package file is created with (less the umask). A handover's package carries
// the signed recovery statement whole, which until it is published is as sensitive as the recovery key (recoverable-
// root note §7.3); a recovery's package names the recovery key's address beside the identity before any published
// line does, the link the commitment exists to hide (§4). Both are for their owner alone. Every other package keeps
// the mode it always had.
func packageMode(st *wire.Statement) os.FileMode {
	if recoveryPackageKind(st) && (st.Kind == kindRecovery || st.Kind == kindHandover) {
		return 0o600
	}
	return 0o644
}

// envelopeOf is the unsigned envelope of a statement read by wire.CheckUnsigned.
func envelopeOf(st *wire.Statement) canon.Value {
	full, _ := canon.Parse(st.Line())
	o := full.(*canon.Object)
	env := &canon.Object{Members: map[string]canon.Value{}}
	for _, k := range o.Keys {
		if k != "sig" {
			env.Keys = append(env.Keys, k)
			env.Members[k] = o.Members[k]
		}
	}
	return env
}
