package wire

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/rctime"
	"github.com/research-common/research-commons/internal/refusal"
)

// This file is the fixed-root identity reader (docs/DESIGN-notes-fixed-root-identity.md): the rc/2 half of the
// production reader (ReadStored, dual.go), active: every view reads rc/2 through it. Read, the zero Reader,
// NewReader and Major are unchanged: Read stays the rc/1-only reader (an rc/2 line an unverified other-major line).
// The writer signs a statement in rc/2 when it acts for an identity or administers one (WriterMajor, IdentityDraft:
// write.go), rc/1 otherwise. The rc/2 wire format is frozen at 1.0 (see the note's status header); the fixed-root
// profile's bytes do not change after it.

const (
	// CandidateMajor is the identity profile's major. The production reader reads it (ReaderMajors) and the writer
	// signs identity statements in it (WriterMajor); it is NOT Major, the rc/1 major of bare-key statements.
	CandidateMajor = 2
	// IdentityCrit is the only critical extension the candidate profile recognizes.
	IdentityCrit = "x_identity_v1"
	// ActorField is the signed envelope member naming the identity and grant a signature acts for.
	ActorField = "x_actor_v1"
	// FixedRootProfile is the first identity profile; RecoverableRootProfile (recovery.go) is the second.
	FixedRootProfile = "fixed-root-v1"

	maxPermissions = 64
	maxSetEntries  = 256
)

// reProfile is an identity profile token (fixed-root-v1 has hyphens; reason tokens do not).
var reProfile = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// Invalid: the signature verified over the exact bytes, but the statement breaks a rule this reader checks
// (body schema, times, critical marker, actor). It is retained, attributable evidence, never authority. Only
// IdentityReader produces it; Read still refuses such a line.
const Invalid Status = "invalid statement"

// Actor is the identity context a signature claims. It is a claim, not authority: an evaluator must still
// check the grant, the root and the lineage. Fields that did not parse are empty.
type Actor struct {
	Identity, Grant string
}

// IdentityReader reads rc/1 exactly as Read does for valid lines, plus the candidate rc/2, with one deliberate
// difference: it verifies the signature BEFORE interpreting anything the signer could get wrong (ts, body,
// crit, marker, actor). A verified line that breaks such a rule is returned with Status Invalid instead of
// being refused, so an authentic but malformed root control stays visible as non-passing evidence instead of
// disappearing and turning a denial into a pass. Lines whose linkage envelope (rc, kind, signer, alg, seq,
// prev, merges) or signature is malformed are still refused: no reader can place them.
type IdentityReader struct {
	// v1 and v2 are the critical-extension registries of the two majors this reader interprets (the same registry
	// type the unchanged reader carries, extensions.go). rc/1 registers nothing: any crit is unsupported, and
	// x_identity_v1 is not admitted there. rc/2 registers x_identity_v1 and nothing else. Each reader is built
	// once and never changed, so no received byte can register an extension.
	v1, v2 *Reader
	// memo is set on the production reader (NewIdentityReader) only, so the dual reader's rc/2 reads and the
	// identity evaluator's admission of the same held line share one verification (memo.go); a reader a test builds
	// with another registry answers by its own registry and is never remembered.
	memo bool
}

// NewIdentityReader returns the production identity reader. It has no configuration: its rc/2 critical-extension registry
// holds exactly x_identity_v1, with its validator (identityExtension).
func NewIdentityReader() *IdentityReader {
	r := newIdentityReader(map[string]ExtensionValidator{IdentityCrit: identityExtension})
	r.memo = true
	return r
}

// newIdentityReader builds the reader with the given rc/2 registry. Production passes the one registration
// NewIdentityReader makes; tests pass others to show what each registration decides.
func newIdentityReader(rc2 map[string]ExtensionValidator) *IdentityReader {
	r2, err := NewReader(rc2)
	if err != nil {
		panic(err) // programmer error: the registry is a constant of the build
	}
	return &IdentityReader{v1: &Reader{}, v2: r2}
}

// Read parses one received line. See IdentityReader.
func (r *IdentityReader) Read(line []byte) (*Statement, error) {
	if r.memo {
		return identityMem.read(line, r.readCold)
	}
	return r.readCold(line)
}

// readCold is Read with no memo.
func (r *IdentityReader) readCold(line []byte) (*Statement, error) {
	if len(line) > MaxLine {
		return nil, &refusal.Refusal{Class: refusal.Operational, Reason: refusal.SizeLimit,
			Detail: "size limit " + strconv.Itoa(MaxSignedString) + " (line of " + strconv.Itoa(len(line)) + " bytes refused before parsing)"}
	}
	v, err := canon.Parse(line)
	if err != nil {
		return nil, err
	}
	full, ok := v.(*canon.Object)
	if !ok {
		return nil, refusal.Malformed("top level is not an object")
	}
	sigV, ok := full.Get("sig")
	if !ok {
		return nil, refusal.Malformed("missing sig")
	}
	sigS, ok := sigV.(canon.String)
	if !ok {
		return nil, refusal.Malformed("sig is not a string")
	}
	env := &canon.Object{Members: map[string]canon.Value{}}
	for _, k := range full.Keys {
		if k != "sig" {
			env.Keys = append(env.Keys, k)
			env.Members[k] = full.Members[k]
		}
	}
	return r.read(env, string(sigS), true)
}

// CheckUnsigned interprets an unsigned rc/1 or rc/2 envelope (no sig member) exactly as Read interprets the same
// envelope once a valid signature is attached: the same linkage refusals, the same signed string and id, the same
// status and reason, each under the envelope's own major's rules. Nothing is verified: the result has Verified false
// and no Sig, and it is never evidence. It is the writer's check of a statement prepared for an external signer
// (identity profile §8; rc/1 for the bare-key statements and key events of rc-signing-package/2), so that the bytes
// handed to the signer are bytes every reader would hold valid once signed. Any other major is refused.
func CheckUnsigned(env *canon.Object) (*Statement, error) {
	if _, ok := env.Get("sig"); ok {
		return nil, refusal.Malformed("an unsigned envelope carries no sig")
	}
	if rc, _ := env.Get("rc"); rc != canon.String("rc/"+strconv.Itoa(Major)) && rc != canon.String("rc/"+strconv.Itoa(CandidateMajor)) {
		return nil, refusal.Malformed("only an rc/%d or rc/%d envelope is checked unsigned", Major, CandidateMajor)
	}
	return NewIdentityReader().read(env, "", false)
}

// read is Read after the sig member is split off; verify false is CheckUnsigned.
func (r *IdentityReader) read(env *canon.Object, sigS string, verify bool) (*Statement, error) {
	s := &Statement{env: env, Status: Valid}
	rc, err := str(env, "rc")
	if err != nil {
		return nil, err
	}
	m := reRC.FindStringSubmatch(rc)
	if m == nil {
		return nil, refusal.Malformed("rc %q is not rc/<positive integer>", rc)
	}
	major, err := strconv.Atoi(m[1])
	if err != nil || major < 1 {
		return nil, refusal.Malformed("rc %q is not rc/<positive integer>", rc)
	}
	s.RC = rc
	if major != Major && major != CandidateMajor {
		return otherMajor(s, env, major, sigS)
	}
	if err := linkageEnvelope(s, env); err != nil {
		return nil, err
	}
	s.SignedString = PAE(PayloadType(s.Kind, major), canon.Encode(env))
	if len(s.SignedString) > MaxSignedString {
		return nil, &refusal.Refusal{Class: refusal.Operational, Reason: refusal.SizeLimit,
			Detail: "size limit " + strconv.Itoa(MaxSignedString)}
	}
	s.ID = ID(s.SignedString)
	switch s.Alg {
	case AlgEIP191, AlgEd25519:
	default:
		s.Status, s.Why, s.Sig = Unsupported, "alg "+s.Alg, sigS
		return s, nil
	}
	if verify {
		if err := s.verify(sigS); err != nil {
			return nil, err
		}
		s.Verified = true
	}
	// Everything below is attributable to the signer: a failure marks the statement, it does not drop it.
	var st Status
	var why string
	if major == Major {
		st, why = r.interpretV1(s, env)
	} else {
		st, why = r.interpretCandidate(s, env)
	}
	if st != Valid {
		s.Status, s.Why = st, why
	}
	return s, nil
}

// linkageEnvelope reads the fields every placement needs. A failure here is a refusal, as in Read.
func linkageEnvelope(s *Statement, env *canon.Object) error {
	var err error
	if s.Kind, err = str(env, "kind"); err != nil {
		return err
	}
	if !reKind.MatchString(s.Kind) {
		return refusal.Malformed("kind %q", s.Kind)
	}
	if s.Signer, err = str(env, "signer"); err != nil {
		return err
	}
	if s.Alg, err = str(env, "alg"); err != nil {
		return err
	}
	if err := checkSigner(s.Alg, s.Signer); err != nil {
		return err
	}
	seqV, ok := env.Get("seq")
	if !ok {
		return refusal.Malformed("missing envelope field %q", "seq")
	}
	seq, ok := seqV.(canon.Int)
	if !ok || seq < 0 {
		return refusal.Malformed("seq is not a non-negative integer")
	}
	s.Seq = int64(seq)
	prevV, ok := env.Get("prev")
	if !ok {
		return refusal.Malformed("missing envelope field %q", "prev")
	}
	switch p := prevV.(type) {
	case canon.Null:
		if s.Seq != 0 {
			return refusal.Malformed("prev null at seq %d", s.Seq)
		}
	case canon.String:
		if !reID.MatchString(string(p)) {
			return refusal.Malformed("prev %q is not a statement id", string(p))
		}
		if s.Seq == 0 {
			return refusal.Malformed("prev set at seq 0")
		}
		s.Prev = string(p)
	default:
		return refusal.Malformed("prev is neither null nor a string")
	}
	if mv, present := env.Get("merges"); present {
		if s.Merges, err = mergesList(mv, s.Seq, s.Prev); err != nil {
			return err
		}
	}
	return nil
}

// common reads body, crit and ts. ok=false means the statement is Invalid with the returned reason. The body is
// kept before ts or crit can fail, so an authenticated-invalid control keeps its readable binding (a cut with a bad
// time is still addressed to its grant).
func common(s *Statement, env *canon.Object) (string, bool) {
	bodyV, ok := env.Get("body")
	if !ok {
		return "missing envelope field \"body\"", false
	}
	body, ok := bodyV.(*canon.Object)
	if !ok {
		return "body is not an object", false
	}
	s.Body = body
	tsV, ok := env.Get("ts")
	if !ok {
		return "missing envelope field \"ts\"", false
	}
	tsS, ok := tsV.(canon.String)
	if !ok {
		return "ts is not a string", false
	}
	t, err := rctime.ParseUTC(string(tsS))
	if err != nil {
		return err.Error(), false
	}
	s.TS = t
	if c, present := env.Get("crit"); present {
		crit, err := critList(c, body)
		if err != nil {
			return err.Error(), false
		}
		s.Crit = crit
	}
	return "", true
}

// interpretV1 is Read's evaluation of an rc/1 line, after verification. The identity reader registers no rc/1
// extension, so any crit (including x_identity_v1, which this profile does not admit in rc/1) is Unsupported.
// An rc/1 envelope actor is NOT read: rc/1 is never upgraded to an identity act.
func (r *IdentityReader) interpretV1(s *Statement, env *canon.Object) (Status, string) {
	if why, ok := common(s, env); !ok {
		return Invalid, why
	}
	if !r.v1.supports(s.Crit) {
		return Unsupported, "crit " + strings.Join(s.Crit, ",")
	}
	return baseBody(s)
}

func baseBody(s *Statement) (Status, string) {
	known, ctx, err := bodySchema(s.Kind, s.Body)
	if err != nil {
		return Invalid, err.Error()
	}
	if err := checkBodyTimes(s.Kind, s.Body); err != nil {
		return Invalid, err.Error()
	}
	s.Unpinned, s.refs = ctx.unpinned, sortedRefs(ctx.refs)
	if !known {
		return UnknownKind, s.Kind
	}
	return Valid, ""
}

// candidateNotImplemented are rc/2 kinds the profile defines but this reader does not evaluate. They are verified
// and non-passing. Empty since the task lifecycle kinds are read (candidateTask); kept as the seam a later profile
// kind starts from.
var candidateNotImplemented = map[string]bool{}

// candidateTask are the rc/2 task lifecycle kinds (§5.3): the unchanged rc/1 body schema plus the marker. The
// marker of `progress` and `withdraw` pins the attempt's `intent` (a statement id, mandatory); every other task
// kind's marker is {}. Attempt continuity (same edition, same actor) and decision authority are the task
// consumer's questions, not the schema's. `grant` is not among them: the profile's kind list and permission
// registry do not hold it, so an rc/2 grant reads as an unknown kind.
var candidateTask = map[string]bool{
	"intent": true, "withdraw": true, "progress": true, "submit": true, "decide": true,
}

// candidateResource are rc/2 resource kinds: their body is the rc/1 schema with typed controller subjects
// (resource.go in this package's candidate half, resourceBody).
var candidateResource = map[string]bool{"genesis": true, "edition": true, "withdraw_approval": true}

// candidateBase are rc/2 kinds whose body is the unchanged rc/1 base schema plus the marker.
var candidateBase = map[string]bool{
	"authored": true, "observed": true, "holds": true, "reproduced": true, "corroborates": true,
	"refutes": true, "retracts": true, "anchors": true, "describes": true,
}

func (r *IdentityReader) interpretCandidate(s *Statement, env *canon.Object) (Status, string) {
	// The actor is read first so that a later failure still reports an invalid identity context, never a bare key.
	actorWhy := candidateActor(s, env)
	why, ok := common(s, env)
	switch {
	case actorWhy != "":
		return Invalid, actorWhy
	case !ok:
		return Invalid, why
	case len(s.Merges) > maxSetEntries:
		// Profile syntax cap, rc/2 only (rc/1 and the default readers are unchanged).
		return Invalid, "merges has more than " + strconv.Itoa(maxSetEntries) + " entries"
	}
	if why := otherActor(env, s.Body); why != "" {
		return Unsupported, why
	}
	return r.candidateBody(s, env)
}

// actorPrefix is the name space of envelope actor members. x_actor_v1 is the only one this profile reads.
const actorPrefix = "x_actor_"

// otherActor reports an actor this reader cannot read: an envelope member in the actor name space other than
// x_actor_v1 (a later actor form), or any actor-named member inside the body (where no actor is ever read). Either
// reads unsupported, never valid: a line with an actor this reader cannot see must not count as the signer key's
// own bare-key claim (§2.3: "never a key fallback"). crit names body members, so it cannot guard the envelope's
// actor; this rule does.
func otherActor(env, body *canon.Object) string {
	for _, k := range env.Keys {
		if strings.HasPrefix(k, actorPrefix) && k != ActorField {
			return "actor " + k
		}
	}
	if body != nil {
		for _, k := range body.Keys {
			if strings.HasPrefix(k, actorPrefix) {
				return "actor body." + k
			}
		}
	}
	return ""
}

// candidateActor reads x_actor_v1 when present. A non-empty result is the reason the statement is Invalid; s.Actor
// is set whenever the field is present, even malformed, so the line keeps an identity context.
func candidateActor(s *Statement, env *canon.Object) string {
	av, ok := env.Get(ActorField)
	if !ok {
		return ""
	}
	s.Actor = &Actor{}
	ao, ok := av.(*canon.Object)
	if !ok {
		return ActorField + " is not an object"
	}
	if why := closed(ao, ActorField, "identity", "grant"); why != "" {
		return why
	}
	s.Actor.Identity, _ = idValue(ao, "identity")
	s.Actor.Grant, _ = idValue(ao, "grant")
	if s.Actor.Identity == "" || s.Actor.Grant == "" {
		return ActorField + " needs identity and grant statement ids"
	}
	return ""
}

// candidateBody reads an rc/2 line's critical declaration through the registry, then its kind. The order is the
// profile's: the declaration must name x_identity_v1 (Invalid otherwise); a declaration naming an extension this
// reader has not registered is Unsupported and its body is read no further (the registry's preflight: nothing
// partial runs); the registered validator then checks the marker and its pairing with the actor (Invalid on any
// error, retained like every other verified body failure); only then is the kind's body read.
func (r *IdentityReader) candidateBody(s *Statement, env *canon.Object) (Status, string) {
	switch {
	case len(s.Crit) == 0:
		return Invalid, "rc/2 requires crit [" + IdentityCrit + "]"
	case !slices.Contains(s.Crit, IdentityCrit):
		return Invalid, "rc/2 crit lacks " + IdentityCrit
	case !r.v2.supports(s.Crit):
		return Unsupported, "crit " + strings.Join(s.Crit, ",")
	}
	if err := r.v2.runValidators(s.Crit, env); err != nil {
		return Invalid, err.Error()
	}
	// Defense in depth, not a second rule: the kind readers below, and the evaluator's adapter, take the marker to be
	// an object. That is the registered validator's guarantee, but a registry is configuration, so the reader does
	// not let a validator that accepted more than it should hand them a missing marker (an accept-all registration
	// once made the adapter dereference nil).
	if m, _ := s.Body.Get(IdentityCrit); m == nil {
		return Invalid, "body." + IdentityCrit + " is not an object"
	} else if _, ok := m.(*canon.Object); !ok {
		return Invalid, "body." + IdentityCrit + " is not an object"
	}
	switch {
	case s.Kind == "identity_inception":
		return inceptionBody(s)
	case s.Kind == "identity_grant":
		return grantBody(s)
	case s.Kind == "identity_cut":
		return cutBody(s)
	case s.Kind == "identity_succession":
		return successionBody(s)
	case s.Kind == "identity_recovery":
		return recoveryBody(s)
	case s.Kind == "identity_handover":
		return r.handoverBody(s)
	case s.Kind == "rotate_key" || s.Kind == "revoke_key":
		return Invalid, "raw key events stay rc/1 in this profile"
	case candidateNotImplemented[s.Kind]:
		return Unsupported, "rc/2 " + s.Kind + " not implemented by this reader"
	case candidateTask[s.Kind]:
		return taskBody(s)
	case candidateResource[s.Kind]:
		return resourceBody(s)
	case candidateBase[s.Kind]:
		return baseBody(s)
	default:
		return UnknownKind, s.Kind
	}
}

// taskBody reads an rc/2 task lifecycle statement (§2.3, §5.3): the body is the rc/1 schema unchanged. Its marker
// (`progress` and `withdraw` pin an `intent`, the other task kinds carry {}) is the registered validator's.
func taskBody(s *Statement) (Status, string) { return baseBody(s) }

// IntentPin is the `intent` an rc/2 `progress` or `withdraw` pins in its marker ("" for any other statement, or
// when the marker carries none).
func IntentPin(s *Statement) string {
	if s == nil || s.RC != "rc/2" || s.Body == nil {
		return ""
	}
	m, _ := s.Body.Get(IdentityCrit)
	mo, _ := m.(*canon.Object)
	v, _ := idValue(mo, "intent")
	return v
}

func inceptionBody(s *Statement) (Status, string) {
	if s.Seq != 0 {
		return Invalid, "identity_inception must be seq 0"
	}
	p, ok := s.Body.Get("profile")
	ps, isStr := p.(canon.String)
	if !ok || !isStr || !reProfile.MatchString(string(ps)) {
		return Invalid, "body.profile is not a profile token"
	}
	switch string(ps) {
	case FixedRootProfile:
		return Valid, ""
	case RecoverableRootProfile:
		return recoverableInception(s)
	}
	return Unsupported, "identity profile " + string(ps)
}

func grantBody(s *Statement) (Status, string) {
	if s.Seq < 1 {
		return Invalid, "identity_grant must follow the identity inception"
	}
	if _, ok := idValue(s.Body, "identity"); !ok {
		return Invalid, "body.identity is not a statement id"
	}
	dv, _ := s.Body.Get("delegate")
	d, ok := dv.(*canon.Object)
	if !ok {
		return Invalid, "body.delegate is not an object"
	}
	if why := closed(d, "body.delegate", "key", "inception"); why != "" {
		return Invalid, why
	}
	kv, ok := d.Get("key")
	future := ""
	if ks, isStr := kv.(canon.String); isStr && futureKey(string(ks)) {
		// A delegate in a future algorithm's key form: a later reader's to judge. The grant reads unsupported
		// (its acts unknown), never invalid (its acts definitely denied), once the rest of its body is well formed.
		future = "key form " + keyScheme(string(ks))
	} else if !ok || key()(kv, "body.delegate.key", &schemaCtx{}) != nil {
		return Invalid, "body.delegate.key is not a key"
	}
	if string(kv.(canon.String)) == s.Signer {
		return Invalid, "a dedicated root cannot grant to itself"
	}
	if _, ok := idValue(d, "inception"); !ok {
		return Invalid, "body.delegate.inception is not a statement id"
	}
	pv, _ := s.Body.Get("permissions")
	ps, ok := pv.(canon.Array)
	if !ok || len(ps) == 0 || len(ps) > maxPermissions {
		return Invalid, "body.permissions is not a list of 1.." + strconv.Itoa(maxPermissions) + " permissions"
	}
	unknown := ""
	for i, p := range ps {
		path := "body.permissions[" + strconv.Itoa(i) + "]"
		u, why := permission(p, path)
		if why != "" {
			return Invalid, why
		}
		if u != "" && unknown == "" {
			unknown = u
		}
		if i > 0 && canon.CompareKeys(string(canon.Encode(ps[i-1])), string(canon.Encode(p))) >= 0 {
			return Invalid, "body.permissions is not sorted and duplicate-free"
		}
	}
	if future != "" {
		return Unsupported, future
	}
	if unknown != "" {
		return Unsupported, unknown
	}
	return Valid, ""
}

// PermissionDomain returns the target domain of a permission kind in the candidate profile's closed registry
// (§3), or "" for a kind the registry does not hold. The registry itself is not exported, so no importer can
// widen it at run time.
func PermissionDomain(kind string) string { return permissionDomains[kind] }

var permissionDomains = map[string]string{
	"authored": "contents", "observed": "contents", "holds": "contents",
	"reproduced": "statements", "corroborates": "statements", "refutes": "statements", "retracts": "statements",
	"edition": "resources", "withdraw_approval": "resources",
	"intent": "tasks", "withdraw": "tasks", "progress": "tasks", "submit": "tasks", "decide": "tasks",
	"anchors": "log",
}

// nonDelegable are known kinds a grant can never carry: they are definitely invalid, not merely unknown.
var nonDelegable = map[string]bool{
	"identity_inception": true, "identity_grant": true, "identity_cut": true,
	"rotate_key": true, "revoke_key": true, "genesis": true, "describes": true,
}

// targetModes are the profile's target modes (§3), each with the domain it belongs to. forbiddenModes are modes
// the profile excludes for good ("no resource/task wildcard"): definitely invalid, never an extension.
var (
	targetModes = map[string]string{
		"any_content": "contents", "contents": "contents", "any_statement": "statements", "statements": "statements",
		"resources": "resources", "tasks": "tasks",
	}
	forbiddenModes = map[string]bool{"any_resource": true, "any_task": true}
)

// AmendOwn is the `amend` mode of fixed-root-v1 that limits amendment to the acting key's own records (profile §3).
const AmendOwn = "own"

// permission checks one entry. It returns what this reader does not know when the entry uses an extension point
// of the profile (§3): an unknown kind, an unknown target mode, or an unknown `amend` mode. The grant is then
// Unsupported, never broader, and that uncertainty stays with the one grant. It returns a reason when the entry
// is malformed: a missing or wrongly typed field, a known target mode on the wrong kind, two target modes.
func permission(v canon.Value, p string) (unsupported, why string) {
	o, ok := v.(*canon.Object)
	if !ok {
		return "", p + " is not an object"
	}
	kv, _ := o.Get("kind")
	ks, ok := kv.(canon.String)
	if !ok || !reKind.MatchString(string(ks)) {
		return "", p + ".kind is not a kind"
	}
	kind := string(ks)
	domain, known := permissionDomains[kind]
	if nonDelegable[kind] {
		return "", p + ".kind " + kind + " is never delegable (root administration, key events, genesis, describes)"
	}
	if !known {
		return "permission kind " + kind, ""
	}
	amend := kind == "authored" || kind == "observed"
	allowed := []string{"kind", "targets"}
	switch {
	case domain == "log":
		allowed = []string{"kind"}
	case amend:
		allowed = append(allowed, "amend")
	}
	if why := closed(o, p, allowed...); why != "" {
		return "", why
	}
	amendMode := ""
	if amend {
		av, ok := o.Get("amend")
		switch x := av.(type) {
		case canon.Bool:
		case canon.String:
			// "own" is fixed-root-v1's one amend mode (§3): the acting key may amend only its own records for the
			// identity. A later version of the profile may add another mode (a token): unsupported here, never
			// broader. A missing amend stays invalid: absence is not a mode (and never defaults to false).
			if !reToken.MatchString(string(x)) {
				return "", p + ".amend is not a boolean or a mode token"
			}
			if string(x) != AmendOwn {
				amendMode = "amend mode " + string(x)
			}
		default:
			if !ok {
				return "", p + ".amend is required"
			}
			return "", p + ".amend is not a boolean or a mode token"
		}
	}
	if domain == "log" {
		return "", ""
	}
	tv, ok := o.Get("targets")
	t, isObj := tv.(*canon.Object)
	if !ok || !isObj || len(t.Keys) != 1 {
		return "", p + ".targets must be an object with exactly one target mode"
	}
	mode := t.Keys[0]
	if forbiddenModes[mode] {
		return "", p + ".targets." + mode + " is never admitted (no resource or task wildcard)"
	}
	if _, knownMode := targetModes[mode]; !knownMode {
		// A later version may add a target mode: unsupported here, never broader. Its value's shape is the later
		// version's to define, so it is not checked.
		if !reToken.MatchString(mode) {
			return "", p + ".targets." + mode + " is not a target mode"
		}
		return "target mode " + mode, ""
	}
	elem := id()
	switch {
	case domain == "contents" && mode == "any_content", domain == "statements" && mode == "any_statement":
		if b, ok := t.Members[mode].(canon.Bool); !ok || !bool(b) {
			return "", p + ".targets." + mode + " is not true"
		}
		return amendMode, ""
	case mode != domain:
		return "", p + ".targets." + mode + " is not a target mode for " + kind
	case domain == "contents":
		elem = digest()
	}
	if err := boundedSet(t.Members[mode], p+".targets."+mode, elem); err != nil {
		return "", err.Error()
	}
	return amendMode, ""
}

func cutBody(s *Statement) (Status, string) {
	if s.Seq < 1 {
		return Invalid, "identity_cut must follow the identity inception"
	}
	if _, ok := idValue(s.Body, "identity"); !ok {
		return Invalid, "body.identity is not a statement id"
	}
	if _, ok := idValue(s.Body, "grant"); !ok {
		return Invalid, "body.grant is not a statement id"
	}
	lv, ok := s.Body.Get("last_good")
	if !ok {
		return Invalid, "body.last_good is required (null preserves nothing)"
	}
	if _, isNull := lv.(canon.Null); !isNull {
		if _, ok := idValue(s.Body, "last_good"); !ok {
			return Invalid, "body.last_good is neither null nor a statement id"
		}
	}
	rv, _ := s.Body.Get("reason")
	if rs, ok := rv.(canon.String); !ok || !reToken.MatchString(string(rs)) {
		return Invalid, "body.reason is not a reason token"
	}
	return Valid, ""
}

func closed(o *canon.Object, p string, allowed ...string) string {
	for _, k := range o.Keys {
		if !slices.Contains(allowed, k) {
			return p + "." + k + " is not a member of this closed object"
		}
	}
	return ""
}

func idValue(o *canon.Object, k string) (string, bool) {
	if o == nil {
		return "", false
	}
	v, ok := o.Get(k)
	s, isStr := v.(canon.String)
	if !ok || !isStr || !reID.MatchString(string(s)) {
		return "", false
	}
	return string(s), true
}

func boundedSet(v canon.Value, p string, elem rule) error {
	if err := set(elem, true)(v, p, &schemaCtx{}); err != nil {
		return err
	}
	if len(v.(canon.Array)) > maxSetEntries {
		return bad(p, "has more than "+strconv.Itoa(maxSetEntries)+" entries")
	}
	return nil
}
