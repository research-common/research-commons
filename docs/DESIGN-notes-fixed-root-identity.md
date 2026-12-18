# Fixed-root identity profile (`fixed-root-v1` on `rc/2`, frozen at 1.0)

**Status: reader and writer active** (`rc/1` + `rc/2` read and written). The production reader verifies and
interprets `rc/2` under this profile and evaluates identity actors from the statements it holds. The writer
signs `rc/2` for the administrative kinds (`identity new`, `identity grant`, `identity cut`) and for an act
for an identity (`publish --as <I> --grant <G>`); every other statement, raw `rotate_key`/`revoke_key`
included, is still written `rc/1` (§2.1). Each of those commands can stop at an external-signing package and
commit a signature made elsewhere (§8). The hardware connectors are a Ledger device running the Ethereum app
(`eip191-secp256k1`, `--ledger`) and a YubiKey's OpenPGP applet (`ed25519` or `eip191-secp256k1`, `--yubikey`, macOS
so far) (§8); no other hardware or wallet connector is built.
The `rc/2` bytes, ids and domain separation this profile defines, and the interchange files `rc-key/0` and
`rc-signing-package/1` (§8), are **frozen at 1.0** after an independent freeze review (§9, Completion boundary).
Where the text below says "candidate", it names the profile as first proposed; the bytes are the frozen ones.
This document selects one wire proposal, `fixed-root-v1` on **`rc/2`**, rather than
changing `rc/1` fields through a critical-extension handler. It does not change
`wire.Major`, the current release version, old design notes, or any existing conformance
case; its own cases (§10) form a separate profile table.
The validation harness is test-only. It checks syntax and selected cryptographic and
compatibility properties, **not end-to-end identity authority**.

## 1. Purpose and non-goals

One principal has one fixed, dedicated administrative root R. Its inception's ordinary
statement id is I. R grants explicitly scoped authority to operational signing keys;
workers consent separately in each signed statement. R can cut a grant while preserving
an exact accepted prefix. A root's historical acceptance is not proof that a worker was
honest when it signed.

There is no root rotation under the same I, guardian/recovery quorum, recursive
delegation, root-algorithm migration, implicit succession, mandatory certificate expiry,
separate bare-key recovery, or Commons-operated identity service. Root loss freezes new
administration without invalidating already provable grants; a restored copy of the
**same** root key can resume. Root compromise requires a new I and independently
accepted resource/policy changes. Independently generated spare keys are not recovery.

**Root compromise is total and retroactive.** A raw `revoke_key` or `rotate_key` on I's
lineage (§3) ends every passing use of I, including every identity act signed before it;
`last_good` is not read. This is deliberate. A worker's hard revocation can keep a
prefix (claims-model note §4.1) because the root that issued the grant stays trusted
and can say which lines were the worker's. Nothing stands above R to say when R was
taken: the time of a root compromise cannot be established from the log, and a thief
holding R can sign grants, cuts and forks that look exactly like the owner's, on any
branch and with any timestamp. A prefix-preserving root revoke would trust R's own
statement about where the compromise began, which is the statement a compromise makes
worthless. The delegates' bytes survive as bare-key statements; nothing "as I" passes.
Recovery is a new identity plus resources that list an independent second controller
subject (§8); a resource controlled by I alone does not survive it. Issuer tools must say
this before an inception is signed.

This is not proof of a person, institutional membership, unique operator, independent
experiment, truth, or freshness. Public key/identity associations are correlatable.
An offline bundle can omit a cut; all positive results are relative to held evidence.

## 2. Exact representation and version boundary

### 2.1 Selected proposal

The production reader (dual-major) implements both, and the writer writes both:

* **`rc/1`:** existing bare-key statements retain their signed bytes, ids and semantics.
  All raw `rotate_key` and `revoke_key` events **remain `rc/1`, without identity actor or
  marker**, including after `rc/2` lines. Thus old readers still recognize their effect
  on bare-key history. This candidate does not accept these events as `rc/2`.
* **`rc/2`:** all statements of this candidate require
  `crit:["x_identity_v1"]` and an object `body.x_identity_v1`. The currently recognized
  critical registry contains only that token. The schema states the one value this profile
  writes; a reader reads a `crit` that names `x_identity_v1` **and** a token it has not
  registered as unsupported (the extension point of wire §6), and one that lacks
  `x_identity_v1` as invalid. This includes administrative statements,
  typed resource bodies and identity-aware task lifecycle statements. `x_actor_v1` is
  optional, but when present is a **signed envelope** object, not part of the body.

`rc/2` retains the ordinary envelope fields `rc`, `kind`, `signer`, `alg`, `seq`,
`prev`, `ts`, `body`, optional `merges`, and `sig`. `signer` remains the actual key.
`x_actor_v1` is exactly `{"identity": I, "grant": G}`; I and G are full lowercase
64-hex statement ids, without new prefixes. All fields except `sig` are signed.
There is no carrier-key or `controller_identities` map.

In `rc/2`, `genesis.body.controllers` and
`edition.body.contents.controllers` are sets of **tagged subjects**:
`{"key": K}` or `{"identity": I}`. Exactly one tag is allowed. The optional
`identity AND key` restriction is not writable in this profile. Genesis requires a
nonempty controller set and satisfiable rule. A controller change requires **both**
complete `controllers` and `rule`, never a partial patch. Without a change, predecessor
authorities must agree or the edition remains unresolved/contested until an explicit
complete merge authority is supplied. Authorization still comes from predecessor
controllers, not the proposed new controllers.

This is an explicit major-version proposal because replacing a key string by a tagged
object changes a required field's type and meaning. A recognized `crit` handler must
not suppress the selected major's base schema. No conversion is performed on existing
signed statements. Old key-only resources adopt typed controllers only through an
edition authorized under their existing controller authority (or a new resource).

A dual-major reader never upgrades identity actor/marker use in `rc/1`: an `rc/1`
`x_actor_v1` is not read (the line is evaluated as a bare-key line and grants nothing
as an identity), and an `rc/1` `crit` naming `x_identity_v1` makes the line
unsupported, since this reader registers no `rc/1` extension. Unextended `rc/1` remains unchanged. There is
**no alpha-ledger importer** here: dual reading concerns only these `rc/1` and `rc/2`
statement envelopes, not older ledger formats.

### 2.2 Canonicalization, signatures and ids

Reuse the existing wire rules, not a new JSON or cryptographic profile:

* Strict UTF-8/I-JSON; no BOM, duplicate decoded member names, lone surrogates,
  fractions, exponents, negative zero, or integer magnitude above `2^53-1`.
* RFC 8785 JCS, sorting object keys by UTF-16 code units; no Unicode normalization.
  Noncanonical whitespace/member order may be received; canonicalize before checking
  the original signature, never re-sign a received statement.
* Maximum nesting depth 16; exact PAE signed string at most 65,536 bytes. Preserve
  the existing preparse received-line bound. Canonical UTC times use the existing
  time parser, not a generic JSON Schema `date-time` validator.
* `PAE(type,payload) = "DSSEv1 " + len(type) + " " + type + " " + len(payload) + " " + payload`,
  with decimal byte lengths and JCS(envelope excluding `sig`) as payload.
* Statement type: `application/vnd.research-commons.<kind>.v2+json` for `rc/2`;
  retain `.v1+json` for `rc/1`. Statement id is lowercase SHA-256 of that PAE.
  Because the major is inside both the type and the payload, a line whose `rc` was
  relabelled after signing (either direction) fails signature verification before
  any body rule is read; no reader rule on `crit` or the actor is needed to refuse it.
* **Edition id for `rc/2`** is SHA-256 of
  `PAE("application/vnd.research-commons.edition-body.v2+json", JCS(body))`.
  `rc/1` edition ids retain the `.v1+json` domain. A resolver must retain the major
  alongside a body; it must not use the existing single v1 edition-domain constant
  for both. Approvals of one edition share exactly the same major and body bytes.
* Ed25519: existing public-key encoding and pinned verifier, pure Ed25519 over exact
  PAE, without prehash/context. EIP-191: existing `personal_sign` over those exact PAE
  bytes (including its EIP-191 length prefix); existing address/recovery and canonical
  signature rules. Unknown algorithms grant nothing. No EIP-712, WebAuthn, OpenPGP,
  or smart-contract-wallet proof is accepted as a substitute.
* **One statement can carry two valid signatures** (inherited from `rc/1`). Nobody but the
  signer can make a second one: the pinned Ed25519 rule refuses a non-canonical `S` (wire §4,
  step 1), and the other valid EIP-191 encodings of a signature are canonicalised to the one
  stored form. But the signer can: a signature made with a different nonce (an Ed25519 signer
  that does not derive it as RFC 8032 does, or a second ECDSA signing) is a different `sig` that
  verifies over the same PAE, and a reader cannot tell which is "the" signature. Ids exclude
  `sig`, so the statement id is the same and nothing that counts changes; but two holders'
  stored bytes, and receipts over those bytes, can differ. Compare statements by id.

Existing unknown noncritical fields remain signed, retained and semantically inert.
New actor, subject, permission, target and critical-marker objects are closed in the
candidate schema: an unrecognized member does not create new authority. New profiles,
permissions or critical features require explicit reader support. A schema failure
is never an instruction to discard authenticated relevant control evidence and then
claim that the remaining positive grant is complete (§5).

### 2.3 Actor / body validity matrix

| Signed body and envelope | Upgraded interpretation |
|---|---|
| `rc/1`, no identity marker or actor | Existing `key(K)` semantics. |
| `rc/2`, understood marker, no actor | `key(K)` on an identity-aware body; may fill only a key slot. It carries no `amends` (that requires an actor). An `authored`/`observed` of this shape is a `key(K)` claim and follows bare-key amendment rules unchanged: it amends the same key's earlier claim of the same digest (either major) through same-key ancestry, exactly as `rc/1` does, because the subject is `key(K)` under both majors and one key never contests itself. |
| `rc/2`, understood marker and one actor I/G | Exactly I/G, subject to authority checks; never a key fallback. |
| Actor without body marker or without critical declaration | Invalid candidate even if correctly signed. |
| Marker present but unknown critical feature/profile | Unsupported/non-passing, not bare-key interpretation. |
| An envelope member in the actor name space other than `x_actor_v1` (`x_actor_v2`, …), with or without `x_actor_v1`, or any `x_actor_*` member inside the body | Unsupported/non-passing (`actor <member>`), never a key fallback. `crit` names body members, so it cannot guard the envelope's actor: this rule does. |
| Marker object has a field inappropriate to this kind | Invalid candidate; do not ignore it. |

A writer signs a bare key's `edition` or `withdraw_approval` of a resource whose genesis is
`rc/2` as an `rc/2` marker-only line (the second row), so it approves the same edition as an
identity's approval of the same body (§2.2: approvals of one edition share the major and the
body bytes). An edition that sets controllers to plain key strings has no `rc/2` reading and
stays `rc/1`.

Marker fields are kind-specific: `authored`/`observed` may contain `amends`;
`edition` may contain `task_roles`; `progress`/`withdraw` must contain `intent`;
other candidate kinds use `{}`. `amends` requires an identity actor. Genesis,
`describes`, and the three administrative kinds do not accept identity actors in
this profile. A root signature alone does not fill its identity slot.

A bare-key creator can sign a typed genesis containing identity controllers. This
creates a proposal, not the named identities' endorsement, and avoids the circularity
of needing a resource-scoped grant before the resource id exists. Different approval
signatures may choose different I/G or no actor while signing the same body. Even the
same actual key may emit distinct raw and identity-context approvals: each signature
acts for exactly one subject; one signature never fills both slots.

### 2.4 Old readers and historical mixed logs

The unchanged `rc/1` wire reader takes its unknown-major path for `rc/2`: it preserves
canonical envelope bytes/id and key-local linkage, marks `unsupported`, and **does not
verify the signature or decode the body**. This is weaker than verified retention.
The key log retains an unvouched `rc/2` line without placing it. A later verified
`rc/1` statement from that same key can vouch for it through `prev`/`merges`, permitting
linkage, but never semantic evaluation. A later raw `rc/1` key event remains visible.
Other keys' historical lines are unchanged. No claim is made that an old reader
understands root cuts or identity authorizations.

Tests demonstrate `rc/1 → rc/2 → rc/1 revoke_key` linkage, retention before the last
line, unchanged original ids, a second independent key's log, and both candidate
signature algorithms. An old reader even retains a bad-signature unknown-major line;
therefore its retention is not proof of `rc/2` authenticity.

**Mixed-reader safety (formerly the integration blocker):** wire/keylog compatibility
is not by itself whole-reader safety: `rc/2` bodies are absent in the old parsed
representation, and a view that inspected an unsupported body before its evaluation
guard could fail. Every resolver view is now exercised on the signed candidate lines
(both chains, `rc/2` resource and task kinds with identity controllers,
authenticated-invalid and tampered lines) through the unchanged reader and through the
candidate dual-major reader, in sampled delivery orders, with and without an actor
evaluator: no view panics, and every `rc/2` line stays unverified and undecoded under the
unchanged reader. This is a test result over those corpora, not a proof for every
possible input. Also, a malicious signer can create nonconforming `rc/1` bytes with an
unmarked envelope actor that an old reader ignores; this proposal does not
retroactively repair old readers. No conforming candidate writer emits that combination.

**Dual-major reader (active).** A reader that understands this profile
dispatches each line by its `rc` major and nothing else. `rc/1` goes through the
unchanged `rc/1` reader: the same refusals, statuses and ids; an `rc/1` envelope actor
is not read, and an `rc/1` `crit` naming the identity marker is unsupported. `rc/2` goes
through the candidate reader (verify first; marker and actor read; a verified line that
breaks a candidate rule is held as `invalid statement`). Any other major stays an unknown major.
Under it, a corpus of `rc/1` statements only gives the same ids, statuses and every
resolver answer as the unchanged reader (C-id-01). An `rc/2` line carrying an actor is
never its signing key's evidence: where a surface has no actor evaluator it counts toward
nothing and its actor reads `unknown` with the reason `no identity evaluator` (a production
reader builds one whenever it holds an `rc/2` line); an evaluator that binds it to no identity
leaves it uncounted as well (§2.3, "never a key fallback"). An `rc/2` line with the
marker and no actor is a `key(K)` statement and keeps the bare-key gate. The `rc/2`
resource kinds (genesis, edition, withdraw_approval) and task kinds (intent, progress,
withdraw, submit, decide) are read: a task edition's roles come from its `task_roles`,
and task statements count through the actor evaluator as every other identity-context
statement does (§5.3). An `rc/2` kind the reader does not implement stays verified and
unsupported and counts toward nothing. This dispatch is the production reader: every
statement a store commits or installs, a gate admits, `hub check` reads, and every view
resolves is read through it, so a bad `rc/2` signature is refused exactly as a bad `rc/1`
one. Every resolver a command builds (and the pull gate's trust floor, over the store plus
the package) asks the actor evaluator built from the held lines; with no `rc/2` line held
there is no evaluator and every answer is the unchanged reader's. When admission fails as
a whole (more authenticated statements than its cap), every identity question reads
`unknown` naming the cap, never a partial snapshot or a key fallback.

**Whose evidence judges a change.** The evaluator is always built over the statements the reader
is about to count, so each surface names a different set. A read command (`show`, `verify`,
`explain`, `list`, `status`) evaluates the lines held in the store. `pull` evaluates the store plus
the statements of the package, so a grant the package brings judges an act it brings (every line is
still verified first). `hub check` evaluates the *evaluated set*: the lines held at the base
revision plus the admitted candidates of the change. A change may therefore bring an identity's
inception, a grant under it and an act under that grant, and be judged `eligible` by that evidence
alone. This is deliberate. Authority for an act is the root key's signature on the inception and the
grant, and a signature is the same evidence whether the hub already held it or the change carries
it; the hub's held set confers nothing. A hub that wants to refuse such acts says so in its own
policy (the hub admits, readers count: I8), not by reading less evidence. Source profiles are the
opposite case on purpose: a profile is the hub's *policy* about what a series boundary means, not
evidence about who signed, so `hub check` reads it at the base revision, where a change cannot
bring the profile that judges it. `hub check` prints the evaluator's answer for each added
statement that names an actor as a label (`actor: eligible`, `actor: denied (<reasons>)` or
`actor: unknown (<reasons>)`, with the same `identity`, `grant`, `state` and `reasons` members
`show` prints). The label never refuses, never changes the exit, and an `rc/1` or marker-only
`rc/2` statement carries none.

## 3. Administrative vocabulary and permissions

Exactly three new administrative kinds exist. They are root-signed raw-key statements,
not worker actions. There is no second identity log; all reside in R's ordinary log.

| Kind | Required body besides the marker | Additional rules |
|---|---|---|
| `identity_inception` | `profile:"fixed-root-v1"` | `seq:0`, `prev:null`, no merges. Its ordinary statement id is I. |
| `identity_grant` | `identity:I`, `delegate:{key:K,inception:D}`, nonempty `permissions` | Same root and complete root lineage descending from I; K must differ from R. D is K's exact seq-0 statement. |
| `identity_cut` | `identity:I`, `grant:G`, mandatory `last_good:L-or-null`, `reason` token | Same root lineage, exact G binding, and complete relevant dependencies. |

A different inception, even for the same public key, is a different lineage and is
not interchangeable with I or D. `seq`, `prev`, and `merges` must satisfy the existing
complete key-local linkage rules; an arbitrary valid signature or nonzero head is not
an inception. Root freshness/dedication is a writer requirement, not proof that no
other log exists. Validators enforce K != R within this identity.

**Administrative bodies are open; restrictions go behind `crit`.** The grant, inception and
cut bodies accept unknown members (§2.2: signed, part of the id, semantically inert), as every
`rc/1` body does. So a new member a reader must honour to evaluate authority (an expiry, a
budget, any restriction) is **never** introduced as a plain optional field: a reader that
predates it would read the statement valid and the authority unrestricted, which is the unsafe
direction. It is introduced only behind a new `crit` token, which a reader that lacks it reads
unsupported (§2.1) and never as a broader grant. A plain optional member may only add
information that never changes an authority decision.

Permissions form a nonempty, sorted, duplicate-free set (at most 64 entries). Every set
in this profile (permissions, target sets, `amends`, typed subjects, `predecessors`, `merges`)
is **sorted by canonical encoding**: for structured sets by UTF-16 ordering of each entry's JCS text; string sets use
the ordinary UTF-16 string order. Target arrays are nonempty sorted sets of at most
256 entries. Each entry has exactly the fields in the table; no missing/empty target
means unlimited. Multiple entries may cover different targets for the same kind;
matching one complete entry is sufficient. No permission merges fields from separate
entries to manufacture broader authority.

| `kind` | Exact target dispatch | Allowed `targets` | Extra required fields |
|---|---|---|---|
| `authored`, `observed` | `body.content.digest` | `{any_content:true}` or `{contents:[digest,…]}` | `amend:true`, `amend:false` or `amend:"own"` |
| `holds` | `body.content.digest` | Same content choices | None |
| `reproduced`, `corroborates`, `refutes`, `retracts` | `body.of` | `{any_statement:true}` or `{statements:[id,…]}` | None |
| `edition`, `withdraw_approval` | `body.resource` | `{resources:[id,…]}` only | None |
| `intent`, `withdraw`, `progress`, `submit`, `decide` | `body.task` | `{tasks:[id,…]}` only | None |
| `anchors` | Signer's own key log | No `targets` field | None |

No resource/task wildcard, administrative grant, root control, or key-event delegation
is admitted. `describes` and genesis remain raw-key statements. A permission for one
kind does not authorize another. A target mentioned incidentally elsewhere in a body
does not satisfy scope. A permission has three extension points a later version of this
profile may use: a new `kind`, a new target mode (a token key of `targets`), and a new
`amend` mode (a token in place of the boolean; `fixed-root-v1` defines one, `own`, below). Each
unknown one makes the grant unsupported and non-passing, not broader. Shapes that are malformed rather than new stay invalid: a
missing `amend` (absence is not a mode), a value that is neither a boolean nor a token,
two target modes, a known mode on the wrong kind, and `any_resource` / `any_task`, which
this profile excludes for good. The schema describes `fixed-root-v1` itself (including
`amend:"own"`) and rejects all three extensions; the reader's unsupported reading is what lets a later version add
one without older readers denying acts they cannot judge. A key is a fourth such point: a grant whose `delegate.key`,
or a statement whose typed subject `{key: K}` (a controller, a task-role beneficiary or issuer), names a key in a form
this reader does not implement (a scheme prefix it does not know and lowercase hex, the other-key form of wire §6, as
a future `alg` would write it) reads unsupported (`key form <scheme>`), never invalid, provided the rest of its body is
well formed; a string under a known scheme (`0x`, `ed25519:`) in the wrong shape stays invalid. That uncertainty is confined to the one grant: grants only
accumulate and never restrict each other, and every permission kind in `fixed-root-v1`
is a leaf operation, so no grant can carry a power over another grant, a cut, or the
root. Acts under the unsupported grant read unknown; sibling grants are evaluated
normally, with a warning naming the grant that could not be read. **Invariant for every
later version of this profile:** a permission kind may never confer administrative power
(issuing, cutting or re-delegating grants, or any root control), and may never narrow or
otherwise affect any grant but its own (no negative or cross-grant permissions). Such powers need a new
inception profile, which older readers already report as unknown for the whole identity.

`amend:true` permits **identity-wide**, cross-key, cross-grant replacement within the
specified content targets. It is not “amend only your own publication stream.” Issuer
UI must disclose and require acknowledgment of this breadth, especially with
`any_content:true`. `amend:false` prevents explicit supersession, but another new claim
may still conflict with the principal's other claims. No implicit expiry, renewal,
sequence budget, same-grant-only amendment right, or timestamp-based scope is provided.
`amend:"own"` is the narrower mode, so a capture agent can correct its own records without
being able to rewrite everything the identity signed. **An act by K for I under a grant
carrying `amend:"own"` may name a target S only if: S's actor identity is I, and S was
signed by K (the exact key; a rotated successor needs its own grant and doesn't inherit);
every §5.1 condition holds: S is held and eligible for I, has the same content digest and
claim kind, and the amending grant's content targets cover S. Which of I's grants carried S
doesn't matter.** A target signed by another key, naming another identity (or none), or
itself not eligible for I (for example outside a cut's `last_good` prefix) is a scope denial
of the act; the target's eligibility is evaluated inside the act's evaluation, under the same
caps (§7). A target the reader does not hold, or whose eligibility is undecided, leaves the
act unknown (§5.1, missing target). A grant entry without `amends` under `amend:"own"` publishes exactly as under
`amend:false`. Where another entry of the same grant carries `amend:true` for the content,
that entry authorizes the act and the targets' signers do not matter. `amend:"own"` is a
leaf under the invariant above. Any other `amend` token is a later version's: this reader
reads a grant with one as unsupported, acts under it read unknown, and the identity's other
grants are unaffected. Issuers who want a later mode to degrade that way should put it on
its own grant, beside an ordinary `amend:false` grant for everyday acts.

Root vocabulary on the pinned I lineage is closed for authority evaluation:

* Inception, grants and cuts are administrative. Recognized grants accumulate across
  root forks; grants do not form a mutable last-writer-wins controller state.
* Valid raw **`rc/1`** `revoke_key` or `rotate_key` in I's lineage is terminal for the
  entire identity, irrespective of reason, `last_good`, successor, or branch, and
  irrespective of defects in its own ancestry or merges: placement on I's lineage is
  decided by its `prev` chain alone. (Otherwise one malformed line planted by whoever
  holds the root key could void the owner's fork-clearing revoke.) All
  passing identity authority stops, including historical uses (why: §1). No successor
  inherits I.
  To close workers while keeping accepted history, cut grants instead of revoking R.
* Fully understood raw `describes` and `anchors` are inert for administration. They
  do not modify grants; anchors remain subject to their ordinary time/coverage rules.
* Any other root operation on I's lineage is unsupported authority-bearing state,
  not silently inert. Relevant unresolved/unsupported root state yields unknown.
  Root events on a proved rival inception do not retire I. Unknown lineage relationship
  is reported as unknown, not mistaken for a rival that can safely be ignored.

The root is therefore dedicated, and **one ordinary statement by R ends the identity**: an
`authored`, a `holds` or a `genesis` R signs on I's lineage is unsupported root state, and
every reader that holds it reads I's acts `unknown`, earlier ones included. The reader is
right to: the profile gives no way to tell a root that meant nothing by the line from one
that changed I's authority. The tool's writers enforce the dedication instead. Every command
that signs a line or writes a signing package refuses one outside the vocabulary above when
its key is the root of an identity whose inception the store holds (exit 1, nothing signed,
the identity named, no override). `hub check` labels such a line in a change (`identity
root: ordinary line`, a label only: the hub admits, readers count), and `show <identity>`
and `show <root key>` list the held ones under `ordinary_root_lines`. One list of allowed
events serves the reader's root walk and the writer, so the two cannot disagree. The writer
sees only its own store: R used with a store that does not hold I's inception, or by
another implementation, is not refused, which is what the hub label is for.

Recovery: if the line never left the store that wrote it, remove it there (its statement
file under `statements/`, plus any unfinished journal record naming it that `commons
status` shows; then `commons fsck`) and the identity reads as before. Once any other store or hub holds it, the line cannot be withdrawn: treat it as a
loss of R (section 1: a new I, and resources and policies that move to it).

A cut on I's lineage is addressed by its `grant`. A cut that names a grant of I under
another `identity` is an invalid cut addressed to that grant: it denies the grant and is
reported, never treated as a cut for some other identity.

Malformed or mismatched purported administrative statements grant no authority. An
issuer-authenticated potentially relevant control event that cannot be evaluated
must remain a named uncertainty; exact invalid targets/reasons must be reported.
No rule proves that entirely unseen root events do not exist.

## 4. Explicit consent, lineage and grant-history cuts

A statement with actor I/G must be cryptographically verified, fully understood and
chained to the exact delegate inception D in G, signed by its K. G must be issued by
I's fixed R in I's root lineage and cover the registered kind/target. Issuing G alone
does not attribute past bare-key statements to I. A key with grants from I and J must
choose one for each signature; membership caches never choose an actor.

For each valid cut of G, define its allowed set:

* `last_good:null`: the empty set;
* `last_good:L`: L and all its ancestors through **both** `prev` and `merges`, after
  establishing that L is a real line in the pinned K/D lineage. L need not itself
  carry G; it selects a key-log prefix, whose individual counted statements must
  independently carry and qualify under G.

A missing L is unknown. A known wrong-key/wrong-lineage L is an invalid cut, not an
empty or unlimited cutoff substituted by a guess. A relevant authenticated but
unevaluable/invalid control must not disappear from a supposedly clean pass for G.
A purported outsider cut is not authority merely because it spells I/G; the trusted
issuer/lineage relevance boundary still applies.

For all held valid cuts, use **intersection**, not the newest cut, largest sequence,
latest timestamp, arrival order, or union. L is inclusive. Siblings outside its ancestry
and descendants after it are excluded. A later wider cut or root merge never reopens G.
A new grant G2 cannot relabel bytes signed under G1. All conflicts and uncertainties
remain in the explanation. Cut monotonicity holds only while grants/root state and
other evidence are fixed; it is not a global theorem about adding arbitrary evidence.
A cut applies wherever it sits on I's root lineage; it need not descend from the grant
it names (this is what lets a cut clear a root fork).

**An unreadable cut makes the identity's acts unknown, by design.** A cut this reader cannot
read (an extension it lacks, a cut with no readable `grant`) could restrict any of I's grants,
so every act of I reads unknown until it can be read: fail safe, never a pass that ignores a
possible restriction. An unreadable grant affects only itself (§3): grants only add authority,
so not reading one can deny nothing else. Extending the cut is therefore costly for older
readers, and a later profile version should prefer extensions on the grant.

### 4.1 Deliberate worker self-revocation exception

For opted-in I/G statements, R controls grant-history authority. K's raw rotate/revoke
signals **do not erase or close G**. The signals remain visible as warnings, and retain
their unchanged effects on bare-key uses. Before a root cut is known, an otherwise
valid G may still authorize K after a visible self-revoke. Operators must publish a
root cut to shut it off; an emergency self-revoke UI must not claim otherwise.
Requirements on consumers: every view of a delegate K shows two axes side by side,
bare-key status ("self-revoked; bare-key lines after X do not count") and per-grant
status ("G from I: open / cut at L / cut null / unknown"); an identity act under an open
G after a visible self-revoke is never shown as a clean `eligible` (the
`delegate_self_event` warning travels with it); and a self-revoke command prints, by id,
every grant it does not close.
The tool meets these as follows. `show <key>` and `explain <key>` (a signer,
`ed25519:<hex>` or `0x<hex>`, as the argument) print `bare_key` (the key's own
`rotate_key`/`revoke_key`, each with what it leaves counting) beside `grants` (every grant
naming the key, by id, with its state `open`, `cut at last_good` and the `last_good` ids,
`cut null`, `unknown` or `denied`, and the reasons). The grant state is computed by the
same root scan as an act's evaluation: `open` means no root-side reason applies to an act
under the grant; each act is still judged on its own ancestry, scope and binding. `revoke`
(dry run included) and `rotate` print `grants_not_closed`: every grant naming the key, by
id with its state, and a note that the key event closes none of them.

The reader must separate cryptographic verification, complete linkage, understanding,
bare-key eligibility and actor eligibility. It must not discard identity evidence by
first running a global bare-key revocation filter. A stricter local admission refusal
can be disclosed but cannot rewrite protocol history. This exception affects neither
other identities that use K nor K's raw historical uses.

A root cut cannot repair a bad signature, detached lineage, unknown semantics, wrong
scope or invalid time proof. Original time evidence is still required. Anchors remain
key-local; R's cut/anchor does not create an earlier timestamp for K. If a required
anchor is cut or ineligible, authority may survive while time quality does not.

## 5. Claims, authorized uncertainty and operation-specific authority

### 5.1 Amendments

Identity `authored`/`observed` claims group only by the explicit I, not possible grant
membership. Amendments name a nonempty, sorted, duplicate-free
`body.x_identity_v1.amends:[S,…]`. Each exact target must be held, eligible for the same
I, have the same content digest and appropriate claim kind. The new grant must permit
amendment of that content. Replacement is of the complete claim fields, not a patch.
Same-key ancestry alone does not amend an identity-context claim. Bare-key amendment
rules do not change (§2.3: an `rc/2` marker-only claim is a bare-key claim). An amendment
naming a target that is not one of I's claims of the same kind on the same blob (another
principal, another blob, another kind, or a claim not eligible for I) applies to nothing,
and the amending statement is not itself a claim of I. Under `amend:"own"` (§3) a target
must also be signed by the acting key.

Maximal eligible nodes in this explicit DAG are candidate current claims. Concurrent
cross-key amendments remain concurrent/contested; no cross-key sequence, arrival-time,
or timestamp tiebreak is permitted. An eligible amendment naming both can reconcile
branches. Priority can follow eligible explicit amendment ancestry and original
verified bounds; it cannot borrow an unrelated early claim's bound merely because I
is the same. Content changes use existing artifact-lineage relations, not amendments.

A resolved current view also requires absence of **known authorized unresolved
mutations of that subject**. If B has issuer-authenticated authority to amend A's
content and names eligible A plus missing X, do not discard B and advertise A as
cleanly current. Current/principal-following selection becomes unknown; an exact pin
to individually eligible A may still select A.

Conversely, an outsider's self-signed I header with an invented/missing G must not stall
I globally. First establish issuer-authenticated binding of this signer, kind and
subject scope before propagating its uncertainty. Unsupported/unproven affiliation
remains unresolved for that candidate only. Binding means an authenticated grant,
signed by I's pinned root key, that names I and this signer as delegate. A bound actor's
denial or uncertainty is I's to report; an unbound actor's is the candidate's alone. Scope
is evaluated after binding and does not unbind. Later real grant delivery can change the
answer; this is not a completeness assertion. The same relevance boundary applies to
unresolved resource predecessors/approvals and task decisions. A cut authenticated by
the pinned root is relevant even when its prefix dependency is missing, and reads unknown
(§4: a missing L is unknown); its uncertainty propagates to the grant it names. Definite denials
are reported alongside unknowns and never hidden by them.

### 5.2 Resources

Count distinct **effective subjects** (`key(K)` or `identity(I)`), not raw key strings
or cached memberships. Two delegates for I fill one I slot. An identity approval with
missing authority fills no key slot, even if K is also a listed key controller. A
separate valid raw-key signature may fill that key slot. An I signature requires a
grant for the exact resource and operation; a root's raw signature is not sufficient.

Shared body bytes, predecessor authority and the resource merge DAG remain required.

**An approval that a cut leaves out counts toward nothing, and is not doubted.** The
edition it approved is `unauthorized` (`pending`, when other approvals still count but
fall short of the rule) unless the remaining counted approvals meet the rule; an
edition built on it is an `orphan`; `current` is the last authorized edition; `verify`
on the resource exits 0. The cut is signed by the root, and §1 trusts the root to say
which of a delegate's lines were its own: that is why a cut can keep a prefix at all. A
reader that doubted the root's own statement would protect nobody, and would hand the
resource to the party the cut was meant to stop: whoever still holds the cut key could
sign one edition and keep the resource from passing `verify`, for as long as readers
held the line (issue #285; this reverses the rule this note first shipped, which read
such an edition as `contested`). A plain controller key has no such statement above it
(KNOWN-LIMITS L-23): its revocation still contests, as the claims-model note §4.1 says.

What replaces the failing token is a disclosure, which changes no exit:
- the resource view lists every edition that is not authorized and has an approval a
  cut leaves out, with the approval, the grant and the cut that leaves it out
  (`cut_excluded`): the cut the evaluator applied, not every cut of the grant;
- `pull`, `hub check` and `push` label an added cut that leaves out such an approval
  (`cut: editions not counted`), naming each resource, how many editions, the
  resource's current edition over the evaluated set, and whether the delivery moved
  it. The count includes editions the cut key signed after the cut, which never
  counted for anyone and which no evidence tells apart from the others; whether
  `current` moved is the fact a receiver acts on. A cut already held is not labelled
  again: the label marks the moment a reader's view changes;
- the writer warns when an edition names a predecessor that is not an authorized
  edition in its store.

An edition that a cut leaves out, pinned by id, still does not pass `verify`. An owner's
own edition that a cut leaves out is restored by another delegate approving the same
bytes. Identity state the reader cannot resolve (missing evidence, a root event it does
not support) is still doubted when it would decide a controller slot: there the reader
cannot tell, and the edition and its dependants are `contested`.

The same rule covers an approval under a grant that a recovery voids (recoverable-root
note, RR-28): the recovery pair has said which of the old root's lines stand.

Approval withdrawal/reapproval is **key-and-grant-local** (raw-key context has no grant).
Use existing same-key ordering; one delegate cannot withdraw another delegate's
approval merely because they both act for I. A new grant also does not let the same
key cancel an approval made under a different G. Principal-wide withdrawal and
cross-key withdrawal ordering are not implemented by this profile. Because withdrawal is
key-and-grant-local, a `withdraw_approval` permission is usable only by a delegate whose
same grant also carries `edition` for that resource (the approval it withdraws).

### 5.3 Task roles and lifecycle

Each `rc/2` task-contract edition carries a complete `task_roles` object inside the
shared `body.x_identity_v1`:

* `beneficiary`: one typed key/identity subject;
* exactly one of nonempty `eligible_issuers:[subject,…]` and `any_issuer:true`;
* `counting_unit`: explicitly `key` or `identity`.

These roles differ from resource controllers and grant permissions. The role object
is in the edition id. Any edition carrying `contents.contract` requires this object;
the reverse requires a contract. Non-task resources cannot use it semantically.
`contents.contract.profile` identifies an independently recognized contract profile.
Its top-level `beneficiary`, `eligible_issuers`, `any_issuer` and `counting_unit` fields
are **forbidden**, not silently overridden by the extension. A recognized contract
profile must not provide hidden alternate role/counting declarations elsewhere either.
Unknown contract profiles never produce passing readiness/settlement.

**Explicit remaining contract gap:** the baseline types `contents.contract` as an
arbitrary object; it does not freeze a complete task-contract grammar. This candidate
pins the role representation and forbids direct duplicate declarations, but does not
invent a universal mapping for third-party/nested legacy contracts. Task integration
must register a concrete contract profile, its requirements/evidence grammar and
legacy alias rejection. The schema's `example-unimplemented-contract-v1` example is
structurally illustrative and cannot settle a task. No legacy task contract is
implicitly upgraded or assigned new roles by this candidate. In particular, a contract
whose `eligible_issuers` lists keys does not make identity counting read "any identity a
listed key acts for": until a contract profile types its subjects, identity counting under
it is `unknown`, naming the missing profile.

| Operation | Additional role/continuity rule |
|---|---|
| `intent` | Participant is exactly its actor. Statement id identifies an advisory attempt, not a lock/quorum reservation. |
| `progress`, `withdraw` | Mandatory `body.x_identity_v1.intent` exact statement pin; same pinned task edition and same actor as that intent. K2 for I can continue K1-for-I, not a bare K1 attempt. Each operation needs its own task-scoped grant if acting for I. |
| `submit` | Retain signed evidence independently of readiness. Count only after actor eligibility, eligible issuer restriction, evidence/method and independence checks. Intent is not a prerequisite. |
| `decide` | Actor must equal the pinned task edition's beneficiary and, if identity-context, hold a `decide` grant for that task. Grant or resource controller status alone is insufficient. |

A withdrawn attempt cannot be reopened by reordered or later progress. New intent
means a new attempt. Cross-key decisions by the same I use the existing explicit
`body.supersedes` statement id; targets must have the same task edition and beneficiary.
This needs only the `decide` grant for the task, not `amend:true`: `decide` is already
restricted to the beneficiary, so a delegate's decision superseding another delegate's is
within the authority the `decide` grant discloses.
Conflicting unsuperseded decisions remain contested; authorized unknown decisions
prevent clean settlement. No implicit cross-key ordering.

Identity counting deduplicates eligible explicit I values. Bare submissions do not turn
into identity votes. Key counting deduplicates actual K values **after** actor authority
passes; it never bypasses a missing G. Under key counting, a raw submission by K and an
identity submission by K for I count once: the unit is the key, whatever subject it acted
for (§2.3 treats them as two subjects for authority, not for counting). Counting principals does not establish human or
experimental independence. Existing `rc/1` tasks retain their legacy defaults; received
evidence never changes their counting unit.

## 6. Local reader policy and exact pins

The production reader already loads `reader-policy-v1` with key principals only; its user-facing
specification is `docs/READER-POLICY.md` (provisional). This section stays the candidate profile's text,
including what an `{identity: I}` principal would mean once the profile is active.
`{identity: I}` principals need **no new `reader-policy` version** (decided 2026-11-08).
`reader-policy-v1` already parses them and fixes their meaning: "statements eligible to act
for I". What changes when the profile is activated is the reader's actor evaluator, not the
policy. So an answer that consulted the evaluator cites it (evaluator version, and the
evidence digest and receipt it answered from) beside the policy digest, and two readers with
the same policy and different evaluators or evidence can be told apart. §2.1 is different:
there a received statement's type changes, so the same received bytes would change meaning
and a major is bumped. A local policy's text means the same in both readers.

`fixed-root-identity-policy.schema.json` is a linked **candidate local policy**, not a
received statement. It requires `version:"reader-policy-v1"`, `selections` and `trust`
(arrays may be empty, each at most 256 entries). Canonical bytes are at most 65,536.
Its digest is `sha256:` plus SHA-256(JCS(entire policy)); the version participates.
Received objects do not install or modify it, even when signed by an identity root.

Each selection has `subject:{content:digest,role:token}` and exactly one of
`statement:S` or `principal:{key:K}` / `principal:{identity:I}`. Allowed role tokens:

| Role | Declaration eligible to supply it |
|---|---|
| `authorship-declaration` | `authored` of that exact content digest |
| `workflow-declaration` | `authored` of that digest with `type:"workflow"` |
| `observation-declaration` | `observed` of that exact digest |

An exact pin selects **that exact eligible statement**, not an edition alias, content
alias, successor, amendment or latest-by-key. Missing or ineligible S remains exact
and non-passing; never substitute another statement. Principal selection follows only
the named principal's eligible resolved current claims and cannot choose among
conflicts by arrival order. A selected workflow can change a recomputed derived
result/grade because the declaration changed; it cannot fabricate execution/evidence.

Each trust entry has one typed `principal`, a sorted nonempty set of `purposes` from
`attestation`, `corroboration`, `admission`, and explicit content `targets` (the same
content target union as grants). A purpose matches only itself. Targets apply to the
content being judged, not an incidental digest; unresolved target references remain
unknown. (Production reader: a statement whose content is reached through `of`, or a
`describes` of a statement, is judged by the referenced statement's content, one hop; an
unheld reference reads `unknown (target reference not resolved)` whenever a `contents`
entry for the purpose could match, never trusted and never not trusted.) Trust admits otherwise eligible evidence for the named purpose, not signature
validity, authorship, independent-person status, successful reproduction or time quality.
Trust is configured per purpose. A purpose that no trust entry names is unconfigured:
the reader keeps its documented default for it (for corroboration, every counted
statement is counted) and labels the answer "not configured", never as trust. Once any
entry names a principal for a purpose, only the listed principals are trusted for it;
no configured trust is then not trusted, never universal trust. The admission floor
follows the same rule. No local arbitrary speaks-for grammar or automatic old-to-new-I trust transfer.

Selections/trust entries sort by JCS text as above; `purposes` and explicit contents
sort as string sets. Duplicate/conflicting selections for the **same content/role**
are errors even if their statements/principals differ. Unknown tokens, duplicate
selectors or malformed policy fail before evaluation (production exit 2). Identical
trust entries are refused; overlapping positive entries are additive only within the
explicit purpose/target intersection. Separate explicit pins and trust never authorize
a missing/denied actor or silently turn one authority into another.

Requirements on consumers: every consumer of trust asks one question of a **statement**, not of
its signing key: "is this statement trusted for this purpose over this content". A `{key: K}` entry
answers for the statement's signer. An `{identity: I}` entry answers only when actor evaluation
finds the statement eligible for I (not denied, not unknown), so a bare statement by a worker key
of I is never I's and a key entry never trusts an identity. An answer actor evaluation cannot
decide reads unknown and is not counted, never trusted by default. A reader without actor
evaluation answers unknown for every identity entry, as today. Counting follows the same
split (decided 2026-11-08). A statement the evaluator binds to an identity counts by evidence
readiness and actor eligibility. Its signer's bare-key status is shown beside it and is not
applied as a filter (§4.1), so a denied or undecided actor is not counted under any unit (§5.3).
A bare-key statement keeps the bare-key gate unchanged. This applies to corroboration, task
submissions and exact pins alike. Selections follow the same rule: an
`{identity: I}` selection follows only I's eligible claims, reads unknown while a claim that may be
I's is undecided, and substitutes no key's claims. The trust question itself does no authority
evaluation and no policy reading of its own: eligibility comes from the evaluator, trust from the
policy, and neither stands in for the other.

The policy syntax is concrete. A production selector/trust evaluator, admission UI,
policy diff review and task contract integration are still required. Stricter admission
may withhold a local passing view, but cannot rewrite transported signed evidence.

## 7. Evaluation contract, limits and transport

A future pure resolver consumes an immutable evidence snapshot and explicit policy;
no implicit network fetches. For S: verify/understand/chain; resolve actor once; validate
I/G/R/K/D and scope; collect **all held relevant** cuts/root controls and dependencies;
apply cut intersections; then operation-specific authority, policy, evidence and time
checks. A signature is necessary but not sufficient.

Return structured evidence: `status` (`eligible`, `denied`, `unknown`, or consuming
surface `contested`), signer, actor, grant, basis/missing ids, reasons, root lineage,
relevant cuts, raw-key status, policy digest, evaluator/profile version and evidence
snapshot digest. Report definite failures as well as simultaneous uncertainty.
Core freshness is always `not_established`; a named external freshness policy must be
separately implemented before any stronger claim. Offline inclusion is not non-omission.
Every identity answer the tool prints (the `actor` block of `show`, `explain`, `publish
--as` and `hub check`, and each grant row) carries `freshness: not_established` with the
note `relative to held evidence; no claim that no cut exists`.

Transport uses the existing statements/blobs store. Include I, G, root/delegate
ancestry, held relevant cuts, amendment/predecessor targets and time proofs; request
missing ids only via configured transport outside resolution. Rebuildable indexes
must not define authority or erase retained cuts. Duplication/reordering must preserve
results for the **same** evidence and policy.

Candidate syntax caps: permissions 64; explicit targets, subjects, amendment targets,
predecessors and merges 256 each; the inherited JSON depth/PAE limits above. A future
reader additionally uses evaluation caps of 100,000 distinct statement dependencies,
100,000 ancestry edges on one path, and 1,000,000 dependency/edge inspections per
query. Account work deterministically; on a cap, return unknown/non-passing and the cap,
not a partial grant/prefix. A cap hit is `unknown` even when a denial was found before it
(a stopped walk has not shown its answer complete); the denial found is still listed
beside it, never hidden. The identity model enforces these three caps (injectable for
tests, defaulting to the numbers above); the syntax-only harness does not. Accounting,
identical for the same evidence and limits whatever the delivery order:

- **Dependency:** one distinct statement id the query reads, held or missing: the statement,
  its inception and grant, every node of every ancestry closure walked, each prev/merge link
  read for a sequence check, and each authenticated root-signer event examined. Counted once
  per query however often it is read.
- **Path edge:** the longest prev/merge path from a walked head to the end of its closure (a
  missing link is one edge), and the prev-only path a placement walk follows to an inception.
- **Inspection:** every fact read, link followed or memoized result reused; the total-work bound.
  Ancestry proofs are memoized per query, so a long linear history costs work linear in its length.

A cap yields `unknown` with a `model_limit` reason naming the cap (`dependencies`,
`path_edges`, `inspections`) and its value; definite denials established first stay denied.
Facts by other keys and unproven facts are never read (scans use per-signer indexes of
authenticated facts), so they cannot spend this identity's budget. The root's and the
delegate's own authenticated facts are read whether or not they turn out relevant: the
root scan reads every authenticated R fact as a dependency before deciding it is outside
I's lineage (a rival inception's events included), and the delegate scan inspects every
fact of K's log. Only R or K can author that load, so it is not third-party noise; it
fails closed (`model_limit`). On linear histories the dependency cap binds before the
inspection cap (measured: about 7.7 inspections per dependency at 6,000 root events plus a
5,000-edge delegate path); on merge-dense logs the
inspection cap can bind first.

**Evidence digest integration gap:** the production evidence snapshot serialization
must be pinned before claiming cache/replay equivalence across implementations. It
must cover the canonical retained statement bytes (not merely unverified claimed ids),
relevant blob availability/verified bytes, and retained unresolved authenticated control
inputs; policy/evaluator digests are separately named. This artifact intentionally does
not pretend an id-only list proves equal evidence. No such production digest is enabled.

Production verify exits retain their existing meanings: 0 for the requested operation
checked/passed; 1 only for a completed disagreeing comparison; 2 for invalid invocation/
local policy before work; 3 for missing/unknown/unsupported/contested/limit outcomes;
5 for environment mismatch. The Go test utility below is **not** that production verify
command and uses ordinary test success/failure exits.

## 8. Root-signing ceremony and compatibility targets

Custody is not a protocol validity rule. The root is administratively distinct from
workers, but need not be physically offline. Local/offline signing, external wallets/
hardware and optional user-operated services may emit the same supported signatures.
No Commons-operated service, online root, seed import, or arbitrary-data signing oracle
is required or justified.

Prepare a canonical **unsigned administrative envelope** only after resolving its exact
I/G/D/L references and ordinary root `prev`/`merges`. An external-signing package must
carry that envelope and the **exact PAE bytes** (binary or losslessly encoded), with
algorithm, displayed signer and proposed statement id. Recompute PAE/id locally;
never accept a display summary as the signed payload. Review human-readable identity,
worker key/inception, permission breadth or cut prefix and irreversibility. Sign using
only the designated Ed25519/EIP-191 profile; locally verify the returned signature
against the unchanged prepared bytes/key; append durably only after verification and
root-log concurrency checks. Rejection, disconnect, cancellation and stale preparation
must leave no falsely appended operation. This specifies invariants, not a shipped
connector or a finalized external-package interchange schema.

**The tool's external-signing package.** `identity new`, `identity grant`, `identity cut`
and `publish --as` take `--prepare <file> --signer <key>`: the references are resolved as
for direct signing and one package file is written, nothing appended. It is one JSON
object, written canonical (JCS) and newline-terminated, with exactly these members:

| member | type | value |
|---|---|---|
| `format` | string | the format tag (below) |
| `envelope` | object | the unsigned statement: an `rc/2` envelope with every member but `sig`; the only source of every member below |
| `pae` | string | the exact signed string (§2 PAE of the envelope), RFC 4648 standard base64 with padding |
| `alg` | string | the envelope's `alg` |
| `signer` | string | the envelope's `signer` |
| `statement` | string | the proposed statement id, 64 lowercase hex: sha256 of the PAE |
| `log_head` | string or object | `"genesis"` when the envelope's `prev` is null (`seq` 0); else `{"seq": envelope.seq - 1, "statement": envelope.prev}`, the signer's line the envelope extends |
| `summary` | object | what a human reviews, as tokens and envelope values only (below) |

`summary.action` is a token, and the other members are copied from the envelope (a member
the envelope lacks is `null`):

| `action` | other members |
|---|---|
| `inception` | `identity` (the statement's own id), `root` (its signer), `profile` |
| `grant` | `identity`, `delegate` (`delegate.key`), `delegate_inception` (`delegate.inception`), `permissions` |
| `cut` | `identity`, `grant`, `last_good` (`null` when none), `reason` |
| `act` | `kind` (the envelope's), `identity`, `grant` (from `x_actor_v1`), and `amends` when the marker carries it |

The summary holds no prose. The words a human reads beside it (the custody warning of an
inception, "a cut cannot be undone") are rendered at display time by `--prepare`, `package
show` and `key sign`, so a package reads the same under every release that reads its format.
`--complete <file> --signature <file|->` recomputes the PAE and id
from the envelope and refuses, naming the member, when any derived member differs, and
refuses an envelope carrying a member `--prepare` never writes (an envelope member a reader
would ignore, or `merges`), even when every derived member agrees with it; it
accepts the signature only in the statement encoding of the alg (wire note §4), verifies
it over the recomputed bytes, runs every check of direct signing again, refuses
`stale-prepare` (exit 1) unless the signer's log is still at `log_head`, and commits
through the same journal unit. Every refusal appends nothing. Its format tag,
`rc-signing-package/1`, is this tool's own and **frozen** with `1.0` (like `rc-key/0`, the
key file); a change to a package's bytes takes a new tag. It is the tool's interchange file,
not a schema every connector must speak. `rc-signing-package/0`, whose summary carried prose,
is retired: a `/0` package is refused (`retired-package-format`, exit 2) with the next step
to prepare it again; a package is short-lived, so no `/0` reader is kept. A second tag,
`rc-signing-package/2` (not frozen; `DESIGN-notes-signing-package-v2.md`), carries a bare key's
approvals and key events; the four actions above stay on `/1`, and a reader refuses a package
whose tag is not the one its envelope determines. A package carries one
statement, so `publish --as --prepare` of `authored` (or of an `observed` with its bytes) needs `--no-holds`.

What the signing device signs is the decoded `pae` bytes, unchanged. For `ed25519` the
signature is the 64-byte RFC 8032 signature over those bytes, written as 128 lowercase
hex. For `eip191-secp256k1` it is EIP-191 `personal_sign` over those bytes: keccak256 of
`"\x19Ethereum Signed Message:\n"`, the decimal byte length of the PAE, then the PAE
itself, written as `0x` + 130 lowercase hex (`r ‖ s ‖ v`, `v` as 27 or 28, the form
`personal_sign` implementations return). Never hash the PAE first, and never sign the
summary. The `pae_sha256` that `--prepare` prints can travel to the signing machine by a
separate channel: hashing the decoded `pae` there and comparing it is how the signer checks
the bytes they sign are the ones prepared.

**The signing side, with no store.** Where R is a key file on a machine that holds the
binary and no store, two commands do that machine's part. `commons package show <file>`
runs the same package check `--complete` runs: it
recomputes the PAE, the id, the alg, the signer, the shape of `log_head` and the summary
from the envelope, prints the summary, the signer, the alg, the proposed id, `pae_sha256`
and `pae_bytes`, and exits 0 when every derived member matches, 1 naming the member when
one differs, 2 when the file is not a package. It reads no store, so it cannot say whether
`log_head` is still the signer's head; it says so, and `--complete` checks it.
`commons key sign --package <file> --key <keyfile> [--out <file>|-]` runs those checks
first, refuses unless the key file's signer is the package's signer, signs the recomputed
PAE with the code the writer signs with, verifies the signature as a reader does, and
writes it in the encoding above, newline-terminated, to a new file (never overwritten) or
standard output. Every refusal writes nothing; `--dry-run` prints what would be signed.
It signs only the PAE of an envelope the tool would prepare, never bytes it is handed: an
envelope with a member `--prepare` never writes is refused by the same package check.
`package show --pae-out <file>` writes those PAE bytes (the decoded `pae`, no newline) to a new
file, only once every check has passed, for a signer that is not this tool.
`--expect-pae-sha256 <hex>` (on `package show` and `key sign`) compares the sha256 of the
recomputed PAE with a digest carried by a separate channel: a match prints
`pae sha256: matches expected`, a different digest is exit 1 naming both and writes or signs
nothing, and anything but 64 lowercase hex is exit 2. When the
envelope's `ts` is more than 300 s ahead of the signing machine's clock, both commands add an
advisory (the store refuses such a `ts` at `--complete`); the exit is unchanged and `key sign`
still signs, because that machine's clock is the weaker reference. The
custody flow: `--prepare` on the store's machine; carry the package, and its `pae_sha256`
by a separate channel, to the signing machine; `package show` and compare the hash; `key
sign`; carry the signature back; `--complete`. A key file signer is not a hardware or
wallet connector.

**The Ledger connector.** `key sign --package <file> --ledger --ledger-path <path>` signs the
package with a Ledger device running the official Ethereum app, as `eip191-secp256k1`
(EIP-191 `personal_sign` over the recomputed PAE bytes, wire §4): no new algorithm, no new
preimage, no custom device app. `key show --ledger --ledger-path <path>` prints the address of
the device's key at that path (`--ledger-confirm` also shows it on the device for the holder
to confirm, recommended once before an inception). The path is explicit, with no default;
use an account that never holds funds (wire §4.1). Before the device is asked, the tool
checks the package as `package show` does, that the open app is the Ethereum app, that the
device's address at the path is the package's signer, and that the PAE is within the
app's protocol bound (65535 bytes); it prints what the device will show (the PAE's length
and sha256, the message as text starting `DSSEv1 `, and the EIP-191 message hash). The
device shows that hash only when the Ethereum app's "Transaction hash" setting is enabled,
which is off by default: enable it and compare the hash before approving. The holder
approves on the device. The returned signature is put in
the stored encoding (low `s`, `v` 27/28), verified as every reader verifies the signed line,
and written exactly as a key-file signature is. A refusal on the device is exit 1; a locked
device, a closed or other app, a review already pending on the device, a message the app
cannot hold (it answers after the last chunk), a request the app refuses, a disconnect or
a timeout (`--ledger-timeout`, default 10 minutes for the approval, 10 seconds for every
other exchange) is exit 3; each writes nothing. The package flow stays the boundary: `--complete`,
`identity` and `publish` never open a device, so the device never sits on the store's
machine. The one exception is a key event: `revoke --ledger` and `rotate --ledger` sign the
key's own `revoke_key` or `rotate_key` on the device, the same `personal_sign` over the PAE,
after the holder reviews it there (#266). A key event has no package route, so for these two
commands the store and the device are on one machine; this is how a device-held root revokes
itself, or signs an escrowed revocation right after its inception. A dry run reads the device's
address and asks it to sign nothing. A wrong path or passphrase gives another key, whose key event
would retire that key instead: the output names the signing key, warns when the store holds no
line of it, and `--expect-signer <key>` refuses any other. The line is byte for byte the one the key's file would sign. A key event for a key held anywhere
else (another device, an air-gapped machine) goes through an `rc-signing-package/2` package
(`revoke --prepare`, `rotate --prepare`; `DESIGN-notes-signing-package-v2.md` §4), and so does a
bare key's edition and withdraw_approval (`publish --prepare` without `--as`), so a device-held
key signs those anywhere. Other bare kinds have no package route (KNOWN-LIMITS L-25, #266). Transport: USB HID on Linux (hidraw, Ledger framing) and on macOS (IOKit's HID
manager, bound without cgo so release builds stay `CGO_ENABLED=0`; reports are read from an
IOKit queue, which delivers a report only when it differs from the one before, so each
exchange is sent on a fresh channel, which the device echoes); the Speculos emulator's APDU
port (`--ledger-device tcp:<host>:<port>`, labelled an emulator: no hardware protects its
key). On macOS a USB device is not named: the one Ledger attached is used. USB on Windows is
not built.

Tested through the commands with an in-process fake of the Ethereum app (every refusal
above, each signature encoding the device may return) over the emulator's APDU protocol and
the HID framing. An opt-in test (`go test -tags ledger_speculos`, not run in CI) drives the
same flow against the Speculos emulator running the official Ethereum app 1.23.0 for the
Nano S Plus and Nano X models: an inception rejected on the device writes nothing, an
approved one completes and the store's reader verifies it. A manual drill with the built
command on the same emulators signed through the package an inception on the Nano S Plus
(321-byte PAE, 6 review screens) and, on the Nano X, an inception, a grant (681 bytes, 13
screens) and a cut (603 bytes); each completed, a delegate's act under the grant was eligible
and counted, and `fsck` was clean. A rejection on the device was exit 1 with nothing
written; a second signing request while a review was pending was `ledger-busy`, exit 3.
**Physical-device drill, recorded (Nano X, Ethereum app 1.19.3, Linux USB).** `key show
--ledger` found the device and read its address. Through the package, in a throwaway store:
`identity new --prepare` (321-byte PAE), `key sign --ledger` (the device showed the message,
the holder approved it), `identity new --complete` verified the signature over the recomputed
bytes and committed the inception, and `fsck` was clean. A second inception rejected on the
device was exit 1 (`ledger-rejected`) with no signature written and the store unchanged. The
app's limit matched the emulator's: a 7,652-byte printable message was offered for review, a
7,653-byte one was refused before any review (status word 0x6a84). One behaviour differed
from the emulator: with a review left pending by a process that had gone away, the device
answered further requests instead of refusing them as busy, the pending review stopped
responding to the buttons, and the device switched itself off. Finish or reject a review
on the device before running another command, and after an interrupted `key sign`, check
the device's screen first; a device that stops responding recovers by being restarted.
**Physical-device drill, recorded (Nano X, Ethereum app 1.10.3, macOS USB).** `key show
--ledger` read the address, also from a second process right after the first (the case an IOKit
queue would drop without a fresh channel). Through the package, in a throwaway store: `identity
new --prepare` (321-byte PAE), `package show --expect-pae-sha256` matched, `key sign --ledger`
approved on the device, `identity new --complete` committed and `fsck` was clean. A second
inception rejected on the device was exit 1 (`ledger-rejected`) with no signature written and the
store unchanged; an interrupt while the review waited was exit 3 (`ledger-interrupted`) and the
device answered normally once the holder had rejected the review; unplugging the device during
a review was exit 3 (`ledger-disconnected`), nothing written. This app version shows a long
message as it arrives: it answers each chunk only after the holder presses on through it, so a
message of more than about two chunks meets the 10-second wait of a chunk that is not the last
and fails as `ledger-timeout` (exit 3, nothing signed); later versions read the whole message
first. On one such message (1,500 bytes, six chunks, traced with long waits) the app answered the last
chunk with a bare `9000`, no signature, while text was still unshown, and the review then froze once
the process had gone, until the device was restarted. Its size limit was therefore not measured.
The connector's timeouts are left as they are: such a failure signs nothing. The drilled versions
are Ethereum app 1.19.3 (Linux) and 1.10.3 (macOS); no minimum version is stated, since where the
app began reading the whole message first has not been bisected.
`key sign --ledger` prints, as its last line before the device is asked, that the review is
now on the device. An interrupt (SIGINT or SIGTERM) while the device waits for the holder,
in `key sign --ledger` or `key show --ledger --ledger-confirm`, prints "a review may still
be open on the device: reject it there before signing again", closes the connection to the
device and exits 3 (`ledger-interrupted`) with nothing written; outside that wait the
signals act as the system's. Closing the connection does not dismiss the review: only the
holder can, on the device. **No read-only request reveals a pending review.** Checked on the
emulated Ethereum app 1.23.0 (Nano X): the app-and-version request (`B0 01`), the app
configuration (`E0 06`), an address without confirmation (`E0 02`), the challenge (`E0 20`)
and an unknown instruction all answer 0x6901 while any review is pending and normally
otherwise, and none carries a flag that names a pending review. The 0x6901 refusal is the
device SDK's (it rejects a request while another awaits its reply; SDK 27.1, 2026), not
the app's, so a device whose Ethereum app was built before it (the drilled 1.19.3) answers
instead, as recorded above. When the holder decides an orphaned review while
another command is connected to the emulator, its answer (a refusal or a signature) is
delivered to that command's request: the tool names either, received for its first request,
as an earlier review's answer (exit 3), never as a refusal of its own request.
Nano S Plus, Flex and Stax run the same commands and remain untested on hardware; the
original Nano S is an **untested target** (the Ethereum app dropped it after 1.16, and
Speculos no longer emulates it). Display readability is limited:
the device shows the PAE as text a screen at a time, so a long statement takes many
screens, and any byte that is not printable ASCII turns the whole display to hex. Identity
PAEs are typically 300 to 800 bytes; the Ethereum app 1.23, probed separately on the
emulator, accepts about 7.6 KB of printable text (about 5.1 KB when the display is hex), a
limit set by its memory that may differ on a device, so the
tool leaves the decision to the app rather than refusing at a guessed size.

**YubiKey 5, tested by hand through the package (#250).** On a YubiKey 5C, firmware 5.4.3,
the route is the **OpenPGP applet**, not PIV: PIV has Ed25519 only from firmware 5.7 and no
secp256k1 at all, while the OpenPGP signature slot offers both curves (Yubico states 5.2.3 and
later for OpenPGP elliptic curves; only 5.4.3 was tested). With a key generated in that slot,
driven by Yubico's own library, an inception was prepared, signed on the card and completed for
each algorithm, and `fsck` was clean: for `ed25519` the card signs the PAE bytes themselves (pure
Ed25519, no prehash; 3,055 bytes signed, the library's command-size cap above that), and its
64-byte signature is the CLI's form unchanged; for `eip191-secp256k1` the card signs the
EIP-191 digest the host computes, and the host puts the result in the stored form (low `s`, `v`
recovered against the card's public key). `key sign --package <file> --yubikey` and `key show --yubikey` drive it (#270): the
package is checked as `package show` checks it, the card's key must be the package's signer, the PIN is asked on the
terminal, an Ed25519 PAE over 3,072 bytes is refused before the card is asked, and the card's signature is verified by
the reader's own rule before anything is written. The command warns, and still signs, when the signature key's touch
policy is off or cached, when the PIN policy is once, and for a secp256k1 key on firmware before 5.7 (YSA-2024-03).
Drilled by hand through these commands (#270) on a YubiKey 5C, firmware 5.4.3, on macOS arm64, for each algorithm: with a key imported into the slot, an `--as` edition prepared for it was signed on the card and completed, `verify` and `fsck` clean; with a key generated on the card, an inception and then a grant were signed on it and completed, `fsck` clean. The drill found that the card stores no fingerprint for a key Yubico's library generated or imported (only an OpenPGP host program writes one), so an empty slot is told by its public-key read (`6581` on 5.4.3), not by the fingerprint. Linux and other firmware are not drilled. #250 has the script that preceded it. Two custody points differ from the Ledger. **The card signs blind:** it has no display, so
the only review is `package show --expect-pae-sha256` on the machine the card is plugged into,
and that machine must be trusted, which a Ledger's own screen avoids. **There is no backup under
`fixed-root-v1`:** a key generated on the card cannot leave it, so a lost card is a lost
identity. The two choices are on-card generation (optionally with the card's attestation that
the key was generated there) or generation offline with a backup, imported to the card, which
gives up on-card generation. A touch policy on the signature key proves presence, not informed
approval. Other YubiKey models, firmware and interfaces remain untested. WebAuthn assertions or
OpenPGP packets do not replace the required raw proof: the card's raw signature is used, never
an OpenPGP packet. MetaMask EOA testing must use synthetic/test accounts. Unsupported
signing must fail, not silently change algorithm/preimage. A valid signature does not
prove safe informed approval or custody quality. GitHub can transport unsigned packages
and logs without holding a root; a secret-bearing workflow is optional, user-owned,
lower-assurance deployment work, not the default or a tested service.

**The simple path, which most volunteer hubs will take:** R is an ordinary `rc-key/0`
key file (`docs/KEY-FILES.md`) kept on a machine that does not run the hub's daily work,
and the CLI signs with it. No package, connector or hardware is involved. The custody
questions are a backup of that file and how quickly its holder can sign.

**R must be a key made for this purpose.** `identity new` refuses a root key that already has
a line in the store it runs against, because the identity's lineage is the root key's whole
log. That is the only freshness the tool checks: it cannot see other stores, so a key that
signed something elsewhere passes, and those earlier lines then belong to the identity's
lineage for every reader that holds them. Use a key generated for this purpose, one that has
signed nothing anywhere.

**Reachability, not only safety.** Closing a stolen delegate key needs a root cut, and a
prefix-preserving cut needs L known at cut time, so it cannot be pre-signed. The root
must therefore be reachable within the exposure window the hub tolerates. That, rather
than fear of compromise, is what pulls a root toward being kept warm.

**Hub resources should list an independent second controller subject.** If a resource's
controllers are `{identity: I}` alone, a compromise of R ends it: after R's `key_compromise`
revocation every edition approved only as I stops counting (above: the revocation is
retroactive), the resource has no authorized controller left, and recovery is a successor
resource (claims-model note §8). Its members' own statements are untouched; only the edition
chain is redone. A second subject (a second identity, or a key held apart) changes that, and
what it buys depends on the rule:

* **`any_one`** gives *recovery*, not prevention. A thief holding R can fork the resource and
  rewrite its controllers on that branch, but once R is revoked nothing the thief did as I
  counts, and the second subject alone publishes the next edition (from the genesis, or from
  the last edition it also approved), dropping I or naming a successor identity in its place
  (the resource's genesis is `rc/2`, so the edition is written `rc/2` and may name an identity).
  The cost is that
  either subject alone can also capture the resource, so a theft of the *second* subject is
  answered by that key's own revocation with `last_good`.
* **`k_of_n` with k = 2** gives *prevention*: no single stolen subject authorizes an edition.
  The cost is that losing either subject freezes the resource, and so does R's revocation,
  which voids I's approvals. Two of three, with the third subject held cold, tolerates one
  loss or one compromise and keeps the editions the other two approved.

**The second subject must be independent of the first**: a different custodian, or at least
a different device and seed. A second identity derived from the same seed and passphrase, or
a key file on the machine that holds R's delegate keys, shares the loss and the compromise
and buys nothing.

**Co-maintenance.** There are two honest patterns: shared custody of one root file (§1
treats a restored copy as the same root), or one identity per maintainer with every hub
resource listing both under a `rule`. The second gives co-maintenance at the resource
layer but not for grants: a delegate acts for exactly one I.

**Simple-path drill, recorded.** The simple path above is drilled by
`internal/cli:TestIdentitySimplePathDrill`, through the command line only, for both
algorithms, over separate stores standing for separate machines. Root machine: `key new`
(R), `identity new` (I is R's seq-0 inception). Worker machine: `key new` (K); its first
line, a bare-key `publish`, is D. Root: pull D, `identity grant` I to (K, D). Worker: two
acts `publish --as I --grant G`; a third reader store pulls them: each `eligible`,
`counted`, and `verify` names I sole author. Steal: a copy of K's file on another
machine publishes as I under G, forking K's log. Root: `identity cut` G with
`--last-good` the last legitimate act L (refused without `--last-good`). Reader, after
pulling everything: the acts up to L still count; the thief's act counts toward nothing
(`denied`, `cut_excluded`). Aborts (a cut without `--last-good`, an empty permission set,
an unknown or stale `--prev`, an act the evidence denies) leave every store byte-identical.
R's key file restored from a backup copy on a new machine signs as the same root: a new
grant from it is valid and the act under it `eligible`.

What the drill shows is exclusion by ancestry: the thief's act forks off the vouched
prefix (it extends a1, not a2), so it is outside L's ancestors and counts toward nothing.
It does not show, and the cut cannot do, exclusion by origin: a thief act *inside* the
vouched prefix (the delegate's log is linear and the theft happened before `last_good`)
is an ancestor of L and keeps counting. `--last-good` therefore carries the root holder's
attestation: pick the last act you can attest was the delegate's own, not the last act you
have seen. `--last-good` takes any line of the delegate's key that the root's store holds
(a bare-key line included, since it only marks a prefix of that key's log); each act within
the prefix must still carry and qualify under the grant to count (§4). A line of another
key is refused (`last-good-other-key`).

The external-signing package is exercised by `internal/cli:TestExternalSigningAborts`
and `TestExternalSigningEndToEnd`: a root key whose file the store never sees signs
the inception, a grant and a cut over the package's PAE bytes, a delegate signs an act
the same way, and each committed line equals what direct signing writes at the same
`--ts`; every abort appends nothing. `TestPackageShowKeySignEndToEnd` and
`TestPackageShowKeySignRefusals` run the signing side with no store: `package show` and
`key sign` on a machine whose only inputs are the package and the key file, the
signature completed on the store and equal to direct signing; a package with any derived
member changed, the wrong key, or an existing output file is refused with nothing written.

Signing on a physical device is the manual drill recorded above (a Nano X), not an
automated test. `TestLedgerKeySignEndToEnd` and `TestLedgerKeySignAborts` run the Ledger
connector against an in-process fake of the Ethereum app; `TestLedgerInterruptedReview`
interrupts a held review. `TestLedgerCompromisedStoreHost` is the connector's side of a
compromised store host: a package altered after `--prepare` (PAE, signer, summary,
envelope), or a valid package for other bytes that `--expect-pae-sha256` catches, is
refused before the device is asked to sign.

**Compromised-host drill, recorded** (`internal/cli:TestIdentityCompromisedHostDrill`,
through the command line only, both algorithms). The root key R never touches the
operational host: every root act is prepared there with `--prepare`, checked and signed
with `key sign --expect-pae-sha256` on a machine with no store, and completed with
`--complete`. The operational host holds the store, the worker key K and the hub checkout.

1. Setup: inception I and grant G of I to K go through the package; K writes two acts
   for I under G, a1 and a2; the hub takes them.
2. Compromise: the attacker copies the whole host, store and K's key file. R's file is
   nowhere in the copy (the drill checks).
3. The attacker publishes two acts for I under G with K, forking K's log after a2. Until
   a cut is held they read `eligible`: that is the damage.
4. The attacker prepares a grant of I to its own key and presents the package as a
   routine grant to K. The holder prepared that routine grant on a clean store pulled
   from the hub and took the sha256 of its PAE; `key sign --expect-pae-sha256` with that
   digest refuses the attacker's package and writes no signature. `package show` names
   the attacker's key as the delegate. Every store is byte-identical afterwards.
5. The attacker cannot sign as the root: a grant or a cut signed with any key it holds is
   refused, nothing written.
6. Recovery on a clean machine with a fresh store pulled from the hub, never from the
   compromised store (the drill checks that none of the attacker's lines are in it):
   `identity cut` G with `--last-good` a2, the last act the holder can attest, reason
   `key_compromise`, prepared there, signed off-host after the digest check, completed.
   The cut's PAE is the same when prepared on a store that also holds the attacker's
   acts: the cut does not depend on them.
7. A new worker key K2 on the clean machine, a grant G2 of I to K2 through the package,
   and an act under G2.
8. A reader pulls everything, the attacker's store included: a1 and a2 count; the
   attacker's acts are `denied` (`cut_excluded`) and count toward nothing; the act under
   G2 is `eligible` and counted; the forged grant was committed nowhere.

What it does not cover: exclusion by origin inside the vouched prefix (an attacker act
that is an ancestor of `--last-good` keeps counting, as above, so a holder who cannot
attest a2 must pick an earlier `--last-good`), and a compromised root key, which is a new
identity, not a recovery. With the simple-path, package and connector tests and the manual
hardware drill, C-id-40 is covered.

## 9. Schemas, vectors and reproducible checks

Files in this candidate:

* `fixed-root-identity.schema.json`: JSON Schema 2020-12 for the candidate's 20 kinds,
  typed subjects, permissions and role/actor extensions. Root schema requires `sig`;
  `#/$defs/draft` is explicitly unsigned. The schema is standalone, with only local
  references. Sorting, cross-field thresholds, canonical time and crypto are additional
  specified checks, not capabilities attributed to ordinary JSON Schema validators. Every
  `uniqueItems` list is a set whose `description` says so: sorted by canonical encoding and
  duplicate-free (§3), and a reader refuses an unsorted one; reject vectors pin the order for
  controllers, `permissions`, a target set and `amends`.
* `fixed-root-identity-policy.schema.json`: standalone local policy syntax; same-subject
  selection conflicts and set sorting require the additional checks.
* `fixed-root-identity.vectors.json`: **86 unsigned schema vectors** (the signed counterpart is below), including all
  candidate kinds, forbidden `rc/2` key events, actor/marker combinations, typed mixed
  controllers, scope modes, tasks, policy and negatives. Example ids are SHA-256 of
  labels, not actual referents; example signer strings are not proven public keys.
  `accept:true` means syntax/local constraints only, **never valid signed wire or
  eligible authority**. The task contract example is explicitly unimplemented.
* `fixed-root-identity.signed-vectors.json`: **signed rc/2 vectors for both required algorithms**
  (`ed25519`, `eip191-secp256k1`), in the style of the wire-format vectors. Four published test-only keys
  (root and worker per algorithm; the secret is `sha256` of a published label, so anyone can reproduce and
  nobody may use them operationally). Per algorithm, one log of each signer: the worker's `rc/1` genesis (the
  delegate inception D); the root's `identity_inception`, an `identity_grant` for the worker, two
  `identity_cut`s (`last_good` set and `null`), and the root's raw **`rc/1` `revoke_key`** after them (§2.1: raw key
  events stay `rc/1`; a root revoke is therefore not an `rc/2` positive); the worker's two `authored` acts
  under `x_actor_v1`, the second carrying `amends`; and the worker's `rc/2` typed-controller `genesis` (§2.1: a bare key
  proposing `{"identity": I}` as the one controller, marker `{}`, no actor, its id usable as a resource id); then, of an edition of that genesis, the worker's marker-only approval (§2.3: `rc/2`, marker `{}`, no actor) and the identity's `--as` approval of the same body under a grant for that resource, which name one edition id (§2.2); and the second-controller case (§8): a genesis
  naming `{"identity": I}` and `{"key": K2}` under `k_of_n` 2, a grant to the worker for it, and one edition approved by the
  worker acting for I and by K2 bare (marker-only, K2's first line), two signers whose approvals name one edition id. These entries pin representation, not authority: the
  root's chain in this file includes its raw `revoke_key` (seq 4) before the edition grants, so a reader that loads the
  chain as delivered reads the identity's approvals `root_retired` (the two-subject edition `pending`, K2's approval
  alone counting). They are not an evaluator fixture for a met rule. Each positive entry gives the payload type
  (`…<kind>.v2+json`), the JCS payload, the exact PAE signed string, its byte count, the statement id, the
  signature and the delivered line, plus the outcome the candidate reader must give (and the actor it must
  read). Negative entries are delivered lines derived from a positive by exactly the members named in
  `changed_members`: the actor's `grant` or `identity` changed, or the actor stripped, after signing; a signature over the `.v1+json` preimage of an
  `rc/2` envelope; `rc/2`→`rc/1` and `rc/1`→`rc/2` relabels; (valid signatures, retained as given) an `rc/1`
  line carrying `x_actor_v1` (valid, actor not read), an `rc/1` line naming `x_identity_v1` in `crit`
  (unsupported), and an `rc/2` `revoke_key` (invalid, never an identity act); and, for Ed25519, three wire-format
  edge cases (`NE1`, `NE7`, `NE11`) and the identity-point forgery delivered as `rc/2` identity lines, each a bad
  signature at the pinned step; and, per algorithm, a future algorithm (wire §4): an `rc/1` line and an `rc/2` act
  re-labelled `alg: ml-dsa-65` with an `ml-dsa-65:<hex>` signer (retained `unsupported` with an id, never verified),
  and the same signer under the implemented `alg` (malformed: a signer outside its algorithm's key form); a grant
  naming a delegate in that future key form (unsupported); an act whose actor is renamed `x_actor_v2`, and one whose
  actor is moved into the body (both unsupported, never a bare-key claim); and the actor's `identity` changed
  after signing (a bad signature, like the `grant` tamper). `edition_ids` pins the `rc/2` edition id of one
  edition body (§2.2: SHA-256 of the PAE under `…edition-body.v2+json`) beside the different id the same bytes
  have under the `rc/1` domain. The vectors check **representation** (bytes, domain separation, ids,
  signatures, reader outcome), never authority. `internal/wire` regenerates the file from the labels and compares
  it byte for byte, runs every entry through the production `rc/2` reader and the unchanged `rc/1` reader, and
  `internal/sig` verifies every Ed25519 signature under two independent implementations (the pinned verifier and
  a standard-library reimplementation of the pinned rule) and re-signs each positive with the standard
  library's signer. `RC_REGENERATE_SIGNED_IDENTITY_VECTORS=1 go test -run TestSignedIdentityVectorsReproduce
  ./internal/wire` rewrites the file after a deliberate change.
* `fixed-root-identity.coverage.json`: the 45 scenario handles (ID-01 … ID-45), each with
  its registered case id (§10), vector/test links and the exact remaining model/integration
  obligations. A linked shape check does not mean the scenario is covered. The handles are
  registered conformance cases `C-id-01` … `C-id-45` (§10); the file's per-case status is
  checked against the harness by a test, so it cannot drift.
* `internal/wire/fixed_root_identity_profile_test.go`: isolated candidate validation,
  restricted local JSON Schema interpreter and real synthetic Ed25519/EIP-191 tests.
  It reuses the existing JCS, PAE, signature verifier, time and base-schema functions.
  New typed controller shapes are checked explicitly; unchanged base fields are checked
  independently, so critical-marker recognition cannot bypass them. It checks the
  schema and vectors on their own; the production reader is bound to the same vectors by
  `internal/wire` tests (an accepted draft must read valid or unsupported, a rejected one never valid).
* `internal/keylog/fixed_root_identity_profile_test.go`: actual old-reader mixed-log
  behavior, without claiming whole-resolver mixed-resource safety.
* `internal/identity` (with `internal/identitymodel`): the candidate admission adapter
  from signed bytes to model facts, its contract in the package README, and the signed
  slice and review-regression tests that the coverage file links as partial evidence.

Run from the repository:

```sh
scripts/validate-fixed-root-identity.sh
# A real signed rc/2 envelope: syntax + cryptography, NOT grant/history eligibility.
scripts/validate-fixed-root-identity.sh --statement /path/to/candidate.json
# Local policy syntax/conflicts only, NOT trust installation or evaluation.
scripts/validate-fixed-root-identity.sh --policy /path/to/policy.json
```

The test-only schema interpreter parses schemas and vectors through the same strict
`canon` parser, handles only the keywords used here, rejects unknown executable
keywords, and never fetches external schema references. It is not a general
JSON Schema implementation. No new third-party dependency is introduced. Runtime
synthetic keys use public test constants; they must never be used operationally. Tests
bind actor tampering and v1/v2 domain changes to signature failure, assert one shared
edition id across raw/different-actor approvals, exercise both signature profiles, and
reject canonicalization/criticality violations. Canonical whitespace/member-order permutations are accepted and
normalize to the same bytes. UTF-16 sorting is explicitly tested. Required-field
removal is tested across every reused base kind admitted by the candidate; each
correctly re-signed malformed body is rejected despite the recognized marker.

### Completion boundary

**Status for 1.0.** The items still required below are deferred past 1.0 for `rc/1`: this profile writes only
`rc/2`, raw `rotate_key` and `revoke_key` stay `rc/1` with their bytes, ids and meaning unchanged (§2.1), and a
bare-key corpus reads identically with and without the dual-major reader (C-id-01). The release decision for
`rc/2` itself: it is **frozen at 1.0**, not shipped as experimental, because 1.0 writes it (`docs/RELEASING.md`
criterion 1). The independent review of the major transition is done: a freeze read of the `rc/2` bytes, ids,
domain separation, forward room and the two interchange files, whose findings were all folded before `1.0.0-rc.1`
(future-algorithm signers and key shapes read `unsupported`; other actor spellings read `unsupported`; sets sorted by
canonical encoding; authority-bearing members only behind `crit`; the signing package's summary carries no prose).

Done: the dual-major reader is the production reader (pull, the gates, `hub check`,
the store and every view, §2.4); the actor evaluator is built from held statements and
asked by every resolver and the pull trust floor; `show`/`explain` print an identity
statement's actor, the evaluator's state and reasons, and the evaluator context (version,
evidence digest, receipt); `counted` is the counting gate's answer; the admission cap
reads `unknown` (exit 3). Signed end-to-end tests run the published vectors and the
amendment scenarios through the commands. The writer is the simple-path commands: `identity new`, `identity grant`, `identity cut` and `publish --as --grant`
sign `rc/2` with a key file, through a detached-signing package, or with a Ledger device through that package. A physical-device signing drill is recorded (§8, a Nano X). Still required: any connector beyond the Ledger Ethereum app; the critical registry; a
concrete identity task-contract profile; the production evidence-snapshot serialization,
caches and replay; connectors beyond the Ledger Ethereum app. No release, deployment, live
keys or devices are implied by these artifacts.

**What freezing `fixed-root-v1` does not freeze.** The root is one classical key (`ed25519` or
`eip191-secp256k1`) and has no rotation in this profile: losing or retiring it ends the identity's
ability to issue or cut grants. The way out is a **new inception profile** (a new `profile` token on
`identity_inception`), which a 1.0 reader reads unsupported for that whole identity, never as
`fixed-root-v1`; a post-quantum or rotating root needs no change to `rc/2` itself. Statement and
edition ids are bare SHA-256 over the PAE string: a change of hash function is a new format (a new
major), not a profile change.

## 10. Conformance cases

The 45 scenario handles of §9 are registered conformance cases, one to one: handle `ID-NN` is case `C-id-NN`.
The conformance harness reads them from this table, like the bitcoin-time profile's supplementary cases. They are
cases **of this candidate profile**: the reader is active and the writer is the simple-path commands
(`identity new|grant|cut`, `publish --as --grant`); the hardware connectors are the Ledger Ethereum app and a YubiKey's OpenPGP applet, each through the package. A case is checked
through the commands over `rc/2` lines written by those commands or signed by the test builders, or at the layers below
(the rc/2 reader, the admission adapter and the reference model); a case whose remaining outcome needs a connector, a
consumer that does not exist yet or a custody drill stays partial. A case is covered only when its whole required outcome is checked by a signed,
end-to-end test that does not depend on a consumer that does not exist yet. A schema vector is a shape check, not
a scenario.

| Id | Profile | Scenario | Required outcome |
|---|---|---|---|
| C-id-01 | §2.1, §2.4 (handle ID-01) | Ordinary bare-key corpus | A corpus of rc/1 bare-key statements only reads identically with and without the dual-major reader: same ids, statuses and every resolver answer. |
| C-id-02 | §3, §4 (handle ID-02) | I / D / G / opted-in statement | An rc/2 statement with actor I/G, signed by K, chained to D, in G's scope, with no cut: `eligible`, basis naming I, G, D and the root lineage. |
| C-id-03 | §3, §4 (handle ID-03) | Rival root/delegate inception | A rival seq-0 inception by R (or by K) is a different lineage: a grant on it, or a G pinning the wrong D, never authorizes; `denied` naming the lineage. |
| C-id-04 | §4 (handle ID-04) | Grant alone cannot attribute raw statements | Issuing G does not attribute K's earlier or later bare-key statements to I: those read `no_identity_actor` for identity, unchanged for bare-key use. |
| C-id-05 | §2.3, §3, §4 (handle ID-05) | Wrong signer / I / G / self-grant | Actor statement signed by a key other than G's delegate, a grant not signed by I's root, or a grant whose delegate is R: `denied` with the named reason. |
| C-id-06 | §4 (handle ID-06) | One key with grants for multiple identities | K holds grants from I and J: each statement acts for exactly the actor it names; a J statement never affects I's answers and vice versa. |
| C-id-07 | §3, §7 (handle ID-07) | Missing dependencies or unsupported root operation | Missing I, G, D or an ancestor, or an authenticated in-lineage root event outside the closed vocabulary: `unknown`, naming each missing or unsupported id; never `eligible`. |
| C-id-08 | §4, §5.1 (handle ID-08) | Known cut with missing ancestry or prefix | A held root cut for G whose last-good L or ancestry is missing: G's acts read `unknown` naming L; the cut is listed as relevant. |
| C-id-09 | §1, §4 (handle ID-09) | Stale bundle omits entire cut | A bundle that omits a cut entirely: acts read `eligible` relative to held evidence; freshness is `not_established`; no claim that no cut exists. |
| C-id-10 | §4.1 (handle ID-10) | Worker self-revoke / rotate | K's own rc/1 revoke/rotate does not close G: identity acts under G stay `eligible` with a `delegate_self_event` warning; K's bare-key status follows the legacy rules. |
| C-id-11 | §4 (handle ID-11) | Cut prefix excludes descendants/siblings | A cut at L keeps exactly L's inclusive prev+merges closure; descendants and siblings of L read `denied` (`cut_excluded`); other grants are unaffected. |
| C-id-12 | §4 (handle ID-12) | Multiple cuts / wider cuts / null cut | Several valid cuts of G intersect (never newest/widest/union); `last_good:null` excludes everything; a later wider cut never reopens G; result is permutation-invariant. |
| C-id-13 | §3, §4 (handle ID-13) | Malformed/unsupported relevant root cut | An authenticated root cut that is malformed, has a bad last-good, or names G under the wrong identity: denies G (never ignored); an unreadable grant on a cut makes every grant of I `unknown`. |
| C-id-14 | §4 (handle ID-14) | New grant cannot relabel old bytes | A new grant G2 cannot relabel bytes signed under G1: an act signed with actor G1 is judged under G1 only, and re-signing would be a new statement. |
| C-id-15 | §4, §7 (handle ID-15) | No cross-identity or raw-history interference | Adding evidence about another identity, or bare-key history of any key, never changes any answer for I. |
| C-id-16 | §3 (handle ID-16) | Independent root-fork grants coexist | Grants issued on two root forks of I both stand; a later root merge never un-cuts a cut grant. |
| C-id-17 | §3 (handle ID-17) | Root events in correct versus rival lineage | A valid rc/1 revoke/rotate placed on I's lineage by its prev chain retires I (`root_retired`) whatever its merges; the same event on a proved rival inception has no effect; unplaceable reads `unknown`. |
| C-id-18 | §1, §3 (handle ID-18) | Root lost but public evidence held | With the root's private key lost, held public evidence evaluates exactly as before; nothing depends on key availability. |
| C-id-19 | §3 (handle ID-19) | Closed permissions and exact targets | Permissions are closed: kind and target must match one complete entry; an incidental target, a merged pair of entries or an unknown kind never widens scope; an unknown kind affects its own grant only. |
| C-id-20 | §3, §5.1 (handle ID-20) | Publish without amend permission | A grant with `amend:false` lets K publish `authored` in scope but an act carrying `amends` reads `denied` (scope). |
| C-id-21 | §5.1 (handle ID-21) | Explicit cross-key concurrent amendments | Two eligible cross-key amendments of one claim with no amendment between them: the claim view is `contested`, both listed; no sequence, arrival or timestamp tiebreak. |
| C-id-22 | §5.1 (handle ID-22) | Wrong principal/content or missing amendment target | An amendment naming a target of another principal, another content digest, or a missing target: no amendment applies; missing target makes the current view `unknown`; wrong principal/content: the amending act is not a claim of I (under `amend:"own"`, a target not signed by the acting key or not I's is a scope denial of the act). |
| C-id-23 | §4, §4.1 (handle ID-23) | Cut preserves claim but loses anchor | A cut that excludes K's anchor but preserves the claim: claim authority survives; the time bound from that anchor is lost and reported separately. |
| C-id-24 | §2.2, §5.2 (handle ID-24) | Per-signature actors, one edition body | Approvals of one rc/2 edition by different signers with different actors share one edition id; each counts once for the subject its signature names. |
| C-id-25 | §5.2 (handle ID-25) | Two delegates of one I count once | Two delegates of I approving one edition fill one identity slot, not two. |
| C-id-26 | §5.2 (handle ID-26) | Missing identity authority is never root-key fallback | An identity approval with missing or invalid authority fills no slot (no key fallback); a root's raw signature does not fill an I slot. |
| C-id-27 | §2.3, §5.2 (handle ID-27) | Mixed raw/identity slots with same signer | One key's raw approval and its identity approval of the same body are two signatures for two subjects; neither fills both slots. |
| C-id-28 | §2.1, §5.2 (handle ID-28) | Complete typed controller changes and merges | A controller change must carry complete typed controllers and rule; partial, untyped or duplicate shapes are refused; merges need predecessor authority. |
| C-id-29 | §5.2 (handle ID-29) | Key-and-grant-local withdrawal / reapproval | Withdrawal/reapproval is key-and-grant-local: one delegate cannot withdraw another's approval; a new grant cannot cancel an approval made under another. |
| C-id-30 | §5.2 (handle ID-30) | Cut removes required resource approval | An approval that a cut leaves out counts toward nothing and is not doubted: the edition is `unauthorized` (or `pending`, when other approvals still count but fall short) unless the remaining counted approvals meet the rule, its dependants are `orphan`, `current` is the last authorized edition and `verify` on the resource exits 0. The view lists the edition, the approval, the grant and the cut that leaves it out (`cut_excluded`), which is the cut the evaluator applied when a grant has several; an added cut that leaves out such an approval is labelled on `pull` and `hub check`, with whether the current edition moved. A cut whose `last_good` keeps the approval changes nothing; a cut with `last_good: null` leaves out every approval under the grant. An edition signed by the cut key after the cut changes none of this. Another delegate approving the same bytes restores an edition. Unresolved identity state that would decide a controller slot still makes the edition and its dependants `contested` (exit 3). The same holds for an approval under a grant a recovery voids. |
| C-id-31 | §6 (handle ID-31) | Exact pin versus principal-following selection | An exact pin selects that statement only (no alias/successor); a principal selection follows that principal's eligible current claims. |
| C-id-32 | §6 (handle ID-32) | Invalid/missing exact pin and policy conflicts | A missing or ineligible pinned statement is non-passing (never substituted); conflicting selections for the same content/role fail before evaluation (exit 2). |
| C-id-33 | §6 (handle ID-33) | Trust purpose boundaries / received policy injection | Trust applies only to the named purpose and targets; a received statement (even root-signed) never installs or changes local policy. |
| C-id-34 | §5.3 (handle ID-34) | Identity-counting quorum | Under `counting_unit: identity`, eligible submissions are deduplicated by I; unresolved actors are not counted and the answer names them. |
| C-id-35 | §5.3 (handle ID-35) | Key counting cannot bypass actor authority | Under `counting_unit: key`, an identity submission with missing or denied actor authority is not counted for its key. |
| C-id-36 | §2.4 (handle ID-36) | Old-reader compatibility | An unchanged rc/1 reader retains rc/2 lines unverified as unsupported, keeps key-local linkage and ids, and never panics or evaluates them in any view. |
| C-id-37 | §2.2, §2.3 (handle ID-37) | Tamper / marker / criticality / canonicalization | Any byte tamper, actor/marker without the other, unknown critical token, or non-canonical signed form: never `eligible`; never better than withholding the line. |
| C-id-38 | §7 (handle ID-38) | Cache / replay / permutation invariance | Duplicate, reordered or re-serialised delivery of the same evidence gives identical results, evidence digest and receipt; a cache/replay gives the same answer as a cold read. |
| C-id-39 | §7 (handle ID-39) | Deterministic resource caps | Every evaluation cap reached returns `unknown`/non-passing naming the cap (exit 3), never a partial grant or prefix. |
| C-id-40 | §8 (handle ID-40) | Root backup / compromised operational host | Root backup restore and a compromised operational host: a recorded drill (custody, not protocol). The simple-path drill (root restore included), a hardware-signing drill on a physical Ledger Nano X, and a compromised-operational-host drill (`TestIdentityCompromisedHostDrill`: forked worker acts cut at an attested `last_good`, a forged grant package refused by `--expect-pae-sha256`, recovery from a clean store pulled from the hub, a new grant) are recorded (§8). |
| C-id-41 | §2.3 (handle ID-41) | Marker without actor / actor without marker | An actor without the body marker, or a marker without the critical declaration, is invalid even when correctly signed; never read as bare-key. |
| C-id-42 | §5.3 (handle ID-42) | Decide grant is not beneficiary role | A `decide` grant does not make K the beneficiary: `decide` by an actor that is not the pinned edition's beneficiary is `denied`. |
| C-id-43 | §5.3 (handle ID-43) | Cross-key exact-intent continuity | `progress`/`withdraw` by K2 for I continues K1-for-I's exact intent; a bare-key K1 intent is not continued; a withdrawn attempt cannot be reopened. |
| C-id-44 | §5.1 (handle ID-44) | Authorized unknown amendment versus outsider DoS | An issuer-authenticated amendment naming a missing target makes I's current view `unknown`; an outsider's unauthenticated I header with an invented G changes nothing. |
| C-id-45 | §3, §5.1 (handle ID-45) | Identity-wide amendment breadth | `amend:true` lets any delegate of I amend any of I's claims within the content targets, across keys and grants; outside the targets `denied`. |
