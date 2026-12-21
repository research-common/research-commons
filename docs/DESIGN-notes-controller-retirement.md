# Can a former controller still change the history of a collection?

**Alternative A for [#345](https://github.com/research-common/research-commons/issues/345).
Design only. Mutually exclusive with [Alternative B, chain retirement](https://github.com/research-common/research-commons/pull/347).**
Choose at most one proposal. Here the reader authenticates a particular handoff.
In B the first valid terminal declaration in a specified public chain decides.
Neither result can override the other or serve as its fallback.

No implementation, new wire kind or change to ordinary verification. [L-23](KNOWN-LIMITS.md)
remains open. The question for review is whether a reader should be able to make one
explicit, durable trust decision at a handoff and keep using the same collection id.

## 1. Two failures after a successful handoff

Consider a collection G with one bare controller K. K approves H, an edition naming
an independent identity I as the new controller. A delegate of I approves S.

```text
G ── E1 ── E2 ── H ── S
     │           ↑    ↑
     └── X       K    I
```

The [proposed writer](https://github.com/research-common/research-commons/pull/344)
makes this handoff possible from the CLI. The existing reader already understands it
(C-id-28). H depends on K's approval **statement** A. The old rule authorizes H.
The new rule authorizes S. The following problems survive changing controllers.

| What a later holder of K signs | What a reader holding the evidence can see today |
|---|---|
| X on E1 from a copy without the retirement event, outside its kept history | X is `contested`. G can still have S as its unique current edition while `verify G` exits 3. |
| A hard revocation retaining only the log through K's approval of E2 | A stops counting. H and S are contested even without X. |
| A hard revocation keeping nothing | Every edition dependent on K's approval can become contested, including E1 and E2. |

Revocations intersect. A prior retirement, even a hard one keeping A, gives no
lower bound on what a later revocation can keep. A sibling event forked low can
also cut history. See [claims §4.1](DESIGN-notes-claims-model.md),
[the resolver](../internal/resolve/resolve.go) and
[the resource tests](../internal/resolve/resource_test.go).

**What was reproduced.** With disposable stores, the writer from #344 and the
reader at `9acf9885`, two collections each had three earlier editions, H and S.
A hard revocation keeping A allowed both collections to verify. A second hard
revocation with `--last-good none` on one key left all five editions of its
collection contested, exit 3. Every previously held statement was still there,
byte for byte. The other collection still verified. The L-23 probe in
[limits_test.go](../internal/cli/limits_test.go) covers the separate X case.

There are three different questions. Can I obtain the objects? Do their signatures
verify? Can I still rely on this path of approvals? Replicating every byte solves
the first problem and can reproduce the third failure everywhere. Conversely, a
reader missing a revocation may see a passing but incomplete view.

## 2. Where the extra authority comes from

Suppose K signs H naming I and H' naming J. Both proposed successors accept.
Interchange the owner and the thief. A new reader sees the same two histories.
Neither the signature of K nor a second signature from a party selected by K
distinguishes the worlds. A rule that lets the current controllers dismiss all
contrary evidence would let J certify its own takeover. Dismissing X alone would
also leave the second failure in §1 intact.

**Proposal.** Let a reader pin a specific handoff using a trust decision independent
of K. For an existing collection this could be a local decision made while the key
is secure, or a digest authenticated by an organization key the reader already
trusts for this purpose. A new reader needs that decision through an independent
channel. A digest offered only by the collection being checked is insufficient.
A Git tag, ordinary edition pin, first delivery, claimed signing date or number
of mirrors does not install the decision.

For future collections, genesis could instead commit to an independent retirement
authority and a quorum rule. Readers would need an authenticated genesis id and
explicit support for that profile. An authority first introduced by K at H cannot
supply this guarantee retroactively. Start with the local decision, which needs
no new signature kind and can be tested on existing stores.

## 3. What the reader pins

Limit the first version to a collection with a single bare K controlling every
edition before H and a linear edition history through H. Support an identity at H,
optionally with independent recovery subjects under an explicit rule. Exclude
multi-controller histories, merged edition histories, tasks and series from this
first version. Never drop a required approval to make a history fit.

A proposed **local** policy entry binds the following tuple. The labels below are
design notation, not fields accepted by the current CLI.

| Value | What it fixes |
|---|---|
| Profile version and G | Interpretation and the original collection genesis statement id |
| K and D | The retired signing key and its exact inception (sequence-zero statement id) |
| H and A | Handoff edition id and the particular bare approval statement by K |
| I and expected controller rule | Identity inception id, complete expected subject set and threshold, checked against H |
| B | Digest of the canonical evidence manifest described below |

The owner of the **existing reader policy** authorizes the tuple (claims I9).
Keep the policy and a rollback-resistant copy of its digest outside the store.
Allow one decision per G. Reject conflicting local entries. A received alternative
cannot replace, disable or conflict with an installed decision. Changing the
decision is an explicit local policy change with a new digest and audit record.

**Optional distribution by witnesses.** For a fleet of readers, the prior
policy could name four independent witnesses and require three signatures on
the same domain-separated tuple. Each witness verifies the enrollment checks
below and durably records one decision per G before signing. With at most
one equivocating witness, two sets of three overlap in at least two witnesses,
so one honest witness would have to sign twice for conflicting decisions to
pass. Two unreachable witnesses prevent new enrollment. Existing readers need
no online quorum to replay a stored decision. A single conflicting signature
is evidence to show, never a veto. Conflicting full certificates violate the
assumption and require independent review before a new enrollment. Never
auto-replace an installed pin. This optional service would need its own
encoding and review. It is not a requirement for local pinning.

**Evidence manifest.** Bind the profile, G, K, D, H, A, the new subjects and rule,
and a sorted, duplicate-free inventory of the complete evidence through A. Each
entry pairs a statement id with the SHA-256 digest of its canonical stored envelope
**including its signature**. Use strict JCS and a distinct versioned domain for B.
B is external to the manifest, avoiding a self-reference. Carry the envelopes
separately. For the single-key case require exactly A and the transitive closure
of its signed `prev` and `merges` links back to D, including G and every required
edition approval. Require G to be signed by K in this closure. Reject gaps,
unsupported dependencies, a different inception or any required authority outside
the closure. Do not infer ancestry from a sequence-number cutoff.

The closure can include many unrelated lines from the same key. Measure the
disclosure cost before sharing it. Use a bounded manifest with explicit object,
byte and traversal limits, not an unbounded array in an approval. Preserve the
manifest, signed envelopes and policy digest on independent media. Archive
member blobs and proofs separately. No member needs a new authorship signature.

**Enrollment.** Before trusting the pin, compare independent copies of the
history and check the full, ordinary view through H. Establish that A actually
counts, H is the expected authorized handoff, and K has no remaining authority.
Check a first successor S approved under the new rule, including an eligible
delegate of I distinct from K. Review the identity, delegate grants and recovery
subjects for independence from K. Different public keys alone cannot establish
independent custody. Record S as evidence of acceptance, not permanent approval
of S. Resolve known forks, contested predecessors and signs of earlier compromise
before enrollment. An already compromised K cannot bootstrap a trustworthy pin.

An offline reader importing a previously authenticated decision can replay §4
even if the full view has since deteriorated. Requiring the ordinary view to
pass again on every read would restore K's veto. A reader that missed enrollment
and has no independent source for the pin gets only the ordinary answer.

## 4. Verification under the pin

Expose a separate, explicitly selected collection check. Always retain the
ordinary result. Reuse the existing signature, log, authority and edition
evaluators with a defined evidence scope. Never modify the store or the global
key-event evaluator.

1. **Check the evidence.** Match the local tuple and B. Recompute ids, envelope
   digests, signatures, links and completeness of the closure. Replay it in
   isolation, including withdrawals and key events inside it. Verify the old
   controller rule at every step, the historical edition ids and signed member lists,
   and A's authorization of H. Require a unique authorized path from G to H
   with exactly the expected new authority and no K. Reject an invalid or
   contested handoff. The pin cannot repair a bad signature.
2. **Close the old path at H.** In this check only, preserve the replayed
   decisions through H. No other approval, withdrawal, rotation, revocation,
   alternate inception or fork signed by K can change them. Identify included
   evidence by commitment and ancestry, never by arrival order or `ts`. Report
   evidence outside the commitment, including a later claim that compromise
   preceded H. Such a claim merits independent review even though K alone
   cannot revoke the reader's decision.
3. **Evaluate successors live.** Start with H's exact id, authority and rule.
   Admit only paths whose **every** predecessor leads back to H without
   crossing into the old branch. A merge cannot import X as a second parent.
   Exclude K as a signer from the live authority calculation for G before
   counting approvals or uncertainty, including actor-bearing lines and
   withdrawals. Never let a proposal signed only by K wedge this check.
   Reuse ordinary rules for all other subjects, including grant cuts, root
   recovery, withdrawals, forks and merges. Recompute their authority on each
   read. A live fork above H still prevents a unique current edition.
4. **Keep K retired.** K must never be a required root, recovery signer,
   delegate or controller for the live path. Exclude approvals using K even
   if a separate grant later names it. If legitimate current authority adopts
   a rule that reintroduces K, stop with an explicit policy conflict. A mere
   unauthorized proposal naming K cannot trigger this. Supporting intentional
   reuse requires a different policy decision.
5. **Report both answers.** Name the policy digest, G, H, A, the preserved
   historical path, the live tip if any, and the ids and effects of excluded
   evidence. Keep ordinary `verify`, `fsck`, hub checks and their exits intact.
   An explicitly requested continuity check can succeed for S while ordinary
   verification reports a contested collection. Never turn those into one
   unqualified green result.

For example, after X arrives the ordinary result can be `current=S`,
`contested=[X]`, exit 3. A separate result can report “history through H
verified under policy P, successor S authorized, X excluded from this view”.
After a hard cutoff before A, the same scoped result must explicitly report
that ordinary verification disputes **H itself**. A consumer that needs
ordinary verification still sees a failure.

A missing pin when required, missing evidence, unknown profile, exhausted budget
or unresolved live authority cannot yield success. Distinguish these from
a bad signature, a mismatched digest and an excluded proposal. Never silently
fall back to a weaker policy. An implementation needs separate machine-readable
results for historical replay, live authority, ordinary verification and time
evidence. If the new authority fails, show the last preserved boundary and
the failure. Do not present H as a healthy live successor or restore K.

**Scope of the guarantee.** Given the same trusted policy, verified closure,
independent live authority and available evidence, adding statements signed
solely by K cannot change the preserved path or the authorized live tip.
It can change the ordinary verdict and disclosures. The guarantee concerns
collection authorization. It does not restore authorship, priority, task
credit, blob availability or execution trust. K's other collections keep their
normal rules. A denial of storage, compute or network access is outside the
guarantee. Index the bounded pinned evidence independently of unsolicited
history so an unrelated fork need not be traversed to replay it.

## 5. What an anchor can add

Suppose the owner retires K at R, a hard revocation keeping A, and obtains a
verified Bitcoin commitment before losing the key. That is useful if the
reader can authenticate the **signed** evidence and has an independent reason
to trust the exposure boundary. It can demonstrate that a particular signed
choice existed by a chain position. Today's rules still intersect R with a
later, stricter event. An anchor does not change that calculation.

There are two practical details.

- [Wire §3](DESIGN-notes-wire-format.md) excludes `sig` from a statement id.
  An id commitment alone dates the payload. Someone could commit a payload
  before possessing the key and supply the signature later. For evidence
  about possession, cover the signature bytes too.
- [Bitcoin time §1](DESIGN-notes-bitcoin-time.md) covers a signer's own log
  prefix. [The stamp writer](../internal/cli/cmd_anchor_stamp.go) checks for a
  retired key even on a dry run. After R, `anchor stamp` with K returned
  `key-already-retired` in the drill. Another key cannot simply name R as
  its own covered head.

**Proposed optional evidence.** Use a detached OpenTimestamps proof over a
separately domain-tagged commitment to B, R's statement id and the digest of
R's complete canonical signed envelope. Carry R and all intervening lines
needed to verify it. Require R to be a valid retirement by K for the pinned
lineage that preserves A and its required ancestry. Check the exact reason
and cutoff. A proof for one record cannot be reused for another handoff.
The proof is outside the committed bytes so anyone can obtain and upgrade
it without asking K to sign again. This is a proposed detached verifier,
not an existing Commons `anchors` statement. A revocation is optional for
the collection decision and can affect other uses of K globally.

For a reader that requires this proof, the **independent policy** must bind
the selected retirement record as well as B. Otherwise a holder of K could
offer a different R or withhold its proof to change which evidence the reader
checks. Store the expected commitment and the validated package together.
A proof upgrade may replace the proof, never the chosen commitment.

A reviewer can require a settled proof on the reader's validated chain
strictly before an independently trusted safe height. For example, if K
was known secure through height 900,000, a verified commitment at 899,900
supports accepting those exact bytes. A report that the loss was *discovered*
at 900,000 gives no such assurance. A commitment at 900,100 does not prove
the signer acted after the loss. Two upper bounds cannot establish the
order in which the signatures were made. Even two early commitments may
represent different choices. Never select authority by first arrival,
earliest block, calendar, miner time or a tie-break on ids (I10, I14).

Follow the existing Bitcoin verifier for network, chainwork, confirmations,
freshness, reorgs and reader-local receipts. A pending proof, missing header
chain or orphaned commitment cannot meet a required time check. If policy
requires continuing time evidence, report an indeterminate time check and
withhold success on loss of that evidence. If the anchor was evidence only
at enrollment, flag a later reorg for review without silently changing the
local pin. State which policy was applied.

**Two eclipses.** A Bitcoin header eclipse can mislead time verification.
A Commons peer can withhold the owner's package even from a reader with
perfect headers. The chain does not publish or recover the package. Replicate
the signed record and upgraded proof independently of the hub. Distribute
the expected digest out of band. A reader that knows the digest but lacks
the record must report missing evidence. A reader without either cannot
tell that the handoff was withheld. A pinned H also cannot establish that
a peer supplied the latest successor or every cut. State freshness separately.

## 6. Review cases before implementation

These are proposed acceptance tests, outside the active conformance registry.
Run each with shuffled delivery, duplicates, fresh and restored stores and
both signing algorithms. Compare results for the same policy and evidence.

| Case | Required observation |
|---|---|
| No policy, including a store carrying someone else's valid package | Existing results and exits unchanged. No enrollment by import. |
| H authorized, I advances to S | G, all earlier edition and approval ids, and member digests survive. No historical signing. |
| K signs X from E1, then a chain on X | Ordinary L-23 remains visible. The pinned path stays at S. |
| Soft retirement, later hard cutoff before A, `none`, low sibling, rival sequence zero | Ordinary reasons remain distinct. No change to the pinned path, in any delivery order. |
| K withdraws A or supplies a rival handoff to J | No effect on the installed pin. Without an independent decision neither handoff is selected by this profile. |
| Wrong G, D or A, substituted signature bytes, missing merge parent, unsatisfied old rule | No success. Distinguish substitution, missing evidence and invalid authorization. |
| Two authorized children of H, then a valid merge | Live fork is visible and blocks a unique tip until resolved. A merge through X cannot resolve it. |
| K claims to act for I or receives a grant, unrelated key submits a proposal naming K | No veto or authority from K. A legitimate rule reinstating K produces a policy conflict. |
| Successor grant cut, identity retirement, missing grant or recovery evidence | Re-evaluate live authority. Never freeze a delegate's eligibility or conceal loss of S. |
| Same K on another resource, or an authored claim loses standing | Only G's scoped authorization is preserved. Other answers follow ordinary rules. |
| Valid payload-only timestamp, pending proof, competing commitments, reorg, withheld package | No authority inferred. A required time check or missing package cannot pass on inadequate evidence. |

## 7. Relationship to upstream work and release boundaries

- [#100](https://github.com/research-common/research-commons/issues/100)
  considers recovery of a bare key, including inception commitments, anchors
  and reader pins. This proposal never recovers K or grants it new authority.
- [#285](https://github.com/research-common/research-commons/issues/285)
  and [#289](https://github.com/research-common/research-commons/pull/289)
  distinguish a root's cut of a delegate from a bare key's self-revocation.
  The independent decision here is the reader's. [#295](https://github.com/research-common/research-commons/issues/295)
  explains why the loss of an authorized successor must be visible.
- [#274](https://github.com/research-common/research-commons/issues/274)
  and the [recoverable-root design](DESIGN-notes-recoverable-root-identity.md)
  address a precommitted recovery authority for an identity. The legacy
  controller predates that identity. [Collection approval](DESIGN-notes-collection-approval.md)
  distinguishes an endorsement from the authority to decide.
- [Reader policy](READER-POLICY.md) is local and versioned. Its current
  schema is closed. Prototype with a separate versioned policy and explicit
  read operation. Do not insert a new field into `reader-policy-v1`, change
  the default resolver, relax hub gates or remove the L-23 probe. Under
  [the release rules](RELEASING.md), changing the meaning of existing frozen
  objects requires major-version review.

**Implementation sequence if accepted.** First publish disposable, signed
fixtures with both answers and the policy digests. Compare them with an
unmodified reader. Prototype an offline verifier before any automatic policy
distribution. Test that an older reader ignores the proposal and reports its
ordinary answer. Review detached proofs and witness distribution separately.

**Questions for review.** Is a separate, explicitly scoped answer useful to
consumers that must also report ordinary verification? Is an independent
digest pin sufficient for the first version, or should distribution require
a previously trusted witness quorum? Should a detached signed-record proof
be a separate proposal shared with #100? What limits on manifest bytes and
ancestry allow existing collections to enroll without exposing unrelated logs?
