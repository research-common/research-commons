# Retiring a bare controller with an Ethereum registry

**Alternative B for [#345](https://github.com/research-common/research-commons/issues/345).
Design only. Mutually exclusive with [Alternative A, the reader pin](https://github.com/research-common/research-commons/pull/346).**
Choose at most one proposal. A uses an independently authenticated decision about a
particular handoff. B uses the first valid terminal declaration in a specified public
chain. Neither result can override the other or serve as its fallback. The existing
[claims model](DESIGN-notes-claims-model.md) remains the baseline in both discussions.

**Recommendation.** If Commons adopts chain-ordered retirement, use an immutable
Ethereum registry. Keep Bitcoin with OpenTimestamps for timestamping. Retain
the Bitcoin marker design below as an alternative for readers prepared to
index blocks. This draft selects no deployment and changes no verification rule.

The deciding case is a new reader who knows only the signer and the collection.
A peer offers a genuine retirement preserving a handoff. Could a different
declaration have won earlier? What if the peer supplies no declaration at all?
An authenticated Ethereum state proof can answer both questions for a fixed
write-once registry. A Bitcoin inclusion proof establishes one occurrence.
Ruling out an earlier winner requires coverage of the intervening history.

The [prototype and fee study](chain-retirement-costs.md) prices six Ed25519
retirements at about $26 for full Ethereum records versus $2.40 for Bitcoin
markers at historical daily rates over one year. The added cost buys every
subsequent reader a direct lookup. The study did not measure the cost of
bootstrapping either chain.

## 1. What would change?

Today a reader intersects every in-force revocation of a bare key K (§4.1).
Even after K signs a hard revocation preserving its handoff to an identity, another
holder can sign a stricter revocation. Both verify. The second can remove the
handoff approval and leave all dependent editions contested. Separately, an old
branch can attract a disputed approval that blocks verification ([L-23](KNOWN-LIMITS.md)).
No bytes need be erased in either case.

**Proposal for discussion.** Let K make one irreversible choice of exactly which
signed history to keep. Make that choice publicly discoverable and verifiable
without an appointed witness, a trusted registry operator or a standing service
run by Commons. Any party can relay the signed declaration. Only the key can
authorize it. Once settled, the chain selects a single declaration for K. A later
holder cannot narrow the selected history, widen it or revive K in this profile.

This is a stronger use of a chain than [Bitcoin time](DESIGN-notes-bitcoin-time.md).
An ordinary timestamp bounds when something existed. Here the reader relies on
consensus to decide which of two validly signed instructions takes effect.
[Claims §§1.1 and 3](DESIGN-notes-claims-model.md) explicitly decline global order
and reserve time for priority (I10). Even though K signs the instruction, ordering
it can change which controller has authority. Treat this as a proposed exception
requiring maintainer agreement. Keep it out of default verification. Rejecting
both alternatives is a legitimate outcome.

### Why keep Bitcoin for timestamps?

For a known statement the question is narrower. Did this commitment exist
by a particular Bitcoin block? The existing
[Bitcoin time profile](DESIGN-notes-bitcoin-time.md) already checks a detached
proof against the reader's Bitcoin headers. [OpenTimestamps](https://opentimestamps.org/)
calendars can aggregate many submissions into one commitment and pay for the
transaction. A publisher can use a public calendar without funding a wallet.
A pending receipt is insufficient. Once upgraded, the proof travels with the
evidence and the reader can verify inclusion without trusting the calendar's
clock or searching for other submissions. One covered head can bound its own
signer's reachable log prefix. Each other signer needs its own evidence.

That is why Bitcoin remains preferable here. A new on-chain record for each
timestamp would add work without answering a question the existing proof
leaves open. Conversely, timestamping an ordinary revocation cannot give it
precedence over a conflicting one. It cannot establish the absence of an
earlier declaration or bind signature bytes omitted from a statement id.

Keep these checks independent. A reader can check Bitcoin time without
Ethereum, and Ethereum retirement requires no Bitcoin timestamp. Neither
result can repair the other's missing evidence. No bridge, conversion between
block heights or shared clock is required.

### A concrete history

| Event | Result under B once the owner's record settles |
|---|---|
| K controls G through E2 and approves H, installing identity I. A is K's approval statement for H. | Replay must show that the old rule authorized H. |
| I approves S. K signs a terminal declaration keeping the history through A. A relayer publishes it at chain position P. | After settlement the retirement is effective at P. S continues under I's live rules. |
| A copy of K signs a revocation keeping nothing or proposes an edition on E2. | Show both as excluded. Neither contributes authority or doubt in this view. |
| The holder backdates a statement to before P or publishes a second terminal declaration. | Same result. The retained set was fixed by the first declaration. |
| An eligible delegate of I is subsequently cut. | Apply the cut normally. S can still lose authorization independently of K. |

**If the thief wins first, the guarantee reverses.** A thief can seal an empty
history or a rival handoff. There is no owner override, administrator or recovery
by voting. The security assumption is that the owner controls K until the intended
record settles and has checked the winning bytes. Submission to a mempool gives
no guarantee. Censorship, reordering and a compromise during the wait matter.
Use this for planned retirement while K is still secure.

## 2. The rule a reader selects

An explicit, versioned profile fixes **one** network, starting point, encoding,
validation rules and settlement policy for retirement. The Bitcoin and Ethereum
retirement designs are mutually exclusive. Select one before use. Never compare
a Bitcoin height with an Ethereum timestamp or accept whichever proof a peer
supplies. Readers using different profiles might disagree. Report the profile
and the exact chain reference. A future genesis could name a profile. A collection
that already exists cannot force a reader to adopt one through a new message from K.

Use the key's canonical algorithm and public signer as the unique lookup key
within that profile. Do **not** index separately by inception, collection, grant,
nonce or proposed successor. A rival sequence-zero line must not create a second
slot. This retires the key across all of its bare controller roles under B.
An owner sharing a key between collections cannot retire it for just one. Review
all affected roles before release. Never give this operation an innocuous rotation
label in a signing device.

The first implementation would answer a specific question about **bare collection
authority**. Retirement makes every new use of K in that capacity inert. It does
not prevent signing, erase bytes, change other readers or automatically close any
identity grant. Use independent keys for the successor and cut existing grants.
Extending retirement to authorship, observation, tasks, identity roots or recovery
keys would require a separate review of their rules. A global key switch affecting
those uses is outside this initial proposal.

## 3. One self-contained terminal instruction

The record is a new, explicitly signed operation. Do not turn an old revocation
into an irrevocable instruction merely because someone put it on a chain.
The following fields still need a final byte encoding.

| Signed field | Purpose |
|---|---|
| Operation, version and chain domain | Distinguish permanent retirement from ordinary revocation. Bind the network genesis, profile and activation point, and the registry address and code identity where applicable. |
| K | Exact Commons signer and algorithm. Verify using the Commons acceptance rules. |
| D | Exact inception id of the retained key log, or the reserved empty value for `none`. |
| L or `none` | Last retained **statement id**, inclusive, or the explicit decision to retain no authority. Never an edition id, sequence number or date. |
| M | Commitment to the complete canonical **signed** history through L, or the defined empty value for `none`. |
| R | Digest of the complete signed hard revocation for ordinary readers, with the same K and cutoff. |

K signs all these fields in a distinct domain, including the irreversible action.
The carrier must authenticate the instruction without fetching a Commons file.
For example, the owner can prepare an ordinary hard revocation R after its final
approval A, with L = A, and authorize the chain record in the same reviewed
ceremony before releasing either. R is outside M. The terminal signature is
detached, so no step needs an `anchors` line from an already retired key.
An existing `revoke --last-good` invocation alone does not create a terminal declaration.
Publish R for ordinary readers, whose intersection rule remains in effect.

For a nonempty history, M commits to a domain-separated canonical manifest of
pairs (statement id, digest of canonical envelope including signature), sorted by
id and duplicate-free. Include exactly L and every same-key ancestor reached by
`prev` and `merges` back to D. The [ordinary id](DESIGN-notes-wire-format.md)
excludes the signature, so a commitment to ids alone would permit signing a
previously committed payload after retirement. Validate all signatures, links,
genesis and approval rules on replay. Check R's signature, cutoff, ancestry and
consistency with the retained set. For `none`, no branch survives, even if another
inception is presented.

**Separate deciding the slot from replay.** A record qualifies for the slot
only by its complete on-chain encoding, domain, field shape and valid K signature.
Invalid signatures and other domains cannot consume the slot. A qualifying record
is terminal even if the signer chose an unavailable or inconsistent manifest.
Then K is retired, but the claimed history cannot be certified. Never skip to
a later record because a peer withheld the first one's supporting files. In
particular, a bare hash of an unpublished authorization is insufficient to
reserve a key. A broken ceremony can be irreversible.

## 4. What proves which instruction won?

### Ethereum (recommended)

Pin the network genesis and chain id, activation point, registry address,
immutable runtime code hash, storage layout and initially empty state for
each supported algorithm. Review the deployment and its invariants before
adopting that profile. No proxy, administrator, external verifier under an
operator's control, reset, deletion or path to overwrite a record. Never
let the submitter select the verifier. A new version must preserve every
existing decision and prevent a signer from acquiring a second empty slot.

#### Authorize once, let anyone pay

The contract checks the domain, field shape and K's signature before writing
to an empty slot. The first successful write in finalized execution order
decides. A relayer can copy a request or decline to publish it. Changing its
cutoff invalidates the signature. Use the same check when an Ethereum-compatible
signer submits directly. Separate fee payment preserves the
[key custody guidance](DESIGN-notes-wire-format.md#41-key-generation-and-custody-guidance)
and lets an Ed25519 holder retire without a funded Ethereum account. Public
submission can link payer and signer. Batching links signers and one failed
write can revert an entire atomic batch.

- **EIP-191 secp256k1.** Verify the signed retirement using address recovery,
  reject zero or mismatched addresses and require the canonical stored
  signature form. Normalize equivalent valid encodings before submission.
- **Ed25519.** Verify the actual Commons key and the
  [pinned checks](DESIGN-notes-wire-format.md#4-signature-scheme) on both
  points. A local Solidity prototype used SHA-512 and modular exponentiation.
  Enabling this path requires independent review, differential testing and
  gas bounds for valid inputs.
- **Future keys.** Keep Commons signing support independent of retirement
  support. A dedicated precompile can lower costs. Without one a verifier
  may still fit in the EVM, as the Ed25519 experiment shows. Code size,
  gas limits and future repricing can make a verifier impractical. Require
  one reviewed mapping from signer to registry, including any aliases, before
  enabling an algorithm. Until then report unsupported.

#### What a reader obtains

The prototype exposes `is_revoked(address)` for secp256k1 and
`is_revoked(bytes32)` for Ed25519. Each reports whether the corresponding
registry has a record at the queried block. Both keep and `none` return true.
False says nothing about ordinary revocations, grants or present authorization.
A client unable to verify the answer must show **unknown**.

Use the full signed record. The prototype's seven storage words hold the
block height, mode and recovery byte packed together, D, L, M, the digest of R
and the two signature halves. An explicit mode distinguishes absence from
`none`. Reserve empty encodings for D, L and M when retaining nothing.
The reader can recover the decision from state even if transaction history
is unavailable. A digest alone saves space but makes even the cutoff depend
on finding the preimage. Publishing calldata or an event alone leaves the
earliest valid declaration to be discovered by a scan.

At a sufficiently fresh finalized execution state root, verify account and
storage proofs for the pinned registry and exact key. Check the code hash,
decode the record and recheck the terminal signature. A peer can supply
[EIP-1186 proofs](https://eips.ethereum.org/EIPS/eip-1186), including proof
of absence. Independently authenticate the root. An RPC server saying
“finalized” cannot do that for the reader. Refresh negative results. A
positive proof can be retained while the finalized ancestry and write-once
invariant hold. Verify transaction inclusion and effect separately if claiming
an exact transaction position. The stored decision alone supplies no
wall-clock time of signing.

#### What trust does Ethereum add?

A new or long-offline consensus client needs a recent, independently
authenticated [weak-subjectivity checkpoint](https://ethereum.org/developers/docs/consensus-mechanisms/pos/weak-subjectivity/).
For readers already following finalized Ethereum through a maintained node,
we consider this a manageable bootstrap requirement. Those readers can reuse
their verified view for every key. Nobody has to vouch for individual handoffs.

The assumption matters most for a fresh or isolated reader given both a
checkpoint and a purportedly empty slot by the same untrusted party.
Obtain the checkpoint independently, disclose its source and age, and report
the block and freshness policy. If the reader cannot establish a current
view or observes conflicting finality, leave current status unresolved.
Readers unwilling to take on that bootstrap assumption may prefer the
Bitcoin alternative at profile selection time.

### Bitcoin: scan for a marker, once for all keys

For the Bitcoin alternative, scan once for all keys. There is a useful precedent in
[Open Assets colored coins](https://github.com/OpenAssets/open-assets-protocol/blob/master/specification.mediawiki#marker-output):
a recognizable marker output identifies a transaction for a second set of
rules. [Omni Class C](https://github.com/OmniLayer/spec/blob/master/OmniSpecification.adoc)
also carries a tagged payload. Our reader need not trace colored balances or
resolve prior outputs. Each retirement can be checked from one output.

#### Where does the scan start?

**Fix activation height F in the profile.** Define records below F as ineligible
for all keys. A reader can therefore start at F, inclusive, even for a Commons
key created years earlier. This is a new operation. No ordinary revocation
before F is automatically a terminal declaration. F must be fixed before
activation and shared by all implementations, never supplied by the person
presenting a retirement. Domain separation binds F and the network genesis.
A later software release cannot restart scanning at a more convenient F and
thereby reopen retired slots.

There is no trusted birthday for a bare K. In `9acf9885`,
[`key new`](../internal/cli/cmd_key.go) writes the key file. Sequence zero
is the first signed log entry. Its `ts` is self-declared. The separate
[`anchor stamp` command](../internal/cli/cmd_anchor_stamp.go) can commit
a log head to OpenTimestamps. A verified anchor on sequence zero supplies
an **upper bound** on the payload's existence. A scan shortcut needs a
**lower bound** on the first possible qualifying retirement. For example,
K could sign a retirement at F+10 and someone could anchor an inception
at F+100. Starting at F+100 misses the winning record. A different sequence
zero is also possible for the same K ([#100](https://github.com/research-common/research-commons/issues/100)).
No birthday setup step is needed or sufficient for this key-wide design.

A future **inception-scoped** scheme could require the inception to commit
to a recent Bitcoin block hash and require every retirement for that slot
to reference that exact inception, with an explicit minimum eligible height.
A reader starting from an independently fixed inception could skip older
blocks for that slot. A rival inception would then name another slot, losing
the key-wide guarantee. Do not apply this optimization to a bare key or
silently convert an existing collection to that scheme.

#### What is in the output?

One candidate for feasibility testing is a zero-value output with exactly
`OP_RETURN OP_PUSHDATA1 <length> <payload>`. No fragments, trailing data,
script execution or substring searches. Check each output separately.
The network domain is supplied by the fixed profile and covered by the
signature. The following byte budget assumes provisional tags.

| Payload component | Ed25519 | EIP-191 |
|---|---:|---:|
| Magic (8), version, algorithm, keep/none flag | 11 | 11 |
| Raw signer | 32 | 20 |
| D, L, M and digest of R, 32 bytes each | 128 | 128 |
| Signature | 64 | 65 |
| Total payload bytes | 235 | 224 |
| Serialized output bytes including script framing, length and value | 247 | 236 |

Use fixed empty-field encodings with the explicit `none` flag. The original
signed material still travels off chain for replay. These sizes exclude funding inputs and change. They exceed the historical 83-byte script
policy. [Bitcoin Core 30.0](https://bitcoincore.org/en/releases/30.0/) raised
the default data-carrier limit and permits multiple marker outputs by default.
See the [transaction size and fee estimates](chain-retirement-costs.md).
Relay and mining policies can differ. Test propagation and cost before
committing to the layout. Bitcoin validates the transaction. Commons readers
validate the embedded signature.

#### Reference scan and storage

1. Use a locally validated Bitcoin chain. Read every block in active-chain
   order from F, checking height, hash and parent continuity. For example,
   stream decoded raw blocks from a local node's
   [`getblock` with verbosity 0](https://bitcoincore.org/en/doc/30.0.0/rpc/blockchain/getblock/).
   Parse transaction boundaries, including witness serialization. Inspect
   output scripts only. No transaction-id lookup index is needed.
2. Walk every transaction and output in block order. Check length, magic,
   version, algorithm, field encoding and domain before expensive signature
   verification. The earliest qualifying tuple of **height, transaction
   index and output index** wins per K. Invalid earlier markers cannot
   reserve a key. Ignore transaction arrival time, miner time and mempool
   order. Deterministic handling of two outputs in one transaction matters.
3. Persist a local index from canonical signer to first valid record and
   position. Commit the block cursor (height and hash), changes and undo
   data atomically. Index all keys in one pass. Persist coverage even for
   blocks with no hits. On restart check the cursor against the validated
   chain. Rewind disconnected blocks to the common ancestor and replay.
   Rebuild if undo data is insufficient. A gap, parser failure or exhausted
   budget stops coverage before the affected block. Never skip candidates
   on overload.
4. Report a candidate as pending until the required confirmation depth.
   Recheck chainwork, settlement and freshness under the chosen policy.
   If a reorg removes the winner, invalidate its receipt and recompute.
   Expose the changed result. Bitcoin settlement is probabilistic.
5. A single-key reader may stop scanning bodies at the first valid record
   once its position and continued settlement are verified. Absence requires
   complete coverage through the stated tip. A node pruning as it goes can
   maintain the index during validation. A reader starting after pruning
   needs the missing blocks or a locally verified index covering them.

**Cost model.** For N blocks since F, initial indexing work is linear in
the bytes scanned plus signature checks for candidate markers. Updates read
only new or replaced blocks. Retain winners, coverage and rollback data,
not a second copy of all transactions. At an illustrative 144 blocks per
day, a year has 52,560 blocks. [BIP 141](https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#block-size)
bounds each block at 4,000,000 weight units, so at that count the loose
upper bounds are 210.24 GB serialized including witness and 52.56 GB for
base serialization, in decimal units. Actual traffic can be much lower. Raw JSON-RPC hex and protocol overhead cost extra. F bounds the
Commons scan. Independently validating Bitcoin adds separate costs.
Benchmark a cold scan, incremental sync, reorg replay, malformed marker
floods and disk use on commodity hardware before deciding.

A [Merkle branch](https://developer.bitcoin.org/devguide/block_chain.html)
can prove inclusion of a later record while hiding the winner. A hosted
index can supply hints. Its replies cannot establish completeness.
[BIP 158 basic filters](https://github.com/bitcoin/bips/blob/master/bip-0158.mediawiki)
omit scripts beginning with `OP_RETURN`. The existing Commons header database
alone cannot do the scan. A new reader has to verify coverage or explicitly
report that it cannot establish priority.

## 5. Enforcing the boundary

**At P** means that the record takes effect at its canonical chain position once
settled. It does not mean comparing the `ts` of an off-chain statement with a block
timestamp. A thief can backdate a statement. An honest signature made before P
but omitted from the chosen history is also outside it. The operation permanently
selects a history, with the attendant risk of losing genuine approvals.

1. Report the chain domain, verification assumptions, evaluated block and
   settlement state. Distinguish no record through a verified position, a
   pending record, a settled record, and incomplete or stale evidence. A reader
   requiring retirement cannot pass on any of the first two or the last.
2. Once a record settles, reconstruct M and check R. For an empty choice, no
   prior K approval counts. Otherwise replay the exact retained statements,
   including key events inside that history. Cross-check G, H and A against
   the old controller rule. A signature alone cannot make H authorized.
   A handoff cut out by L is lost. Do not infer that the claimed successor
   was installed.
3. For this result, K contributes only its retained historical approvals.
   Exclude every other K statement before computing votes or doubt, including
   sibling approvals, withdrawals, rotations, rival inceptions and later
   revocations. Otherwise the historical veto returns. Preserve all evidence
   for inspection. A grant to K cannot provide an independent replacement for
   K. Require independent successor authority and exclude K as a live signer
   in the protected collection, including through an actor envelope.
4. Resolve successors under their actual controllers. Preserve live grant
   cuts, identity recovery, quorum rules, unresolved authority and real forks
   among surviving subjects. Never elect a replacement if the cutoff leaves
   no controller able to act.
5. Show the ordinary Commons result beside the chain-scoped result, the exact
   rule and differing evidence. An unrecognized profile, missing required
   evidence or a failed check cannot silently downgrade to another mechanism.
   Report a previously observed settlement that disappears on revalidation.
   Older clients retain today's answers. No implicit network use.

**A consequential trade.** A valid ordinary revocation could have been signed
before P but omitted from M. There is no reliable way to distinguish it from a
backdated revocation after P. In B the winning declaration supersedes all such
outside events, even a genuine stricter warning. Thus a compromised key that
wins publication can make previously disputed approvals count in this view.
Requiring every off-chain revocation to keep its veto would defeat retirement.
If that trade is unacceptable, do not adopt this rule. Never describe the chain
as proof that the selected history was honest.

**Availability.** Mirror the evidence manifest, historical envelopes, R, member
blobs and proofs. The chain supplies a discoverable decision. The archive remains off chain.
A reader with a valid record but missing files can establish retirement without
being able to verify the history. An eclipsed reader may see an old chain or
an incomplete transaction history. Require explicit freshness and completeness
checks for absence. Never equate a missing RPC response with an empty slot.
An offline proof speaks only about its stated chain view.

## 6. What remains to be decided?

| Question | Bitcoin record | Ethereum storage |
|---|---|---|
| What establishes priority? | Complete scan in validated chain order | Signature check and write-once invariant in finalized execution |
| What must a new reader obtain? | Block coverage from activation or an independently verifiable equivalent | Authenticated finalized root, contract identity, code and storage proofs |
| How does K authenticate? | Reader verifies the embedded Commons signature | Contract verifies it before the first write, reader checks the decision |
| Principal prototype risk | Completeness, relay and scanning cost | Exact Ed25519 compatibility, gas, immutable code and consensus bootstrap |

**Proposed tests before any production writer.** Use disposable fixtures and
local chains. No public-chain publication is requested.

- Replay the same handoff with a later `none`, a sibling below A, an alternate
  inception, a backdated withdrawal and different arrival orders. The protected
  history stays fixed. The ordinary result still discloses conflicts.
- Reverse the order of the owner's and thief's valid records. In each case the
  first qualifying record wins, including two in one block. Replay on a different
  chain or contract fails. A third party relaying the same signed choice changes
  nothing. An invalid or unsigned earlier record cannot occupy the slot.
- Withhold the first Bitcoin transaction while supplying a valid inclusion proof
  for the second. Reject incomplete coverage. Test orphaned blocks, rollback
  across activation, records at F−1 and F, late inception anchors, competing
  outputs, crash recovery, pruned gaps and malformed encodings.
- Supply a genuine Ethereum proof against a wrong root, stale empty state, wrong
  code, alternate deployment or wrong key slot. Require rejection. Test absence,
  a stored empty-history decision, concurrent writes and attempted overwrites.
- Withhold R or part of M, substitute signature bytes, exhaust a verification
  budget, replay a revoked grant and deliver a real successor fork. None can
  yield an unqualified success. Exercise old readers with unchanged fixtures.

**Next experiment.** Rehearse an end-to-end Ethereum handoff on a disposable
chain, including an independently bootstrapped reader, missing evidence and
a competing declaration. The [local study](chain-retirement-costs.md) tested
contract writes and proofs against local roots. It did not implement a
Commons reader or authenticate production consensus. Compare cold-start and
incremental reader costs against the Bitcoin scan before standardizing either.

**Review request.** Is this narrow use of consensus compatible with I10, or
does selecting the surviving authority cross a deliberate boundary? Would the
project accept a key-wide retirement across bare controller roles? Can either
chain be verified cheaply enough by a new reader without a trusted indexer?
Which failure is preferable if the key is stolen before publication?

Related work includes [bare-key recovery #100](https://github.com/research-common/research-commons/issues/100),
[delegated cuts #289](https://github.com/research-common/research-commons/pull/289)
and [in-place migration #344](https://github.com/research-common/research-commons/pull/344).
This proposal leaves L-23 open. Changing the meaning of existing frozen objects
would require [major-version review](RELEASING.md). Adopting a profile,
deploying a registry or changing the default resolver would each require a
separate decision.
