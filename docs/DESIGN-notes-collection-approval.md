# Who must sign a collection edition?

Suppose a curator spots an error while the agent that usually proposes changes is offline. **Should a Commons reader accept the curator’s correction without the agent’s signature?** If yes, the agent’s signature is useful evidence about a proposal. If no, it is a condition of publication. Those policies look identical on a good day when both sign. They differ when someone disagrees, loses a key, or needs to make a correction alone.

This is a design note for maintainers of manually curated collections, not a change to the format. The first two workflows use existing `rc/2` signatures. The third is Brandon Curtis’s [co-signed grant proposal (#284)](https://github.com/research-common/research-commons/issues/284). It is not an implemented grant kind, and its author closed the issue as not pursued after this comparison; it stays here because the question it answers is the one a maintainer has to settle.

## One batch, three review decisions

The collection has one controller, the owner’s identity. Its current edition is E0. The agent proposes E1: **add A and B, remove C**. The edition body names the collection, E0 as predecessor, and the *full resulting membership*. The referenced research is already in the hub; selecting it for the collection is a separate act.

### 1. An unsigned proposal; the curator decides

The root gives a human-held curator key an `edition` grant for this collection. The agent has no such grant and can still sign its research. The root takes no part in routine review.

The agent opens a pull request with the proposed membership. The curator compares it to E0. To accept the batch, the curator signs E1 once as the identity’s delegate and merges the checked result. To keep C, the curator edits the proposal, reviews the new body and signs that instead. To decline, the curator closes the unsigned PR. A reader with the signed result can verify the identity’s endorsement; the edition need not say who suggested the change.

### 2. A signed proposal on a draft branch; the curator still decides

Use the same grants. The agent iterates in ordinary Git commits and, when ready for review, signs E1 **as its own key**, not as the owner’s identity. It puts that signed statement on the draft branch. A reader holding only this proposal and the base sees E1 as `unauthorized` and E0 as current. The agent’s signature is valid; its key is not a controller. That statement stays in the agent’s log for good and reads `unauthorized` in every view, whatever happens next. This is expected and harmless: `unauthorized` proposals accumulating in `show` are the record of what was proposed, not a fault in the hub.

To accept, the curator verifies the proposer’s key, predecessor and membership diff, then signs the **same edition body** under the curator grant. The statements have different signers and statement IDs but name one edition ID. Merge both statements. A reader with both can verify that the agent signed exactly the edition the curator endorsed, without relying on PR history. `show` on the collection lists both approvals under that one edition, which is the display to look for. Only the curator’s act authorized it; the signatures alone do not establish who signed first.

To keep C, the curator can publish the revised edition alone. Ask the agent to sign again only if its signature on the *revision* matters. To decline, withhold the curator signature. Closing the branch leaves E0 current but cannot erase a signed proposal from other copies. Keep one persistent signing log per key across branches; abandoning a Git branch is not a reason to rewind a signer’s log.

### 3. A paired grant; neither delegate decides alone (proposed)

Under #284, the root would issue **one** collection-scoped grant naming the agent key and the human-held key, each with its own inception, and requiring both. The agent would sign E1 as a delegate under that grant. Its act alone would not authorize E1. If the curator approved E1 under the **same grant**, the two acts would count as one approval by the identity. The reader would enforce that condition even if it never saw the PR.

If the curator wants to keep C, both must sign the revision: the agent’s act on E1 and the curator’s act on a different edition would authorize neither. Either delegate can decline by not signing. An unavailable agent therefore blocks an urgent human correction under the grant. This is also the gain: someone misusing the curator key alone could not authorize an edition under the grant. A parallel ordinary grant could still authorize one, and a compromised root could issue such a grant. The proposal also requires an older reader to treat the paired grant as unsupported, never as permission for either key alone.

## Choosing a policy

For a hub where **the agent proposes and the human has final editorial authority**, prefer a signed draft when the proposer’s signature should travel with the collection. Use an unsigned proposal when the curator’s endorsement is the only evidence readers need. Both protect against a stolen agent key approving an edition. Choose a mandatory pair only if readers should *reject* a human-only edition, not merely distinguish it from an agent-proposed one. A pair issued beside a solo curator grant does not do that: the agent key alone still authorizes nothing and the curator can still correct alone, which are exactly the properties of the signed draft, reached through a new grant kind. Use the pair alone or not at all.

Two nearby designs answer different questions:

- **Two controller subjects.** Existing rules can require a bare agent key *and* an identity. This pins the agent at the collection rather than in a grant. The other slot can be filled by any eligible delegate of the identity, not just one named human key. Do not give the bare-key controller a grant that also lets it fill the identity slot. Two ordinary delegates of the *same* identity fill only one subject slot.
- **Publish first, veto later.** Giving the agent ordinary edition authority lets readers accept its choice before the curator sees it. A later edition restoring the old membership does not erase the intervening authorized edition. If that edition replaced the controllers, the curator’s delegate may no longer be able to publish the correction. A root cut is not a substitute for editorial review.

## What to verify before relying on a branch workflow

Git distributes statements; it does not grant Commons authority. Review the exact base and proposal head using trusted tools, with signing keys outside CI. Check the predecessor, target, grant, signer log head and signing package. If those inputs move, review again rather than silently rebasing. After signing, verify the final head resolves to the intended current edition and membership. A passing `hub check` alone does not establish that. Once released, an edition signature is portable: closing the PR does not revoke it.

Disposable-key tests on `next` at commit `267ae4e` confirmed that a bare non-controller proposal left the predecessor current and that adding an eligible curator approval of the same body made the edition current. The [identity profile](DESIGN-notes-fixed-root-identity.md) (§§2.2, 5.2) and [controller tests](../internal/resolve/controllers_test.go) cover shared edition IDs and how subjects count. These results establish reader behavior, not a deployed signed-branch integration. Before adopting one, try acceptance, a revision that keeps C, rejection followed by later use of the agent’s log, and a moving base with the intended signing device and branch protections.
