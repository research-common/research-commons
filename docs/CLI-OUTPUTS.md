# Command-line outputs

Generated from `internal/cli` (`exit.go`, `vocab.go`) by `RC_UPDATE_DOCS=1 go test -run TestOutputsDoc ./internal/cli`.
Do not edit by hand: a test fails when this file and the code differ. `commons help exits` and
`commons help outputs` print the same tables.

Errors are RFC 9457 problem-details objects (`type`, `title`, `detail`, `class`, `scope`, `committed`,
`next`, `exit`; peer-supplied text only in `peer_text`). Types are `urn:research-commons:problem:<slug>`.

Platforms: Linux and macOS. Windows is not supported: the tool does not build for it.

Stability: the `--json` output is not part of the format freeze. It carries no `schema` member yet, and may change when one is added.

Signed fields beside the disclosures: `show`, `list`, `verify` and `explain` of a blob add a `declared_fields` member (an object, empty when nothing is declared) with the signed `authored` fields that are not disclosures: `type`, `description`, `attribution`, `comparator`, `supersedes` and `extends`. Each present field has a `state` token, the default `value` and its `signers`, and `rivals` (signer, statement and value of a claimant outside the default unit); a field with no default has `values` instead, every signed value with its signer and statement. The text output prints the block and, on the licence's lines, the attribution. `supersedes` and `extends` describe the statement's own blob only; the blob they name is not marked superseded. Members were only added.

Identity profile: `identity new` prints `profile` and `custody`, and `recovery_commitment` for a `recoverable-root-v1` identity; `show` of a valid identity inception adds an `identity` member with `profile`, `custody` and, for `recoverable-root-v1`, `recovery_commitment` and `warnings` when the key behind the commitment has a line in the store. `identity new` of a `recoverable-root-v1` identity also prints `check_recovery`, which names the `recovery check` command for the new identity. `warnings` and `notes` are separate members, each a list of texts: a warning says something is wrong or will not do what was asked and wants action (a key that can never recover, a grant a handover will void, a commitment another identity already uses); a note is state to know that asks for nothing (a recovery by the key is held and its handover completes it, the key is spent). A command prints `notes` only where this page or its help says so (`show` of an identity inception, `recovery check`), so a script may treat any `warnings` as a reason to stop and read. The custody text of a `recoverable-root-v1` identity never says the identity has no recovery.

Root generations: `show` of a `recoverable-root-v1` identity's inception adds `root_generations` when a recovery has replaced its root, closed it or retired it, or when a handover of its root cannot be judged here; an identity no recovery has touched and a `fixed-root-v1` identity do not have the member. It holds `identity`, `generations` (oldest first; each with `generation`, `root`, `first_line`, and for a replaced or closing root `replaced_by`, the handover, and `last_good`) and `reading`. Each generation has a `meaning`, a text that opens with one of `replaced:`, `closed:`, `in force:`, `retired for good:`, `not established here:` or `not read further:` and then says what follows for that root's lines, grants and cuts. `show <key>` adds `root_of` for a key that is or was such a root (its own generation, with `identity` and `reading`), and for a key whose first line is an `identity_succession` that no handover held here names (`identity`, `offered_by`, and a `meaning` that opens `offered:`: the key is no root and is dedicated all the same). These members are texts and ids, not state tokens: the identity's answer for an act is still the act's `eligible`, `denied` or `unknown`. They are the reading of the statements held, as every identity answer is.

## Exit codes

| exit | name | meaning |
|---|---|---|
| 0 | ok | the requested operation succeeded; for verify, checked and passed. Not a claim that everything referenced is valid |
| 1 | checked and wrong | a check ran to completion and found something wrong: verify's comparison disagreed, a gate (hub check, pull) refused at least one object, fsck made a fatal finding, or a writer refused a request its check over the statements held decided (a rule the publisher named failing its bytes; a revocation that would undo itself), so holding more statements would not change the answer. What a gate admitted beside a refusal is still committed (pull) and said so |
| 2 | did not start | the invocation or the reader's own configuration could not be acted on: unknown option, malformed argument, unreadable or unparseable policy, no store. Nothing ran and nothing was committed |
| 3 | could not check | contested, unknown, unchecked, unpinned, unsupported, an optional capability not configured, a reader limit, or a failure after work started |
| 4 | nothing to re-run | the derivation names an input it did not pin |
| 5 | environment mismatch | the declared environment differs from, or is not available in, the one that ran |

## State tokens

A statement's `body` printed by `show` or `explain` is the signer's JSON, rendered inert: member names inside it
are not token members, whatever they are called.

JSON members carrying tokens: `authorship`, `role`, `state`, `grade`, `step`, `quality`, `time_state`, `status`, `line`, `counted`, `labels`, `bytes`, `causes`, `store_state`, `what`, `verdict`, `class`, `status_scope`, `change`, `answer`.

| token | kind | meaning |
|---|---|---|
| `no authorship claim` | authorship | no counted authored statement for the blob is held |
| `sole author` | authorship | one claimant unit of one key |
| `derived` | authorship | one derivation group of two or more keys; priority is not computed within it |
| `default author` | authorship | several claimant units; one is strictly earliest at a quality this reader verified |
| `contested` | authorship | several claimants (or several values of one field) and none is the default; every claimant is listed. For an edition: authorized only if approvals a key event doubts are counted, or built on an edition that is; never current, authorizes nothing. On a gate (pull, hub check, push) a label on an admitted authored whose blob is contested over the evaluated set; a label only, admission and exit are unchanged |
| `within statements you hold` | scope | every status of the view is computed from the statements this reader holds; nothing is claimed about statements it never received |
| `within this hub` | scope | every status of the view is computed from one hub's own holdings only |
| `author` | role | the only claimant unit |
| `derivers` | role | the keys of the one derivation group |
| `later claimant` | role | a claimant after the default author; never shown as proven later |
| `claimant` | role | a claimant of a contested blob |
| `default` | field | the field's value from the default unit, agreed by its signers |
| `undeclared` | field | no claimant declared the field; for pre-registration, not the same as exploratory |
| `unknown` | field | for a licence: none declared, or a declared value that is not an SPDX license expression (the reason is printed beside it); never read as open (C-core-67); elsewhere: nothing held establishes it. A parsed licence is shown as written with `syntax valid; identifiers not checked against the SPDX License List` and, per `LicenseRef-`, `cited (text held)`, `cited (text not held)`, `cited (location only, unverified)` or `cited (no source)`; the tool ships no licence list |
| `no default (authorship contested)` | field | authorship is contested, so no claimant's value is the default |
| `no default (reader's selection not met)` | field | the reader's authorship-declaration selection for the blob is not met, so no claimant's value is the default and no other declaration is substituted |
| `met` | selection | the reader's selection names held, eligible statements, and only those are read |
| `not met: statement not held` | selection | the pinned statement is not held; no other statement is substituted |
| `not met: statement ineligible` | selection | the pinned statement is held but cannot serve the selection (why is printed beside it); no other statement is substituted |
| `not met: no eligible current claim of the principal` | selection | the followed key or identity has no eligible current claim on the content |
| `not met: the principal's current claims disagree` | selection | the followed principal has several current claims that disagree; none is preferred |
| `unknown (identity profile not active)` | selection | the policy names an identity and this reader evaluates no identity actors; no key is followed in its place |
| `unknown (identity eligibility not established)` | selection | a claim may act for the named identity but the statements held cannot establish it; no other claim is substituted |
| `T0` | grade | byte-identical re-derivation |
| `T1` | grade | re-derivation matched under the named comparator, run by this reader |
| `T2` | grade | task-level replication |
| `no derivation (no provenance)` | grade | the blob declares no provenance, so it is a leaf, not a derivation step |
| `not re-derived` | grade | a derivation nobody else re-ran; unchecked until a second run or the reader's re-run |
| `identical bytes (protocol workflow)` | grade | identical bytes under a protocol workflow: consistent with a re-run and with a copy, evidence of neither |
| `diverged` | grade | a comparison ran to completion and the outputs disagree |
| `unchecked` | grade | the check could not run (no comparator, no backend, a limit); never a pass. Also a rule evaluation that could not decide, a departure check with no structured count (or none for a declared group) to compare, and a series boundary comparison with no declaration, no segments or a boundary the members' finality does not settle (a declaration later than the bound it still allows is `flagged`) |
| `not comparable` | grade | the comparator could not compare the outputs. Also a departure check whose delivered sampling unit differs from the declared one (never converted), and a series boundary whose declared unit differs from the members' computed one, or whose run labels carry no order (never converted) |
| `observation (not a tier)` | grade | the blob is an observation; observations carry no tier |
| `no statement held` | grade | this reader holds no statement about the blob or id |
| `ok` | rule | a rule evaluation that passed |
| `fail` | rule | a rule evaluation that failed |
| `conforms` | departure | a departure check: the delivered sampling meets the declared n (every declared group, where groups are declared) |
| `departed` | departure | a departure check: the delivered sampling is below the declared n (the group is named); a disclosure beside the result, not a failed rule, and it never moves the grade |
| `agrees` | series boundary | a series boundary comparison: the declared frozen_before is no later than the boundary the members' finality rules compute; where that boundary rests on states the members asserted at capture it is shown `as captured, not re-checked` (or `as held`), never confirmed (I4) |
| `flagged` | series boundary | a series boundary comparison: the declared frozen_before is later than the boundary the members' finality rules compute (or later than the bound they still allow); a disclosure beside the edition, which stays valid, and what it costs is the reader's freeze policy |
| `none` | time | no counting anchor covers the statement |
| `local` | time | an anchor this reader did not verify; self-declared, orders nothing |
| `bitcoin` | time | an anchor whose proof this reader verified against block evidence it trusts |
| `verified` | time | the proof verified against the reader's chain view |
| `verified-historical` | time | verified against an old view at less than the settled depth; priority not computed from it |
| `pending` | time | only calendar attestations; a calendar's promise grants nothing. For an edition: approved by controllers of every predecessor, not yet enough for one predecessor's rule |
| `insufficient-confirmations` | time | below the reader's confirmation policy |
| `missing-proof` | time | the proof blob is not held here (never fetched) |
| `invalid-proof` | time | the proof does not commit to the covered statement |
| `invalid-anchor` | time | the anchors statement itself is unusable |
| `unknown-height` | time | the attested height is not in the reader's chain view |
| `orphaned` | time | the attested block is not on the accepted chain |
| `stale-chain` | time | the reader's chain view is not fresh under its policy |
| `backend-unconfigured` | time | no chain backend is configured, so no bound is verified; a state, not a failed invocation (exit 3). commons anchor headers sync --from <file> configures one |
| `backend-unavailable` | time | the configured chain backend could not be read, or its header database is not trusted (commons anchor status names why) |
| `unsupported` | time | a proof format, attestation, rc major, alg or critical extension this reader does not implement |
| `refused` | time | an anchor refused under a limit of this reader; as a gate verdict, an object not admitted, with its class, reason and narrowest next step named |
| `valid` | statement | signature verified and every rule this reader implements passed |
| `unknown kind` | statement | a validly signed statement of a kind the format does not list; granted nothing |
| `invalid statement` | statement | a statement whose signature verified and that breaks a rule of the identity profile (rc/2): kept as evidence, counted toward nothing, never read as its key's |
| `chained` | line | the line reaches its log's first line through prev and merges |
| `detached` | line | a predecessor is not held; shown, attributed, counted toward nothing. For an edition: every approval is on a detached line; shown, not evaluated |
| `counted` | statement | chained, verified, understood and not excluded by a key event; for an identity statement, its actor eligible for the identity it names (its key's status shown beside it, not applied) |
| `not counted` | statement | held and shown, counted toward nothing (the reason is named) |
| `eligible` | actor | the statement's signer acts for the identity it names under the grant it names, on the evidence held |
| `denied` | actor | the held evidence shows the signer does not act for that identity (the reason is named); for a grant, no act under it can count (the root retired, the grant or a cut of it is invalid) |
| `open` | grant | the grant is valid on its identity's lineage and no cut of it is held: an act under it may count (each act is still judged on its own) |
| `cut at last_good` | grant | the root cut the grant keeping the delegate's acts through last_good (named beside it); acts outside that history count toward nothing for the identity |
| `cut null` | grant | the root cut the grant keeping nothing: no act under it counts for the identity |
| `no key event` | bare key | no rotate_key or revoke_key of the key is in force: its bare-key lines count by the usual rules |
| `self-revoked` | bare key | the key's own rotate_key or revoke_key is in force: its bare-key lines after it do not count (each event's effect is named); it closes no grant naming the key |
| `retained` | line | an unverified line kept and not placed |
| `FORK` | line | two lines of one key's log from one sequence point, not yet merged; for a resource, two authorized editions with one predecessor and no merge: no edition is current |
| `merged` | line | a fork of one key's log that has cleared: a later line of the key names every other tip, so every branch is in its history; both branches stay and count |
| `retracted` | label | the author signed a retraction; display only, the bytes may still be served |
| `held here` | bytes | this store holds the blob's bytes and they hash correctly when read |
| `not held here` | bytes | this store does not hold the blob's bytes |
| `fetched-and-verified` | fetch | the bytes were fetched from a location and installed after the size and full-hash check; equivalent to a blob from a package |
| `unavailable (not held locally)` | fetch | not held here and no held holds names a location for it |
| `unavailable (holder's word)` | fetch | a holder said the bytes are at the location; it could not be reached (or the transfer died midway, or made no progress for --idle-timeout, default 60s), so nothing was installed |
| `unavailable (hash mismatch)` | fetch | the location served bytes whose full hash differs; refused (intrinsic), both hashes and the location named, nothing installed |
| `unavailable (size mismatch)` | fetch | the location served a different number of bytes than the holds declares; refused (intrinsic) before the hash was relied on, nothing installed |
| `unavailable (size limit)` | fetch | the declared size, or the stream when none is declared, exceeds the reader's fetch limit (max_fetch_bytes); refused (operational), a declared size before dialling |
| `unavailable (scheme not fetched)` | fetch | the location's URI scheme is not one this reader fetches (https by default, http with --allow-http); refused before dialling |
| `unavailable (no transport in this build)` | fetch | this build has no network transport, so nothing was dialled |
| `would fetch (dry run)` | fetch | a dry run: the location would be dialled; nothing was |
| `stored copy corrupt` | fetch | the blob file held here does not hash to its name; never used, replaced (and quarantined) only by verified bytes |
| `unpinned` | verify | a pin the statement needs is missing: a derivation input it did not pin (nothing to re-run), or a referent field an observation's class requires (no class agreement model applied) |
| `final` | referent | the reader's own re-check found the referent at a state that meets the declared finality rule (for an exact-bytes referent, the pinned block at that depth in this reader's synced header chain: its position re-checked, its bytes not re-read). The asserted state at capture is shown beside it, with `disagrees` set when the re-check is behind it |
| `final (as captured, not re-checked)` | referent | the observer's asserted state at capture meets the rule and no re-check of this reader confirmed it; never shown as final (I4) |
| `final (as held)` | referent | the state read out of the held response under the cited source profile's response layout meets the rule (the least record's state under the profile's order, so every record meets it; records that differ are disclosed beside it as "records at R1..RF, read as R1"; for a batch capture, the least over every logged response, "records at R1..RF across N responses, read as R1"); checked against the bytes, not re-checked at the source, so never shown as final (I4) |
| `provisional` | referent | the finality rule is not met at the state shown (the state at capture, or this reader's re-check), with the state at which it would be. When a re-check computed it and the asserted state meets the rule, the two are shown beside each other with `disagrees: true` |
| `revised` | referent | a later capture of the same referent holds different bytes before finality; the observation stays true of what it pinned |
| `not canonical` | referent | this reader's re-check found the referent replaced (a deep reorg, a dispute run; for an exact-bytes referent, the pinned block held off the accepted chain of this reader's header chain); nothing counts against the observer |
| `still canonical` | referent | this reader's re-check found the pinned referent unchanged, or (exact-bytes) its block on the accepted chain of this reader's header chain (no finality rule declared) |
| `source still available` | referent | this reader's re-check of a source referent returned it (no finality rule declared) |
| `source unavailable` | referent | this reader's re-check could not reach the source; existing corroborations stand |
| `unknown (not re-checked by this reader)` | referent | no finality rule declared and no re-check of this reader decided anything |
| `pinned` | referent | a phenomenon or method referent: its fields are pinned and it has no re-check |
| `no referent (class none-yet)` | referent | the observation's class names no referent yet |
| `finality unchecked` | verify | the observation's declared finality rule cannot be evaluated by this reader |
| `body not interpreted` | verify | the observation's body was kept opaque (an unsupported or critical member); nothing read from it |
| `counts toward nothing` | verify | the statement is not placed in its signer's log (a fork branch left out, a revoked key); it is shown, never counted |
| `admitted` | gate | the object passed every check of the gate and the receiver's policy |
| `admitted and labelled` | gate | admitted, with a label the reader should see (already held, detached, below trust floor, …) |
| `could not check` | gate | the gate could not decide about the object (a check that could not run); never a pass |
| `not applied` | gate | a control-plane path: reviewed by the maintainers, never admitted as data |
| `intrinsic` | class | no reader could admit it (bad signature, hash mismatch, unsafe path); no override applies |
| `reader policy` | class | this reader's own policy refused it (trust floor, hub rules); a typed override naming the object may admit it |
| `operational` | class | a limit or resource of this reader stopped it; raising the named limit is the next step |
| `already held` | label | the receiver already holds this statement; nothing new is installed |
| `incoherent` | label | the key's log is inconsistent at this line; shown, counted toward nothing |
| `actor: eligible` | label | hub check: an added identity statement whose signer acts for the identity it names under the grant it names, judged by the evidence of the change and the base; a label only, admission and exit are unchanged |
| `actor: denied` | label | hub check: the evidence of the change and the base shows the signer does not act for that identity (the reason is named); a label only, the statement is still admitted |
| `actor: unknown` | label | hub check: the evidence of the change and the base cannot decide whether the signer acts for that identity (the reason is named); a label only, the statement is still admitted |
| `identity root: ordinary line` | label | hub check: an added statement signed by the root of an identity the change and the base hold, of a kind outside the identity's closed root vocabulary (inception, grants, cuts, describes, anchors, key events; for a recoverable-root-v1 identity also its handover); the line and the identity are named: this line stops the identity's delegates' acts from counting. A label only, the statement is still admitted; dropping it before it leaves the change restores the identity |
| `cut: editions not counted` | label | pull, hub check, push: an added identity_cut that leaves out an approval of an edition, so that the edition is not authorized over the evaluated set; the detail names each resource, how many editions, the resource's current edition and whether this delivery moved it (the count includes editions the cut key signed after the cut, which never counted). A label only: the cut is admitted, and no exit changes |
| `unreferenced` | label | a blob no statement of the evaluated set names |
| `unavailable` | label | a statement names a blob neither the package nor the receiver holds |
| `not held here (policy)` | label | the receiver's policy does not serve the blob a statement names (not_served) |
| `layout marker` | label | the rc-store layout marker |
| `control-plane change: needs maintainer review` | label | a change to a hub's own files; not data, reviewed by the maintainers |
| `removed (not_served)` | label | a blob the hub policy no longer serves was removed |
| `not served: still present` | label | a blob the hub policy lists in not_served is still in the tree |
| `intended_for` | label | the receiver's re-application of the statement's intended_for, beside the signer's record: the named and the current edition's outcomes are typed `ok`, `fail` or `unchecked` members of the report row (`unchecked` when the resource or its rules could not be read), and what the publisher recorded is carried apart as its word |
| `admitted by override` | label | a reader-policy refusal lifted by a typed override that names this object |
| `series boundary` | label | a series boundary the freeze policy could not decide |
| `completeness claim` | label | the receiver's check of an edition's completeness claim (selection.refuse_incomplete): holds, or could not be checked |
| `below trust floor` | label | the signer is not trusted for admission by this reader's policy; admitted and labelled (--below-floor label) |
| `match` | rerun | the re-run's output equals the pinned output (bytes), or the comparator said match (protocol) |
| `match (identical bytes)` | rerun | a protocol workflow re-ran to identical bytes: consistent with a re-run and with a copy; no T0 |
| `incomplete output` | rerun | the step exited 0 and a declared output is missing |
| `failed` | rerun | the step exited non-zero in an environment matching the pin (detail: the exit status) |
| `failed: operational` | rerun | a cap of this reader stopped the step (detail: the cap); could not check |
| `timeout` | rerun | the wall-time cap stopped the step; could not check |
| `environment mismatch` | rerun | the re-run's environment differs from the pin on a field environment_match names, or the pinned environment is not available here (detail: the fields); nothing compared |
| `edition` | edition | an authorized edition of the resource: every predecessor's controllers approved this body under its rule |
| `unauthorized` | edition | some predecessor's controllers did not approve this body (nobody elevates themselves) |
| `orphan` | edition | a predecessor names nothing this reader holds as the genesis or an edition of the resource; never current |
| `invalid` | edition | authorized approvals, but the body cannot be an edition (a rule no controller set meets, or a merge that does not declare differing controllers and rule) |
| `settled by review, not by counting` | readiness | the task edition has no quorum predicate: its beneficiary's decisions settle it; nothing is counted |
| `ready` | readiness | the quorum is met by distinct signing keys under the edition's terms |
| `not ready` | readiness | the quorum is not met yet |
| `undecided` | submission | a condition of the edition's terms is unchecked for the submission and none failed: left out of the lower count, in the upper one; never a veto |
| `not shown` | submission | a deadline outcome: no verified bound shows the submission existed by the deadline height (a ts or a local bound meets nothing); the submission is not counted |
| `accept` | decision | the verdict of a `decide`: the beneficiary accepts the cited submissions; it settles only when the decision counts |
| `reject` | decision | the verdict of a `decide`: the beneficiary rejects the cited submissions; it settles only when the decision counts |
| `nothing pending` | store | no journal record is waiting: every committed operation is installed and projected |
| `committed, pending install` | store | the operation reached its commit point and its statements are not all installed yet |
| `committed, needs repair` | store | the operation is committed and not finished: a blob it names is missing, or its projections are untrusted; status and fsck name the cause, and `repair` finishes it once the cause is fixed |
| `replayed` | recovery | a pending operation was finished (on open, or by repair) |
| `projected` | recovery | a done operation's projections were rebuilt (on open, or by repair) |
| `needs repair` | recovery | a committed operation could not be finished on open or by repair: a blob it names is missing, or a projection failed; `repair` finishes it once the cause is fixed |
| `replay failed` | recovery | a committed operation could not be finished on open (the error is printed); its statements are hidden and its signers' writes refused until `repair` or a later open finishes it |
| `nothing to repair` | recovery | repair was named an operation id no journal record has: the operation is finished, or was never committed here |
| `quarantined` | recovery | a journal record failed to decode or verify and was moved aside; nothing from it installed |
| `replaced statement` | recovery | a corrupt stored copy was quarantined and the verified line installed |
| `removed temporary` | recovery | a stale temporary file was removed |
| `restored blob` | recovery | a gc run stopped after moving a blob aside and before deciding; the verified file was put back |
| `history on` | history | this store appends a line to its local operation history when an operation finishes (bounded, best-effort, never transported, not authoritative) |
| `history off` | history | this store keeps no operation history; `history` lists nothing |
| `finished` | history | a history entry: the operation's statements were installed and its journal record moved to done, at the local time shown (this machine's clock) |
| `answer changed` | since | something explain prints beyond its causes (a token, a count, a view) differs from the saved explain |
| `answer unchanged` | since | everything explain prints beyond its causes is as in the saved explain |
| `statement added` | since | a statement is an input of the answer now and was not in the saved explain (its id) |
| `statement removed` | since | a statement of the saved explain is no longer an input of the answer (its id) |
| `key event` | since | a rotate_key or revoke_key of an input's signer arrived (its id and kind): it decides which of that key's lines count |
| `status changed` | since | an input's statement status differs (its id, before and after) |
| `line changed` | since | an input's place in its signer's log differs, e.g. detached to chained (its id, before and after) |
| `counted changed` | since | whether an input counts differs (its id, before and after); a key event or a missing predecessor is the usual cause |
| `policy changed` | since | the hub policy digest differs (before and after) |
| `reader policy changed` | since | the reader policy digest differs; each entry one side has and the other lacks is named |
| `time policy changed` | since | the time policy fingerprint differs |
| `evaluator changed` | since | the tool version, commit or time verifier differs |
| `time context changed` | since | the time context of the answer differs (a read time it depends on, or the clock no longer read) |
