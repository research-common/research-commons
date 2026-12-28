# Reading an edition

A collection may have changed since someone cited it. Start with the **edition ID** from the citation,
not the collection's current edition, a repository branch, or its README. An approval statement ID
also selects that edition. Use the full edition ID: unlike a held approval statement, an edition
has no short alias. A prefix of an edition ID does not select that edition.

```sh
commons verify "$edition" --local-files --json > report.json
jq '{exit, pinned: .pinned_edition.membership.count,
     current: .resource_view.membership.count, local_files}' report.json
```

## Three separate questions

1. **Did the verification pass?** Check the command exit, `pinned_edition.edition` and
   `resource_view.resource` against the intended IDs. Inspect `pinned_edition.approvals` for who counted.
   Don't assume that every approval listed counted or that the publisher is someone you trust.
2. **What did that edition select?** `show`, `verify` and `explain` expose
   `pinned_edition.membership.members` for an authorized pin. Entries retain their signed order and role;
   `by` tells you whether `member` is a content digest, a statement ID or a resource ID. A row's `state`
   is the outcome of **that edition's** rules over its own selection using evidence held **now**. Only
   `ok` contributes to `endorsed`. Historical selection is not a historical snapshot of the evidence.
   `resource_view.membership` remains the current selection and can be absent when there is no unique
   current edition. An unauthorized proposal has no pinned membership. Never substitute current for a
   missing pin. In text a pin equal to current prints the identical list just once.
3. **Which bytes do I have?** `verify --local-files` reads and re-hashes each distinct directly listed
   content digest, including entries whose rules did not pass. With a collection ID it uses current;
   with a pin it uses only that pin. `local_files` reports `edition`, `distinct`, `present`, `missing`,
   `corrupt` (hash mismatch), `unreadable`, `non_content_entries` and `problems` ordered by digest with
   their roles. `checked: false` means the check did not run (for example, there was no authorized selection).
   No downloading, recursive traversal, `holds` inference or reading-copy comparison. Local possession
   does not change the verification exit or prove a collection's completeness. Re-hashing may be expensive.

For a release that requires a nonempty, fully local, content-only selection, check the ordinary exit
**and** the report, for example (with an edition ID, not an approval ID):

```sh
commons verify "$edition" --local-files --json > report.json &&
  jq -e --arg e "$edition" --arg c "$collection" '
    .exit == 0 and .resource_view.resource == $c and .pinned_edition.edition == $e and
    (.pinned_edition.membership | .count > 0 and .count == .endorsed) and
    (.local_files | .checked and .edition == $e and .non_content_entries == 0 and
                    .all_listed_content_present)' report.json
```

This gate deliberately rejects **statement and resource members**, even when every listed file is
present. For a mixed edition (for example, a page and a pinned annotation), check the expected
non-content entries separately. A local file check does not verify the annotation or follow the resource.

## Compare several references

```sh
commons verify "$approval" "$edition" "$collection" "$digest" --json > checks.json
jq '.results[] | {target, exit: .result.exit, causes: .result.causes}' checks.json
```

Prefer `--json` for large collections: the text output can repeat a full member list for each target.
Read `status_scope` and, when present, `identity_evaluator` on each `.results[].result`, not on the
batch wrapper. Each row describes its own verification.

For 2–32 references, `results` keeps input order, duplicates and each single-target answer. `target`
is the full reference after alias resolution. A missing full ID gets its own outcome; an invalid argument
or unresolved alias fails the invocation before the batch starts. A single target keeps its old shape.
The process exits zero if all checks pass, otherwise with the lowest nonzero target exit (a disagreement
before an incomplete check). Check every row; a batch does not assert that the IDs belong together.
Neither `--rerun` nor `--local-files` accepts multiple targets, and they cannot be combined.

The reader loads statements, reader policy and read time once. Statements added **after loading** are
not picked up between rows. This is not a transaction: a publication during loading may be partially
visible, aliases resolve before loading, and the reader can still read local bytes on demand. Use an
unchanging checkout to reproduce a result. No persistent verification cache is needed.

## Optional convention: names for a content-only edition

This is an application convention, **not** a wire type, a new rule or an automatic CLI check.
For a library with repeated roles such as `paper-note`, let the edition list one ordinary content member
with role `inventory`. Its bytes can be JSON such as this schematic example (replace placeholders):

```json
{"collection":"<genesis-id>","files":[
  {"path":"notes/lemma.md","content":"sha256:<hex>","role":"paper-note"},
  {"path":"notes/bound.md","content":"sha256:<hex>","role":"paper-note"}
]}
```

The signed entry and the inventory row use `role`; the reader report uses `member_role`.
After checking the pin and its membership as above, extract the single inventory digest:

```sh
jq -er '
  [.pinned_edition.membership.members[] | select(.member_role == "inventory")]
  | if length == 0 then error("no inventory")
    elif length > 1 then error("ambiguous inventory")
    elif .[0].by != "content" then error("inventory must be content")
    else .[0].member end' report.json
```

No inventory means this naming convention is not in use, not that the edition is invalid. With more
than one, do not choose by order. In either case, the signed selection still stands on its own.

- Require `collection` and `files` at the top level and `path`, `content` and `role` in each row.
  Applications may add a `schema` version marker and extra fields. Ignore unknown keys for this
  comparison. An inventory copy of a licence, type or size is a convenience; check the author's
  signed `authored` statement for the disclosure, not the curator's copy.
- Publish the inventory **after** computing the file digests, **before** approving the edition. It omits
  itself and the resulting edition ID to avoid a circular digest. Reserve `inventory.json` in the reading
  copy. A release tag is a hint, not evidence. Preserve each file's actual terms and disclosures; inclusion
  is not a licence grant.
- Take the inventory digest from the authorized pin, verify the exact inventory bytes and compare its
  `collection` to the expected resource. Require an unambiguous JSON object with unique keys and exactly
  one logical path per row. Treat paths as labels, not instructions. Use relative slash-separated names
  with no empty, `.` or `..` components, backslashes, drive prefixes or control characters. Reject duplicate
  names and file/directory collisions; check for target-specific name collisions before any export.
- Compare the **multiset** of `(content, role)` pairs against all other selected entries. Two paths can
  use identical bytes only with matching multiplicity. Report an inventory mismatch separately from
  missing bytes, failed rules and a mirror not checked. To check a mirror, compare every named file by
  digest, the inventory itself, and the complete set of paths. Never infer that check from `--local-files`.
- To compare two matching inventories, join on path and report added, removed, digest-changed and
  role-changed paths separately. A moved digest suggests a rename, not proof of one. Where a citation
  matters, pin the original annotation ID and target digest; disclose a curator's edition-relative target
  separately. A changed link can merit rereading even when the source page's bytes did not change.

Indexing an unlisted file does **not** make it an endorsed member. A resource ID alone does not pin a
child edition. Check any referenced child selection and its authority independently.
