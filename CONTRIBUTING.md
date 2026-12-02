# Contributing to Research Commons

Thanks for considering it. This document covers licensing of contributions, the
sign-off requirement, and the practical gates a change has to pass.

## Licensing and sign-off

**Code is Apache-2.0. Documentation (`docs/`) is CC-BY-4.0.** By contributing you
agree your contribution is licensed under the same terms as the files it touches.
Apache-2.0 §5 already provides this by default — a contribution intentionally
submitted for inclusion is under the License unless you explicitly state otherwise.

**We use the Developer Certificate of Origin (DCO), not a CLA.** Sign off every
commit:

```bash
git commit -s -m "your message"
```

That appends a `Signed-off-by: Your Name <your@email>` trailer, certifying the
[DCO 1.1](https://developercertificate.org/): that you wrote the patch or
otherwise have the right to submit it under the project's license.

### Why a DCO and not a CLA

A copyright-assigning CLA would make the maintainer the only party able to
relicense the collective work. That is an asymmetry — a small enclosure — in a
project whose whole argument is against enclosure. A DCO certifies *origin* and
transfers *nothing*. Combined with Apache-2.0 §5, it is sufficient.

Note what §3 of Apache-2.0 means for you as a contributor: you grant every
recipient a patent license covering the claims necessarily infringed by your
contribution. It is not a grant of your whole portfolio — only what your
contribution necessarily reads on, and only patents you can license.

## What we're accepting right now

The tool is at **1.0.0-rc.1**, a release candidate. The format is frozen, and the work happens on the **`next` branch**.

- **Between candidates, only fixes and wording** land on `next` (the release candidate rule in
  `docs/RELEASING.md`). A finding that would change the bytes of a frozen format is the most valuable report: it
  means a new candidate, never a silent change.
- **Bug reports, unclear documentation and test reports** from using the candidate are welcome as issues.
- **Hardware test reports** are wanted for any signing device, firmware or host:
  [`docs/HARDWARE-COMPATIBILITY.md`](docs/HARDWARE-COMPATIBILITY.md) has the steps and the report format.
- **New features** wait for after 1.0.0; open an issue to discuss them first.
- **The 0.4 alpha on `main`** is superseded and takes **security fixes only**, made against `main`, where the
  alpha's own suite (`tests/run-all.sh`) lives. Everything below describes `next`.

## What a change must pass

1. **The test suite.** `go vet ./... && go test ./...` — hermetic, no network. Both must
   be clean, and the number of tests must not silently *drop*: a package that stops
   running tests looks identical to one that passes them. Report anything that changed
   in the PR.
2. **New behaviour needs regression coverage**, and the test must be shown to go
   red against the unfixed code. A test that passes both ways proves nothing.
3. **No secrets.** Never commit private keys, local trust or execution policy files,
   or the contents of a `store/` directory you did not publish through the CLI.
4. **Documentation in the same change.** If you alter a command's behaviour,
   update `README.md` and the relevant `docs/` file in the same commit.

### Conformance cases

The design notes in `docs/` say what must hold. `docs/CONFORMANCE.md` (and the case tables of the bitcoin-time
and fixed-root identity notes) turn that into numbered cases, and each case is passed by a test that declares
it. A change to behaviour travels the same way:

1. **The note first.** If the change alters what the tool must do, the design note changes in the same PR. When a
   case and its note disagree, the note wins and the case is wrong.
2. **A case.** Add a row, or extend one, naming the section or invariant it pins in the `note` column. An id is
   never renumbered or reused; a case added between two others takes a letter (`C-core-104a`). A quotation in
   the `note` column must be the note's own words.
3. **A test that declares it.** `conformance.Covers(t, "C-core-105")` in a test that checks the case's whole
   required outcome; `conformance.Partial(t, id, "what is left")` when it checks part. A `Covers` is a claim a
   reviewer reads against the row: nothing else checks that the test asserts the outcome.
4. **The generated files.** `RC_UPDATE_DOCS=1 go test ./internal/conformance/...` rewrites the index at the end of
   CONFORMANCE.md and `docs/spec-graph.json` from the rows and the tests. Do not edit either by hand.
5. **The changelog**, under `[Unreleased]`.

`go test -run TestConformanceCases -v ./internal/conformance` prints every case with the test that covers it and
a count per profile. `internal/README.md` ("How tests map to CONFORMANCE.md") has the details.

### What CI runs (Go implementation, `next`)

`.github/workflows/go.yml` runs on pull requests into `next` (and into the stacked `stage3/*` branches) and on
pushes to `next`. The Go module lives on `next` only; the Python alpha lives on `main` and at the tag `v0.4.0-alpha.1`, not here. The workflow has read-only permissions, uses no secrets, and pins every action by commit SHA.

- `go vet ./...` and `go test ./...` on Linux and macOS, with the Go version taken from `go.mod`.
- `go test ./...` on Linux with `TMPDIR` behind a symlink, so `t.TempDir()` is not a realpath
  (the macOS situation: `/var` is a symlink to `/private/var`). Path-confinement code must hold up here.
- `go test -race` on Linux, on the packages that start goroutines in code or tests (a `go` statement or
  `WaitGroup.Go`; the job computes the list). The detector only sees races that happen while tests run, and on
  the signature-heavy packages it is 10-20x slower, so the whole module is not run under it. If you add
  concurrency, add a test that exercises it concurrently, and the package joins the job.
- `CGO_ENABLED=0 go build ./...`, the static build.

Run the same commands locally before pushing; they are listed in `internal/README.md`.

## How pull requests land

**Every PR is squash-merged.** `main` gets one commit per PR, titled with the PR title
and carrying the PR description as its body. Merge commits and rebase-merges are turned
off, and `main` requires linear history and signed commits.

What that means for you:

- **Write the PR title and description as the commit message.** They're what stays in
  history. The commits on your branch don't, so don't spend effort tidying them;
  fixups, merges from `main` and review-round commits are fine.
- **Credit is kept.** The squash commit is authored as you, and maintainers check
  before merging that anyone else who committed to the branch gets a `Co-authored-by:`
  trailer. Put your `Signed-off-by:` (DCO) line in the PR description too, because the
  squash commit's body comes from the description, not from your commits.
- **Signatures.** GitHub signs the squash commit itself, so `main` stays verified even
  if your own commits aren't signed.
- **One logical change per PR.** Squashing means a PR is the smallest unit `git bisect`
  or `git revert` can work with. Split unrelated changes into separate PRs.

**`next`** requires signed commits and linear history, and refuses force-pushes and deletion.
These rules bind maintainers too. It does not require a review, so maintainers may push signed
commits to it directly while the build is solo. History there can't be rewritten and has no merge
commits, so a change that lands on `main` reaches `next` by fast-forward while `next` has no commits
of its own, and after that as a new signed commit (a cherry-pick), never by a merge or a rebase.

## Ground rules that are load-bearing

These come from real incidents. They are not style preferences.

- **Never modify a hub's registry or a `store/` directory by hand.** Publish through
  `commons`; the manifest and blob are content-addressed and a hand-edit
  desynchronizes them.
- **Local-only files stay local.** Trust policy and execution policy are deliberately
  excluded from federation. A peer must never be able to reconfigure your sandbox.
- **Availability is not correctness.** Licensing and obtainability metadata must
  never move a verification tier or a chain grade. They change *who can check*,
  not *what was checked*.
- **Warnings are advisory.** Diagnostics go to stderr and must not change an exit
  code. A warning that breaks scripts gets silenced, and a silenced warning
  protects nobody.

## Reporting security issues

Do not open a public issue for a vulnerability in the trust model, the ingest
gate, or the execution sandbox. Contact the maintainer directly.

Note the threat model: the ingest gate is the security boundary, and the
reader's trust policy is the control. Findings that involve a peer escalating trust,
escaping the sandbox, or reconfiguring another peer's execution policy are
high-severity — there is prior art for exactly that class of bug in this
codebase.
