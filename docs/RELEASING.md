# Releasing

The tool is at a `1.0.0` release candidate. Until `1.0.0` is tagged, SemVer 2.0.0 §4 still licenses
`0.y.z`-style change, but the format is frozen (criteria below) and only fixes and wording land between
candidates. From `1.0.0` on, the rules in "Bump rules from `1.0.0`" apply.

## Branches and tags

- **`next`** holds the Go tool. Every `0.5.x` and `1.0.0-rc.N` tag is cut from `next`, and so is `1.0.0`;
  tags stay on `next` until the cutover (when `next` replaces `main`).
- **`main`** holds the Python alpha, in maintenance mode. A security fix to it ships as `0.4.x`,
  tagged from `main`. The last alpha release is `v0.4.0-alpha.1`.

## Version numbers

There is **one** tool version, and one separate format identifier.

- **Tool version**: the `VERSION` file at the repository root, one line, e.g. `1.0.0-rc.1`.
  The binary embeds it, and `commons --version` prints it. This is what a hub maintainer pins.
- **Wire major** (`rc/1`): the format tag that appears in the bytes the tool writes and reads.
  It is the constant `Major` in `internal/wire/wire.go`. It is not printed by `--version` or by
  anything else, and it does not move with the tool version: tool `0.5.0` → `0.5.1` → `0.6.0`
  all keep `rc/1` until a change to the format itself forces `rc/2`. Since `0.5.0-alpha.5` the
  identity commands (`identity new`/`grant`/`cut`, `publish --as`) write `rc/2` (the fixed-root
  identity profile, and since the recoverable-root writer the `recoverable-root-v1` inception); every other statement is still written as `rc/1`.

Keep the two independent. Tying the wire major to the tool's SemVer would make every bug-fix
release imply a format change it doesn't need.

## Bump rules from `1.0.0`

- **PATCH** (`1.0.0` → `1.0.1`): bug fixes with no command, flag, exit-code or frozen-format change.
- **MINOR** (`1.0.x` → `1.1.0`): new commands or flags, additive output, a new optional or `crit`-guarded
  extension, a new `alg` (readers retain unknown ones as `unsupported`), anything a 1.0 reader reads without
  changing an existing object's bytes, id or meaning.
- **MAJOR** (`2.0.0`): any change to the bytes, ids or meaning of an existing frozen object (a new wire major, a new
  key-file or signing-package tag that replaces a frozen one), or a change to `hub check`'s pass/fail semantics that
  can fail a hub that passed before.

## Bump rules before `1.0.0` (history)

The next format was released as **`0.5.0-alpha.1`**, a MINOR bump from `0.4.x`. `1.0.0` was kept to
mean the format is frozen; the clean break is signalled by the format tag, the changelog and the
README, not by the major number.

- **PATCH** (`0.5.0` → `0.5.1`): bug fixes with no command, flag, output or exit-code change a
  script could reasonably depend on.
- **MINOR** (`0.5.x` → `0.6.0`): new commands or flags, changed output shapes, any change to
  `hub check`'s pass/fail semantics (hub CI treats the exit code as a gate), or a wire major bump
  landing alongside code that requires it.
- **MAJOR stays `0`.** Don't manufacture `1.0.0` early because a change is breaking.
- **Prerelease label** (`-alpha.N`): increments (`alpha.1` → `alpha.2` → …) while the current
  MINOR is still being shaken out. Drop the label once a prerelease has survived a hub-check
  cycle or two without a revert.
- **`1.0.0` goes through release candidates** (`1.0.0-rc.1`, `-rc.2`, …): a candidate is cut once the
  criteria below are met. Only bug fixes and wording land between candidates; a finding that would change the
  bytes of a frozen format means a new candidate, never a silent change. `1.0.0` is tagged from a candidate
  that has gone through a quiet window with no such finding.
- **A candidate can be withdrawn for one that adds what `1.0` needs.** If a finding shows that the frozen set
  lacks something `1.0` must carry, and the fix is a new format or profile rather than a change to existing
  bytes, the maintainers may hold `1.0.0` and land it before the next candidate. This is an exception to "only
  bug fixes and wording", made openly: the decision and its reason go in the tracking issue, the formats a
  candidate already froze keep their bytes, and the next candidate starts a new quiet window. A tester's
  finding against the earlier candidate still counts against the next one. (First used after `1.0.0-rc.1`:
  the recoverable-root identity profile and a signing-package revision, #266.)

Use the dotted prerelease form (`1.0.0-rc.1`, not `1.0.0-rc1`) so `rc.2` sorts before `rc.10` under SemVer precedence.

### Criteria for `1.0.0` (current plan)

A plan, not a schedule; the maintainers make the final call and may revise this list.
`1.0.0` means **the format is frozen**:

1. The wire majors are stable: no open design question can still change the bytes of an existing
   object of any major the `1.0` writer signs (`rc/1` and `rc/2`), and the design notes' open
   questions are closed or explicitly deferred. The `rc/2` identity profile is frozen at `1.0` (not
   shipped as experimental), after one more independent review of it (**done**: the freeze review's findings are
   folded before `1.0.0-rc.1`); the interchange files users
   keep, `rc-key/0` key files and `rc-signing-package/1` signing packages, are frozen with it
   (`rc-signing-package/0`, whose summary carried prose, is retired: a `/0` package is refused and
   prepared again). The execution-policy file, `rc-exec-policy/0`, is outside the freeze and stays provisional.
   Each design note's open-questions section ends with a **Status for 1.0** line saying which questions are
   closed and why each deferred one cannot change an existing object's bytes; a question that could
   is a release decision, recorded before the tag.
2. The core conformance cases are all covered (none pending, none untested), with the remaining
   partial cases each naming what is left.
3. The two-hub drill passes: two independent hubs exchange, verify and resolve the same
   artifacts, scripted and repeatable: `scripts/two-hub-drill.sh` (run in CI by the non-required
   `two-hub drill` job; `go test -tags twohub ./cmd/commons/`). Its anchor step needs a calendar and is
   skipped without one.
4. Windows is decided: supported and tested, or documented as unsupported.
   **Decided: unsupported for 1.0.** The tool builds and is tested on Linux and macOS only; the
   reason is in `docs/KNOWN-LIMITS.md` L-11, and the README's platform line says so.

## Release steps

1. **Changelog.** In `CHANGELOG.md`, turn `[Unreleased]` into a dated entry for the target
   version, and refresh "Known issues" against
   `gh issue list -R research-common/research-commons --state open`.
2. **Version.** Set `VERSION` to the new version string (and the Python package's two version declarations, step 8). The binary embeds it (root
   `version.go`), so an unstamped `go build ./cmd/commons` reports it; release builds may still
   override it with `-ldflags "-X main.version=…"`.
   In the same PR, update the version named in prose: the README status line and its `go install …@<tag>`,
   `GETTING-STARTED.md`'s `go install` line and `docs/WHY.md`'s status sentence (`grep -rn '<previous version>' *.md docs/ python/`).
3. **PR.** Open a PR into `next` and get it merged. It is squash-merged; the PR title and
   description become the commit message.
4. **Check the unstamped build.** Module-proxy tags are permanent: once a tag has been fetched
   by the Go module proxy it cannot be retracted. Before tagging, from the squash commit, build
   without stamping and confirm the version:
   ```bash
   git switch next && git pull --ff-only
   go build -o /tmp/commons ./cmd/commons && /tmp/commons --version
   ```
   The output must show the `VERSION` file's value, not `devel` or an empty string.
5. **Tag.** Tag the squash commit on `next` with a signed annotated tag and push it:
   ```bash
   git tag -s -a v1.0.0-rc.1 <squash-sha> -m "v1.0.0-rc.1"
   git push origin v1.0.0-rc.1
   ```
   Tags are `v`-prefixed; CHANGELOG headers are not (`## [1.0.0-rc.1]`).
6. **GitHub release.** Cut it from the tag; a prerelease (`-alpha`/`-beta`/`-rc`) gets `--prerelease` (GitHub's own
   signal), and `1.0.0` and later final releases get `--latest` instead, so the repository page shows them:
   ```bash
   gh release create v1.0.0-rc.1 --repo research-common/research-commons \
     --title "v1.0.0-rc.1" --prerelease \
     --notes-file <(awk '/^## \[1.0.0-rc.1\]/{on=1; print; next} on && /^(## \[|\[[^]]+\]: )/{exit} on' CHANGELOG.md)
   ```
7. **Binaries.** Publishing the release runs `.github/workflows/release.yml`, which builds
   linux/darwin × amd64/arm64 archives, writes `SHA256SUMS`, attests build provenance, and uploads
   them to the release. The workflow refuses a tag that differs from `VERSION`. When it finishes,
   check the assets before announcing:
   ```bash
   gh release download v1.0.0-rc.1 --repo research-common/research-commons \
     --pattern 'SHA256SUMS' --pattern '*.tar.gz'
   sha256sum -c SHA256SUMS
   gh attestation verify <archive> --repo research-common/research-commons
   ```
   A dry run (Actions → release → Run workflow) builds and checksums without attesting or
   uploading.
   The same workflow runs the test suite at the tag (the default build, then the `sandbox_oci` build) and attaches
   `conformance-report.json`, attested like the archives: every conformance case with its result in that run. It
   does not hold back the binaries. Read its `total` and `not_passed` before announcing: a case that reads `fail`
   or `not run` is a finding about the release, and the release notes say so. The job fails, and attaches nothing,
   when a case failed.
8. **Python wheels** (built and published by CI; the manual path below is the pre-release check). The Python package in `python/` carries the
   binary in one platform wheel per release archive. Its version must already equal `VERSION` mapped to
   PEP 440 (`1.0.0-rc.1` → `1.0.0rc1`, `1.0.0` → `1.0.0`): set `version` in `python/pyproject.toml` and `__version__` in
   `python/src/research_commons/__init__.py` in the step-2 version PR, or the build refuses. After step 7,
   with the checks passed:
   ```bash
   mkdir rel && cd rel
   gh release download <tag> --repo research-common/research-commons \
     --pattern 'SHA256SUMS' --pattern '*.tar.gz'
   cd .. && python3 python/scripts/build_wheels.py rel --out dist/wheels
   ```
   The script checks every archive against `SHA256SUMS` before opening it, refuses a version, platform or
   binary-format mismatch, and prints a digest per wheel; building twice gives identical bytes. Install one
   wheel in a clean virtualenv and run `commons --version` before trusting a release.
   **Publishing to PyPI** runs `.github/workflows/publish-python.yml` when the release is published: it repeats
   the download → checksum-verify → build → smoke-test steps and uploads the wheels by OIDC trusted publishing
   (environment `pypi`, `pypa/gh-action-pypi-publish` pinned by full SHA; no API token exists anywhere). Two
   maintainer actions come first, once: (a) configure the PyPI trusted publisher (owner `research-common`, repository
   `research-commons`, workflow `publish-python.yml`, environment `pypi`); (b) create the GitHub environment `pypi`
   with deployment refs restricted to the branch `next` and tags `v*`, and a required reviewer. (b) is a
   precondition of the first run, not a follow-up: a dispatch runs the dispatching ref's copy of
   `publish-python.yml`, and that copy is what PyPI accepts, so the environment's ref restriction is the control
   that keeps a workflow edited on another branch from publishing. After that every release publishes its wheels
   (after the reviewer approves the deployment), and Actions → publish-python → Run workflow can republish any
   existing tag's wheels. A dispatch checks out and builds the tag's own commit, so a
   backfill reproduces that release's wheels, and refuses any archive whose build attestation (signed by
   `release.yml` at that tag) does not verify. The publish step emits PEP 740 attestations on PyPI by default
   (`gh-action-pypi-publish` under trusted publishing), so published wheels carry provenance too.
9. **Hub template pin.** In `research-commons-hub-template`, on its `next` branch, set
   `TOOL_REF` to the tag's **full 40-character commit SHA** (immutable), with the tag as a
   trailing comment (`# v1.0.0-rc.1`).
10. **A release that changes the set of majors the writer signs** (for example the first release that writes
    `rc/2`). Do all of the above, and also: (a) the release notes and the changelog entry say, in a sentence of
    their own, which statements this release writes in the new major and that a reader from an earlier release
    cannot read them (it keeps them unverified, as another major's lines); (b) name the earliest release whose
    reader reads the new major, and check that it is already tagged and published (a writer major never ships in
    the same release as the first reader of it); (c) bump the hub template pin (step 9) in the same sitting, so
    hub checks read what the tool now writes; (d) state that statements in the old major are written unchanged.
11. **A release that changes a hardware connector** (the code behind `--ledger`, or a new connector). Before
    the tag, run the drill in [`HARDWARE-COMPATIBILITY.md`](HARDWARE-COMPATIBILITY.md) with the release's
    build on the emulator and on each device a maintainer holds, and add one report file per run in the
    release PR. A step that fails is recorded as failed and decided before the tag; it is not left out. A
    release that touches no connector needs no new run: the rows keep their dates and builds.

## Ordering relative to open PRs

Prefer merging PRs that fix trust-boundary bugs (signature checks, the ingest gate) *before*
cutting a tag, so the changelog lists the fix under "Fixed" rather than "Known issues". Don't let
that block a tag indefinitely: if a fix has no PR open and no ETA, tag with it under "Known
issues" and follow up with the next PATCH or MINOR.
