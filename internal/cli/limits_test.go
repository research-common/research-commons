package cli

import (
	"go/build"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/resolve"
	"github.com/research-common/research-commons/internal/wire"
)

// Documented limits (C-core-07). Each row is a gap the documentation tells users about, where they read it, and
// a probe that holds while the gap is open. The test fails in two ways, both forcing the documentation and this
// table to move together: when a quoted sentence leaves its file (the doc changed, so the row must change), and
// when a probe finds the gap closed (the code changed, so the doc must change). docs/KNOWN-LIMITS.md is generated
// from the table and is the published list.

// limitSource is where users read a limit: a file of the repository, or a command's --help, and the words there.
type limitSource struct {
	file string   // repository-relative path; "" when help is set
	help []string // a command line whose --help output carries the words
	says string   // the quoted words (matched with runs of whitespace collapsed)
}

func (s limitSource) where() string {
	if s.file != "" {
		return "`" + s.file + "`"
	}
	return "`commons " + strings.Join(s.help, " ") + " --help`"
}

type limit struct {
	id      string
	gap     string // what is not there, in a user's words
	sources []limitSource
	probe   string // what the test checks
	closes  string // what closing the gap looks like (the probe then fails)
	open    func(t *testing.T) (bool, string)
}

func squash(s string) string { return strings.Join(strings.Fields(s), " ") }

var limits = []limit{
	{
		id:  "L-01",
		gap: "Priority needs time evidence this reader verified: until the reader syncs a header chain (`anchor headers sync`, from a file only, L-02), every multi-author construction is `contested` (#59)",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-claims-model.md", says: "Until readers can verify Bitcoin time evidence locally (#59), every multi-author construction is honestly `contested`."},
			{file: "CHANGELOG.md", says: "No command verifies Bitcoin time yet, so every rival construction is `contested`."},
		},
		probe:  "two keys claim one blob, each with an anchor whose proof parses: `verify` exits 3, authorship `contested`, each anchor's time state `backend-unconfigured`",
		closes: "a chain backend verifies one claimant's bound strictly earlier: `default author`",
		open: func(t *testing.T) (bool, string) {
			w := fixture(t)
			r := w.run("verify", dig("contested"), "--json")
			o := jsonOf(t, r)
			s := string(canon.Encode(o))
			return r.code == ExitCouldNot && o.Members["authorship"] == canon.String("contested") &&
				strings.Count(s, `"state":"backend-unconfigured"`) == 2, s
		},
	},
	{
		id:  "L-02",
		gap: "Block headers come only from a file the operator obtains (`anchor headers sync --from`): no network header source (P2P, compact filters) and no operator-node provider, so keeping a chain view fresh is a manual step. Every read re-validates the whole persisted chain, so a chain synced from genesis costs each read about a second and a few hundred MB: start from a bootstrap near the tip",
		sources: []limitSource{
			{file: "internal/README.md", says: "Not built: a network header source, the operator-node provider (§6.2), and persisted policy"},
			{help: []string{"anchor", "headers", "sync"}, says: "No network source is built: obtain the file from sources you choose."},
			{help: []string{"anchor", "headers", "sync"}, says: "Recommended: start from a bootstrap near the tip"},
		},
		probe:  "`anchor headers sync` without `--from` exits 2, and no command has an option naming a peer, node, RPC or URL",
		closes: "a network header source or an operator-node provider (bitcoin-time note §6.1–§6.2)",
		open: func(t *testing.T) (bool, string) {
			for _, c := range Commands() {
				if !strings.HasPrefix(c.Name, "anchor") {
					continue
				}
				for _, f := range c.Flags {
					for _, w := range []string{"peer", "node", "rpc", "url", "connect"} {
						if strings.Contains(f.Name, w) {
							return false, c.Name + " --" + f.Name
						}
					}
				}
			}
			r := runIn(t.TempDir(), nil, "anchor", "headers", "sync", "--json")
			return r.code == ExitDidNotStart && strings.Contains(r.stdout, "no network source is built"), r.stdout
		},
	},
	{
		id:  "L-03",
		gap: "Seed-phrase (mnemonic) key derivation",
		sources: []limitSource{
			{file: "docs/KEY-FILES.md", says: "Seed-phrase (mnemonic) derivation is not built."},
			{help: []string{"key", "new"}, says: "Seed-phrase derivation is not built."},
		},
		probe:  "no command or option mentions a mnemonic, seed phrase or words",
		closes: "a key command or option that derives a key from a phrase",
		open: func(t *testing.T) (bool, string) {
			for _, c := range Commands() {
				names := []string{c.Name}
				for _, f := range c.Flags {
					names = append(names, f.Name)
				}
				for _, n := range names {
					if strings.Contains(n, "mnemonic") || strings.Contains(n, "phrase") || strings.Contains(n, "words") || strings.Contains(n, "seed") {
						return false, c.Name + " " + n
					}
				}
			}
			return true, "none"
		},
	},
	{
		id:  "L-04",
		gap: "Native (unsandboxed) re-runs and secret or host-resource grants are not expressible in an execution policy",
		sources: []limitSource{
			{file: "docs/EXEC-POLICY.md", says: "Native (unsandboxed) runs and accepting native records from others: the format has no member for them, so a re-run is always sandboxed."},
			{file: "docs/EXEC-POLICY.md", says: "Secret or host-resource grants: there is no place in the file for them"},
		},
		probe:  "a policy with a `native` or a `secrets` member is refused before any work (exit 2); the same policy without it is accepted (control)",
		closes: "a member for native runs or secret grants",
		open: func(t *testing.T) (bool, string) {
			dir := t.TempDir()
			base := `{"format":"` + ExecPolicyFormat + `","images":["sha256:` + strings.Repeat("1", 64) + `"]`
			write := func(name, body string) string {
				p := filepath.Join(dir, name)
				os.WriteFile(p, []byte(body), 0o644)
				return p
			}
			if _, prob := readExecPolicy(write("ok.json", base+"}")); prob != nil {
				t.Fatalf("control policy refused: %s", prob.Detail)
			}
			for _, m := range []string{`"native":true`, `"secrets":["TOKEN"]`} {
				if _, prob := readExecPolicy(write("x.json", base+","+m+"}")); prob == nil || prob.Exit != ExitDidNotStart {
					return false, m + " accepted"
				}
			}
			return true, "both refused"
		},
	},
	{
		id:  "L-05",
		gap: "Task contracts are read under " + resolve.TaskContractV1Profile + " (and the provisional profile, under its own name) only: any other profile, or an unknown field, leaves readiness `unchecked`; no identity profile is registered, so `counting_unit: identity` reads `unknown`",
		sources: []limitSource{
			{help: []string{"publish", "task"}, says: "any other profile or an unknown field leaves readiness unchecked"},
		},
		probe:  "`publish task` with a contract of another profile prints readiness `unchecked`, naming the profile it reads",
		closes: "a later contract profile this reader reads",
		open: func(t *testing.T) (bool, string) {
			p := newPubWorld(t)
			ct := p.file("c.json", `{"profile":"rc-task-contract/1","beneficiary":"`+p.signer+`","any_issuer":true}`)
			r := runIn(p.root, nil, "publish", "task", "--key", p.key, "--name", "t", "--contract", ct, "--json")
			return r.code == ExitOK && strings.Contains(r.stdout, `"readiness":{"state":"unchecked"`) &&
				strings.Contains(r.stdout, resolve.TaskContractV1Profile), r.stdout
		},
	},
	{
		id:  "L-06",
		gap: "No rule or schema dialect is specified: an edition rule or member schema is always `unchecked`",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-claims-model.md", says: "a member schema under no dialect the reader implements is loaded, named and always `unchecked`"},
		},
		probe:  "the publisher's pre-pin check is built with no rule dialect",
		closes: "a dialect note and a dialect shipped in the reader",
		open: func(t *testing.T) (bool, string) {
			return len(ruleDialects) == 0, "rule dialects shipped: " + string(rune('0'+len(ruleDialects)))
		},
	},
	{
		id:  "L-07",
		gap: "The hardware connectors are a Ledger device running the Ethereum app (`eip191-secp256k1`, through `key sign --ledger`, `revoke --ledger` and `rotate --ledger`) and a YubiKey's OpenPGP applet (`ed25519` or `eip191-secp256k1`, `key sign --yubikey`, macOS only so far); no other device or wallet is driven",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-fixed-root-identity.md", says: "macOS so far) (§8); no other hardware or wallet connector is built."},
			{file: "docs/DESIGN-notes-fixed-root-identity.md", says: "A key file signer is not a hardware or wallet connector."},
			{help: []string{"key", "sign"}, says: "The Ledger and YubiKey connectors are the only hardware or wallet connectors"},
		},
		probe:  "`key sign --help` offers `--key`, `--ledger` and `--yubikey` and no other device, wallet or connector option; `identity grant --help` offers `--prepare`/`--complete` and opens no device",
		closes: "a connector for another device or wallet (an Ed25519 signer, a wallet)",
		open: func(t *testing.T) (bool, string) {
			h := runIn(t.TempDir(), nil, "identity", "grant", "--help")
			if !strings.Contains(h.stdout, "--prepare") || !strings.Contains(h.stdout, "--complete") {
				return false, "identity grant offers no external-signing package"
			}
			k := runIn(t.TempDir(), nil, "key", "sign", "--help")
			if !strings.Contains(k.stdout, "--key") || !strings.Contains(k.stdout, "--ledger") || !strings.Contains(k.stdout, "--yubikey") {
				return false, "key sign takes no key file, no --ledger or no --yubikey"
			}
			for _, w := range []string{"--device", "--wallet", "--connector", "--hardware", "--trezor", "--keystone", "--piv"} {
				if strings.Contains(h.stdout, w) || strings.Contains(h.stdout, "--ledger") || strings.Contains(h.stdout, "--yubikey") {
					return false, "identity grant offers a device option"
				}
				if strings.Contains(k.stdout, w) {
					return false, "key sign offers " + w
				}
			}
			return true, "key file, external-signing package, the Ledger Ethereum app and the YubiKey OpenPGP applet only"
		},
	},
	{
		id:  "L-08",
		gap: "The only critical extension registered is the fixed-root identity profile's `x_identity_v1` (`rc/2` only): a statement marking any other extension critical, or an `rc/1` statement marking that one, is kept, verified and `unsupported`",
		sources: []limitSource{
			{file: "docs/READER-EXTENSIONS.md", says: "**The only registration is the fixed-root identity profile's `x_identity_v1`"},
		},
		probe:  "through the production reader, a signed rc/1 statement with `crit: [x_ext]`, an rc/1 statement with `crit: [x_identity_v1]`, and an rc/2 statement with `crit: [x_ext, x_identity_v1]` each read verified and `unsupported`, naming the extensions",
		closes: "a registered extension other than `x_identity_v1` in the production reader, or `rc/1` registering one",
		open: func(t *testing.T) (bool, string) {
			k := testKey("limits")
			var got []string
			all := true
			for _, c := range []struct {
				rc   string
				crit []string
			}{{"rc/1", []string{"x_ext"}}, {"rc/1", []string{"x_identity_v1"}}, {"rc/2", []string{"x_ext", "x_identity_v1"}}} {
				b := obj("about", canon.Value(obj("content", dig("x"))), "note", "n")
				for _, n := range c.crit {
					b = withMember(b, n, canon.Value(obj()))
				}
				line, _ := wire.Sign(wire.Draft{RC: c.rc, Kind: "describes", TS: "2026-10-16T00:00:00Z", Crit: c.crit, Body: b}, k)
				st, err := wire.ReadStored(line)
				if err != nil {
					return false, err.Error()
				}
				got = append(got, c.rc+" "+string(st.Status)+" "+st.Why)
				all = all && st.Verified && st.Status == wire.Unsupported && st.Why == "crit "+strings.Join(c.crit, ",")
			}
			return all, strings.Join(got, "; ")
		},
	},
	{
		id:  "L-09",
		gap: "The execution-policy file format is provisional (`rc-exec-policy/0`) and expected to change; the key file (`rc-key/0`) and signing package (`rc-signing-package/1`) formats are frozen",
		sources: []limitSource{
			{file: "docs/EXEC-POLICY.md", says: "**Status: provisional, outside the 1.0 format freeze.**"},
			{file: "docs/KEY-FILES.md", says: "**Status: frozen.** The format tag is this tool's own and is versioned (`rc-key/0`)"},
			{file: "docs/DESIGN-notes-fixed-root-identity.md", says: "Its format tag, `rc-signing-package/1`, is this tool's own and **frozen**"},
		},
		probe:  "the execution policy tag is `rc-exec-policy/0` (and the frozen tags are `rc-key/0` and `rc-signing-package/1`)",
		closes: "a stable execution-policy tag",
		open: func(t *testing.T) (bool, string) {
			return ExecPolicyFormat == "rc-exec-policy/0" && KeyFormat == "rc-key/0" && SigningPackageFormat == "rc-signing-package/1",
				ExecPolicyFormat + " " + KeyFormat + " " + SigningPackageFormat
		},
	},
	{
		id:  "L-10",
		gap: "`fetch` dials https (and http on request) only, through no proxy: a holds naming an `ipfs:`, object-store or `file:` location is never fetched",
		sources: []limitSource{
			{help: []string{"fetch"}, says: "content-addressed networks (ipfs:), object-store schemes and file: are not fetched: admit a local copy with pull. The transport uses no proxy."},
		},
		probe:  "an `ipfs:`, an `s3:` and a `file:` location are refused before dialling with every opt-in given",
		closes: "a transport for another scheme, or proxy support",
		open: func(t *testing.T) (bool, string) {
			for _, l := range []string{"ipfs://bafy", "s3://bucket/key", "file:///tmp/x"} {
				if schemeAllowed(l, true) == nil {
					return false, l + " is fetched"
				}
			}
			return true, "ipfs: s3: file: refused"
		},
	},
	{
		id:  "L-11",
		gap: "The tool does not build for Windows: the execution sandbox opens files with `O_NOFOLLOW` and signals processes with Unix calls",
		sources: []limitSource{
			{file: "docs/CLI-OUTPUTS.md", says: "Windows is not supported: the tool does not build for it."},
		},
		probe:  "under GOOS=windows, `internal/run` includes a file that uses `syscall.O_NOFOLLOW`, and no `_windows.go` file exists in the package",
		closes: "a Windows implementation of the sandbox file opens (a `_windows.go` file, or build constraints on the Unix-only files)",
		open: func(t *testing.T) (bool, string) {
			root, _ := conformance.RepoRoot()
			ctx := build.Default
			ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = "windows", "amd64", false
			pkg, err := ctx.ImportDir(filepath.Join(root, "internal", "run"), 0)
			if err != nil {
				return false, err.Error()
			}
			for _, f := range pkg.GoFiles {
				if strings.HasSuffix(f, "_windows.go") {
					return false, "windows file " + f
				}
			}
			for _, f := range pkg.GoFiles {
				b, err := os.ReadFile(filepath.Join(root, "internal", "run", f))
				if err != nil {
					return false, err.Error()
				}
				if strings.Contains(string(b), "syscall.O_NOFOLLOW") {
					return true, f + " is built for windows and uses syscall.O_NOFOLLOW"
				}
			}
			return false, "no windows-built file uses syscall.O_NOFOLLOW"
		},
	},
	{
		id:  "L-12",
		gap: "`--json` output is not part of the format freeze: it carries no `schema` member yet, and may change when one is added",
		sources: []limitSource{
			{file: "docs/CLI-OUTPUTS.md", says: "the `--json` output is not part of the format freeze. It carries no `schema` member yet, and may change when one is added."},
		},
		probe:  "`list --json` is an object with no `schema` member",
		closes: "a `schema` member on every `--json` object, and a stated compatibility rule",
		open: func(t *testing.T) (bool, string) {
			w := fixture(t)
			r := w.run("list", "--json")
			o := jsonOf(t, r)
			_, has := o.Members["schema"]
			return r.code == ExitOK && !has, r.stdout[:min(len(r.stdout), 200)]
		},
	},
	{
		id:  "L-13",
		gap: "`publish --draft` signs a `rotate_key` without `commons rotate`'s checks (successor, key events already held, merged tips); it warns and proceeds, so the owner's way out after a compromise stays open",
		sources: []limitSource{
			{help: []string{"publish"}, says: "A rotate_key draft is signed as written: none of `commons rotate`'s checks run"},
		},
		probe:  "after `rotate` signs a first rotation, `rotate` refuses a second (`key-already-retired`, exit 1), while `publish --draft` of a `rotate_key` is signed (exit 0) with a `warnings` list naming the skipped checks",
		closes: "`publish --draft` runs the rotate checks for a `rotate_key` (or refuses one it cannot check)",
		open: func(t *testing.T) (bool, string) {
			p := newPubWorld(t)
			p.describe(t, "A1")
			if r := p.rotate("--successor", testKey("S").Signer()); r.code != ExitOK {
				return false, "first rotation: " + r.stdout
			}
			if r := p.rotate("--successor", testKey("U").Signer()); r.code != exitWriterRefused || !strings.Contains(r.stdout, "key-already-retired") {
				return false, "rotate does not refuse a second rotation: " + r.stdout
			}
			d := p.file("rot2.json", `{"kind":"rotate_key","body":{"successor":"`+testKey("U").Signer()+`"}}`)
			r := p.publish("--draft", d)
			o := outObj(t, r)
			w, has := o.Members["warnings"]
			return r.code == ExitOK && has && strings.Contains(string(canon.Encode(w)), "skips the checks"), r.stdout[:min(len(r.stdout), 300)]
		},
	},
	{
		id:  "L-14",
		gap: "A response layout reads JSON only, through one JSON pointer to the record array and one to the state: a CSV, XML, compressed or archived response, or a state spread over several fields, is not read, so its observation's state stays the observer's asserted `state_at_capture` and a rule resolved through a pinned profile is at best `final (as captured, not re-checked)`",
		sources: []limitSource{
			{file: "CHANGELOG.md", says: "Other formats (CSV, XML, a compressed or archived response) are not read yet"},
			{file: "docs/DESIGN-notes-claims-model.md", says: "Other formats (CSV, XML, a compressed or archived response) stay `unchecked`, naming why, until another layout dialect is specified (§15)."},
		},
		probe:  "with a profile pinned in the store-root policy, citing a response layout, and held, `verify` of an observation whose rule `run >= RF` cites it at asserted state `RF`, over a held CSV response whose run column is `R1`, exits 0 with referent `final (as captured, not re-checked)` and the layout read `unchecked` (not I-JSON)",
		closes: "a layout dialect for another response format reads the state out of such a response, so the asserted state is checked against it",
		open: func(t *testing.T) (bool, string) {
			lay := canon.Encode(obj("layout", resolve.ResponseLayoutTag, "records", "", "state", "/run"))
			ld := dig(string(lay))
			prof := canon.Encode(obj("profile", resolve.SourceProfileTag, "source", "s", "dialect", resolve.DialectOrderedLabel, "labels", []string{"SF", "R1", "RF"},
				"documents", []string{ld}))
			pd := dig(string(prof))
			w := newWorld(t)
			w.blob("p", prof)
			w.blob("l", lay)
			captured := "run,value\nR1,1\n"
			w.blob(captured, []byte(captured))
			os.WriteFile(filepath.Join(w.root, PolicyFile), []byte(`{"policy":"rc-hub-policy/1","series":{"source_profiles":[{"digest":"`+pd+`"}]}}`), 0o644)
			ref := obj("endpoint", "https://api.example/settlement", "parameters", obj("period", "x"), "response_digest", dig(captured))
			id := w.sign("O", "O", "observed", obj("content", content(captured), "class", "source", "referent", canon.Value(ref),
				"capture", obj("at", "2026-01-02T00:00:00Z", "evidence", "self-asserted"),
				"finality", obj("rule", "run >= RF", "rule_source", pd, "state_at_capture", obj("run", "RF"))))
			r := w.run("verify", id)
			return r.code == ExitOK && strings.Contains(r.stdout, "status: final (as captured, not re-checked)") &&
				strings.Contains(r.stdout, "unchecked (the response is not I-JSON"), r.stdout[:min(len(r.stdout), 600)]
		},
	},
	{
		id:  "L-15",
		gap: "The only referent re-check is position against the reader's synced Bitcoin header chain: an exact-bytes referent on another chain (`eip155:`, another `bip122:` network) and every source referent are never re-checked, so their status rests on the asserted state, and no re-read of a referent's bytes is built (a reader's own byte re-read cannot corroborate)",
		sources: []limitSource{
			{file: "CHANGELOG.md", says: "Other chains and source referents are not re-checked"},
			{help: []string{"anchor", "headers", "sync"}, says: "Other chains and source referents stay unchecked."},
		},
		probe:  "after `anchor headers sync`, `show` of an exact-bytes observation pinning `eip155:1` at an asserted depth meeting its rule reads `final (as captured, not re-checked)` naming the chain it has no checker for, and a source observation reads its re-check unchecked for its class",
		closes: "a referent checker for another chain, or a byte re-read of a referent",
		open: func(t *testing.T) (bool, string) {
			raw, main, _, tip := forkedTestChain(8, 4, 1)
			w := newWorld(t)
			f := filepath.Join(t.TempDir(), "chain.headers")
			os.WriteFile(f, raw, 0o644)
			env := map[string]string{StateDirEnv: t.TempDir()}
			now := tip.Add(10 * time.Minute)
			useTestChain(t, &now, 0)
			if r := runIn(w.root, env, "anchor", "headers", "sync", "--from", f); r.code != ExitOK {
				return false, "sync: " + r.stdout + r.stderr
			}
			fin := obj("rule", "confirmations ≥ 6", "state_at_capture", obj("depth", 7))
			eth := w.sign("E", "K1", "observed", obj("content", content("e"), "class", "exact-bytes",
				"referent", obj("chain_id", "eip155:1", "block_hash", main[2], "depth", 7),
				"capture", obj("at", "2026-10-16T00:00:00Z", "evidence", "self-asserted"), "finality", fin))
			src := w.sign("S", "K2", "observed", obj("content", content("s"), "class", "source",
				"referent", obj("endpoint", "https://api.example/x", "parameters", obj(), "response_digest", dig("s")),
				"capture", obj("at", "2026-10-16T00:00:00Z", "evidence", "self-asserted")))
			a, b := runIn(w.root, env, "show", eth), runIn(w.root, env, "show", src)
			return strings.Contains(a.stdout, "status: final (as captured, not re-checked)") && strings.Contains(a.stdout, `referent chain "eip155:1" is not this reader's header chain`) &&
				strings.Contains(b.stdout, "no referent checker for this class"), a.stdout + b.stdout
		},
	},
	{
		id:  "L-16",
		gap: "`publish` does not stamp, so a head's anchor exists before its bytes leave the machine only if the author runs `anchor stamp` after `publish` (bitcoin-time note §2, \"stamp before transport\"); `push` refuses to send an uncovered required statement, and a transport outside the tool (a plain `git push`) does not check",
		sources: []limitSource{
			{file: "CHANGELOG.md", says: "`publish` still does not stamp (KNOWN-LIMITS L-16)"},
			{help: []string{"anchor", "stamp"}, says: "publish does not stamp: run anchor stamp after publish, commit, then push"},
		},
		probe:  "`publish` has no option naming a stamp or a calendar",
		closes: "a stamping `publish`",
		open: func(t *testing.T) (bool, string) {
			for _, c := range Commands() {
				if c.Name == "publish" {
					for _, f := range c.Flags {
						if strings.Contains(f.Name, "stamp") || strings.Contains(f.Name, "calendar") {
							return false, "publish --" + f.Name
						}
					}
				}
			}
			return true, "publish does not stamp"
		},
	},
	{
		id:  "L-17",
		gap: "`push` sends only from a git checkout of the hub (the store at the checkout's top level) and only through git: a store kept elsewhere is pulled into a hub checkout first, and there is no package file (`push --out`) for a hub that is not a git repository",
		sources: []limitSource{
			{file: "CHANGELOG.md", says: "`push` still needs the store to be a git checkout of the hub (KNOWN-LIMITS L-17)"},
			{help: []string{"push"}, says: "Run inside a git checkout of the hub whose top level holds rc-store"},
		},
		probe:  "`push` in a store that is not a git checkout exits 2 (`the store is not a git checkout`) and changes nothing, and `push` has no option naming an output file",
		closes: "`push --out <file>` (a package archive any channel can carry), or a push from a store kept elsewhere",
		open: func(t *testing.T) (bool, string) {
			for _, c := range Commands() {
				if c.Name == "push" {
					for _, f := range c.Flags {
						if f.Name == "out" || strings.Contains(f.Name, "file") || strings.Contains(f.Name, "archive") {
							return false, "push --" + f.Name
						}
					}
				}
			}
			w := newWorld(t)
			before := snapshot(t, w.root)
			r := runIn(w.root, nil, "push", "--json")
			return r.code == ExitDidNotStart && strings.Contains(r.stdout, "the store is not a git checkout") && snapshot(t, w.root) == before, r.stdout
		},
	},
	{
		id:  "L-20",
		gap: "The Ledger connector's USB transport is built for Linux (hidraw) and macOS (IOKit) only; on Windows `--ledger` (`key sign`, `key show`, `revoke`, `rotate`) reaches only an emulator",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-fixed-root-identity.md", says: "USB on Windows is not built."},
			{help: []string{"key", "sign"}, says: "on other systems the USB connector is not built"},
		},
		probe:  "for GOOS=windows, `internal/ledger` builds `hid_other.go`, which declares `HIDBuilt = false`",
		closes: "a USB HID transport for Windows (the HID API)",
		open: func(t *testing.T) (bool, string) {
			root, _ := conformance.RepoRoot()
			for _, goos := range []string{"windows"} {
				ctx := build.Default
				ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = goos, "amd64", false
				pkg, err := ctx.ImportDir(filepath.Join(root, "internal", "ledger"), 0)
				if err != nil {
					return false, err.Error()
				}
				if !slices.Contains(pkg.GoFiles, "hid_other.go") {
					return false, goos + " builds a USB transport"
				}
			}
			return true, "windows builds hid_other.go (HIDBuilt = false)"
		},
	},
	{
		id:  "L-21",
		gap: "A key-controlled collection cannot be moved to identity control from the CLI: for a collection whose genesis names only plain keys (rc/1), the writer refuses an edition whose `contents.controllers` name an identity (its editions are rc/1, whose controllers are keys), although the reader resolves a typed identity controller. Create an identity-controlled collection instead: a collection genesis naming an identity controller is written (`publish --draft`, rc/2), a key acting for the identity under a grant carrying `edition` for it publishes its editions (`publish --as`), and those editions may name identity controllers (a collaborator's identity, or a successor identity after a root compromise)",
		sources: []limitSource{
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-21 now covers that case"},
			{file: "docs/COLLABORATING.md", says: "the CLI refuses an edition whose `controllers` name an identity"},
			{help: []string{"publish"}, says: "refused for a key-controlled one (KNOWN-LIMITS L-21)"},
		},
		probe:  "`publish --draft` of an edition whose `contents.controllers` is a typed `{identity: …}` exits 2 (`controllers[0] is not a key`) and changes nothing",
		closes: "an edition moving a key-controlled collection to identity control, written by the CLI (planned for 1.1)",
		open: func(t *testing.T) (bool, string) {
			h := newIDHome(t, wire.AlgEd25519)
			ident := foreignIdentity(t, h, wire.AlgEd25519) // an identity's root signs no genesis (#271)
			g := firstID(t, h.ok("publish", "--draft", h.file("genesis.json", `{"kind":"genesis","body":{"type":"collection","name":"c","controllers":["`+h.signer+`"],"rule":{"any_one":true}}}`)))
			draft := h.file("edition.json", `{"kind":"edition","body":{"resource":"`+g+`","predecessors":["`+g+`"],"contents":{"members":[],"controllers":[{"identity":"`+ident+`"}],"rule":{"any_one":true}}}}`)
			before := storeBytes(t, h.store)
			r := h.run("publish", "--draft", draft)
			return r.code == ExitDidNotStart && strings.Contains(r.stdout, "controllers[0] is not a key") && storeBytes(t, h.store) == before, r.stdout
		},
	},
	{
		id:  "L-25",
		gap: "Only a bare key's `edition` and `withdraw_approval`, and a key's `revoke_key` and `rotate_key`, have an external-signing package route without `--as`: a bare `authored`, `observed`, `describes`, `genesis` or any other kind is refused at `publish --prepare`, so a key held apart (another machine, a device) signs those only as a delegate acting for an identity (`--as`), or not at all.",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-signing-package-v2.md", says: "bare-key kinds other than approvals have no package route"},
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-25"},
		},
		probe:  "`publish --prepare --signer` of a bare `authored` and of a bare `describes` each exit 2, naming the kind, and write no package",
		closes: "a package route for those kinds, if the decision in `DESIGN-notes-signing-package-v2.md` §3.2 is revisited",
		open: func(t *testing.T) (bool, string) {
			h := newIDHome(t, wire.AlgEIP191)
			before := storeBytes(t, h.store)
			c := h.file("c.txt", "bytes")
			pa := filepath.Join(t.TempDir(), "a.pkg")
			ra := runIn(h.store, nil, "publish", "--kind", "authored", "--content", c, "--licence", "CC0-1.0", "--no-holds", "--prepare", pa, "--signer", h.signer, "--json")
			pd := filepath.Join(t.TempDir(), "d.pkg")
			rd := runIn(h.store, nil, "publish", "--kind", "describes", "--about", strings.Repeat("a", 64), "--note", "n", "--prepare", pd, "--signer", h.signer, "--json")
			_, ea := os.Stat(pa)
			_, ed := os.Stat(pd)
			ok := ra.code == ExitDidNotStart && strings.Contains(ra.stdout, "a bare authored has no package route") &&
				rd.code == ExitDidNotStart && strings.Contains(rd.stdout, "a bare describes has no package route") &&
				os.IsNotExist(ea) && os.IsNotExist(ed) && storeBytes(t, h.store) == before
			return ok, ra.stdout + rd.stdout
		},
	},
	{
		id:  "L-23",
		gap: "Whoever holds a plain controller key after its hard revocation can keep the resource from passing `verify`: an edition they approve on any edition where the key was a controller is `contested` for every reader that receives it, and nothing the other controllers publish clears it short of approving that edition. A reader cannot tell the key's two holders apart, so it does not choose. A resource whose controllers are identities does not have this: a delegate key that is cut counts toward nothing, without doubt (C-id-30). Until then, name identities as controllers, and pin an edition where a consumer needs a stable answer.",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-claims-model.md", says: "That doubt has a cost for a plain controller key"},
			{file: "docs/DESIGN-notes-fixed-root-identity.md", says: "A plain controller key has no such statement above it (KNOWN-LIMITS L-23)"},
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-23"},
		},
		probe:  "controllers `{K, M}` under any one; `K` is hard-revoked with `last_good` at its first edition; a copy of `K`'s key file in a store without the revocation approves an edition on that first edition; a reader holding everything shows it `contested` and `verify` on the resource exits 3, also after `M` publishes on the current edition",
		closes: "a statement by which a resource's controllers dismiss a contested edition (after 1.0), or plain controller keys no longer written",
		open: func(t *testing.T) (bool, string) {
			k, m, reader := newIDHome(t, wire.AlgEd25519), newIDHome(t, wire.AlgEd25519), newIDHome(t, wire.AlgEd25519)
			ctrl := []string{`"` + k.signer + `"`, `"` + m.signer + `"`}
			slices.Sort(ctrl)
			g := firstID(t, m.ok("publish", "--draft", m.file("g.json", `{"kind":"genesis","body":{"type":"collection","name":"c","controllers":[`+strings.Join(ctrl, ",")+`],"rule":{"any_one":true}}}`)))
			edition := func(h *idHome, pred, note string) string {
				return firstID(t, h.ok("publish", "--draft", h.file("e.json", `{"kind":"edition","body":{"resource":"`+g+`","predecessors":["`+pred+`"],"contents":{"members":[],"note":"`+note+`"}}}`)))
			}
			editionOf := func(h *idHome, approval string) string {
				for _, e := range member(jsonOf(t, h.read("show", g)), "resource_view", "editions").(canon.Array) {
					if strings.Contains(string(canon.Encode(e.(*canon.Object).Members["approvals"])), approval) {
						return string(e.(*canon.Object).Members["edition"].(canon.String))
					}
				}
				t.Fatalf("no edition holds %s", approval)
				return ""
			}
			k.pullFrom(m)
			a1 := edition(k, g, "one")
			e1 := editionOf(k, a1)
			// a copy of K's key file, on a machine whose store never takes the revocation
			copyK := &idHome{t: t, store: drillStore(t), key: k.file("copy.key", ""), signer: k.signer}
			kb, _ := os.ReadFile(k.key)
			os.WriteFile(copyK.key, kb, 0o600)
			os.Chmod(copyK.key, 0o600)
			copyK.pullFrom(m)
			copyK.pullFrom(k)
			k.ok("revoke", "--reason", "key_compromise", "--last-good", a1)
			m.pullFrom(k)
			e2 := editionOf(m, edition(m, e1, "two"))
			for _, h := range []*idHome{k, m} {
				reader.pullFrom(h)
			}
			clean := reader.read("verify", g)
			edition(copyK, e1, "by the revoked key")
			reader.pullFrom(copyK)
			held := reader.read("verify", g)
			m.pullFrom(copyK)
			edition(m, e2, "three")
			reader.pullFrom(m)
			after := reader.read("verify", g)
			ok := clean.code == ExitOK && held.code == ExitCouldNot && after.code == ExitCouldNot &&
				member(jsonOf(t, after), "resource_view", "contested") != nil
			return ok, held.stdout
		},
	},
	{
		id:  "L-24",
		gap: "The recoverable-root identity profile (`recoverable-root-v1`) is read and not written: the reader evaluates such an identity, its recoveries and its generations (`docs/DESIGN-notes-recoverable-root-identity.md` §5, conformance cases C-id-46 to C-id-77), but no command creates a `recoverable-root-v1` inception, a recovery key or its commitment, or any of `identity_succession`, `identity_recovery` and `identity_handover`. `identity new` writes `fixed-root-v1` only. Readers ship one release before writers, as for the fixed-root profile",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-recoverable-root-identity.md", says: "No command writes a `recoverable-root-v1` inception"},
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-24"},
		},
		probe:  "`identity new --profile recoverable-root-v1` exits 2 (`unknown-option`), writing nothing; the help of `identity new` names `fixed-root-v1` as the profile it signs",
		closes: "the writer side of the profile: `recovery new`, `identity new --recovery`, and the recovery commands (recoverable-root note §7), with the signing-package revision for their statements (#279)",
		open: func(t *testing.T) (bool, string) {
			h := newIDHome(t, wire.AlgEIP191)
			before := storeBytes(t, h.store)
			r := h.run("identity", "new", "--profile", wire.RecoverableRootProfile)
			help := runIn(t.TempDir(), nil, "identity", "new", "--help").stdout
			ok := r.code == ExitDidNotStart && strings.Contains(r.stdout, "unknown-option") && storeBytes(t, h.store) == before &&
				strings.Contains(help, wire.FixedRootProfile) && !strings.Contains(help, wire.RecoverableRootProfile)
			return ok, r.stdout
		},
	},
	{
		id:  "L-26",
		gap: "A signing package's `log_tips` are not signed, so the holder's signature on a hard `revoke_key` does not say which tips of the log they reviewed. When a branch of the key arrives below the line the revocation extends, after it was signed, whoever runs `revoke --complete` can edit `log_tips` to list the new tip and the revocation completes, cutting that branch; the branch is always listed in `stop_counting`, and nobody gains authority, but the signer did not review it (#305). A log that moved past the prepared line is refused whatever `log_tips` say",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-signing-package-v2.md", says: "Telling the two apart needs something the holder signs that names the reviewed tips."},
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-26"},
		},
		probe:  "a hard `revoke_key` prepared at the one tip and signed; a branch arrives below it: `revoke --complete` is `stale-prepare`, exit 1; with `log_tips` edited to both tips it completes and lists the branch in `stop_counting`; the honest package prepared on that forked log carries the same envelope",
		closes: "a second signature by the holder over the statement id and the reviewed tips (a review receipt), checked at `--complete`; or a hard revocation whose signed bytes name the tips, which is a format change",
		open: func(t *testing.T) (bool, string) {
			h := newKeHome(t, wire.AlgEd25519)
			l0 := h.line(h.store, "zero")
			l1 := h.line(h.store, "one")
			cmd := []string{"revoke", "--reason", "key_compromise", "--last-good", l1, "--ts", keTS}
			pp, edited := h.prepare("l26.pkg", cmd...)
			sig := h.signDev(pp)
			other := copyStore(t, h.store)
			branch := h.line(other, "branch", l0)
			deliverLines(t, h.store, []byte(lineOf(t, other, branch)))
			_, honest := h.prepare("l26-honest.pkg", append(slices.Clone(cmd), "--prev", l1)...)
			same := string(canon.Encode(honest.Members["envelope"])) == string(canon.Encode(edited.Members["envelope"]))
			before := storeBytes(t, h.store)
			r1 := h.complete([]string{"revoke"}, pp, sig)
			refused := r1.code == exitWriterRefused && strings.Contains(r1.stdout, "stale-prepare") && storeBytes(t, h.store) == before
			editTips(t, pp, l1, branch)
			r2 := h.complete([]string{"revoke"}, pp, sig)
			if r2.code != ExitOK {
				return false, r1.stdout + r2.stdout
			}
			cut := stopCounting(t, jsonOf(t, r2))
			return same && refused && len(cut) == 1 && cut[0] == branch, r1.stdout + r2.stdout
		},
	},
	{
		id:  "L-27",
		gap: "Only `verify --rerun` and `run --publish` run a `protocol` workflow's comparator, and only on the reader's own re-run. `show`, `list` and `verify` without `--rerun` run nothing, so two held runs with different bytes are never compared: they read `unchecked`, `verify` exits 3, and no view shows `T1`. A signed `reproduced: match` does not change that (a signed result is never graded). A `reproduced` names its comparator by hash and does not carry the comparator run's environment record",
		sources: []limitSource{
			{file: "docs/DESIGN-notes-execution.md", says: "The read commands run no comparator, so two held runs with different bytes are never compared by `show`, `list` or `verify` without `--rerun`."},
			{file: "docs/DESIGN-notes-execution.md", says: "the comparator's environment record is not written into the `reproduced` statement"},
			{help: []string{"verify"}, says: "Without --rerun no comparator runs, so different outputs under a protocol workflow read unchecked and no view shows T1."},
			{file: "CHANGELOG.md", says: "KNOWN-LIMITS L-27"},
		},
		probe:  "two keys derive different bytes under a `protocol` workflow that names a comparator: `verify` exits 3 with grade `unchecked`, `show` says the command runs no comparator, and no read command has an `--exec-policy` option except `verify`, where it applies only with `--rerun`",
		closes: "a read command that runs the declared comparator over held runs under the reader's execution policy (an explicit option), so the group can read `T1`",
		open: func(t *testing.T) (bool, string) {
			for _, c := range Commands() {
				if !slices.Contains([]string{"show", "list", "explain", "status"}, c.Name) {
					continue
				}
				for _, f := range c.Flags {
					if strings.Contains(f.Name, "exec") || strings.Contains(f.Name, "comparator") || strings.Contains(f.Name, "compare") {
						return false, c.Name + " --" + f.Name
					}
				}
			}
			w := fixture(t)
			r := w.run("verify", dig("prot1"), "--json")
			sh := w.run("show", dig("prot1"))
			noPol := w.run("verify", dig("prot1"), "--exec-policy", "nowhere.json")
			return r.code == ExitCouldNot && jsonOf(t, r).Members["grade"] == canon.String("unchecked") &&
				strings.Contains(sh.stdout, NoReadComparatorWhy) && !strings.Contains(sh.stdout, "T1") && noPol.code == ExitDidNotStart, r.stdout + sh.stdout
		},
	},
}

// TestDocumentedLimits: C-core-07.
func TestDocumentedLimits(t *testing.T) {
	conformance.Covers(t, "C-core-07")
	root, _ := conformance.RepoRoot()
	for _, l := range limits {
		t.Run(l.id, func(t *testing.T) {
			for _, s := range l.sources {
				var text string
				if s.file != "" {
					b, err := os.ReadFile(filepath.Join(root, s.file))
					if err != nil {
						t.Fatal(err)
					}
					text = string(b)
				} else {
					r := runIn(t.TempDir(), nil, append(s.help, "--help")...)
					text = r.stdout
				}
				if !strings.Contains(squash(text), squash(s.says)) {
					t.Fatalf("%s no longer says %q: update this row and docs/KNOWN-LIMITS.md", s.where(), s.says)
				}
			}
			if open, got := l.open(t); !open {
				t.Fatalf("the gap looks closed (%s): update the documentation in %d place(s), then this row\nobserved: %s", l.gap, len(l.sources), got)
			}
		})
	}
	p := filepath.Join(root, "docs", "KNOWN-LIMITS.md")
	want := limitsMarkdown()
	if os.Getenv("RC_UPDATE_DOCS") == "1" {
		os.WriteFile(p, []byte(want), 0o644)
	}
	if got, err := os.ReadFile(p); err != nil || string(got) != want {
		t.Fatal("docs/KNOWN-LIMITS.md is not the generated list; run RC_UPDATE_DOCS=1 go test -run TestDocumentedLimits ./internal/cli")
	}
}

func limitsMarkdown() string {
	var b strings.Builder
	b.WriteString("# Known limits\n\n")
	b.WriteString("Generated from `internal/cli/limits_test.go` by `RC_UPDATE_DOCS=1 go test -run TestDocumentedLimits ./internal/cli`.\n")
	b.WriteString("Do not edit by hand.\n\n")
	b.WriteString("Every gap below is documented where users read it, and each has a test asserting the gap is still open\n")
	b.WriteString("(conformance case C-core-07). The test fails when the quoted words leave their file or when the probe finds\n")
	b.WriteString("the gap closed, so the documentation and this list change with the code.\n\n")
	b.WriteString("| id | limit | where users read it | the test checks (holds while open) | closed when |\n|---|---|---|---|---|\n")
	for _, l := range limits {
		var ws []string
		for _, s := range l.sources {
			ws = append(ws, s.where())
		}
		b.WriteString("| " + l.id + " | " + l.gap + " | " + strings.Join(ws, "<br>") + " | " + l.probe + " | " + l.closes + " |\n")
	}
	return b.String()
}
