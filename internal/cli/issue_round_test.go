package cli

import (
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/store"
	"github.com/research-common/research-commons/internal/wire"
)

// Regression tests for defects reported by a reader and curator of bibliography hubs: each test names the
// behaviour, and holds the text of a help page to what the command does.

func warningsOf(o *canon.Object) []string {
	var out []string
	if a, ok := o.Members["warnings"].(canon.Array); ok {
		for _, w := range a {
			out = append(out, string(w.(canon.String)))
		}
	}
	return out
}

func memberText(o *canon.Object, k string) string {
	s, _ := o.Members[k].(canon.String)
	return string(s)
}

func memberInt(t *testing.T, o *canon.Object, k string) int64 {
	t.Helper()
	n, ok := o.Members[k].(canon.Int)
	if !ok {
		t.Fatalf("member %q is %T, want an integer", k, o.Members[k])
	}
	return int64(n)
}

// TestDryRunOneAccountOfSigning: the option's help, the long help and the dry run's own note give one account of a
// dry run with a key file: it signs in memory, discards the signature and writes nothing. No page of a command
// whose dry run signs says it "signs nothing", and the store is unchanged after the dry run.
func TestDryRunOneAccountOfSigning(t *testing.T) {
	p := newPubWorld(t)
	for _, name := range []string{"publish", "publish task", "publish grant", "run", "rotate", "revoke", "identity new", "identity grant", "identity cut"} {
		words := append([]string{"help"}, strings.Fields(name)...)
		r := runIn(t.TempDir(), nil, append(words, "--json")...)
		if r.code != 0 {
			t.Fatalf("help %s: %d %s", name, r.code, r.stdout)
		}
		o := jsonOf(t, r)
		flag := ""
		for _, f := range o.Members["options"].(canon.Array) {
			if fo := f.(*canon.Object); memberText(fo, "option") == "--dry-run" {
				flag = memberText(fo, "summary")
			}
		}
		if flag != dryRunFlagHelp {
			t.Errorf("%s: --dry-run help is %q, want the writers' one account", name, flag)
		}
		desc := memberText(o, "description")
		for _, wrong := range []string{"--dry-run signs nothing", "prints the exact statement and signs nothing"} {
			if strings.Contains(desc, wrong) {
				t.Errorf("%s: the long help still says %q, and a key file's dry run signs in memory", name, wrong)
			}
		}
	}
	for _, s := range []string{dryRunFlagHelp, dryRunSigns, dryRunNote} {
		if !strings.Contains(s, "signs in memory") && !strings.Contains(s, "signed in memory") {
			t.Errorf("an account of the dry run does not say it signs in memory: %q", s)
		}
		if !strings.Contains(s, "discard") {
			t.Errorf("an account of the dry run does not say the signature is discarded: %q", s)
		}
	}
	// the anchor commands' dry run stops before any statement is built: their help says so, in its own words
	for _, name := range []string{"anchor stamp", "anchor upgrade"} {
		c := commandByName(name)
		for _, f := range c.Flags {
			if f.Name == "dry-run" && f.Help != dryRunNoSign {
				t.Errorf("%s: --dry-run help is %q", name, f.Help)
			}
		}
	}

	before := snapshot(t, p.root)
	r := p.publish("--kind", "authored", "--type", "other", "--content", p.file("note.txt", "fixture\n"), "--dry-run")
	if r.code != 0 {
		t.Fatalf("dry run: %d %s%s", r.code, r.stdout, r.stderr)
	}
	o := outObj(t, r)
	if memberText(o, "note") != dryRunNote {
		t.Errorf("note is %q", memberText(o, "note"))
	}
	for _, s := range statementsOf(o) {
		// the statement printed verifies: it was signed, which is what the note says
		if got, limit := memberInt(t, s, "signed_bytes"), memberInt(t, s, "signed_bytes_limit"); got <= 0 || got > limit || limit != wire.MaxSignedString {
			t.Errorf("signed_bytes %d of %d", got, limit)
		}
	}
	if after := snapshot(t, p.root); after != before {
		t.Error("the dry run changed the store")
	}
}

// TestOversizeStatementNamesItsSize: a statement over the signed-string limit is refused as before (exit 2, title
// and reason unchanged, the detail still starting "size limit 65536"), and now says how large it is: size, limit and
// excess as members, and in words. A dry run under the limit prints each statement's signed size beside the limit.
func TestOversizeStatementNamesItsSize(t *testing.T) {
	p := newPubWorld(t)
	gr := p.publish("--draft", p.file("g.json", string(canon.Encode(obj("kind", "genesis", "body",
		obj("type", "collection", "name", "size", "controllers", []string{p.signer}, "rule", obj("any_one", true)))))))
	if gr.code != 0 {
		t.Fatalf("genesis: %d %s", gr.code, gr.stdout)
	}
	g := memberText(statementsOf(outObj(t, gr))[0], "statement")
	edition := func(n int) result {
		ms := canon.Array{}
		for i := 0; i < n; i++ {
			ms = append(ms, obj("content", dig("m"+strconv.Itoa(i)), "role", "submission-note"))
		}
		d := obj("kind", "edition", "body", obj("resource", g, "predecessors", []string{g}, "contents", obj("selection", "curated", "members", ms)))
		return p.publish("--draft", p.file("e"+strconv.Itoa(n)+".json", string(canon.Encode(d))), "--dry-run")
	}
	ok := edition(400)
	if ok.code != 0 {
		t.Fatalf("400 members: %d %s", ok.code, ok.stdout)
	}
	st := statementsOf(outObj(t, ok))[0]
	size, limit := memberInt(t, st, "signed_bytes"), memberInt(t, st, "signed_bytes_limit")
	if limit != wire.MaxSignedString || size <= 40000 || size >= limit {
		t.Errorf("400 members: signed_bytes %d, limit %d", size, limit)
	}
	big := edition(620)
	if big.code != ExitDidNotStart {
		t.Fatalf("620 members: exit %d, want 2: %s", big.code, big.stdout)
	}
	o := outObj(t, big)
	if memberText(o, "title") != "refused: size limit" || !strings.Contains(memberText(o, "peer_text"), "size limit 65536") {
		t.Errorf("title %q, peer_text %q", memberText(o, "title"), memberText(o, "peer_text"))
	}
	sz, lim, ex := memberInt(t, o, "size_bytes"), memberInt(t, o, "limit_bytes"), memberInt(t, o, "excess_bytes")
	if lim != wire.MaxSignedString || sz <= lim || ex != sz-lim {
		t.Errorf("size %d, limit %d, excess %d", sz, lim, ex)
	}
	for _, want := range []string{strconv.FormatInt(sz, 10), strconv.FormatInt(ex, 10) + " over", "nothing was signed"} {
		if !strings.Contains(memberText(o, "detail"), want) {
			t.Errorf("detail lacks %q: %s", want, memberText(o, "detail"))
		}
	}
	if !strings.Contains(memberText(o, "next"), "fewer members") {
		t.Errorf("next: %s", memberText(o, "next"))
	}
	// a problem of another kind carries no size members
	other := outObj(t, p.publish("--kind", "authored", "--type", "bibliography", "--content", p.file("x", "x")))
	for _, k := range []string{"size_bytes", "limit_bytes", "excess_bytes"} {
		if _, has := other.Members[k]; has {
			t.Errorf("a refusal that is not a size refusal has %q", k)
		}
	}
}

// TestAuthoredTypeDefaultWarns: --kind authored without --type still signs type dataset, and says so in a warning;
// with --type there is no such warning. The warning is printed only: the statement is the same either way.
func TestAuthoredTypeDefaultWarns(t *testing.T) {
	p := newPubWorld(t)
	f := p.file("notes.md", "# notes\n")
	typeOf := func(r result) string {
		body := statementsOf(outObj(t, r))[0].Members["body"].(*canon.Object)
		return memberText(body, "type")
	}
	has := func(r result) bool {
		for _, w := range warningsOf(outObj(t, r)) {
			if w == typeDefaultWarning {
				return true
			}
		}
		return false
	}
	def := p.publish("--kind", "authored", "--content", f, "--ts", "2026-10-16T02:00:00Z", "--dry-run")
	if def.code != 0 || typeOf(def) != "dataset" || !has(def) {
		t.Fatalf("no --type: exit %d, type %q, warned %v: %s", def.code, typeOf(def), has(def), def.stdout)
	}
	stated := p.publish("--kind", "authored", "--type", "dataset", "--content", f, "--ts", "2026-10-16T02:00:00Z", "--dry-run")
	if stated.code != 0 || has(stated) {
		t.Fatalf("--type dataset: exit %d, warned %v", stated.code, has(stated))
	}
	// the same statement either way: the warning is not part of what is signed
	if a, b := memberText(statementsOf(outObj(t, def))[0], "statement"), memberText(statementsOf(outObj(t, stated))[0], "statement"); a != b {
		t.Errorf("the default and the stated type give different statements: %s, %s", a, b)
	}
	if r := p.publish("--kind", "authored", "--type", "synthesis", "--content", f, "--dry-run"); r.code != 0 || has(r) || typeOf(r) != "synthesis" {
		t.Errorf("--type synthesis: exit %d, warned %v, type %q", r.code, has(r), typeOf(r))
	}
	// the human form prints it too
	txt := runIn(p.root, nil, "publish", "--key", p.key, "--kind", "authored", "--content", f, "--dry-run")
	if !strings.Contains(txt.stdout, "--type was not given") {
		t.Errorf("the text form lacks the warning:\n%s", txt.stdout)
	}
}

// TestFetchRowForStatementWithoutBlob: a held statement that names no single blob (an edition) and a statement
// that is not held read the same state token in a fetch and in its preview, and only the held one carries the
// note. The rows are equal between the two modes; the exits are each mode's own, as before.
func TestFetchRowForStatementWithoutBlob(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "K1", 1, "K1")
	// approve returns the approval statement's id, then the edition id: fetch is given the statement
	approval, _ := w.approve("E", "K1", editionBody(g, []string{g}, []string{"a"}))
	absent := strings.Repeat("0", 64)
	rows := func(r result) [][2]string {
		var out [][2]string
		for _, row := range fetchRows(t, r) {
			out = append(out, [2]string{stateOf(row), memberText(row, "note")})
		}
		return out
	}
	dry := w.run("fetch", "--dry-run", approval, absent, "--json")
	real := w.run("fetch", approval, absent, "--json")
	if dry.code != ExitOK {
		t.Fatalf("fetch --dry-run: exit %d: %s", dry.code, dry.stdout)
	}
	d, r := rows(dry), rows(real)
	if len(d) != 2 || len(r) != 2 || d[0] != r[0] || d[1] != r[1] {
		t.Fatalf("the preview and the fetch differ:\n%v\n%v", d, r)
	}
	if d[0][0] != "no statement held" || !strings.Contains(d[0][1], "is held and names no blob") {
		t.Errorf("held edition row: %v", d[0])
	}
	if d[1][0] != "no statement held" || d[1][1] != "" {
		t.Errorf("absent statement row: %v", d[1])
	}
	txt := w.run("fetch", "--dry-run", approval, absent)
	if strings.Count(txt.stdout, "is held and names no blob") != 1 {
		t.Errorf("the text form prints the note %d times, want once:\n%s", strings.Count(txt.stdout, "is held and names no blob"), txt.stdout)
	}
}

// TestKeyNewWarnsInsideATree: key new writes the key wherever --out names, as before, and warns when that place
// is inside a git checkout or a store; elsewhere it prints no warning. It never refuses.
func TestKeyNewWarnsInsideATree(t *testing.T) {
	base := t.TempDir()
	if w := keyFileInsideTree(filepath.Join(base, "x.key")); w != "" {
		t.Skip("the temporary directory is itself inside a checkout or a store: the no-warning case cannot be shown here")
	}
	plain := filepath.Join(base, "plain")
	repo := filepath.Join(base, "repo", "sub")
	for _, d := range []string{plain, repo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// a .git entry is all the check reads: a directory in a checkout, a file in a worktree
	if err := os.Mkdir(filepath.Join(base, "repo", ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	st := newWorld(t)
	cases := []struct {
		dir, alg, want string
	}{
		{plain, wire.AlgEd25519, ""},
		{repo, wire.AlgEd25519, "inside a git checkout"},
		{st.root, wire.AlgEIP191, "inside a store"},
	}
	for _, c := range cases {
		out := filepath.Join(c.dir, "k.key")
		r := runIn(c.dir, nil, "key", "new", "--out", out, "--alg", c.alg, "--json")
		if r.code != 0 {
			t.Fatalf("%s: key new refused: %d %s", c.dir, r.code, r.stdout)
		}
		if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: the key file was not written 0600: %v", c.dir, err)
		}
		ws := warningsOf(jsonOf(t, r))
		switch {
		case c.want == "" && len(ws) != 0:
			t.Errorf("%s: unexpected warning %q", c.dir, ws)
		case c.want != "" && (len(ws) != 1 || !strings.Contains(ws[0], c.want) || !strings.Contains(ws[0], "The key was written")):
			t.Errorf("%s: warnings %q, want one naming %q", c.dir, ws, c.want)
		}
		if strings.Contains(r.stdout, secretOf(t, out)) {
			t.Fatal("key new printed key material")
		}
	}
	// a directory that is a link into the checkout: the key lands in the checkout, so the warning is the same
	link := filepath.Join(plain, "link")
	if err := os.Symlink(repo, link); err == nil {
		r := runIn(plain, nil, "key", "new", "--out", filepath.Join(link, "linked.key"), "--json")
		if ws := warningsOf(jsonOf(t, r)); r.code != 0 || len(ws) != 1 || !strings.Contains(ws[0], "inside a git checkout") {
			t.Errorf("through a symlinked directory: exit %d, warnings %q", r.code, ws)
		}
		if _, err := os.Stat(filepath.Join(repo, "linked.key")); err != nil {
			t.Errorf("the key was not written where the link points: %v", err)
		}
	}
	// a relative --out is taken from the process's working directory (key new has always resolved it so), so the
	// test changes directory for real: the file must land in the checkout, never beside this test
	t.Chdir(repo)
	if ws := warningsOf(jsonOf(t, runIn(repo, nil, "key", "new", "--out", "rel.key", "--json"))); len(ws) != 1 {
		t.Errorf("relative --out inside a checkout: warnings %q", ws)
	}
	if _, err := os.Stat(filepath.Join(repo, "rel.key")); err != nil {
		t.Errorf("the relative key file is not in the checkout: %v", err)
	}
	// a real checkout, when git is here: the same answer from what git itself writes
	if _, err := exec.LookPath("git"); err == nil {
		d := filepath.Join(base, "real")
		if out, err := exec.Command("git", "init", "-q", d).CombinedOutput(); err != nil {
			t.Skipf("git init: %v %s", err, out)
		}
		r := runIn(d, nil, "key", "new", "--out", filepath.Join(d, "me.key"), "--json")
		if ws := warningsOf(jsonOf(t, r)); r.code != 0 || len(ws) != 1 || !strings.Contains(ws[0], "inside a git checkout") {
			t.Errorf("git init checkout: exit %d, warnings %q", r.code, ws)
		}
	}
}

// TestBareChecksumHint: 64 bare hex is a statement id. When no statement has it and a blob held here has that
// sha256, show and verify say the digest form; the status token and the exits are unchanged, and an id that is
// neither gets no note.
func TestBareChecksumHint(t *testing.T) {
	w := newWorld(t)
	d := w.blob("a", []byte("a"))
	w.authored("A", "K1", "a")
	bare := strings.TrimPrefix(d, "sha256:")
	if _, err := hex.DecodeString(bare); err != nil || len(bare) != 64 {
		t.Fatalf("fixture digest %q", d)
	}
	for _, cmd := range []string{"show", "verify"} {
		r := w.run(cmd, bare, "--json")
		o := jsonOf(t, r)
		want := ExitOK
		if cmd == "verify" {
			want = ExitCouldNot
		}
		if r.code != want || string(canon.Encode(o.Members["status"])) != `"no statement held"` {
			t.Errorf("%s <bare checksum>: exit %d (want %d), status %s", cmd, r.code, want, canon.Encode(o.Members["status"]))
		}
		if n := memberText(o, "note"); !strings.Contains(n, "sha256:"+bare) {
			t.Errorf("%s <bare checksum>: note %q does not name the digest form", cmd, n)
		}
		none := jsonOf(t, w.run(cmd, strings.Repeat("0", 64), "--json"))
		if _, has := none.Members["note"]; has {
			t.Errorf("%s of an id nothing here has carries a note", cmd)
		}
	}
	if r := w.run("verify", d, "--json"); r.code != ExitOK {
		t.Errorf("verify of the digest form: exit %d", r.code)
	}
}

// TestHelpSaysWhatARefIs: every command that takes a digest or an id says, in an Arguments section generated from
// the argument's shape, that a content digest carries sha256: and a statement id does not; and the list page no
// longer promises one line per blob.
func TestHelpSaysWhatARefIs(t *testing.T) {
	for _, c := range Commands() {
		takesRef := false
		for _, a := range c.Args {
			if a.Shape != ShapeText {
				takesRef = true
			}
		}
		if !takesRef {
			continue
		}
		words := append([]string{"help"}, strings.Fields(c.Name)...)
		txt := runIn(t.TempDir(), nil, words...)
		if txt.code != 0 || !strings.Contains(txt.stdout, "\nArguments:\n") {
			t.Errorf("help %s has no Arguments section", c.Name)
			continue
		}
		o := jsonOf(t, runIn(t.TempDir(), nil, append(words, "--json")...))
		args, _ := o.Members["arguments"].(canon.Array)
		if len(args) == 0 {
			t.Errorf("help %s --json has no arguments", c.Name)
			continue
		}
		sum := memberText(args[0].(*canon.Object), "summary")
		for _, a := range c.Args {
			switch a.Shape {
			case ShapeRef, ShapeRefOrKey:
				for _, want := range []string{"sha256: followed by 64 lowercase hex", "64 lowercase hex, no prefix", "first 12 hex"} {
					if !strings.Contains(sum, want) {
						t.Errorf("help %s: the argument's summary lacks %q", c.Name, want)
					}
				}
			}
		}
	}
	list := commandByName("list")
	for _, s := range []string{list.Summary, list.Help} {
		if strings.Contains(strings.ToLower(s), "one line per blob") || strings.Contains(s, "one line of tokens each") {
			t.Errorf("list still promises one line per blob: %q", s)
		}
	}
	if !strings.Contains(list.Help, "count is the number of those blobs") {
		t.Error("list help does not say what count counts")
	}
}

// TestKeyFilesAreScannerSecrets: the file `key new` writes, for either algorithm, is flagged by the scanner's
// default patterns, so the two cannot drift apart (the secp256k1 file's secret member is "scalar"). The finding
// never repeats the secret.
func TestKeyFilesAreScannerSecrets(t *testing.T) {
	dir := t.TempDir()
	for _, alg := range []string{wire.AlgEd25519, wire.AlgEIP191} {
		path, _ := newKeyFile(t, dir, alg)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fs, err := store.KeyScan{}.Inspect(filepath.Base(path), b)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range fs {
			found = found || f.Rule == "secret-pattern:rc-key-secret"
			if strings.Contains(f.Detail, secretOf(t, path)) {
				t.Fatal("the finding repeats the secret")
			}
		}
		if !found {
			t.Errorf("%s key file is not flagged by the default scan: %v", alg, fs)
		}
	}
}

// TestPullNamesAnEnclosingDirectory: a package whose store is one directory down (an archive a forge makes of a tag,
// or a tar of the directory and not of its contents) is refused whole, as before, with every object's refusal in the
// JSON; the report now names the one cause and the directory, and the text prints that and not one row per object.
// A package with the marker at its root, and one that is not a store at all, get no such note.
func TestPullNamesAnEnclosingDirectory(t *testing.T) {
	src := newWorld(t)
	src.blob("a", []byte("a"))
	src.authored("A", "K1", "a")
	good := src.pkgDir()
	var files [][2]string
	n := 0
	filepath.Walk(good, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			rel, _ := filepath.Rel(good, p)
			files = append(files, [2]string{"hub-edition-009/" + filepath.ToSlash(rel), string(mustRead(t, p))})
			n++
		}
		return nil
	})
	files = append(files, [2]string{"hub-edition-009/README.md", "a hub\n"})
	n++
	dir := t.TempDir()
	enclosed := filepath.Join(dir, "tag.tar")
	if err := os.WriteFile(enclosed, tarOf(t, files...), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := newWorld(t)
	r := dst.run("pull", "--dry-run", enclosed, "--json")
	o := jsonOf(t, r)
	if r.code != 1 || memberInt(t, members(t, o, "counts"), "refused") != int64(n) {
		t.Fatalf("an enclosed store: exit %d, counts %s", r.code, canon.Encode(o.Members["counts"]))
	}
	if rows := o.Members["objects"].(canon.Array); len(rows) != n {
		t.Errorf("the JSON lists %d refusals, want every one of %d", len(rows), n)
	}
	note := members(t, o, "package_note")
	if memberText(note, "enclosing_directory") != "hub-edition-009" || !strings.Contains(memberText(note, "next"), "git archive") {
		t.Errorf("package_note: %s", canon.Encode(note))
	}
	txt := dst.run("pull", "--dry-run", enclosed)
	if txt.code != 1 || strings.Count(txt.stdout, "not a store tree") != 0 || !strings.Contains(txt.stdout, "enclosing directory: \"hub-edition-009\"") ||
		!strings.Contains(txt.stdout, strconv.Itoa(n)+" objects, each for the reason in package note") {
		t.Errorf("the text form does not summarise the refusals:\n%s", txt.stdout)
	}
	// the marker at the root: admitted, no note
	if ok := jsonOf(t, dst.run("pull", "--dry-run", good, "--json")); ok.Members["package_note"] != nil {
		t.Error("a store tree with its marker at the root carries a package note")
	}
	// one directory down with no marker in it is not a store one level down: refused as before, no note
	var plain [][2]string
	for _, f := range files {
		if !strings.HasSuffix(f[0], "/rc-store") {
			plain = append(plain, f)
		}
	}
	noMarker := filepath.Join(dir, "plain.tar")
	if err := os.WriteFile(noMarker, tarOf(t, plain...), 0o644); err != nil {
		t.Fatal(err)
	}
	pr := dst.run("pull", "--dry-run", noMarker, "--json")
	if po := jsonOf(t, pr); pr.code != 1 || po.Members["package_note"] != nil {
		t.Errorf("a directory with no marker: exit %d, note %v", pr.code, po.Members["package_note"] != nil)
	}
	// two top-level directories: not one enclosing directory
	two := append([][2]string{{"other/x", "x"}}, files...)
	twoTar := filepath.Join(dir, "two.tar")
	if err := os.WriteFile(twoTar, tarOf(t, two...), 0o644); err != nil {
		t.Fatal(err)
	}
	if to := jsonOf(t, dst.run("pull", "--dry-run", twoTar, "--json")); to.Members["package_note"] != nil {
		t.Error("two top-level directories were read as one enclosing directory")
	}
}

// TestRefArgumentHelpMatchesWhatIsAccepted: the generated Arguments text says what the shape check accepts, form by
// form, so the help cannot promise a form the command refuses: a full digest, a full id, a bare 12-hex alias of
// either and a sha256:-prefixed alias are accepted by every ref command; a key only where the shape takes one; and
// uppercase hex by none.
func TestRefArgumentHelpMatchesWhatIsAccepted(t *testing.T) {
	hex64 := strings.Repeat("ab", 32)
	forms := []struct {
		v            string
		ref, keyOnly bool
	}{
		{"sha256:" + hex64, true, false},
		{hex64, true, false},
		{hex64[:12], true, false},
		{"sha256:" + hex64[:12], true, false},
		{"ed25519:" + hex64, false, true},
		{"0x" + hex64[:40], false, true},
		{strings.ToUpper(hex64), false, false},
		{"sha256:" + strings.ToUpper(hex64), false, false},
	}
	for _, sh := range []Shape{ShapeRef, ShapeRefOrKey} {
		help := shapeHelp(sh)
		if got := strings.Contains(help, "or a key:"); got != (sh == ShapeRefOrKey) {
			t.Errorf("shape %d: help mentions a key = %v", sh, got)
		}
		for _, f := range forms {
			want := f.ref || (f.keyOnly && sh == ShapeRefOrKey)
			if got := checkShape(Arg{Name: "digest|id", Shape: sh}, f.v) == nil; got != want {
				t.Errorf("shape %d: %q accepted = %v, want %v", sh, f.v, got, want)
			}
		}
	}
	if !strings.Contains(shapeHelp(ShapeRef), "lowercase") {
		t.Error("the help does not say the hex is lowercase")
	}
}
