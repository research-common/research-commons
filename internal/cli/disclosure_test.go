package cli

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
	"github.com/research-common/research-commons/internal/refusal"
	"github.com/research-common/research-commons/internal/run"
	"github.com/research-common/research-commons/internal/store"
)

func disclosureOf(t *testing.T, o *canon.Object, name string) *canon.Object {
	t.Helper()
	ds, ok := o.Members["disclosures"].(*canon.Object)
	if !ok {
		t.Fatalf("no disclosures in %s", canon.Encode(o))
	}
	d, ok := ds.Members[name].(*canon.Object)
	if !ok {
		t.Fatalf("no %s disclosure in %s", name, canon.Encode(ds))
	}
	return d
}

// TestAvailabilitySurfaces: C-core-68 on every surface. Redistribution permitted with bytes not obtainable, and
// the reverse: show, list, verify and explain carry `redistribution` and `obtainable_declared` as two members
// whose values are the declared ones, and the human surface prints both words.
func TestAvailabilitySurfaces(t *testing.T) {
	conformance.Covers(t, "C-core-68")
	for _, c := range []struct {
		red        string
		obtainable bool
	}{{"permitted", false}, {"restricted", true}} {
		w := newWorld(t)
		w.blob("x", []byte("x"))
		w.authored("A", "K1", "x", "availability", obj("redistribution", c.red, "obtainable", c.obtainable))
		d := dig("x")
		list := jsonOf(t, w.run("list", "--json")).Members["blobs"].(canon.Array)[0].(*canon.Object)
		for _, src := range []*canon.Object{list, jsonOf(t, w.run("show", d, "--json")), jsonOf(t, w.run("verify", d, "--json")), jsonOf(t, w.run("explain", d, "--json"))} {
			av := disclosureOf(t, src, "availability")
			if av.Members["redistribution"] != canon.String(c.red) || av.Members["obtainable_declared"] != canon.Bool(c.obtainable) {
				t.Fatalf("%s/%v: %s", c.red, c.obtainable, canon.Encode(av))
			}
		}
		h := w.run("show", d).stdout
		if !strings.Contains(h, "redistribution: "+c.red) || !strings.Contains(h, "obtainable declared: "+map[bool]string{true: "yes", false: "no"}[c.obtainable]) {
			t.Fatalf("human surface:\n%s", h)
		}
	}
}

// TestShelfLifeSurfaces: C-core-74 at the CLI. Without a chain backend no anchor is verified, so the age is
// unknown on every surface (never computed from the signer-declared ts), the declared validity is shown, the
// exit is the same as without a shelf life, and explain's time context says the answer did not use the clock.
// The age from a verified anchor at an injected read time is the resolver's (internal/resolve.TestShelfLifeAge).
func TestShelfLifeSurfaces(t *testing.T) {
	conformance.Partial(t, "C-core-74", "CLI: declared validity with age unknown (no chain backend configured, so no verified time) and the exit unchanged; the 45-days-past case with a verified anchor and an injected read time is the resolver's, since no command configures a chain backend yet")
	withClock(t, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC))
	for _, shelf := range []bool{false, true} {
		w := newWorld(t)
		w.blob("x", []byte("x"))
		kv := []any{}
		if shelf {
			kv = append(kv, "shelf_life_days", 30)
		}
		w.authored("A", "K1", "x", kv...)
		w.anchor("an", "K1", 800000)
		d := dig("x")
		v := w.run("verify", d, "--json")
		if v.code != 0 {
			t.Fatalf("verify %d %s", v.code, v.stdout)
		}
		sl := disclosureOf(t, jsonOf(t, v), "shelf_life_days")
		if !shelf {
			if sl.Members["state"] != canon.String("undeclared") {
				t.Fatalf("%s", canon.Encode(sl))
			}
			continue
		}
		if sl.Members["declared_days"] != canon.Int(30) || !strings.HasPrefix(string(sl.Members["age"].(canon.String)), "unknown") {
			t.Fatalf("%s", canon.Encode(sl))
		}
		e := jsonOf(t, w.run("explain", d, "--json"))
		if tc := string(e.Members["time_context"].(canon.String)); !strings.HasPrefix(tc, "none") {
			t.Fatalf("time context %q: no age was computed", tc)
		}
	}
}

// TestWithheldReveal: C-core-75 and C-core-76 end to end. The author publishes with availability withheld and
// --no-holds, and anchors it with anchor stamp (a pending proof from a loopback calendar); a second store pulls the statements (no bytes). Before the reveal both read `withheld until …`, not
// obtainable, verify 0, not revealed. The author then publishes the holds with a location; the reader pulls it:
// a holds is the holder's word until the bytes are fetched. A fetch that serves other bytes is refused (intrinsic,
// hash mismatch, scoped to that fetch), installs nothing, and the statement still reads withheld, not revealed.
// A fetch of the right bytes installs them and the reader shows revealed. The held-but-no-holds control: the
// author's own store holds the bytes from the start and does not read as revealed.
func TestWithheldReveal(t *testing.T) {
	conformance.Covers(t, "C-core-75")
	conformance.Covers(t, "C-core-76")
	author := newPubWorld(t)
	data := "season seed 0x5eed with a 128-bit nonce 4f1c9a2e7b3d5a60c8e1f2a3b4c5d6e7"
	c := author.file("seed", data)
	d := run.Digest([]byte(data))
	r := author.publish("--kind", "authored", "--content", c, "--no-holds",
		"--availability", `{"obtainable":false,"redistribution":"withheld","withheld_until":"task T edition 2"}`)
	if r.code != 0 {
		t.Fatalf("publish: %d %s", r.code, r.stdout)
	}
	// anchored: the author stamps the withheld authored (its standing: anchor required) through a loopback calendar
	authoredID := idsOf(outObj(t, r))[0]
	cal := okCal(t)
	st := author.stamp(builder(cal), "--calendar", cal.srv.URL, "--allow-private")
	if st.code != 0 || outObj(t, st).Members["covered"] != canon.String(authoredID) || !strings.Contains(st.stdout, "withheld") {
		t.Fatalf("anchor stamp: %d %s", st.code, st.stdout)
	}
	anchorID := idsOf(outObj(t, st))[0]
	anchored := func(w *world) {
		t.Helper()
		c := string(canon.Encode(jsonOf(t, w.run("show", d, "--json")).Members["claimants"]))
		if !strings.Contains(c, `"anchor":"`+anchorID+`"`) {
			t.Fatalf("the authored is not read as anchored: %s", c)
		}
	}
	anchored(author.world)
	reveal := func(w *world) string {
		t.Helper()
		av := disclosureOf(t, jsonOf(t, w.run("show", d, "--json")), "availability")
		if av.Members["redistribution"] != canon.String("withheld") || av.Members["obtainable_declared"] != canon.Bool(false) ||
			av.Members["withheld_until"] != canon.String("task T edition 2") {
			t.Fatalf("declared value moved: %s", canon.Encode(av))
		}
		return string(av.Members["reveal"].(canon.String))
	}
	// the author's own store holds the bytes but published no holds: not a reveal
	if got := reveal(author.world); !strings.HasPrefix(got, "not revealed: the bytes are held here") {
		t.Fatalf("author: %q", got)
	}
	reader := newWorld(t)
	pull := func() {
		t.Helper()
		pkg := t.TempDir()
		copyData(t, author.root, pkg)
		trashBlobs(t, pkg) // a statements-only package: the bytes stay with the author
		if r := reader.run("pull", pkg, "--json"); r.code != 0 {
			t.Fatalf("pull: %d %s", r.code, r.stdout)
		}
	}
	pull()
	if got := reveal(reader); got != "not revealed: no holds held" {
		t.Fatalf("reader before: %q", got)
	}
	if v := reader.run("verify", d, "--json"); v.code != 0 {
		t.Fatalf("withheld statement does not verify: %d %s", v.code, v.stdout)
	}
	anchored(reader)
	if reader.s.HasBlob(store.Digest(d)) {
		t.Fatal("bytes reached the reader before the reveal")
	}

	// the reveal: a holds by the author naming a location
	loc := "https://author.example/seed"
	hold := author.file("h.json", `{"kind":"holds","body":{"content":{"digest":"`+d+`","size":`+strconv.Itoa(len(data))+`},"locations":["`+loc+`"]}}`)
	if r := author.publish("--draft", hold); r.code != 0 {
		t.Fatalf("holds: %d %s", r.code, r.stdout)
	}
	pull()
	if got := reveal(reader); !strings.HasPrefix(got, "a holds is published (holder's word)") {
		t.Fatalf("reader after holds, before fetch: %q", got)
	}

	// C-core-76: the location serves other bytes of the same length
	wrong := []byte(strings.Replace(data, "0x5eed", "0x5eee", 1))
	before := snapshot(t, reader.root)
	served := func(b []byte) Fetcher { return func(FetchConfig) store.Transport { return store.MapTransport{loc: b} } }
	r = runFetch(reader.root, served(wrong), "fetch", d, "--json")
	row := fetchRows(t, r)[0]
	at := attemptsOf(row)
	if r.code != 1 || stateOf(row) != store.StateMismatch || len(at) != 1 || at[0].Members["class"] != canon.String(string(refusal.Intrinsic)) ||
		at[0].Members["reason"] != canon.String(store.HashMismatch) || at[0].Members["location"] != canon.String(loc) ||
		!strings.Contains(string(at[0].Members["detail"].(canon.String)), run.Digest(wrong)) {
		t.Fatalf("mismatch: %d %s", r.code, r.stdout)
	}
	if reader.s.HasBlob(store.Digest(d)) || reader.s.HasBlob(store.Digest(run.Digest(wrong))) {
		t.Fatal("bytes installed on a mismatch")
	}
	if after := snapshot(t, reader.root); after != before {
		t.Fatalf("a refused reveal changed the store:\n%v\n%v", before, after)
	}
	if got := reveal(reader); !strings.HasPrefix(got, "a holds is published (holder's word)") {
		t.Fatalf("after a refused fetch: %q", got)
	}
	if v := reader.run("verify", d, "--json"); v.code != 0 {
		t.Fatalf("a refused reveal moved verify: %d", v.code)
	}

	// C-core-75: the right bytes; fetch verifies by full hash and the reader shows revealed
	stmts := snapshot(t, filepath.Join(reader.root, "statements"))
	if r := runFetch(reader.root, served([]byte(data)), "fetch", d, "--json"); r.code != 0 || stateOf(fetchRows(t, r)[0]) != store.StateFetched {
		t.Fatalf("fetch: %d %s", r.code, r.stdout)
	}
	if snapshot(t, filepath.Join(reader.root, "statements")) != stmts {
		t.Fatal("fetch published something")
	}
	if got := reveal(reader); !strings.HasPrefix(got, "revealed:") {
		t.Fatalf("after fetch: %q", got)
	}
}

// TestRetractionEverywhere: C-core-139. The author retracts X; a second key (a mirror) holds X at a location.
// A reader pulls the statements (no bytes): `retracted` is on every surface that lists X (show, list, verify,
// explain), the mirror is still listed as a holder, the fetch from the mirror succeeds, and after the fetch the
// label is still shown (and the reader's copy shows bytes held here).
func TestRetractionEverywhere(t *testing.T) {
	conformance.Partial(t, "C-core-139", "this layer of the case; the case itself is covered by TestRetractionAtTheMirror in internal/cli")
	src := newWorld(t)
	src.blob("x", []byte("x"))
	a := src.authored("A:x", "K1", "x", "licence", "CC0-1.0")
	src.sign("R:x", "K1", "retracts", obj("of", a, "reason", "superseded"))
	loc := "https://mirror.example/x"
	src.sign("H:mirror", "K2", "holds", obj("content", content("x"), "locations", []string{loc}))
	pkg := t.TempDir()
	copyData(t, src.root, pkg)
	trashBlobs(t, pkg)
	reader := newWorld(t)
	if r := reader.run("pull", pkg, "--json"); r.code != 0 {
		t.Fatalf("pull: %d %s", r.code, r.stdout)
	}
	d := dig("x")
	check := func(stage string) {
		t.Helper()
		list := jsonOf(t, reader.run("list", "--json")).Members["blobs"].(canon.Array)
		var listed *canon.Object
		for _, b := range list {
			if o := b.(*canon.Object); o.Members["digest"] == canon.String(d) {
				listed = o
			}
		}
		for name, src := range map[string]*canon.Object{"list": listed, "show": jsonOf(t, reader.run("show", d, "--json")),
			"verify": jsonOf(t, reader.run("verify", d, "--json")), "explain": jsonOf(t, reader.run("explain", d, "--json"))} {
			if src == nil || !strings.Contains(string(canon.Encode(src.Members["labels"])), `"retracted"`) {
				t.Fatalf("%s: %s lacks the retracted label", stage, name)
			}
		}
		show := jsonOf(t, reader.run("show", d, "--json"))
		if !strings.Contains(string(canon.Encode(show.Members["holders"])), src.signer("K2")) {
			t.Fatalf("%s: the mirror is no longer a holder: %s", stage, canon.Encode(show.Members["holders"]))
		}
	}
	check("before fetch")
	r := runFetch(reader.root, func(FetchConfig) store.Transport { return store.MapTransport{loc: []byte("x")} }, "fetch", d, "--json")
	if row := fetchRows(t, r)[0]; r.code != 0 || stateOf(row) != store.StateFetched || attemptsOf(row)[0].Members["holds"] != canon.String(src.ids["H:mirror"]) {
		t.Fatalf("fetch from the mirror: %d %s", r.code, r.stdout)
	}
	check("after fetch")
	if !strings.Contains(reader.run("show", d, "--json").stdout, `"bytes":"held here"`) {
		t.Fatal("fetched bytes not held")
	}
}

// trashBlobs drops the blob bytes from a package directory (a test temporary), so a pull carries statements only.
func trashBlobs(t *testing.T, pkg string) {
	t.Helper()
	if err := os.RemoveAll(filepath.Join(pkg, "blobs")); err != nil {
		t.Fatal(err)
	}
}

// TestWithheldShortWarning: C-core-76a. publish with availability withheld: (a) content one byte under the
// documented threshold prints the warning naming the threshold and the enumeration risk, and publication
// proceeds; (b) content at the threshold, and (c) short content that is not withheld, print none. The signed
// statement is the same either way (the warning is never recorded): the body of (a) carries no member the
// body of a withheld publish at the threshold lacks, and verify exits 0 for both.
func TestWithheldShortWarning(t *testing.T) {
	conformance.Covers(t, "C-core-76a")
	withheld := `{"obtainable":false,"redistribution":"withheld","withheld_until":"after the season"}`
	cases := []struct {
		name, data, av string
		warn           bool
	}{
		{"under", strings.Repeat("s", WithheldWarnBelow-1), withheld, true},
		{"at", strings.Repeat("s", WithheldWarnBelow), withheld, false},
		{"not withheld", "s", `{"obtainable":true,"redistribution":"permitted"}`, false},
	}
	var bodies []*canon.Object
	for _, c := range cases {
		p := newPubWorld(t)
		// --type is stated: the case is the withheld warning alone, and an omitted type has a warning of its own
		r := p.publish("--kind", "authored", "--type", "dataset", "--content", p.file("c", c.data), "--no-holds", "--availability", c.av)
		if r.code != 0 {
			t.Fatalf("%s: publication did not proceed: %d %s", c.name, r.code, r.stdout)
		}
		o := outObj(t, r)
		w, has := o.Members["warnings"]
		switch {
		case c.warn && !has:
			t.Fatalf("%s: no warning\n%s", c.name, r.stdout)
		case !c.warn && has:
			t.Fatalf("%s: unexpected warning %s", c.name, canon.Encode(w))
		case c.warn:
			msg := string(canon.Encode(w))
			for _, s := range []string{"threshold of 64 bytes", "enumerable against its hash", "nonce", "heuristic", "not recorded"} {
				if !strings.Contains(msg, s) {
					t.Fatalf("%s: warning lacks %q: %s", c.name, s, msg)
				}
			}
			if !strings.Contains(p.publishHuman(t, c), "warnings:") {
				t.Fatalf("%s: warning missing on the human surface", c.name)
			}
		}
		d := run.Digest([]byte(c.data))
		if v := p.run("verify", d); v.code != 0 {
			t.Fatalf("%s: verify %d", c.name, v.code)
		}
		st := jsonOf(t, p.run("show", idsOf(o)[0], "--json")).Members["body"].(*canon.Object)
		bodies = append(bodies, st)
	}
	// the warned statement and the unwarned one at the threshold carry the same members
	if strings.Join(bodies[0].Keys, ",") != strings.Join(bodies[1].Keys, ",") {
		t.Fatalf("the warning was recorded: %v vs %v", bodies[0].Keys, bodies[1].Keys)
	}
	for _, k := range bodies[0].Keys {
		if strings.Contains(k, "warn") {
			t.Fatalf("member %q recorded", k)
		}
	}
}

// publishHuman re-runs the withheld publish on the human surface with --dry-run (nothing written).
func (p *pubWorld) publishHuman(t *testing.T, c struct {
	name, data, av string
	warn           bool
}) string {
	t.Helper()
	r := runIn(p.root, nil, "publish", "--key", p.key, "--kind", "authored", "--type", "dataset", "--content", p.file("c2", c.data), "--no-holds", "--availability", c.av, "--dry-run")
	if r.code != 0 {
		t.Fatalf("human dry run: %d %s", r.code, r.stdout)
	}
	return r.stdout
}

// TestInputsSummarySurfaces: C-core-71 on the CLI surfaces. A synthesis declaring n = 50 over inputs declaring
// 20 + 12 + 10: show, list, verify and explain print the same inputs_summary with the declared-beside-computed
// line and the disagreement flag; a blob with no derivation prints none.
func TestInputsSummarySurfaces(t *testing.T) {
	conformance.Covers(t, "C-core-71")
	w := newWorld(t)
	for i, n := range []int{20, 12, 10} {
		in := "in" + strconv.Itoa(i)
		w.blob(in, []byte(in))
		w.authored("A:"+in, "K3", in, "sampling", obj("n", n, "unit", "runs"))
	}
	w.workflow("K1", "wf", "bytes", "")
	for _, k := range []string{"K1", "K2"} {
		w.authored("S:"+k, k, "syn", "type", "synthesis", "prov", []string{"wf", "in0", "in1", "in2"}, "sampling", obj("n", 50, "unit", "runs"))
	}
	d := dig("syn")
	list := jsonOf(t, w.run("list", "--json")).Members["blobs"].(canon.Array)
	var listed *canon.Object
	for _, b := range list {
		if o := b.(*canon.Object); o.Members["digest"] == canon.String(d) {
			listed = o
		}
	}
	var first string
	for name, src := range map[string]*canon.Object{"list": listed, "show": jsonOf(t, w.run("show", d, "--json")),
		"verify": jsonOf(t, w.run("verify", d, "--json")), "explain": jsonOf(t, w.run("explain", d, "--json"))} {
		s := string(canon.Encode(src.Members["inputs_summary"]))
		if !strings.Contains(s, "n 50 runs (declared) · 42 runs (computed from 3 of 3 inputs) · declared and computed disagree") {
			t.Fatalf("%s: %s", name, s)
		}
		if first == "" {
			first = s
		} else if s != first {
			t.Fatalf("%s disagrees:\n%s\n%s", name, s, first)
		}
	}
	if v := w.run("verify", d); v.code != 0 {
		t.Fatalf("verify %d", v.code)
	}
	if _, ok := jsonOf(t, w.run("show", dig("in0"), "--json")).Members["inputs_summary"]; ok {
		t.Fatal("a blob with no derivation prints an inputs summary")
	}
}

// TestDisclosureBesideGradeSurfaces: C-core-65 at the CLI. One T0 artifact; each artifact disclosure is mutated
// alone across values including missing. On show, list, verify and explain the grade and the exit are the same
// as the unmutated control, the disclosure is a member beside the grade, and its displayed value changes. The
// observation and membership disclosures (no grade is shown there) are the resolver's
// (resolve.TestPropertyDisclosuresNeverGrade).
func TestDisclosureBesideGradeSurfaces(t *testing.T) {
	conformance.Covers(t, "C-core-65")
	values := map[string][]any{
		"licence":          {"CC0-1.0", "MIT", "not spdx"},
		"availability":     {obj("redistribution", "permitted", "obtainable", true), obj("redistribution", "restricted", "obtainable", false)},
		"sampling":         {obj("n", 30, "unit", "runs")},
		"shelf_life_days":  {0, 365},
		"pre_registration": {"exploratory"},
	}
	type answer struct {
		grade string
		codes [4]int
	}
	read := func(field string, v any) (answer, []string) {
		w := newWorld(t)
		w.blob("x", []byte("x"))
		w.workflow("K1", "wfB", "bytes", "")
		var kv []any
		if v != nil {
			kv = []any{field, v}
		}
		w.authored("A1", "K1", "x", append([]any{"prov", []string{"wfB", "in"}}, kv...)...)
		w.authored("A2", "K2", "x", append([]any{"prov", []string{"wfB", "in"}}, kv...)...)
		d := dig("x")
		var ans answer
		var shown []string
		var list *canon.Object
		for _, b := range jsonOf(t, w.run("list", "--json")).Members["blobs"].(canon.Array) {
			if o := b.(*canon.Object); o.Members["digest"] == canon.String(d) {
				list = o
			}
		}
		runs := []result{w.run("list", "--json"), w.run("show", d, "--json"), w.run("verify", d, "--json"), w.run("explain", d, "--json")}
		for i, src := range []*canon.Object{list, jsonOf(t, runs[1]), jsonOf(t, runs[2]), jsonOf(t, runs[3])} {
			ans.codes[i] = runs[i].code
			g := string(canon.Encode(src.Members["grade"]))
			if i == 0 {
				ans.grade = g
			} else if g != ans.grade {
				t.Fatalf("%s=%v: surfaces disagree on the grade: %s vs %s", field, v, ans.grade, g)
			}
			shown = append(shown, string(canon.Encode(disclosureOf(t, src, field))))
		}
		return ans, shown
	}
	control, _ := read("licence", nil)
	if control.grade != `"T0"` || control.codes != [4]int{} {
		t.Fatalf("control is not a T0 artifact read with exit 0: %+v", control)
	}
	for _, field := range []string{"availability", "licence", "pre_registration", "sampling", "shelf_life_days"} {
		seen := map[string]bool{}
		for _, v := range append([]any{nil}, values[field]...) {
			ans, shown := read(field, v)
			if ans != control {
				t.Fatalf("%s=%v moved the grade or an exit: %+v (control %+v)", field, v, ans, control)
			}
			for _, s := range shown[1:] {
				if s != shown[0] {
					t.Fatalf("%s=%v: surfaces show different values: %v", field, v, shown)
				}
			}
			seen[shown[0]] = true
		}
		if len(seen) != len(values[field])+1 {
			t.Fatalf("%s: the displayed value did not change with every mutation: %v", field, seen)
		}
	}
}

// TestRetractionAtTheMirror: C-core-139, the mirror half. Three stores stand for three hubs. The author's holds the
// statements `authored` and `retracts`; the mirror (a second key) pulled both and installed the bytes, and has its
// own `holds` naming a location; a reader pulled only the author's statements and the mirror's `holds`. Each store
// answers over what it holds: `retracted` is on every surface of the author's store and of the mirror's (the
// mirror serves the bytes, shows the token, and still lists itself as a holder); the reader's fetch from the
// mirror's location succeeds and the token is still shown. Controls: a mirror that pulled the statements before
// the retraction exists shows no token (nothing it holds says so; the answer is scoped to what it holds), serves
// the same bytes, and shows the token once it pulls the retraction; a hub that never serves the bytes still shows it.
func TestRetractionAtTheMirror(t *testing.T) {
	conformance.Covers(t, "C-core-139")
	data := []byte("mirrored bytes")
	author := newWorld(t)
	d := author.blob("x", data)
	a := author.authored("A:x", "K1", string(data), "licence", "CC0-1.0")
	const loc = "https://mirror.example/x"
	pullAll := func(dst *world, from ...*world) {
		t.Helper()
		for _, src := range from {
			pkg := t.TempDir()
			copyData(t, src.root, pkg)
			if r := dst.run("pull", pkg, "--json"); r.code != 0 {
				t.Fatalf("pull: %d %s", r.code, r.stdout)
			}
		}
	}
	hasRetracted := func(o *canon.Object) bool {
		l, ok := o.Members["labels"]
		return ok && strings.Contains(string(canon.Encode(l)), `"retracted"`)
	}
	surfaceLabels := func(w *world, name string) bool {
		t.Helper()
		var shown []bool
		list := jsonOf(t, w.run("list", "--json")).Members["blobs"].(canon.Array)
		var listed *canon.Object
		for _, b := range list {
			if o := b.(*canon.Object); o.Members["digest"] == canon.String(d) {
				listed = o
			}
		}
		if listed == nil {
			t.Fatalf("%s: %s is not listed", name, d)
		}
		shown = append(shown, hasRetracted(listed))
		for _, c := range []string{"show", "verify", "explain"} {
			shown = append(shown, hasRetracted(jsonOf(t, w.run(c, d, "--json"))))
			// the human surface agrees with the JSON one
			if h := strings.Contains(w.run(c, d).stdout, "retracted"); h != shown[len(shown)-1] {
				t.Fatalf("%s %s: human and JSON surfaces disagree on the retracted label", name, c)
			}
		}
		for _, s := range shown[1:] {
			if s != shown[0] {
				t.Fatalf("%s: the label is on some surfaces and not others: %v", name, shown)
			}
		}
		return shown[0]
	}

	// the mirror pulls the statements BEFORE the retraction exists, holds the bytes, and publishes its holds
	mirror := newWorld(t)
	pullAll(mirror, author)
	mirror.holds("H:mirror", "K2", data, -1, loc)
	if surfaceLabels(mirror, "mirror before the retraction") {
		t.Fatal("a mirror that holds no retraction shows the token")
	}
	if !mirror.s.HasBlob(store.Digest(d)) {
		t.Fatal("the mirror does not hold the bytes")
	}

	// the author retracts; the author's own store shows it, the mirror (not yet pulled) still does not
	author.sign("R:x", "K1", "retracts", obj("of", a, "reason", "superseded"))
	if !surfaceLabels(author, "author") {
		t.Fatal("the author's store does not show its own retraction")
	}
	if surfaceLabels(mirror, "mirror, retraction not yet pulled") {
		t.Fatal("the mirror shows a retraction it does not hold")
	}

	// the mirror pulls the retraction: the token appears on every surface; the bytes and the holds are untouched
	pullAll(mirror, author)
	if !surfaceLabels(mirror, "mirror after the retraction") {
		t.Fatal("the mirror holds the retraction and does not show the token")
	}
	if !mirror.s.HasBlob(store.Digest(d)) {
		t.Fatal("the mirror dropped the bytes on a retraction")
	}
	show := jsonOf(t, mirror.run("show", d, "--json"))
	if !strings.Contains(string(canon.Encode(show.Members["holders"])), mirror.signer("K2")) || !strings.Contains(string(canon.Encode(show.Members["bytes"])), "held here") {
		t.Fatalf("the mirror is no longer a holder serving the bytes: %s", canon.Encode(show))
	}

	// a reader pulls the author's statements and the mirror's holds only, and fetches from the mirror's location,
	// which serves the mirror's own copy of the bytes
	reader := newWorld(t)
	pkg := t.TempDir()
	copyData(t, author.root, pkg)
	trashBlobs(t, pkg)
	if r := reader.run("pull", pkg, "--json"); r.code != 0 {
		t.Fatalf("reader pull: %d %s", r.code, r.stdout)
	}
	line := mustRead(t, filepath.Join(mirror.root, stmtPath(mirror.signer("K2"), mirror.ids["H:mirror"])))
	hp := t.TempDir()
	os.WriteFile(filepath.Join(hp, "rc-store"), mustRead(t, filepath.Join(mirror.root, "rc-store")), 0o644)
	os.MkdirAll(filepath.Join(hp, filepath.Dir(stmtPath(mirror.signer("K2"), mirror.ids["H:mirror"]))), 0o755)
	os.WriteFile(filepath.Join(hp, stmtPath(mirror.signer("K2"), mirror.ids["H:mirror"])), line, 0o644)
	if r := reader.run("pull", hp, "--json"); r.code != 0 {
		t.Fatalf("reader pull of the mirror's holds: %d %s", r.code, r.stdout)
	}
	if !surfaceLabels(reader, "reader before fetch") {
		t.Fatal("the reader does not show the token before the fetch")
	}
	f, err := mirror.s.OpenBlob(store.Digest(d))
	if err != nil {
		t.Fatal(err)
	}
	served, _ := io.ReadAll(f)
	f.Close()
	r := runFetch(reader.root, func(FetchConfig) store.Transport { return store.MapTransport{loc: served} }, "fetch", d, "--json")
	if row := fetchRows(t, r)[0]; r.code != 0 || stateOf(row) != store.StateFetched || attemptsOf(row)[0].Members["holds"] != canon.String(mirror.ids["H:mirror"]) {
		t.Fatalf("fetch from the mirror: %d %s", r.code, r.stdout)
	}
	if !surfaceLabels(reader, "reader after fetch") || !reader.s.HasBlob(store.Digest(d)) {
		t.Fatal("after the fetch the token is gone or the bytes are not held")
	}
	// every store's verify exit is the same with and without the label (display only)
	for _, w := range []*world{author, mirror, reader} {
		if x := w.run("verify", d); x.code != 0 {
			t.Fatalf("verify exit %d with a retraction held (display only)", x.code)
		}
	}
}
