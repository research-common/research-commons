package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/resolve"
)

func TestEditionPinUsesOwnSelectionAndRules(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "A", 0, "A")
	// A shared member changes its outcome; another disappears. The old rule is unsupported.
	rules := canon.Array{obj("dialect", "example-unknown", "expr", "x")}
	s, e := w.approve("old", "A", editionBody(g, []string{g}, []string{"old", "shared"}, "selection", "curated", "rules", rules))
	_, now := w.approve("new", "A", editionBody(g, []string{e}, []string{"shared"}))
	for _, cmd := range []string{"show", "verify", "explain"} {
		for _, ref := range []string{e, s} {
			o := jsonOf(t, w.run(cmd, ref, "--json"))
			pin := members(t, o, "pinned_edition", "membership")
			cur := members(t, o, "resource_view", "membership")
			if pin.Members["edition"] != canon.String(e) || pin.Members["count"] != canon.Int(2) || pin.Members["endorsed"] != canon.Int(0) || members(t, pin, "selection").Members["value"] != canon.String("curated") {
				t.Fatalf("%s pin: %s", cmd, canon.Encode(pin))
			}
			for i, x := range pin.Members["members"].(canon.Array) {
				r := x.(*canon.Object)
				if r.Members["member"] != canon.String(dig([]string{"old", "shared"}[i])) || r.Members["state"] != canon.String("unchecked") {
					t.Fatal(string(canon.Encode(r)))
				}
			}
			if cur.Members["edition"] != canon.String(now) || cur.Members["count"] != canon.Int(1) || cur.Members["endorsed"] != canon.Int(1) {
				t.Fatalf("%s current: %s", cmd, canon.Encode(cur))
			}
		}
	}
}

func TestEditionPinDuringForkAndPending(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "A", 2, "A", "B")
	b := editionBody(g, []string{g}, []string{"x"})
	_, e := w.approve("a", "A", b)
	o := jsonOf(t, w.run("verify", e, "--json"))
	if members(t, o, "pinned_edition").Members["membership"] != nil || o.Members["exit"] != canon.Int(3) {
		t.Fatal("pending proposal treated as an edition")
	}
	w.approve("b", "B", b)
	other := editionBody(g, []string{g}, []string{"y"})
	w.approve("c", "A", other)
	w.approve("d", "B", other)
	o = jsonOf(t, w.run("verify", e, "--json"))
	if members(t, o, "resource_view").Members["membership"] != nil || members(t, o, "pinned_edition", "membership").Members["endorsed"] != canon.Int(1) || o.Members["exit"] != canon.Int(0) {
		t.Fatalf("fork: %s", canon.Encode(o))
	}
}

func TestEditionLocalFiles(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "A", 0, "A")
	d := w.blob("copy", []byte("copy"))
	bad := w.blob("bad", []byte("bad"))
	path := filepath.Join(w.root, "blobs", "sha256", strings.TrimPrefix(bad, "sha256:"))
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	entries := canon.Array{obj("content", d, "role", "guide"), obj("content", d, "role", "index"), obj("content", dig("gone"), "role", "paper"), obj("content", bad, "role", "bad"), obj("statement", g, "role", "origin"), obj("resource", g, "role", "child")}
	s, e := w.approve("a", "A", obj("resource", g, "predecessors", []string{g}, "contents", obj("members", entries)))
	_, now := w.approve("b", "A", editionBody(g, []string{e}, []string{"copy"}))
	for _, ref := range []string{e, s} {
		plain := jsonOf(t, w.run("verify", ref, "--json"))
		if plain.Members["local_files"] != nil {
			t.Fatal("unexpected file scan")
		}
		o := jsonOf(t, w.run("verify", ref, "--local-files", "--json"))
		a := members(t, o, "local_files")
		if o.Members["exit"] != canon.Int(0) || a.Members["edition"] != canon.String(e) || a.Members["distinct"] != canon.Int(3) || a.Members["present"] != canon.Int(1) || a.Members["missing"] != canon.Int(1) || a.Members["corrupt"] != canon.Int(1) || a.Members["non_content_entries"] != canon.Int(2) || a.Members["all_listed_content_present"] != canon.Bool(false) {
			t.Fatalf("files: %s", canon.Encode(o))
		}
		if !strings.Contains(string(canon.Encode(a)), `"roles":["paper"]`) {
			t.Fatal("missing role")
		}
	}
	a := members(t, jsonOf(t, w.run("verify", g, "--local-files", "--json")), "local_files")
	if a.Members["edition"] != canon.String(now) || a.Members["all_listed_content_present"] != canon.Bool(true) {
		t.Fatal(string(canon.Encode(a)))
	}
}

func TestVerifyBatchMatchesSingles(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "A", 0, "A")
	w.authored("pub", "A", "data")
	s, e := w.approve("a", "A", editionBody(g, []string{g}, []string{"data"}))
	targets := []string{e, s, strings.Repeat("b", 64), g, dig("data"), s}
	args := append([]string{"verify", "--json"}, targets...)
	args[3] = s[:12]
	r := w.run(args...)
	batch := jsonOf(t, r)
	if r.code != ExitCouldNot || batch.Members["exit"] != canon.Int(3) {
		t.Fatalf("batch %d %s", r.code, r.stdout)
	}
	rows := batch.Members["results"].(canon.Array)
	if len(rows) != len(targets) {
		t.Fatal("lost a target")
	}
	for i, ref := range targets {
		one := w.run("verify", ref, "--json")
		row := rows[i].(*canon.Object)
		if row.Members["target"] != canon.String(ref) || string(canon.Encode(row.Members["result"])) != strings.TrimSpace(one.stdout) {
			t.Fatalf("row %d differs from single: %s / %s", i, canon.Encode(row), one.stdout)
		}
	}
	if r := w.run("verify", e, s, g); r.code != 0 || !strings.Contains(r.stdout, e) {
		t.Fatal("human batch missing result", r)
	}
	for _, args := range [][]string{{"verify", s, e, "--rerun"}, {"verify", s, e, "--local-files"}, {"verify", e, "--local-files", "--rerun"}, {"verify", dig("data"), "--local-files"}, append([]string{"verify"}, strings.Fields(strings.Repeat(e+" ", 33))...)} {
		if r := w.run(args...); r.code != ExitDidNotStart {
			t.Fatal("expected usage error", r)
		}
	}
}

func TestLocalFilesNoSelection(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("G", "A", 2, "A", "B")
	_, e := w.approve("pending", "A", editionBody(g, []string{g}, []string{"data"}))
	for _, ref := range []string{g, e, strings.Repeat("e", 64)} {
		o := jsonOf(t, w.run("verify", ref, "--local-files", "--json"))
		files := members(t, o, "local_files")
		if files.Members["checked"] != canon.Bool(false) || files.Members["all_listed_content_present"] != nil {
			t.Fatal("pretended to check files without an authorized edition")
		}
	}
}

// Current wire validation admits only objects. Exercise the reader directly so a
// future member shape cannot cause a panic or a false claim of local coverage.
func TestEditionUnknownMemberShape(t *testing.T) {
	id := strings.Repeat("a", 64)
	entries := canon.Array{canon.String("unknown"), obj("statement", id, "role", "note")}
	e := &resolve.Edition{State: resolve.Authorized, Body: obj("contents", obj("members", entries)), Members: entries}
	t.Run("outcomes", func(t *testing.T) {
		got := new(resolve.Resolver).EditionOutcomes(e)
		if len(got) != 1 || got[id] != resolve.RuleOK {
			t.Fatalf("unexpected outcomes: %v", got)
		}
	})
	t.Run("local files", func(t *testing.T) {
		got := new(view).localFiles(resourceRef{edition: e})
		if got.get("checked") != boolV(false) || got.get("all_listed_content_present") != nil || got.get("why") == nil {
			t.Fatalf("unexpected report: %v", got)
		}
	})
}
