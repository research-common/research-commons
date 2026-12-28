package cli

import (
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
)

// Matching a digest or a note cannot recover the curator's choice. The page stays
// the same; two corrections even share the same target bytes but differ in fragment.
func TestCitationPinsAndSignedLinks(t *testing.T) {
	w := newWorld(t)
	g := w.genesisOf("genesis", "C", 0, "C")
	page := w.blob("page", []byte("page"))
	w.blob("paper", []byte("paper"))
	claim := w.authored("claim", "A", "page")
	links := func(fragment string) canon.Array {
		return canon.Array{obj("rel", "related", "content", dig("paper")), obj("rel", "related", "url", "https://example.org/paper#"+fragment), obj("rel", "collection", "resource", g)}
	}
	sign := func(fragment string, about *canon.Object) string {
		return w.sign(fragment, "N", "describes", obj("about", about, "note", "same note", "links", links(fragment)))
	}
	old := sign("first", obj("content", page))
	next := sign("second", obj("content", page))
	onClaim := sign("claim-note", obj("statement", claim))
	approve := func(name, pred, note string) string {
		entries := canon.Array{obj("content", page, "role", "page"), obj("content", dig("paper"), "role", "paper")}
		if note != "" {
			entries = append(entries, obj("statement", note, "role", "annotation"))
		}
		_, edition := w.approve(name, "C", obj("resource", g, "predecessors", []string{pred}, "contents", obj("members", entries, "selection", "curated")))
		return edition
	}
	a := approve("one", g, old)
	b := approve("two", a, next)
	c := approve("three", b, "")
	d := approve("four", c, onClaim)
	for _, cmd := range []string{"show", "explain"} {
		blob := jsonOf(t, w.run(cmd, page, "--json"))
		rows := blob.Members["statements_about"].(canon.Array)
		if len(rows) != 3 {
			t.Fatalf("%s: want all descriptions, got %d", cmd, len(rows))
		}
		for _, entry := range rows {
			row := entry.(*canon.Object)
			id := string(row.Members["statement"].(canon.String))
			original := members(t, jsonOf(t, w.run("show", id, "--json")), "body")
			for _, k := range []string{"about", "links"} {
				if row.Members[k] == nil || string(canon.Encode(row.Members[k])) != string(canon.Encode(original.Members[k])) {
					t.Fatalf("%s %s: lost signed %s", cmd, id, k)
				}
			}
			if id == onClaim && members(t, row, "about").Members["content"] != nil {
				t.Fatal("resolved a description of a claim as one of the page")
			}
		}
	}
	for pin, want := range map[string]string{a: old, b: next, c: "", d: onClaim} {
		res := w.run("verify", pin, "--local-files", "--json")
		if res.code != 0 {
			t.Fatal(res)
		}
		o := jsonOf(t, res)
		files := members(t, o, "local_files")
		other := canon.Int(1)
		if want == "" {
			other = 0
		}
		if files.Members["non_content_entries"] != other || files.Members["present"] != canon.Int(2) || files.Members["all_listed_content_present"] != canon.Bool(true) {
			t.Fatalf("mixed selection: %s", res.stdout)
		}
		m := members(t, o, "pinned_edition", "membership")
		found := ""
		for _, x := range m.Members["members"].(canon.Array) {
			r := x.(*canon.Object)
			if r.Members["by"] == canon.String("statement") {
				if found != "" || r.Members["member_role"] != canon.String("annotation") || r.Members["state"] != canon.String("ok") {
					t.Fatal("ruleless pin not endorsed")
				}
				found = string(r.Members["member"].(canon.String))
			}
		}
		if found != want {
			t.Fatalf("got %s want %s", found, want)
		}
	}
	if r := w.run("show", page); r.code != 0 || !strings.Contains(r.stdout, "paper#second") {
		t.Fatal("missing human link", r)
	}
}

func TestCitationWithoutLinks(t *testing.T) {
	w := newWorld(t)
	page := dig("page")
	w.authored("claim", "A", "page")
	w.sign("note", "N", "describes", obj("about", obj("content", page), "note", "no links"))
	o := jsonOf(t, w.run("show", page, "--json"))
	row := o.Members["statements_about"].(canon.Array)[0].(*canon.Object)
	if members(t, row, "about").Members["content"] != canon.String(page) || row.Members["links"] != nil {
		t.Fatalf("changed optional fields: %s", canon.Encode(row))
	}
}
