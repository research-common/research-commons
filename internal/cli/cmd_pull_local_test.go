package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/conformance"
)

// TestPullSkipsLocalRecords: C-core-218. A store that holds a prepared recovery (its record under local/) is pulled
// whole into another store: exit 0, the record is reported as skipped and does not arrive; the statements do. The same
// holds for an archive of the store. A record under local/ that is not a regular file (a symlink) is still refused.
func TestPullSkipsLocalRecords(t *testing.T) {
	conformance.Covers(t, "C-core-218")
	w := newRecflowWorld(t)
	w.succession()
	pkg := filepath.Join(t.TempDir(), "p.pkg")
	if r := w.run("", w.recoverArgs("none", "--prepare", pkg, "--signer", w.c)...); r.code != ExitOK {
		t.Fatalf("recover --prepare: %d %s%s", r.code, r.stdout, r.stderr)
	}
	recs, _ := filepath.Glob(filepath.Join(w.store, "local", "recovery-prepared", "*"))
	if len(recs) != 1 {
		t.Fatalf("%d prepared-recovery records", len(recs))
	}
	rel, _ := filepath.Rel(w.store, recs[0])
	rel = filepath.ToSlash(rel)

	var members [][2]string
	filepath.WalkDir(w.store, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			r, _ := filepath.Rel(w.store, p)
			if !strings.HasPrefix(r, "locks") {
				members = append(members, [2]string{filepath.ToSlash(r), ""})
			}
		}
		return nil
	})
	for name, src := range map[string]string{"directory": w.store, "archive": tarPackage(t, w.store, members, false)} {
		dst := drillStore(t)
		r := runIn(dst, nil, "pull", src, "--json")
		if r.code != ExitOK || !strings.Contains(r.stdout, rel+" (the source store's local record, never transported)") {
			t.Fatalf("%s: pull of a store holding a prepared recovery: %d %s%s", name, r.code, r.stdout, r.stderr)
		}
		if _, err := os.Stat(filepath.Join(dst, filepath.FromSlash(rel))); err == nil {
			t.Fatalf("%s: the prepared-recovery record travelled", name)
		}
		if _, err := os.Stat(filepath.Join(dst, "local")); err == nil {
			t.Fatalf("%s: a local/ directory was created by the pull", name)
		}
		held := mustStoreStatements(t, dst)
		if _, ok := held[w.ident]; !ok {
			t.Fatalf("%s: the identity's inception did not arrive", name)
		}
	}

	// a symlink under local/ is not a record: refused like any non-regular entry
	src := drillStore(t)
	os.MkdirAll(filepath.Join(src, "local"), 0o755)
	if err := os.Symlink("/etc/passwd", filepath.Join(src, "local", "x")); err != nil {
		t.Skip("no symlinks here")
	}
	if r := runIn(drillStore(t), nil, "pull", src, "--json"); r.code != ExitWrong || !strings.Contains(r.stdout, "local/x") {
		t.Fatalf("a symlink under local/: %d %s", r.code, r.stdout)
	}
}
