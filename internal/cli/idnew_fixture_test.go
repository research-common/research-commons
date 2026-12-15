package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/conformance"
)

// The fixed-root-v1 inception fixture: the line `identity new` signed, with a pinned key of each algorithm and a
// pinned --ts, before the command learned the recoverable-root-v1 profile. The fixed-root option must keep writing
// these bytes. RC_UPDATE_IDNEW_FIXTURE=1 rewrites the fixture: never run it, because the fixture is the record of what
// the release before the change wrote.

const idnewFixtureDir = "testdata/idnew"

// idnewPinnedKey writes a key file of alg with a fixed secret byte repeated, and returns its path and signer.
func idnewPinnedKey(t *testing.T, dir, alg, b string) (string, string) {
	t.Helper()
	field := "seed"
	if alg == "eip191-secp256k1" {
		field = "scalar"
	}
	p := filepath.Join(dir, alg+".key")
	if err := os.WriteFile(p, []byte(`{"alg":"`+alg+`","format":"rc-key/0","`+field+`":"`+strings.Repeat(b, 32)+`"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := runIn(dir, nil, "key", "show", p, "--json")
	if r.code != ExitOK {
		t.Fatalf("key show: %d %s", r.code, r.stdout)
	}
	return p, string(jsonOf(t, r).Members["signer"].(canon.String))
}

// idnewFixedRootArgs are the arguments that sign a fixed-root-v1 inception.
var idnewFixedRootArgs = []string{"identity", "new", "--profile", "fixed-root-v1"}

func TestIdentityNewFixedRootFixture(t *testing.T) {
	conformance.Covers(t, "C-core-181")
	for _, alg := range []string{"ed25519", "eip191-secp256k1"} {
		t.Run(alg, func(t *testing.T) {
			keyF, _ := idnewPinnedKey(t, t.TempDir(), alg, "3c")
			store := drillStore(t)
			args := append(append([]string{}, idnewFixedRootArgs...), "--ts", "2026-11-20T00:00:00Z", "--key", keyF, "--json")
			r := runIn(store, nil, args...)
			if r.code != ExitOK {
				t.Fatalf("identity new: %d %s", r.code, r.stdout)
			}
			got := lineOf(t, store, string(jsonOf(t, r).Members["identity"].(canon.String))) + "\n"
			fp := filepath.Join(idnewFixtureDir, "fixed-root-"+alg+".line")
			if os.Getenv("RC_UPDATE_IDNEW_FIXTURE") == "1" {
				os.WriteFile(fp, []byte(got), 0o644)
				return
			}
			want, err := os.ReadFile(fp)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Fatalf("the fixed-root-v1 inception is not the fixture's bytes\n got %s\nwant %s", got, want)
			}
		})
	}
}
