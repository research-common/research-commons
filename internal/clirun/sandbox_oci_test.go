//go:build sandbox_oci

// `commons run` on the OCI sandbox runner against a real container runtime, through the binary's bridge
// (Sandbox()). Not part of `go test ./...`: run with
//
//	RC_TEST_IMAGE=alpine:latest go test -tags sandbox_oci -run OCI -v ./internal/clirun
//
// The test's containers carry a label of its own and the leftovers check reads only that, so this package may run
// at the same time as the run package's OCI tests.
//
// The image must already be held by the runtime (it is never pulled) and provide `sh`.

package clirun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
	"github.com/research-common/research-commons/internal/cli"
	"github.com/research-common/research-commons/internal/run"
)

// ociImage is the test image as the runtime holds it, or a skip.
func ociImage(t *testing.T) run.Image {
	t.Helper()
	ref := os.Getenv("RC_TEST_IMAGE")
	if ref == "" {
		t.Skip("RC_TEST_IMAGE is not set")
	}
	o := &run.OCI{}
	if err := o.Available(context.Background()); err != nil {
		t.Skip("no OCI runtime: " + err.Error())
	}
	dg, _, err := o.Image(context.Background(), run.Image{Reference: ref})
	if err != nil {
		t.Skip("image not held: " + err.Error())
	}
	return run.Image{Reference: ref, Digest: dg}
}

// containersLabelled lists (every state) the containers carrying label, through the same CLI the runner uses.
func containersLabelled(t *testing.T, label string) string {
	t.Helper()
	out, err := exec.Command("docker", "ps", "-aq", "--filter", "label="+label).Output()
	if err != nil {
		t.Fatalf("listing containers: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// TestOCIRunPublish: `run` and `run --publish` on the OCI sandbox through the binary's bridge, with a pinned input
// and an unpinned one supplied with --input. The step reads both from /in and writes their concatenation; the
// printed run is completed with a measured record naming the oci boundary; --publish commits an authored (partial
// provenance, the supplied bytes by digest) and the runner's holds, and the store holds the output bytes.
func TestOCIRunPublish(t *testing.T) {
	img := ociImage(t)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	label := "research-commons.test=" + hex.EncodeToString(nonce)
	table := []byte("pinned table\n")
	script := []byte("cat /in/feed /in/table > \"$OUT_DIR/result.txt\"\n")
	w := newRunWorldCode(t, script, "", [][]byte{table},
		"image", object("reference", canon.String(img.Reference), "digest", canon.String(img.Digest)),
		"resources", object("memory", canon.Int(64<<20), "wall_time", canon.Int(30_000)),
		"inputs", object("feed", canon.String("registry.example/feed:latest"), "table", canon.String(run.Digest(table))),
		"outputs", object("result", canon.String("result.txt")))
	feed := filepath.Join(t.TempDir(), "feed")
	os.WriteFile(feed, []byte("tag bytes\n"), 0o644)
	runOCI := func(args ...string) result {
		var o, e strings.Builder
		env := &cli.Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return w.root, nil },
			Build: cli.Build{Version: "test", Commit: "0000000"}, Exec: &Bridge{Runner: &run.OCI{Label: label}}}
		code := cli.Main(append([]string{"run", "--json", w.spec, "--exec-policy", w.policy}, args...), env)
		return result{code, o.String() + e.String()}
	}
	want(t, "not supplied", runOCI(), 3, `"ran":false`, run.ReasonNotSupplied)
	out := run.Digest([]byte("tag bytes\npinned table\n"))
	want(t, "run", runOCI("--input", "feed="+feed), 0, `"ran":true`, `"completed":true`, `"boundary":"sandbox: oci, image `+img.Digest,
		`"profile":"sandbox"`, out, `"published":false`)
	want(t, "run --publish", runOCI("--input", "feed="+feed, "--publish", "--key", w.key), 0, `"committed":true`, `"kind":"authored"`, `"kind":"holds"`)
	au := w.statements("authored")
	if len(au) != 1 || member(au[0].Body, "content", "digest") != canon.String(out) ||
		member(au[0].Body, "provenance_partial", "supplied", "feed") != canon.String(run.Digest([]byte("tag bytes\n"))) ||
		member(au[0].Body, "provenance_partial", "environment", "peak_rss_bytes") == nil {
		t.Fatalf("authored: %d", len(au))
	}
	if h := w.statements("holds"); len(h) != 1 || member(h[0].Body, "content", "digest") != canon.String(out) {
		t.Fatal("no holds for the output")
	}
	if r := w.cmd("show", out, "--json"); r.code != 0 || !strings.Contains(r.stdout, "held here") {
		t.Fatalf("the output bytes are not held: %d %s", r.code, r.stdout)
	}
	if left := containersLabelled(t, label); left != "" {
		t.Fatalf("containers left: %s", left)
	}
}

// TestOCIProtocolComparator: execution note §5.3 on the OCI sandbox, through the bridge exactly as the binary builds
// it (no comparator set on it). The workflow writes a fixed figure and a fresh random token, so no two runs share
// bytes; its comparator, a second sandboxed script, compares the figure only. `verify --rerun` reads match (exit 0)
// where it used to read unchecked, `run --publish` signs a reproduced naming the comparator, and no container is
// left by either run.
func TestOCIProtocolComparator(t *testing.T) {
	img := ociImage(t)
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	label := "research-commons.test=" + hex.EncodeToString(nonce)
	step := []byte("printf '1.00 %s\\n' \"$(cat /proc/sys/kernel/random/uuid)\" > \"$OUT_DIR/result.txt\"\n")
	compare := []byte("a=$(cut -d' ' -f1 /in/a); b=$(cut -d' ' -f1 /in/b)\nif [ -n \"$a\" ] && [ \"$a\" = \"$b\" ]; then echo match; else echo diverged; fi > \"$OUT_DIR/verdict\"\n")
	w := newProtoWorld(t, cmpOpts{image: object("reference", canon.String(img.Reference), "digest", canon.String(img.Digest)), code: step, cmpCode: compare})
	bridge := func() *Bridge { return &Bridge{Runner: &run.OCI{Label: label}} }
	cmd := func(args ...string) result {
		var o, e strings.Builder
		b := bridge()
		env := &cli.Env{Stdout: &o, Stderr: &e, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return w.root, nil },
			Build: cli.Build{Version: "test", Commit: "0000000"}, Exec: b, Rerun: b}
		return result{cli.Main(args, env), o.String() + e.String()}
	}
	pub := []string{"run", "--json", w.spec, "--exec-policy", w.policy, "--publish", "--key", w.key}
	want(t, "first", cmd(pub...), 0, `"committed":true`, `"kind":"authored"`)
	au := w.statements("authored")
	if len(au) != 1 {
		t.Fatalf("%d authored", len(au))
	}
	first, _ := member(au[0].Body, "content", "digest").(canon.String)
	r := cmd("verify", "--json", string(first), "--rerun", "--exec-policy", w.policy)
	want(t, "verify --rerun", r, 0, `"about":"re-run","state":"match"`)
	if strings.Contains(r.stdout, "identical bytes") || strings.Contains(r.stdout, "no comparator runner configured") {
		t.Fatalf("the re-run did not go through the comparator: %s", r.stdout)
	}
	want(t, "reproduced", cmd(pub...), 0, `"kind":"reproduced"`, `"state":"match"`)
	rp := w.statements("reproduced")
	if len(rp) != 1 || member(rp[0].Body, "comparator") != canon.String(w.cmp) || member(rp[0].Body, "result") != canon.String("match") ||
		member(rp[0].Body, "content", "digest") == canon.Value(first) {
		t.Fatalf("reproduced: %d", len(rp))
	}
	if left := containersLabelled(t, label); left != "" {
		t.Fatalf("containers left: %s", left)
	}
}
