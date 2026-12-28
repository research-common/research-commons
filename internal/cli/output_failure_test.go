package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/refusal"
)

// Even a writer that accepts the entire buffer can return an error. A short
// count with nil error violates io.Writer but must not be treated as success.
type lostOutput struct {
	n, calls int
	err      error
}

func (w *lostOutput) Write(b []byte) (int, error) { w.calls++; return min(w.n, len(b)), w.err }

func loseResult(t *testing.T, root string, n int, err error, args ...string) (int, string) {
	t.Helper()
	out := &lostOutput{n: n, err: err}
	var diag bytes.Buffer
	code := Main(args, &Env{Stdout: out, Stderr: &diag, Getenv: func(string) string { return "" }, Getwd: func() (string, error) { return root, nil }})
	if out.calls != 1 {
		t.Fatalf("stdout writes: %d", out.calls)
	}
	return code, diag.String()
}

func TestLostPublishResult(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		for _, tc := range []struct {
			name string
			n    int
			err  error
		}{
			{"before", 0, io.ErrClosedPipe}, {"prefix", 7, io.ErrShortWrite}, {"short", 7, nil}, {"full-error", 1 << 20, errors.New("unsafe\x1b[2J")},
		} {
			t.Run(format+"/"+tc.name, func(t *testing.T) {
				p := newPubWorld(t)
				args := []string{"publish", "--key", p.key, "--kind", "authored", "--content", p.file("page", "hello")}
				if format == "json" {
					args = append(args, "--json")
				}
				code, diag := loseResult(t, p.root, tc.n, tc.err, args...)
				files, err := filepath.Glob(filepath.Join(p.root, "statements", "*", "*"))
				if err != nil || len(files) != 2 {
					t.Fatalf("want one signed pair, got %d: %v", len(files), err)
				}
				if s := p.run("fsck", "--json"); s.code != 0 {
					t.Fatal(s)
				}
				op := regexp.MustCompile(`[0-9a-f]{64}`).FindString(diag)
				if code != ExitCouldNot || op == "" || !strings.Contains(diag, "history --op "+op) || !strings.Contains(diag, "stdout") || !strings.Contains(diag, "committed") || !strings.Contains(diag, "before retrying") || strings.Contains(diag, "unsafe") {
					t.Fatalf("lost result: exit %d, stderr %q", code, diag)
				}
				if h := p.run("history", "--op", op, "--json"); h.code != 0 || !strings.Contains(h.stdout, `"operation":"`+op+`"`) {
					t.Fatalf("wrong operation %q: %s", op, h.stdout)
				}
			})
		}
	}
}

func TestLostOtherResults(t *testing.T) {
	w := newWorld(t)
	for _, args := range [][]string{{"help"}, {"status", "--json"}, {"status"}, {"show", "deadbeef", "--json"}} {
		want := ExitCouldNot
		if args[0] == "show" {
			want = ExitDidNotStart
		}
		code, diag := loseResult(t, w.root, 2, nil, args...)
		if code != want || !strings.Contains(diag, "stdout") || strings.Contains(diag, "committed") {
			t.Errorf("%v: exit %d: %q", args, code, diag)
		}
	}
	src, dst, objs := archiveWorld(t)
	code, diag := loseResult(t, dst.root, 0, io.ErrClosedPipe, "pull", tarPackage(t, src.root, objs, false), "--json")
	if code != ExitCouldNot || !strings.Contains(diag, "committed") || !regexp.MustCompile(`[0-9a-f]{64}`).MatchString(diag) {
		t.Errorf("pull: exit %d: %q", code, diag)
	}
	if _, err := os.Stat(filepath.Join(dst.root, "blobs", "sha256", strings.TrimPrefix(dig(string(binBlob)), "sha256:"))); err != nil {
		t.Fatal(err)
	}
}

func TestLostJSONProblem(t *testing.T) {
	op := strings.Repeat("a", 64)
	for _, code := range []int{1, 2, 3, 4, 5} {
		out := &lostOutput{n: 1}
		var diag bytes.Buffer
		p := &Problem{Class: refusal.Operational, Exit: code, Slug: "lost", Title: "test", Committed: code == 3, Scope: "operation " + op, Peer: "unsafe"}
		got := emitProblem(&Env{Stdout: out, Stderr: &diag}, p, true)
		if got != code || out.calls != 1 || !strings.Contains(diag.String(), "stdout") || strings.Contains(diag.String(), "unsafe") || strings.Contains(diag.String(), op) != p.Committed {
			t.Errorf("exit %d: got %d: %q", code, got, diag.String())
		}
	}
}

func TestLostMixedPullAndRelease(t *testing.T) {
	_, dst, pkg, _, _ := pullWorld(t)
	code, diag := loseResult(t, dst.root, 0, io.ErrClosedPipe, "pull", pkg, "--json")
	if code != ExitWrong || !strings.Contains(diag, "committed") || !regexp.MustCompile(`[0-9a-f]{64}`).MatchString(diag) {
		t.Errorf("mixed pull: exit %d: %q", code, diag)
	}
	w, d, key := releaseWorld(t)
	code, diag = loseResult(t, w.root, 2, nil, "gc", "--release", d, "--key", key)
	if code != ExitCouldNot || !strings.Contains(diag, "committed") || !regexp.MustCompile(`[0-9a-f]{64}`).MatchString(diag) {
		t.Errorf("release: exit %d: %q", code, diag)
	}
}

func TestLostNoDiagnosticStream(t *testing.T) {
	for _, args := range [][]string{{"help"}, {"--bad-option"}, {"--bad-option", "--json"}} {
		want := ExitDidNotStart
		if args[0] == "help" {
			want = ExitCouldNot
		}
		env := &Env{Stdout: &lostOutput{}, Getenv: func(string) string { return "" }}
		if code := Main(args, env); code != want {
			t.Errorf("%v: got %d, want %d", args, code, want)
		}
	}
}

func TestLostCommittedProblemWithUnsafeScope(t *testing.T) {
	var diag bytes.Buffer
	p := &Problem{Class: refusal.Operational, Exit: ExitCouldNot, Slug: "lost", Title: "test", Committed: true, Scope: "operation unsafe\n"}
	if code := emitProblem(&Env{Stdout: &lostOutput{}, Stderr: &diag}, p, true); code != ExitCouldNot || !strings.Contains(diag.String(), "committed") || strings.Contains(diag.String(), "unsafe") {
		t.Fatalf("exit %d, stderr %q", code, diag.String())
	}
}
