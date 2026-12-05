package tty

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A regular file and a pipe are not terminals: Show writes nothing to them, and neither read reads.
func TestNotATerminal(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	w.WriteString("secret words\n")
	w.Close()
	term := &Terminal{In: r, Out: f, Err: f}
	if in, out := term.Interactive(); in || out {
		t.Fatalf("interactive %v %v", in, out)
	}
	if err := term.Show("must not appear"); err != ErrNotTerminal {
		t.Fatalf("show: %v", err)
	}
	if _, err := term.ReadSecret("p: "); err != ErrNotTerminal {
		t.Fatalf("read secret: %v", err)
	}
	if _, err := term.ReadLine("p: "); err != ErrNotTerminal {
		t.Fatalf("read line: %v", err)
	}
	b, _ := os.ReadFile(f.Name())
	if len(b) != 0 {
		t.Fatalf("wrote %q", b)
	}
}

// readLine stops at the newline, drops a carriage return, and reads nothing past the line.
func TestReadLine(t *testing.T) {
	in := strings.NewReader("one two\r\nthree\n")
	if l, err := readLine(in); err != nil || l != "one two" {
		t.Fatalf("%q %v", l, err)
	}
	if l, err := readLine(in); err != nil || l != "three" {
		t.Fatalf("%q %v", l, err)
	}
	if _, err := readLine(in); err == nil {
		t.Fatal("read past the end")
	}
}
