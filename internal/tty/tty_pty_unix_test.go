//go:build darwin || linux

package tty

import (
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The pty tests run wherever openPTY is defined (tty_pty_linux_test.go, tty_pty_darwin_test.go): the code under
// test is the same unix code, and the echo-off path that differs by system (the ioctl numbers in tty_bsd.go and
// tty_linux.go) is exactly what a pty on each system exercises.

func echoOn(t *testing.T, f *os.File) bool {
	t.Helper()
	tm, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGet)
	if err != nil {
		t.Fatal(err)
	}
	return tm.Lflag&unix.ECHO != 0
}

// TestReadSecretEchoOff: on a real terminal (a pty), ReadSecret clears ECHO while it waits for the line, returns
// the line typed, and restores ECHO afterwards; what is typed is not echoed back to the terminal.
func TestReadSecretEchoOff(t *testing.T) {
	m, s := openPTY(t)
	if !echoOn(t, s) {
		t.Fatal("a fresh pty has echo off: nothing to observe")
	}
	term := &Terminal{In: s, Out: s, Err: s}
	type res struct {
		line string
		err  error
	}
	got := make(chan res, 1)
	go func() {
		l, err := term.ReadSecret("secret: ")
		got <- res{l, err}
	}()
	// wait until ReadSecret has cleared ECHO (it does so before it reads)
	deadline := time.Now().Add(5 * time.Second)
	for echoOn(t, s) {
		if time.Now().After(deadline) {
			t.Fatal("ECHO was never cleared while ReadSecret waited")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := m.Write([]byte("hunter2 words\n")); err != nil {
		t.Fatal(err)
	}
	var r res
	select {
	case r = <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("ReadSecret did not return")
	}
	if r.err != nil || r.line != "hunter2 words" {
		t.Fatalf("read %q, %v", r.line, r.err)
	}
	if !echoOn(t, s) {
		t.Fatal("ECHO was not restored after ReadSecret")
	}
	// nothing typed came back on the master: with ECHO clear the line discipline does not echo it (the prompt does
	// come back, since Err is the terminal, which shows the master is read). Drain it until a short deadline.
	if err := m.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Skipf("the pty master takes no deadline: %v", err)
	}
	var seen []byte
	buf := make([]byte, 256)
	for {
		n, err := m.Read(buf)
		seen = append(seen, buf[:n]...)
		if err != nil {
			break
		}
	}
	if !strings.Contains(string(seen), "secret: ") {
		t.Fatalf("the prompt never reached the terminal: %q", seen)
	}
	if strings.Contains(string(seen), "hunter2") {
		t.Fatalf("the secret was echoed: %q", seen)
	}
}
