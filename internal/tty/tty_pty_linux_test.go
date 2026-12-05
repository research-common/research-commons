//go:build linux

package tty

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair through /dev/ptmx (no dependency beyond golang.org/x/sys): the master, and
// the slave the code under test reads as its terminal.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	// non-blocking, wrapped by os.NewFile: the master joins the runtime poller, so a read deadline works on it
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	m := os.NewFile(uintptr(fd), "/dev/ptmx")
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		m.Close()
		t.Skipf("cannot unlock the pty: %v", err)
	}
	n, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		m.Close()
		t.Skipf("no pty number: %v", err)
	}
	s, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Skipf("cannot open the pty's slave: %v", err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}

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
