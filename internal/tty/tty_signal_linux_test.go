//go:build linux

package tty

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// secretChildEnv marks the child process of the signal tests: it reads one secret from its standard input and
// prints it, so the parent can signal a process that is inside ReadSecret without ending the test binary.
const secretChildEnv = "RC_TTY_SECRET_CHILD"

func TestMain(m *testing.M) {
	if os.Getenv(secretChildEnv) == "1" {
		line, err := Std().ReadSecret("secret: ")
		if err != nil {
			fmt.Fprintln(os.Stdout, "error:", err)
			os.Exit(3)
		}
		fmt.Fprintln(os.Stdout, "got:"+line)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// secretChild starts the child with the pty's slave as its terminal and waits until it has turned echo off.
func secretChild(t *testing.T) (cmd *exec.Cmd, master, slave *os.File, out *bytes.Buffer) {
	t.Helper()
	master, slave = openPTY(t)
	if !echoOn(t, slave) {
		t.Fatal("a fresh pty has echo off: nothing to observe")
	}
	out = &bytes.Buffer{}
	cmd = exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), secretChildEnv+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, out, slave
	// A group of its own in this session: a process in an orphaned group is never stopped by SIGTSTP, and the stop
	// test would then pass whatever ReadSecret did.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill() })
	deadline := time.Now().Add(10 * time.Second)
	for echoOn(t, slave) {
		if time.Now().After(deadline) {
			t.Fatal("the child never turned echo off")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cmd, master, slave, out
}

func waitChild(t *testing.T, cmd *exec.Cmd) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the child did not end")
		return nil
	}
}

// TestReadSecretRestoresOnSignal: a signal that ends the process while a secret is being typed leaves the terminal
// with echo on. SIGQUIT (Ctrl-\) is the one a keyboard sends beside SIGINT; SIGINT, SIGTERM and SIGHUP are the others
// ReadSecret watches. The process still ends by the signal: it does not return the line or exit 0.
func TestReadSecretRestoresOnSignal(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGQUIT, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			cmd, _, slave, out := secretChild(t)
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			if err := waitChild(t, cmd); err == nil {
				t.Fatalf("the child exited 0 after %v: %q", sig, out)
			}
			if strings.Contains(out.String(), "got:") {
				t.Fatalf("the child returned a line after %v: %q", sig, out)
			}
			if !echoOn(t, slave) {
				t.Fatalf("echo was left off after %v", sig)
			}
		})
	}
}

// TestReadSecretIgnoresStop: a keyboard stop (Ctrl-Z, SIGTSTP) while a secret is typed does not stop the process,
// which would hand the shell a terminal with echo off; the read goes on, returns the line and restores echo.
func TestReadSecretIgnoresStop(t *testing.T) {
	cmd, master, slave, out := secretChild(t)
	if err := cmd.Process.Signal(syscall.SIGTSTP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // a stop, were it taken, has happened by now
	if st := procState(t, cmd.Process.Pid); st == "T" {
		cmd.Process.Signal(syscall.SIGCONT)
		t.Fatal("the process stopped while the secret was being read: the shell would get the terminal with echo off")
	}
	if _, err := master.Write([]byte("typed after the stop\n")); err != nil {
		t.Fatal(err)
	}
	if err := waitChild(t, cmd); err != nil {
		t.Fatalf("the child after a stop signal: %v (%q)", err, out)
	}
	if got := strings.TrimSpace(out.String()); got != "got:typed after the stop" {
		t.Fatalf("the child read %q", got)
	}
	if !echoOn(t, slave) {
		t.Fatal("echo was not restored")
	}
}

// procState is the one-letter state of a process from /proc (T is stopped).
func procState(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		t.Skipf("no /proc to read the child's state from: %v", err)
	}
	// "pid (comm) S ...": the state follows the last ')'
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	if len(f) == 0 {
		t.Fatalf("unreadable stat: %q", b)
	}
	return f[0]
}
