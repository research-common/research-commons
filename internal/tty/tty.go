// Package tty is the terminal the recovery-key commands talk to: whether standard input and standard output are
// terminals, and reading one line with echo off. It is the only place the tool changes a terminal's mode, and it
// restores the mode on every path: a normal return, an error, and SIGINT, SIGTERM, SIGHUP or SIGQUIT while the line
// is read (the signal is then delivered again with the default handling, so the process ends as it would have).
// The signals are watched before the mode is changed, so there is no moment with echo off and nobody watching. A
// stop from the keyboard (Ctrl-Z, SIGTSTP) is ignored while the line is read: stopping there would hand the shell a
// terminal with echo off.
//
// Only echo is turned off: line editing and the interrupt keys keep working, so Ctrl-C still ends the read.
package tty

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// ErrNotSupported is returned on a system where this package cannot turn echo off.
var ErrNotSupported = errors.New("tty: echo control is not built for this system")

// ErrNotTerminal is returned when standard input (for a read) or standard output (for Show) is not a terminal.
var ErrNotTerminal = errors.New("tty: not a terminal")

// Terminal is the process's standard input, output and error.
type Terminal struct {
	In, Out, Err *os.File
}

// Std is the process's own terminal.
func Std() *Terminal { return &Terminal{In: os.Stdin, Out: os.Stdout, Err: os.Stderr} }

// Supported reports whether this build has terminal support for the system it runs on (Supported). Where it has
// none, Interactive answers false for a real console too.
func (t *Terminal) Supported() bool { return Supported }

// Interactive reports whether standard input and standard output are terminals.
func (t *Terminal) Interactive() (in, out bool) {
	return isTerminal(t.In), isTerminal(t.Out)
}

// Show writes s to standard output only when standard output is a terminal; otherwise it writes nothing and
// returns ErrNotTerminal. The check is made at the moment of writing, not trusted from an earlier answer.
func (t *Terminal) Show(s string) error {
	if !isTerminal(t.Out) {
		return ErrNotTerminal
	}
	_, err := io.WriteString(t.Out, s)
	return err
}

// ReadSecret writes prompt to standard error, reads one line from standard input with echo off, and returns it
// without its line ending. Standard input must be a terminal.
func (t *Terminal) ReadSecret(prompt string) (string, error) {
	fd := int(t.In.Fd())
	if !isTerminal(t.In) {
		return "", ErrNotTerminal
	}
	// Watch first, then change the mode: a signal that arrives between the two finds the watcher already there.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	signal.Ignore(sigStop)
	restore, err := echoOff(fd)
	if err != nil {
		signal.Stop(sigs)
		signal.Reset(sigStop)
		return "", err
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case s := <-sigs:
			restore()
			io.WriteString(t.Err, "\n")
			signal.Reset(s)
			if p, err := os.FindProcess(os.Getpid()); err == nil {
				p.Signal(s)
			}
		case <-done:
		}
	}()
	defer func() {
		close(done)
		<-finished // the watcher is gone before the mode is restored here: restore is never run by two at once
		signal.Stop(sigs)
		restore()
		signal.Reset(sigStop)
	}()
	io.WriteString(t.Err, prompt)
	line, err := readLine(t.In)
	io.WriteString(t.Err, "\n") // the user's Enter was not echoed
	return line, err
}

// ReadLine writes prompt to standard error and reads one line from standard input with echo on.
func (t *Terminal) ReadLine(prompt string) (string, error) {
	if !isTerminal(t.In) {
		return "", ErrNotTerminal
	}
	io.WriteString(t.Err, prompt)
	return readLine(t.In)
}

// readLine reads up to a newline one byte at a time, so nothing past the line is buffered away from the next read.
func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	br := bufio.NewReaderSize(oneByte{r}, 16)
	for {
		c, err := br.ReadByte()
		if err != nil {
			if err == io.EOF && b.Len() > 0 {
				return b.String(), nil
			}
			return "", err
		}
		if c == '\n' {
			return strings.TrimSuffix(b.String(), "\r"), nil
		}
		b.WriteByte(c)
	}
}

// oneByte reads at most one byte per call.
type oneByte struct{ r io.Reader }

func (o oneByte) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return o.r.Read(p)
}
