//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// Supported reports whether this build can tell a terminal and turn its echo off.
const Supported = true

// sigStop is the keyboard's stop signal, ignored while a secret is read.
const sigStop = unix.SIGTSTP

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), ioctlGet)
	return err == nil
}

// echoOff clears ECHO and returns the function that
// restores the saved mode; it is safe to call more than once.
func echoOff(fd int) (func(), error) {
	old, err := unix.IoctlGetTermios(fd, ioctlGet)
	if err != nil {
		return nil, err
	}
	saved := *old
	t := *old
	t.Lflag &^= unix.ECHO
	if err := unix.IoctlSetTermios(fd, ioctlSet, &t); err != nil {
		return nil, err
	}
	done := false
	return func() {
		if !done {
			done = true
			unix.IoctlSetTermios(fd, ioctlSet, &saved)
		}
	}, nil
}
