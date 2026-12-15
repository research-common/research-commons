//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package tty

import (
	"os"
	"syscall"
)

// Supported reports whether this build can tell a terminal and turn its echo off. It cannot here: isTerminal
// answers false for everything, a real console included, so a caller that wants to say why asks Supported first.
const Supported = false

// sigStop stands in for the keyboard's stop signal, which this system does not have; ReadSecret never gets as far
// as ignoring it here.
const sigStop = syscall.Signal(0)

func isTerminal(*os.File) bool { return false }

func echoOff(int) (func(), error) { return nil, ErrNotSupported }
