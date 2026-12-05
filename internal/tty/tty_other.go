//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package tty

import "os"

func isTerminal(*os.File) bool { return false }

func echoOff(int) (func(), error) { return nil, ErrNotSupported }
