//go:build darwin

package tty

import (
	"os"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openPTY opens a pseudo-terminal pair through /dev/ptmx on macOS (no dependency beyond golang.org/x/sys): the
// master, and the slave the code under test reads as its terminal. The three ioctls are what posix_openpt,
// grantpt, unlockpt and ptsname do in libc.
func openPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	// non-blocking, wrapped by os.NewFile: the master joins the runtime poller, so a read deadline works on it
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Skipf("no pseudo-terminals here: %v", err)
	}
	m := os.NewFile(uintptr(fd), "/dev/ptmx")
	if err := unix.IoctlSetInt(int(m.Fd()), unix.TIOCPTYGRANT, 0); err != nil {
		m.Close()
		t.Skipf("cannot grant the pty: %v", err)
	}
	if err := unix.IoctlSetInt(int(m.Fd()), unix.TIOCPTYUNLK, 0); err != nil {
		m.Close()
		t.Skipf("cannot unlock the pty: %v", err)
	}
	var name [128]byte // TIOCPTYGNAME fills a 128-byte buffer with the slave's path
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, m.Fd(), uintptr(unix.TIOCPTYGNAME), uintptr(unsafe.Pointer(&name[0]))); e != 0 {
		m.Close()
		t.Skipf("no pty name: %v", e)
	}
	path := unix.ByteSliceToString(name[:])
	s, err := os.OpenFile(path, os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		t.Skipf("cannot open the pty's slave %s: %v", path, err)
	}
	t.Cleanup(func() { s.Close(); m.Close() })
	return m, s
}
