package yubikey

import (
	"testing"

	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// TestCmdRefusesOver255: a short APDU carries at most 255 bytes of data; cmd refuses more before anything reaches
// the card (Lc is one byte, so a longer slice would otherwise be truncated to its low byte). The #277 review.
func TestCmdRefusesOver255(t *testing.T) {
	c := yubikeytest.New("lc")
	s := &Session{card: c}
	for _, n := range []int{256, 300, 4096} {
		_, err := s.cmd(0x00, 0x2a, 0x9e, 0x9a, make([]byte, n), true)
		e, ok := err.(*Error)
		if !ok || e.Slug != TooLong || c.Asked != 0 {
			t.Fatalf("%d bytes: err %v, asked %d", n, err, c.Asked)
		}
	}
	// 255 bytes is a short command and reaches the card: a chained first chunk the fake counts as a request
	if _, err := s.cmd(0x10, 0x2a, 0x9e, 0x9a, make([]byte, 255), false); err != nil || c.Asked != 1 {
		t.Fatalf("255 bytes: err %v, asked %d", err, c.Asked)
	}
}
