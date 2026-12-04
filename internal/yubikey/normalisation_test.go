package yubikey_test

import (
	"encoding/hex"
	"math/big"
	"testing"

	"github.com/research-common/research-commons/internal/sig"
	"github.com/research-common/research-commons/internal/yubikey"
	"github.com/research-common/research-commons/internal/yubikey/yubikeytest"
)

// TestSecp256k1Normalisation: whatever half of the curve the card's s falls in, the stored signature has a low s
// and recovers to the card's address under the v the host found. 64 messages under each form, so both v values
// occur under both forms (the #277 review: the one fixed message exercised one v, and a card answering n - s was
// not tried at all).
func TestSecp256k1Normalisation(t *testing.T) {
	halfOrder := new(big.Int).Rsh(secp256k1Order(), 1)
	for _, form := range []yubikeytest.SigForm{yubikeytest.Good, yubikeytest.HighS} {
		c := yubikeytest.New("normalise")
		c.Alg, c.Form = yubikey.AlgSecp256k1, form
		s, st := session(t, c)
		if err := s.VerifyPIN([]byte("123456")); err != nil {
			t.Fatal(err)
		}
		signer, _ := st.Signer()
		want, _ := hex.DecodeString(signer[2:])
		seen := map[byte]bool{}
		for i := 0; i < 64; i++ {
			pae := []byte("DSSEv1 message " + string(rune('a'+i%26)) + " number " + string(rune('0'+i%10)) + hex.EncodeToString([]byte{byte(i), byte(form)}))
			got, err := s.SignPAE(st, pae)
			if err != nil {
				t.Fatalf("form %d message %d: %v", form, i, err)
			}
			raw, _ := hex.DecodeString(got[2:])
			if len(raw) != 65 {
				t.Fatalf("form %d: %d bytes", form, len(raw))
			}
			if new(big.Int).SetBytes(raw[32:64]).Cmp(halfOrder) > 0 {
				t.Fatalf("form %d message %d: stored s is not low", form, i)
			}
			canon, ok := sig.VerifyEIP191(pae, raw, want)
			if !ok || string(canon) != string(raw) {
				t.Fatalf("form %d message %d: the stored signature does not recover to the card's address, or is not canonical", form, i)
			}
			seen[raw[64]] = true
		}
		if !seen[27] || !seen[28] {
			t.Fatalf("form %d: only v %v seen over 64 messages", form, seen)
		}
	}
}

// secp256k1Order is n, the order of the secp256k1 group.
func secp256k1Order() *big.Int {
	n, _ := new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	return n
}
