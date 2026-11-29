package wire

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"

	"github.com/research-common/research-commons/internal/canon"
)

// TestCheckUnsigned: an unsigned rc/2 or rc/1 envelope reads exactly as the same envelope once signed (same signed
// string, id, status and reason), with nothing verified; a sig member, another major and a linkage error are refused.
func TestCheckUnsigned(t *testing.T) {
	for _, k := range []Key{Ed25519Key{Seed: bytes.Repeat([]byte{7}, 32)}, EIP191Key{Scalar: sha256Of("unsigned")}} {
		ok, _ := IdentityDraft(Draft{Kind: "identity_inception", TS: "2026-11-14T00:00:00Z",
			Body: &canon.Object{Keys: []string{"profile"}, Members: map[string]canon.Value{"profile": canon.String(FixedRootProfile)}}}, nil, nil)
		bad, _ := IdentityDraft(Draft{Kind: "identity_inception", TS: "2026-11-14T00:00:00Z",
			Body: &canon.Object{Keys: []string{"profile"}, Members: map[string]canon.Value{"profile": canon.String("other-profile")}}}, nil, nil)
		v1ok := Draft{Kind: "revoke_key", TS: "2026-11-14T00:00:00Z", Body: &canon.Object{Keys: []string{"reason"}, Members: map[string]canon.Value{"reason": canon.String("key_compromise")}}}
		v1bad := Draft{Kind: "revoke_key", TS: "2026-11-14T00:00:00Z", Body: &canon.Object{Keys: []string{"reason"}, Members: map[string]canon.Value{"reason": canon.String("Not A Token")}}}
		for _, d := range []Draft{ok, bad, v1ok, v1bad} {
			env := d.Envelope(k)
			u, err := CheckUnsigned(env)
			if err != nil {
				t.Fatal(err)
			}
			line, id := Sign(d, k)
			s, err := NewIdentityReader().Read(line)
			if err != nil {
				t.Fatal(err)
			}
			if u.Verified || u.Sig != "" || u.ID != id || s.ID != id || !bytes.Equal(u.SignedString, s.SignedString) || u.Status != s.Status || u.Why != s.Why {
				t.Fatalf("unsigned %v %q %s; signed %v %q %s", u.Verified, u.Status, u.ID, s.Verified, s.Status, s.ID)
			}
		}
		if u, _ := CheckUnsigned(bad.Envelope(k)); u.Status == Valid {
			t.Fatal("an unknown profile reads valid unsigned")
		}
		if u, _ := CheckUnsigned(v1ok.Envelope(k)); u.Status != Valid || u.RC != "rc/1" {
			t.Fatalf("an rc/1 revoke_key reads %s unsigned", u.Status)
		}
		if u, _ := CheckUnsigned(v1bad.Envelope(k)); u.Status == Valid {
			t.Fatal("an rc/1 revoke_key with a reason outside the token pattern reads valid unsigned")
		}
		// an rc/1 envelope carrying an actor is read as rc/1: the actor is not read, so it never makes an act
		v1actor := v1ok.Envelope(k)
		v1actor.Keys = append(v1actor.Keys, ActorField)
		v1actor.Members[ActorField] = &canon.Object{Keys: []string{"grant", "identity"}, Members: map[string]canon.Value{
			"grant": canon.String(strings.Repeat("a", 64)), "identity": canon.String(strings.Repeat("b", 64))}}
		if u, err := CheckUnsigned(v1actor); err == nil && u.Actor != nil {
			t.Fatal("an rc/1 envelope's actor was read")
		}
		v3 := ok.Envelope(k)
		v3.Members["rc"] = canon.String("rc/3")
		withSig := ok.Envelope(k)
		withSig.Keys = append(withSig.Keys, "sig")
		withSig.Members["sig"] = canon.String("00")
		linkage := ok.Envelope(k)
		linkage.Members["seq"] = canon.Int(-1)
		for name, env := range map[string]*canon.Object{"sig member": withSig, "rc/3": v3, "bad seq": linkage} {
			if _, err := CheckUnsigned(env); err == nil {
				t.Fatalf("%s: not refused", name)
			}
		}
	}
}

func sha256Of(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
