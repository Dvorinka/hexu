package auth

import (
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Fatal("valid password rejected")
	}
	if VerifyPassword(hash, "wrong password") {
		t.Fatal("invalid password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("short password accepted")
	}
	oversized := strings.Repeat("a", MaxPasswordBytes+1)
	if _, err := HashPassword(oversized); err == nil {
		t.Fatal("oversized password accepted")
	}
	if VerifyPassword(hash, oversized) {
		t.Fatal("oversized password verified")
	}
}

func TestVerifyDummyPasswordParsesPHCAndFails(t *testing.T) {
	if VerifyDummyPassword("correct horse battery staple") {
		t.Fatal("dummy password verification unexpectedly returned true")
	}
	if VerifyDummyPassword(strings.Repeat("x", MaxPasswordBytes+1)) {
		t.Fatal("dummy password verification accepted oversized input")
	}
	if !strings.HasPrefix(dummyArgon2Hash, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("unexpected dummy hash format: %q", dummyArgon2Hash)
	}
}

func TestTokensAreUniqueAndHashed(t *testing.T) {
	a, hashA, err := NewToken(APIPrefix)
	if err != nil {
		t.Fatal(err)
	}
	b, hashB, _ := NewToken(APIPrefix)
	if a == b || hashA == hashB {
		t.Fatal("tokens are not unique")
	}
	if hashA != HashToken(a) || len(hashA) != 64 {
		t.Fatal("token hash mismatch")
	}
}
