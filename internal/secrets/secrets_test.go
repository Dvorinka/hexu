package secrets

import "testing"

func TestCipherRoundTrip(t *testing.T) {
	c, err := New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatal(err)
	}
	ct, nonce, err := c.Encrypt("private-key")
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(ct, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if got != "private-key" {
		t.Fatal("round trip mismatch")
	}
	if _, err := c.Decrypt(ct, []byte("bad")); err == nil {
		t.Fatal("bad nonce accepted")
	}
}
