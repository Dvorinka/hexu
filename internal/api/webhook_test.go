package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestValidGitHubSignature(t *testing.T) {
	body := []byte(`{"zen":"hello"}`)
	mac := hmac.New(sha256.New, []byte("secret"))
	_, _ = mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !validGitHubSignature("secret", body, sig) {
		t.Fatal("valid signature rejected")
	}
	if validGitHubSignature("wrong", body, sig) {
		t.Fatal("wrong secret accepted")
	}
	if validGitHubSignature("secret", []byte(`{}`), sig) {
		t.Fatal("modified body accepted")
	}
}
