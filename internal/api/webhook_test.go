package api

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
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

func TestParsePushEventSignal(t *testing.T) {
	body := []byte(`{
		"ref":"refs/heads/main",
		"after":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"repository":{"full_name":"octo/hexu","default_branch":"main"},
		"installation":{"id":189316487}
	}`)
	signal, err := parsePushEventSignal(body)
	if err != nil {
		t.Fatal(err)
	}
	if signal.InstallationID != 189316487 || signal.RepoFullName != "octo/hexu" || signal.Branch != "main" {
		t.Fatalf("push signal mismatch: %+v", signal)
	}
	if signal.After != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("push head was not normalized: %q", signal.After)
	}
}

func TestPushCommitSHAValidation(t *testing.T) {
	if !validGitCommitSHA("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatal("sha1 commit rejected")
	}
	if !validGitCommitSHA("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") {
		t.Fatal("sha256 commit rejected")
	}
	for _, invalid := range []string{"", "abc", strings.ToUpper("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "gggggggggggggggggggggggggggggggggggggggg"} {
		if validGitCommitSHA(invalid) {
			t.Fatalf("invalid commit accepted: %q", invalid)
		}
	}
	if !zeroGitCommitSHA("0000000000000000000000000000000000000000") {
		t.Fatal("deleted branch zero head was not recognized")
	}
}
