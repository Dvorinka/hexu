package blobintegrity

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDecodeGitHubBase64(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("{\"dependencies\":{}}"))
	withBreaks := encoded[:8] + "\n" + encoded[8:] + "\r\n"
	got, err := DecodeGitHubBase64(withBreaks)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"dependencies\":{}}" {
		t.Fatalf("decoded %q", got)
	}
}

func TestDecodeGitHubBase64RejectsInvalid(t *testing.T) {
	if _, err := DecodeGitHubBase64("not valid base64"); err == nil {
		t.Fatal("expected invalid base64 error")
	}
}

func TestValidateGitBlobSHA(t *testing.T) {
	content := []byte("hello\n")
	// git hash-object --stdin equivalent for blob content "hello\n".
	if got, err := ValidateGitBlobSHA("ce013625030ba8dba906f756967f9e9ca394464a", content); err != nil {
		t.Fatalf("validate sha1: %v", err)
	} else if got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Fatalf("canonical sha %q", got)
	}
}

func TestValidateGitBlobSHARejectsMismatch(t *testing.T) {
	if _, err := ValidateGitBlobSHA("ce013625030ba8dba906f756967f9e9ca394464a", []byte("different")); err == nil {
		t.Fatal("expected digest mismatch")
	}
	if _, err := ValidateGitBlobSHA("not-a-sha", []byte("different")); err == nil {
		t.Fatal("expected unsupported sha error")
	}
	if _, err := ValidateGitBlobSHA(strings.Repeat("z", 40), []byte("different")); err == nil {
		t.Fatal("expected hex validation error")
	}
}

func TestValidateContentSHA256(t *testing.T) {
	content := []byte("lockfile bytes")
	if err := ValidateContentSHA256(content, ContentSHA256(content)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateContentSHA256(content, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected stored digest mismatch")
	}
}
