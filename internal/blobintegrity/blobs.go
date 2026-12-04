package blobintegrity

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"strings"
)

// DecodeGitHubBase64 decodes the base64 blob payload returned by GitHub. The
// API inserts newlines for presentation; whitespace is not content and is
// removed before strict decoding.
func DecodeGitHubBase64(encoded string) ([]byte, error) {
	compact := strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t', ' ':
			return -1
		default:
			return r
		}
	}, encoded)
	out, err := base64.StdEncoding.DecodeString(compact)
	if err != nil {
		return nil, fmt.Errorf("decode base64 blob content: %w", err)
	}
	return out, nil
}

// ContentSHA256 is HEXU's independent integrity digest for stored blob bytes.
func ContentSHA256(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

// CanonicalGitBlobSHA validates and normalizes a git object id. Both SHA-1
// and SHA-256 repository object formats are accepted; the length selects the
// object algorithm when blob content is later verified.
func CanonicalGitBlobSHA(blobSHA string) (string, error) {
	canonical := strings.ToLower(strings.TrimSpace(blobSHA))
	switch len(canonical) {
	case 40, 64:
	default:
		return "", fmt.Errorf("git blob sha %q has unsupported length %d", blobSHA, len(canonical))
	}
	if _, err := hex.DecodeString(canonical); err != nil {
		return "", fmt.Errorf("git blob sha %q is not hexadecimal", blobSHA)
	}
	return canonical, nil
}

// ValidateGitBlobSHA verifies provider blob bytes against the git object id.
// The returned string is the canonical lowercase id.
func ValidateGitBlobSHA(blobSHA string, content []byte) (string, error) {
	canonical, err := CanonicalGitBlobSHA(blobSHA)
	if err != nil {
		return "", err
	}
	var h hash.Hash
	if len(canonical) == 40 {
		h = sha1.New()
	} else {
		h = sha256.New()
	}
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(content))
	_, _ = h.Write(content)
	if got := hex.EncodeToString(h.Sum(nil)); got != canonical {
		return "", fmt.Errorf("git blob content digest mismatch")
	}
	return canonical, nil
}

// ValidateContentSHA256 verifies HEXU's independent stored-content digest.
func ValidateContentSHA256(content []byte, expected string) error {
	if got := ContentSHA256(content); !strings.EqualFold(got, strings.TrimSpace(expected)) {
		return fmt.Errorf("stored blob sha256 mismatch")
	}
	return nil
}
