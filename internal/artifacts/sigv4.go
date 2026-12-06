package artifacts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

type s3Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// signS3Request attaches an AWS Signature Version 4 Authorization header and
// required X-Amz-* headers to req for service "s3".
func signS3Request(req *http.Request, creds s3Credentials, region, payloadSHA256 string, now time.Time) {
	if payloadSHA256 == "" {
		payloadSHA256 = emptyPayloadSHA256
	}
	if req.Host == "" {
		req.Host = req.URL.Host
	}
	utc := now.UTC()
	amzDate := utc.Format("20060102T150405Z")
	dateStamp := utc.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadSHA256)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}

	canonicalURI := s3EncodePath(req.URL.Path)
	canonicalQuery := s3EncodeQuery(req.URL.Query())
	canonicalHeaders, signedHeaders := s3CanonicalHeaders(req)

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadSHA256,
	}, "\n")

	credentialScope := dateStamp + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(sum[:]),
	}, "\n")

	signingKey := deriveSigningKey(creds.SecretAccessKey, dateStamp, region, "s3")
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	req.Header.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		creds.AccessKeyID, credentialScope, signedHeaders, signature,
	))
}

func s3CanonicalHeaders(req *http.Request) (string, string) {
	collected := make(map[string][]string)
	collected["host"] = []string{collapseHeaderWhitespace(req.Host)}

	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if lower == "host" || strings.HasPrefix(lower, "x-amz-") ||
			lower == "content-type" || lower == "if-none-match" || lower == "range" {
			cleaned := make([]string, 0, len(values))
			for _, v := range values {
				cleaned = append(cleaned, collapseHeaderWhitespace(v))
			}
			collected[lower] = cleaned
		}
	}

	names := make([]string, 0, len(collected))
	for name := range collected {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(strings.Join(collected[name], ","))
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(names, ";")
}

func collapseHeaderWhitespace(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(v))
	inSpace := false
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == ' ' || c == '\t' {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteByte(c)
	}
	return b.String()
}

func s3EncodePath(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	var b strings.Builder
	b.Grow(len(rawPath))
	for i := 0; i < len(rawPath); i++ {
		ch := rawPath[i]
		if ch == '/' || isSigV4Unreserved(ch) {
			b.WriteByte(ch)
			continue
		}
		writePercentHex(&b, ch)
	}
	return b.String()
}

func s3EncodeQuery(values url.Values) string {
	if len(values) == 0 {
		return ""
	}
	type pair struct {
		key string
		val string
	}
	var pairs []pair
	for k, vals := range values {
		ek := s3EncodeComponent(k)
		if len(vals) == 0 {
			pairs = append(pairs, pair{key: ek})
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, pair{key: ek, val: s3EncodeComponent(v)})
		}
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].key != pairs[j].key {
			return pairs[i].key < pairs[j].key
		}
		return pairs[i].val < pairs[j].val
	})
	var b strings.Builder
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(p.key)
		b.WriteByte('=')
		b.WriteString(p.val)
	}
	return b.String()
}

func s3EncodeComponent(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if isSigV4Unreserved(ch) {
			b.WriteByte(ch)
			continue
		}
		writePercentHex(&b, ch)
	}
	return b.String()
}

func isSigV4Unreserved(ch byte) bool {
	return (ch >= 'A' && ch <= 'Z') ||
		(ch >= 'a' && ch <= 'z') ||
		(ch >= '0' && ch <= '9') ||
		ch == '-' || ch == '_' || ch == '.' || ch == '~'
}

func writePercentHex(b *strings.Builder, ch byte) {
	const hexDigits = "0123456789ABCDEF"
	b.WriteByte('%')
	b.WriteByte(hexDigits[ch>>4])
	b.WriteByte(hexDigits[ch&0x0f])
}

func deriveSigningKey(secret, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
