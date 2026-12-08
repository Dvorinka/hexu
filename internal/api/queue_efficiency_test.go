package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func TestClassifyIgnoredGitHubWebhook(t *testing.T) {
	sha := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	zeroSHA := "0000000000000000000000000000000000000000"

	cases := []struct {
		name       string
		event      string
		appSlug    string
		body       string
		wantIgnore bool
	}{
		{
			name:       "unknown event ignored",
			event:      "check_run",
			body:       `{"action":"completed","installation":{"id":1}}`,
			wantIgnore: true,
		},
		{
			name:       "installation kept",
			event:      "installation",
			body:       `{"action":"created","installation":{"id":1}}`,
			wantIgnore: false,
		},
		{
			name:       "installation_repositories kept",
			event:      "installation_repositories",
			body:       `{"action":"added","installation":{"id":1}}`,
			wantIgnore: false,
		},
		{
			name:       "repository kept",
			event:      "repository",
			body:       `{"action":"renamed","installation":{"id":1}}`,
			wantIgnore: false,
		},
		{
			name:       "pull_request opened ignored",
			event:      "pull_request",
			body:       `{"action":"opened","pull_request":{"number":7,"state":"open"}}`,
			wantIgnore: true,
		},
		{
			name:       "pull_request synchronize ignored",
			event:      "pull_request",
			body:       `{"action":"synchronize","pull_request":{"number":7,"state":"open"}}`,
			wantIgnore: true,
		},
		{
			name:       "pull_request closed kept",
			event:      "pull_request",
			body:       `{"action":"closed","pull_request":{"number":7,"state":"closed","merged":true}}`,
			wantIgnore: false,
		},
		{
			name:       "pull_request reopened kept",
			event:      "pull_request",
			body:       `{"action":"reopened","pull_request":{"number":7,"state":"open"}}`,
			wantIgnore: false,
		},
		{
			name:       "issues labeled ignored",
			event:      "issues",
			body:       `{"action":"labeled","issue":{"number":3}}`,
			wantIgnore: true,
		},
		{
			name:       "issues pr-attached ignored",
			event:      "issues",
			body:       `{"action":"closed","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issues closed kept",
			event:      "issues",
			body:       `{"action":"closed","issue":{"number":3,"state":"closed"}}`,
			wantIgnore: false,
		},
		{
			name:       "issue_comment non-pr ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3},"comment":{"body":"@hexu close","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment bot ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"@hexu close","author_association":"OWNER","user":{"login":"hexu[bot]","type":"Bot"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment stranger ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"@hexu close","author_association":"NONE","user":{"login":"stranger","type":"User"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment no mention ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"looks good to me","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment valid command kept",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"@hexu rebase","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: false,
		},
		{
			name:       "issue_comment human mention without command ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"cc @teammate looks good","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment non-command hexu text ignored",
			event:      "issue_comment",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"@hexu please rebase this","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: true,
		},
		{
			name:       "issue_comment app-slug command kept",
			event:      "issue_comment",
			appSlug:    "custom-app",
			body:       `{"action":"created","issue":{"number":3,"pull_request":{"url":"https://api.github.com/repos/o/r/pulls/3"}},"comment":{"body":"@custom-app[bot]: ignore","author_association":"OWNER","user":{"login":"octo","type":"User"}}}`,
			wantIgnore: false,
		},
		{
			name:       "push tag ignored",
			event:      "push",
			body:       `{"ref":"refs/tags/v1.0.0","after":"` + sha + `","repository":{"full_name":"o/r","default_branch":"main"},"installation":{"id":1}}`,
			wantIgnore: true,
		},
		{
			name:       "push branch delete ignored",
			event:      "push",
			body:       `{"ref":"refs/heads/feat","after":"` + zeroSHA + `","repository":{"full_name":"o/r","default_branch":"main"},"installation":{"id":1}}`,
			wantIgnore: true,
		},
		{
			name:       "push feature branch ignored",
			event:      "push",
			body:       `{"ref":"refs/heads/feat","after":"` + sha + `","repository":{"full_name":"o/r","default_branch":"main"},"installation":{"id":1}}`,
			wantIgnore: true,
		},
		{
			name:       "push default branch kept",
			event:      "push",
			body:       `{"ref":"refs/heads/main","after":"` + sha + `","repository":{"full_name":"o/r","default_branch":"main"},"installation":{"id":1}}`,
			wantIgnore: false,
		},
		{
			name:       "malformed push json falls through",
			event:      "push",
			body:       `{"ref":123}`,
			wantIgnore: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := classifyIgnoredGitHubWebhook(tc.event, []byte(tc.body), tc.appSlug)
			if got != tc.wantIgnore {
				t.Fatalf("classifyIgnoredGitHubWebhook(%s) = %t, want %t", tc.event, got, tc.wantIgnore)
			}
		})
	}
}

func TestCachedGitHubAppUnit(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))
	cipher, err := secrets.New([]byte("01234567890123456789012345678901"))
	if err != nil {
		t.Fatalf("secrets.New: %v", err)
	}
	ct1, nonce1, err := cipher.Encrypt(pemText)
	if err != nil {
		t.Fatalf("Encrypt 1: %v", err)
	}
	ct2, nonce2, err := cipher.Encrypt(pemText)
	if err != nil {
		t.Fatalf("Encrypt 2: %v", err)
	}

	s := &Server{
		Cfg:    &config.Config{GitHubAPIURL: "https://api.github.com"},
		Cipher: cipher,
	}
	row := store.GitHubApp{
		ID:            uuid.New(),
		AppID:         12345,
		PEMCiphertext: ct1,
		PEMNonce:      nonce1,
	}

	app1, err := s.cachedGitHubApp(row)
	if err != nil {
		t.Fatalf("first cachedGitHubApp: %v", err)
	}
	app2, err := s.cachedGitHubApp(row)
	if err != nil {
		t.Fatalf("second cachedGitHubApp: %v", err)
	}
	if app1 != app2 {
		t.Fatal("expected cachedGitHubApp to return identical *github.App pointer on cache hit")
	}

	rotated := row
	rotated.PEMCiphertext = ct2
	rotated.PEMNonce = nonce2
	app3, err := s.cachedGitHubApp(rotated)
	if err != nil {
		t.Fatalf("rotated cachedGitHubApp: %v", err)
	}
	if app3 == app1 {
		t.Fatal("expected rotated PEM ciphertext/nonce to miss cache and mint new *github.App")
	}

	s.invalidateGitHubAppCache(row.ID)
	app4, err := s.cachedGitHubApp(rotated)
	if err != nil {
		t.Fatalf("post-invalidate cachedGitHubApp: %v", err)
	}
	if app4 == app3 {
		t.Fatal("expected invalidateGitHubAppCache to evict cached *github.App")
	}
}
