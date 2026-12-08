package ciscan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanSecretsPrivateKeyHeaderRequiresMaterial(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"SettingsForm.tsx": `<Textarea
  rows={3}
  placeholder={settings.privateKeySet ? t('set.saved') : '-----BEGIN PRIVATE KEY-----'}
/>`,
		"parser.go": `package sample
func check(s string) bool {
	return s == "-----BEGIN OPENSSH PRIVATE KEY-----"
}`,
		"empty.pem":     "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n",
		"dummy_x.pem":   "-----BEGIN PRIVATE KEY-----\nxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n-----END PRIVATE KEY-----\n",
		"real_pem.key":  "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDVfakeKeyMaterial12\n-----END PRIVATE KEY-----\n",
		"encrypted.pem": "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nMIIEowIBAAKCAQEAz9xFakeEncryptedMaterialRowOneWithBase64Digits1234\n-----END RSA PRIVATE KEY-----\n",
		"inline.env":    `SIGNING_KEY="-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj"` + "\n",
		"quoted.ts":     "export const k = [\n  \"-----BEGIN OPENSSH PRIVATE KEY-----\\n\",\n  \"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\\n\",\n  \"-----END OPENSSH PRIVATE KEY-----\"\n].join(\"\")\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	obs, warnings, err := ScanSecrets(dir, Config{})
	if err != nil {
		t.Fatalf("ScanSecrets: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}

	got := map[string]bool{}
	for _, o := range obs {
		if o.ObservationID == "secret-private-key" {
			got[o.SourcePath] = true
		}
	}
	for _, wantHit := range []string{"real_pem.key", "encrypted.pem", "inline.env", "quoted.ts"} {
		if !got[wantHit] {
			t.Fatalf("expected secret-private-key finding in %s, got %v", wantHit, got)
		}
	}
	for _, wantSkip := range []string{"SettingsForm.tsx", "parser.go", "empty.pem", "dummy_x.pem"} {
		if got[wantSkip] {
			t.Fatalf("unexpected false-positive secret-private-key in %s, got %v", wantSkip, got)
		}
	}
}
