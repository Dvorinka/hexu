package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAirgapCLIKeygenExportVerifyImport(t *testing.T) {
	dir := t.TempDir()
	keys := filepath.Join(dir, "keys")
	if err := runAirgap([]string{"keygen", "--out-dir", keys}); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "data.json"), []byte(`{"ok":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(dir, "bundle.tar.gz")
	if err := runAirgap([]string{"export", "--source", src, "--out", bundle, "--private-key", filepath.Join(keys, "airgap-private.pem")}); err != nil {
		t.Fatal(err)
	}
	if err := runAirgap([]string{"verify", "--bundle", bundle, "--public-key", filepath.Join(keys, "airgap-public.pem")}); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "dest")
	if err := runAirgap([]string{"import", "--bundle", bundle, "--public-key", filepath.Join(keys, "airgap-public.pem"), "--dest", dest}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "data.json"))
	if err != nil || string(data) != `{"ok":true}` {
		t.Fatalf("imported=%q err=%v", data, err)
	}
	// Wrong key must fail closed with a non-nil error.
	if err := runAirgap([]string{"keygen", "--out-dir", filepath.Join(dir, "keys2")}); err != nil {
		t.Fatal(err)
	}
	if err := runAirgap([]string{"verify", "--bundle", bundle, "--public-key", filepath.Join(dir, "keys2", "airgap-public.pem")}); err == nil {
		t.Fatal("wrong-key verify succeeded")
	}
	if err := runAirgap([]string{"bogus"}); err == nil {
		t.Fatal("unknown airgap command succeeded")
	}
}
