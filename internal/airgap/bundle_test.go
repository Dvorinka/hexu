package airgap

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"text/template"
	"time"
)

func writeTestFiles(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "osv"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osv", "data.json"), []byte(`{"advisories":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policies.json"), []byte(`{"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

func exportTestBundle(t *testing.T, kp KeyPair) (string, string) {
	t.Helper()
	src := t.TempDir()
	writeTestFiles(t, src)
	out := filepath.Join(t.TempDir(), "bundle.tar.gz")
	if _, err := ExportBundle(ExportOptions{SourceDir: src, OutputPath: out, PrivateKeyPEM: kp.PrivateKeyPEM, CreatedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}); err != nil {
		t.Fatal(err)
	}
	return out, src
}

func rebuildBundle(t *testing.T, srcBundle string, mutate func(entries map[string][]byte)) string {
	t.Helper()
	entries := map[string][]byte{}
	f, err := os.Open(srcBundle)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			break
		}
		var buf bytes.Buffer
		if _, err := buf.ReadFrom(tr); err != nil {
			t.Fatal(err)
		}
		entries[hdr.Name] = buf.Bytes()
	}
	_ = gz.Close()
	_ = f.Close()
	mutate(entries)
	out := filepath.Join(t.TempDir(), "mutated.tar.gz")
	of, err := os.Create(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = of.Close() }()
	gw := gzip.NewWriter(of)
	tw := tar.NewWriter(gw)
	names := []string{"manifest.json", "signature.json"}
	for name := range entries {
		if name != "manifest.json" && name != "signature.json" {
			names = append(names, name)
		}
	}
	for _, name := range names {
		body, ok := entries[name]
		if !ok {
			continue
		}
		hdr := &tar.Header{Name: name, Mode: 0o600, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestKeygenAndRoundTrip(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if kp.KeyID == "" || !strings.Contains(kp.PublicKeyPEM, "PUBLIC KEY") || !strings.Contains(kp.PrivateKeyPEM, "PRIVATE KEY") {
		t.Fatalf("bad keypair %+v", kp)
	}
	bundle, _ := exportTestBundle(t, kp)
	manifest, err := VerifyBundle(bundle, kp.PublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Schema != Schema || manifest.KeyID != kp.KeyID || len(manifest.Files) != 2 {
		t.Fatalf("manifest=%+v", manifest)
	}
	if manifest.Files[0].Path >= manifest.Files[1].Path {
		t.Fatalf("manifest files not sorted: %+v", manifest.Files)
	}
	dest := filepath.Join(t.TempDir(), "restored")
	if _, err := ImportBundle(bundle, kp.PublicKeyPEM, dest); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dest, "policies.json"))
	if err != nil || string(data) != `{"rules":[]}` {
		t.Fatalf("imported=%q err=%v", data, err)
	}
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := exportTestBundle(t, kp)
	mutated := rebuildBundle(t, bundle, func(entries map[string][]byte) {
		entries["files/policies.json"] = []byte(`{"rules":["evil"]}`)
	})
	if _, err := VerifyBundle(mutated, kp.PublicKeyPEM); err == nil {
		t.Fatal("tampered payload verified")
	}
	dest := filepath.Join(t.TempDir(), "should-not-exist")
	if _, err := ImportBundle(mutated, kp.PublicKeyPEM, dest); err == nil {
		t.Fatal("tampered import succeeded")
	}
	if _, statErr := os.Stat(filepath.Join(dest, "policies.json")); !os.IsNotExist(statErr) {
		t.Fatalf("tampered import wrote files, stat err=%v", statErr)
	}
}

func TestVerifyRejectsExtraUnmanifestedEntry(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := exportTestBundle(t, kp)
	mutated := rebuildBundle(t, bundle, func(entries map[string][]byte) {
		entries["files/evil.txt"] = []byte("evil")
	})
	if _, err := VerifyBundle(mutated, kp.PublicKeyPEM); err == nil {
		t.Fatal("extra entry verified")
	}
}

func TestVerifyRejectsModifiedManifestAndWrongKey(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bundle, _ := exportTestBundle(t, kp)
	mutated := rebuildBundle(t, bundle, func(entries map[string][]byte) {
		var m Manifest
		if err := json.Unmarshal(entries["manifest.json"], &m); err != nil {
			t.Fatal(err)
		}
		m.Files[0].SizeBytes++
		entries["manifest.json"], _ = json.Marshal(m)
	})
	if _, err := VerifyBundle(mutated, kp.PublicKeyPEM); err == nil {
		t.Fatal("modified manifest verified")
	}
	other, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyBundle(bundle, other.PublicKeyPEM); err == nil {
		t.Fatal("wrong public key verified")
	}
}

func TestHelmChartSanity(t *testing.T) {
	root := filepath.Join("..", "..", "deployments", "helm", "hexu")
	chart, err := os.ReadFile(filepath.Join(root, "Chart.yaml"))
	if err != nil {
		t.Skipf("helm chart not present: %v", err)
	}
	for _, want := range []string{"name: hexu", "version: 1.0.0", "appVersion:"} {
		if !strings.Contains(string(chart), want) {
			t.Errorf("Chart.yaml missing %q", want)
		}
	}
	values, err := os.ReadFile(filepath.Join(root, "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"HEXU_DATABASE_URL", "HEXU_PUBLIC_URL", "HEXU_SECRET_KEY", "HEXU_SCAN_WORKER_", "HEXU_UPDATE_WORKER_ALLOW_APPLY", "HEXU_AGENT_WORKER_ALLOW_APPLY"} {
		if !strings.Contains(string(values), want) {
			t.Errorf("values.yaml missing %q", want)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "templates"))
	if err != nil {
		t.Fatal(err)
	}
	strayBrace := regexp.MustCompile(`(^|[^{])\{-\s*(if|else|end|range|with|define|template)\b`)
	helmFuncs := template.FuncMap{
		"include":    func(string, any) string { return "" },
		"toYaml":     func(any) string { return "" },
		"nindent":    func(int, string) string { return "" },
		"indent":     func(int, string) string { return "" },
		"quote":      func(any) string { return "" },
		"trim":       strings.TrimSpace,
		"default":    func(d, v any) any { return d },
		"required":   func(msg string, v any) any { return v },
		"b64enc":     func(string) string { return "" },
		"tpl":        func(string, any) string { return "" },
		"trunc":      func(int, string) string { return "" },
		"trimSuffix": func(suf, s string) string { return strings.TrimSuffix(s, suf) },
		"replace":    func(old, newVal, s string) string { return strings.ReplaceAll(s, old, newVal) },
		"contains":   func(substr, s string) bool { return strings.Contains(s, substr) },
		"dict":       func(...any) map[string]any { return map[string]any{} },
		"ternary":    func(a, b any, cond bool) any { return a },
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, "templates", e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(b)
		if strings.Count(text, "{{") != strings.Count(text, "}}") {
			t.Errorf("template %s has unbalanced {{ }}", e.Name())
		}
		if strayBrace.MatchString(text) {
			t.Errorf("template %s contains malformed single-brace directive", e.Name())
		}
		if strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".tpl") || e.Name() == "NOTES.txt" {
			if _, err := template.New(e.Name()).Funcs(helmFuncs).Parse(text); err != nil {
				t.Errorf("template %s failed parse: %v", e.Name(), err)
			}
		}
	}
}

func TestExportRejectsSymlink(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	writeTestFiles(t, src)
	link := filepath.Join(src, "link.json")
	if err := os.Symlink(filepath.Join(src, "policies.json"), link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	out := filepath.Join(t.TempDir(), "b.tar.gz")
	if _, err := ExportBundle(ExportOptions{SourceDir: src, OutputPath: out, PrivateKeyPEM: kp.PrivateKeyPEM}); err == nil {
		t.Fatal("symlink export succeeded")
	}
}
