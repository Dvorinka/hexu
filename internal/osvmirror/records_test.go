package osvmirror

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// osvJSON is a minimal OSV record naming pkgs, each "<ecosystem>/<name>".
func osvJSON(id, modified string, pkgs ...string) string {
	affected := []map[string]any{}
	for _, p := range pkgs {
		eco, name, _ := strings.Cut(p, "/")
		affected = append(affected, map[string]any{
			"package": map[string]string{"ecosystem": eco, "name": name},
			"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}}}},
		})
	}
	data, _ := json.Marshal(map[string]any{"id": id, "modified": modified, "affected": affected})
	return string(data)
}

func buildZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range names {
		// Store (no compression) so the damage step below can find raw bytes.
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(files[name])); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseEcosystems(t *testing.T) {
	got, err := ParseEcosystems(" npm, pypi,golang ,cargo,gem,composer,maven,npm,PyPI,")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"npm", "PyPI", "Go", "crates.io", "RubyGems", "Packagist", "Maven"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseEcosystems = %v, want %v", got, want)
	}
	if got, err := ParseEcosystems(" "); err != nil || got != nil {
		t.Fatalf("empty list = %v, %v", got, err)
	}
	if _, err := ParseEcosystems("npm,NoSuchEco"); err == nil || !strings.Contains(err.Error(), "NoSuchEco") {
		t.Fatalf("unsupported ecosystem error = %v", err)
	}
	if got, err := ParseEcosystems("githubactions,nuget,pub"); err != nil || !reflect.DeepEqual(got, []string{"GitHub Actions", "NuGet", "Pub"}) {
		t.Fatalf("extended ecosystems = %v, %v", got, err)
	}
}

func TestNormalizeName(t *testing.T) {
	for _, tc := range []struct{ eco, name, want string }{
		{"PyPI", "Django_REST.framework", "django-rest-framework"},
		{"PyPI", "zope..interface", "zope-interface"},
		{"Maven", "org.Apache.Commons/commons-text", "org.apache.commons:commons-text"},
		{"Maven", "org.apache.logging.log4j:log4j-core", "org.apache.logging.log4j:log4j-core"},
		{"crates.io", "Serde_JSON", "serde-json"},
		{"npm", " @Scope/Pkg ", "@scope/pkg"},
		{"Go", "github.com/BurntSushi/toml", "github.com/burntsushi/toml"},
	} {
		if got := NormalizeName(tc.eco, tc.name); got != tc.want {
			t.Errorf("NormalizeName(%s, %q) = %q, want %q", tc.eco, tc.name, got, tc.want)
		}
	}
}

func TestParseRecord(t *testing.T) {
	raw := []byte(osvJSON("PYSEC-2026-1", "2026-11-01T10:00:00.5Z", "PyPI/Django_Foo", "PyPI/django-foo", "npm/django-foo", "PyPI/requests"))
	row, err := parseRecord(raw, "PyPI")
	if err != nil {
		t.Fatal(err)
	}
	if row.ID != "PYSEC-2026-1" || !row.Modified.Equal(time.Date(2026, 11, 1, 10, 0, 0, 5e8, time.UTC)) || len(row.SHA256) != 64 || row.Withdrawn != nil {
		t.Fatalf("row = %+v", row)
	}
	if want := []string{"django-foo", "requests"}; !reflect.DeepEqual(row.Names, want) {
		t.Fatalf("names = %v, want %v (npm entry excluded, PEP 503 duplicates merged)", row.Names, want)
	}
	withdrawn := []byte(`{"id":"GHSA-xxxx-yyyy-zzzz","modified":"2026-11-01T00:00:00Z","withdrawn":"2026-11-02T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"x"}}]}`)
	if row, err := parseRecord(withdrawn, "npm"); err != nil || row.Withdrawn == nil || row.Names[0] != "x" {
		t.Fatalf("withdrawn record = %+v, %v", row, err)
	}
	for name, bad := range map[string][]byte{
		"invalid id":    []byte(osvJSON("../etc/passwd", "2026-11-01T00:00:00Z", "npm/x")),
		"no modified":   []byte(`{"id":"GHSA-1","affected":[]}`),
		"not utf-8":     append([]byte(`{"id":"GHSA-1","modified":"2026-11-01T00:00:00Z","summary":"`), 0xff, '"', '}'),
		"nul character": []byte(`{"id":"GHSA-1","modified":"2026-11-01T00:00:00Z","summary":"a\u0000b"}`),
		"not json":      []byte(`{"id":`),
	} {
		if _, err := parseRecord(bad, "npm"); err == nil {
			t.Errorf("%s: parseRecord accepted %q", name, bad)
		}
	}
}

func TestReadModifiedSince(t *testing.T) {
	csv := "2026-12-03T00:00:00.123Z,GHSA-c\n2026-12-02T00:00:00Z,GHSA-b\n2026-12-02T00:00:00Z,MAL-2026-1\n2026-12-01T00:00:00Z,GHSA-a\n"
	cursor := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	got, err := readModifiedSince(strings.NewReader(csv), cursor, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range got {
		ids = append(ids, e.ID)
	}
	if strings.Join(ids, ",") != "GHSA-c,GHSA-b,MAL-2026-1,GHSA-a" {
		t.Fatalf("entries at/after the cursor = %v (the cursor's own entry replays)", ids)
	}
	if _, err := readModifiedSince(strings.NewReader(csv), cursor, 2); !errors.Is(err, errTooManyChanges) {
		t.Fatalf("limit 2 with 4 changes = %v, want errTooManyChanges", err)
	}
	if got, err := readModifiedSince(strings.NewReader(csv), cursor, 4); err != nil || len(got) != 4 {
		t.Fatalf("limit 4 with 4 changes = %d entries, %v", len(got), err)
	}
	for name, bad := range map[string]string{
		"unsorted":  "2026-12-01T00:00:00Z,GHSA-a\n2026-12-03T00:00:00Z,GHSA-c\n",
		"bad time":  "yesterday,GHSA-a\n",
		"bad id":    "2026-12-03T00:00:00Z,../x\n",
		"no comma":  "2026-12-03T00:00:00Z\n",
		"long line": "2026-12-03T00:00:00Z," + strings.Repeat("A", 5000) + "\n",
	} {
		if _, err := readModifiedSince(strings.NewReader(bad), cursor, 0); err == nil {
			t.Errorf("%s: readModifiedSince accepted %q", name, bad)
		}
	}
}

func TestEachArchiveRecord(t *testing.T) {
	data := buildZip(t, map[string]string{
		"GHSA-a.json":     osvJSON("GHSA-a", "2026-11-01T00:00:00Z", "npm/a"),
		"MAL-2026-1.json": osvJSON("MAL-2026-1", "2026-11-02T00:00:00Z", "npm/b"),
		"nested/x.json":   "{}",
		"README.txt":      "not a record",
		"dir/":            "",
	})
	var names []string
	skipped, err := eachArchiveRecord(bytes.NewReader(data), int64(len(data)), func(name string, raw []byte) error {
		names = append(names, name)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "GHSA-a.json,MAL-2026-1.json" || skipped != 2 {
		t.Fatalf("records %v, skipped %d; want the two records and 2 skipped entries", names, skipped)
	}
	// A damaged entry fails the read: the CRC-32 no longer matches.
	damaged := bytes.Replace(data, []byte(`"npm","name":"a"`), []byte(`"npm","name":"z"`), 1)
	if bytes.Equal(damaged, data) {
		t.Fatal("test archive was not modified")
	}
	if _, err := eachArchiveRecord(bytes.NewReader(damaged), int64(len(damaged)), func(string, []byte) error { return nil }); err == nil {
		t.Fatal("damaged entry was accepted")
	}
}
