package api

import (
	"archive/tar"
	"bytes"
	"io"
	"testing"

	"github.com/dvorinka/hexu/internal/store"
)

func TestManifestTarIsDeterministicAndRegularFilesOnly(t *testing.T) {
	files := []store.MaterializationFile{
		{Path: "services/api/go.mod", SizeBytes: 4, Content: []byte("go.m")},
		{Path: "package-lock.json", SizeBytes: 4, Content: []byte("lock")},
	}
	first, err := manifestTar(files)
	if err != nil {
		t.Fatalf("manifest tar: %v", err)
	}
	reversed := []store.MaterializationFile{files[1], files[0]}
	second, err := manifestTar(reversed)
	if err != nil {
		t.Fatalf("manifest tar reversed: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("manifest tar changed with input ordering")
	}
	reader := tar.NewReader(bytes.NewReader(first))
	var names []string
	contents := map[string]string{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("read tar: %v", err)
		}
		if header.Typeflag != tar.TypeReg {
			t.Fatalf("entry %q type %v is not a regular file", header.Name, header.Typeflag)
		}
		body, err := io.ReadAll(reader)
		if err != nil {
			t.Fatalf("read tar body: %v", err)
		}
		names = append(names, header.Name)
		contents[header.Name] = string(body)
	}
	if len(names) != 2 || names[0] != "package-lock.json" || names[1] != "services/api/go.mod" {
		t.Fatalf("unexpected deterministic path order: %v", names)
	}
	if contents["package-lock.json"] != "lock" || contents["services/api/go.mod"] != "go.m" {
		t.Fatalf("tar contents differ: %v", contents)
	}
}

func TestManifestTarRejectsTraversalDuplicateAndSizeMismatch(t *testing.T) {
	valid := store.MaterializationFile{Path: "go.mod", SizeBytes: 1, Content: []byte("x")}
	for _, tc := range []struct {
		name  string
		files []store.MaterializationFile
	}{
		{"traversal", []store.MaterializationFile{{Path: "../go.mod", SizeBytes: 1, Content: []byte("x")}}},
		{"duplicate", []store.MaterializationFile{valid, valid}},
		{"size", []store.MaterializationFile{{Path: "go.mod", SizeBytes: 2, Content: []byte("x")}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := manifestTar(tc.files); err == nil {
				t.Fatal("invalid manifest tar input accepted")
			}
		})
	}
}
