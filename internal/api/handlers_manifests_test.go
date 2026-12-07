package api

import (
	"testing"

	"github.com/dvorinka/hexu/internal/deps"
	"github.com/dvorinka/hexu/internal/store"
)

func TestNeedsDependencyParse(t *testing.T) {
	t.Parallel()

	currentDetail := deps.ParserVersion + " normalized 12 dependencies"
	tests := []struct {
		name      string
		ingestion store.ManifestFileIngestion
		entry     store.RepositoryFileEntry
		want      bool
	}{
		{
			name:      "not requested fetched manifest needs parse",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "not_requested"},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      true,
		},
		{
			name:      "legacy parser/1 parsed manifest re-parses",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "parsed", ParserDetail: "hexu-dependency-parser/1 normalized 5 dependencies"},
			entry:     store.RepositoryFileEntry{FileKind: "lockfile"},
			want:      true,
		},
		{
			name:      "legacy parser/1 unsupported file re-parses",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "unsupported", ParserDetail: "hexu-dependency-parser/1 normalized 0 dependencies"},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      true,
		},
		{
			name:      "legacy parser/1 error re-parses",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "error", ParserDetail: "hexu-dependency-parser/1 normalized 0 dependencies"},
			entry:     store.RepositoryFileEntry{FileKind: "both"},
			want:      true,
		},
		{
			name:      "current parser version parsed skips",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "parsed", ParserDetail: currentDetail},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      false,
		},
		{
			name:      "current parser version unsupported skips",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "unsupported", ParserDetail: deps.ParserVersion + " normalized 0 dependencies"},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      false,
		},
		{
			name:      "queued manifest skips duplicate enqueue",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "queued", ParserDetail: "hexu-dependency-parser/1 normalized 0 dependencies"},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      false,
		},
		{
			name:      "unfetched manifest skips",
			ingestion: store.ManifestFileIngestion{Status: "skipped", ParserStatus: "not_requested"},
			entry:     store.RepositoryFileEntry{FileKind: "manifest"},
			want:      false,
		},
		{
			name:      "config and config-candidate entries skip",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "not_requested"},
			entry:     store.RepositoryFileEntry{FileKind: "config"},
			want:      false,
		},
		{
			name:      "config-candidate skips",
			ingestion: store.ManifestFileIngestion{Status: "fetched", ParserStatus: "not_requested"},
			entry:     store.RepositoryFileEntry{FileKind: "config-candidate"},
			want:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsDependencyParse(tc.ingestion, tc.entry); got != tc.want {
				t.Fatalf("needsDependencyParse(%+v, %+v) = %v, want %v", tc.ingestion, tc.entry, got, tc.want)
			}
		})
	}
}
