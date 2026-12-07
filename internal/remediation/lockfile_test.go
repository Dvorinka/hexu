package remediation

import "testing"

func TestLockfileGate(t *testing.T) {
	for _, tc := range []struct {
		source, lockfile string
		stale            bool
	}{
		{"package-lock.json", "package-lock.json", true},
		{"apps/web/pnpm-lock.yaml", "apps/web/pnpm-lock.yaml", true},
		{"yarn.lock", "yarn.lock", true},
		{"go.mod", "go.sum", true},
		{"services/api/go.mod", "services/api/go.sum", true},
		{"Cargo.lock", "Cargo.lock", true},
		{"poetry.lock", "poetry.lock", true},
		{"requirements.txt", "", false},
		{"package.json", "", false},
		{"pom.xml", "", false},
		{"build.gradle.kts", "", false},
		{"", "", false},
	} {
		lockfile, regenerate, stale := LockfileGate(tc.source)
		if stale != tc.stale || lockfile != tc.lockfile || (stale && regenerate == "") {
			t.Errorf("LockfileGate(%q) = %q, %q, %v; want %q, stale %v", tc.source, lockfile, regenerate, stale, tc.lockfile, tc.stale)
		}
	}
}

func TestGoSumHasVersion(t *testing.T) {
	goSum := "github.com/jackc/pgx/v5 v5.9.0 h1:zip=\n" +
		"github.com/jackc/pgx/v5 v5.9.0/go.mod h1:mod=\n" +
		"golang.org/x/crypto v0.52.0/go.mod h1:mod=\n"
	if !GoSumHasVersion(goSum, "github.com/jackc/pgx/v5", "5.9.0") {
		t.Fatal("both checksums present but not recognized")
	}
	if GoSumHasVersion(goSum, "golang.org/x/crypto", "v0.52.0") {
		t.Fatal("go.mod checksum alone accepted")
	}
	if GoSumHasVersion(goSum, "github.com/jackc/pgx/v5", "5.9.1") {
		t.Fatal("other version accepted")
	}
}

func TestPURLWithVersion(t *testing.T) {
	for _, tc := range []struct{ in, version, want string }{
		{"pkg:npm/debug@2.6.9", "2.6.10", "pkg:npm/debug@2.6.10"},
		{"pkg:npm/%40babel/core@7.0.0", "7.26.10", "pkg:npm/%40babel/core@7.26.10"},
		{"pkg:npm/@scope/name", "1.0.1", "pkg:npm/@scope/name@1.0.1"},
		{"pkg:golang/github.com/jackc/pgx/v5@v5.7.6", "5.9.0", "pkg:golang/github.com/jackc/pgx/v5@v5.9.0"},
		{"pkg:maven/com.google.guava/guava@33.3.1-jre?type=jar", "33.4.0-jre", "pkg:maven/com.google.guava/guava@33.4.0-jre?type=jar"},
	} {
		if got := PURLWithVersion(tc.in, tc.version); got != tc.want {
			t.Errorf("PURLWithVersion(%q, %q) = %q, want %q", tc.in, tc.version, got, tc.want)
		}
	}
}
