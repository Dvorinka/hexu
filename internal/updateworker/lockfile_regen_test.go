package updateworker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/updatecontract"
)

func testLockfileWork(patches []updatecontract.TargetPatch) updatecontract.WorkEnvelope {
	work := testWorkEnvelope(updatecontract.PhasePlan, updatecontract.GroupingNone, nil)
	work.Engine = updatecontract.EngineSpec{Name: updatecontract.EngineLockfileRegen, Version: "1.0.0", PolicySHA256: strings.Repeat("b", 64)}
	work.TargetPatches = patches
	if err := work.SealInputDigest(); err != nil {
		panic(err)
	}
	return work
}

func TestPlanRegenJobsCommandSelection(t *testing.T) {
	cases := []struct {
		patch updatecontract.TargetPatch
		want  string
	}{
		{updatecontract.TargetPatch{Ecosystem: "npm", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "package-lock.json"}, "npm install --package-lock-only --ignore-scripts"},
		{updatecontract.TargetPatch{Ecosystem: "pnpm", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "pnpm-lock.yaml"}, "pnpm install --lockfile-only --ignore-scripts"},
		{updatecontract.TargetPatch{Ecosystem: "yarn", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "yarn.lock"}, "yarn install --mode=update-lockfile"},
		{updatecontract.TargetPatch{Ecosystem: "bun", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "bun.lock"}, "bun install --lockfile-only"},
		{updatecontract.TargetPatch{Ecosystem: "golang", PackageName: "golang.org/x/net", TargetVersion: "0.38.0", SourcePath: "go.sum"}, "go get golang.org/x/net@v0.38.0"},
		{updatecontract.TargetPatch{Ecosystem: "cargo", PackageName: "serde", TargetVersion: "1.0.219", SourcePath: "Cargo.lock"}, "cargo update -p serde --precise 1.0.219"},
		{updatecontract.TargetPatch{Ecosystem: "uv", PackageName: "requests", TargetVersion: "2.32.3", SourcePath: "uv.lock"}, "uv lock"},
		{updatecontract.TargetPatch{Ecosystem: "poetry", PackageName: "requests", TargetVersion: "2.32.3", SourcePath: "poetry.lock"}, "poetry lock --no-update"},
	}
	for _, tc := range cases {
		jobs, err := planRegenJobs([]updatecontract.TargetPatch{tc.patch})
		if err != nil || len(jobs) != 1 {
			t.Fatalf("planRegenJobs(%+v) = %v jobs err=%v", tc.patch, jobs, err)
		}
		got := strings.Join(jobs[0].argv[0], " ")
		if tc.patch.Ecosystem == "golang" && len(jobs[0].argv) != 2 {
			t.Fatalf("go jobs must be get+tidy, got %v", jobs[0].argv)
		}
		if got != tc.want {
			t.Errorf("%s: got %q want %q", tc.patch.Ecosystem, got, tc.want)
		}
	}
	if _, err := planRegenJobs([]updatecontract.TargetPatch{{Ecosystem: "gem", PackageName: "rake", TargetVersion: "13.0.0", SourcePath: "Gemfile.lock"}}); err == nil {
		t.Error("unsupported ecosystem accepted")
	}
}

func TestLockfileRegenEnvBlocksScripts(t *testing.T) {
	env := lockfileRegenEnv("/work", "/work/tmp")
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{
		"npm_config_ignore_scripts=true",
		"COREPACK_ENABLE_DOWNLOAD_PROMPT=0",
		"YARN_ENABLE_SCRIPTS=false",
		"CARGO_NET_OFFLINE=false",
	} {
		if !strings.Contains(joined, "\n"+want+"\n") {
			t.Errorf("env missing %q in %v", want, env)
		}
	}
	for _, entry := range env {
		if strings.HasPrefix(entry, "HEXU_") {
			t.Errorf("parent HEXU env leaked: %q", entry)
		}
	}
}

func TestWrapSandboxArgvWhenConfigured(t *testing.T) {
	cfg := Config{SandboxPath: "/usr/local/bin/hexu-sandbox"}
	wrapped := wrapSandboxArgv(cfg, "/work", []string{"npm", "install"}, 256)
	if len(wrapped) == 0 || wrapped[0] != "/usr/local/bin/hexu-sandbox" {
		t.Fatalf("expected sandbox wrap, got %v", wrapped)
	}
	if !strings.Contains(strings.Join(wrapped, " "), "--workspace=/work") {
		t.Fatalf("wrapped argv missing workspace: %v", wrapped)
	}
	if got := wrapSandboxArgv(Config{}, "/work", []string{"npm"}, 0); len(got) != 1 || got[0] != "npm" {
		t.Fatalf("unconfigured sandbox must pass through, got %v", got)
	}
}

func TestApplyTargetPatchesManifests(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"app","dependencies":{"express":"^4.18.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	outcomes, err := applyTargetPatches(dir, []updatecontract.TargetPatch{
		{Ecosystem: "npm", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "package-lock.json"},
	})
	if err != nil {
		t.Fatalf("applyTargetPatches: %v", err)
	}
	if len(outcomes) != 1 || outcomes[0].fromVersion != "4.18.0" || outcomes[0].manifestPath != "package.json" {
		t.Fatalf("unexpected outcomes: %+v", outcomes)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "package.json"))
	if !strings.Contains(string(data), `"express":"^4.21.2"`) {
		t.Fatalf("manifest not patched: %s", data)
	}

	// Transitive Go module: patcher defers to `go get` regen command.
	goDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(goDir, "go.mod"), []byte("module example.com/app\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outcomes, err = applyTargetPatches(goDir, []updatecontract.TargetPatch{
		{Ecosystem: "golang", PackageName: "golang.org/x/net", TargetVersion: "0.38.0", SourcePath: "go.sum"},
	})
	if err != nil || len(outcomes) != 1 || outcomes[0].manifestPath != "go.mod" {
		t.Fatalf("transitive go outcome = %+v err=%v", outcomes, err)
	}
}

func TestRunLockfileRegenPlanWithMockRunner(t *testing.T) {
	if _, err := os.Stat("/usr/bin/git"); err != nil {
		if _, err2 := os.Stat("/bin/git"); err2 != nil {
			t.Skip("git unavailable")
		}
	}
	repoDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repoDir, "package.json"), []byte(`{"name":"app","dependencies":{"express":"4.18.0"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "package-lock.json"), []byte(`{"lockfileVersion":3,"packages":{"node_modules/express":{"version":"4.18.0"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := NewRunner(Config{
		Server: "http://127.0.0.1", Token: "test", WorkDir: t.TempDir(),
		CommandRunner: func(ctx context.Context, dir string, argv []string, env []string) ([]byte, error) {
			if len(argv) > 0 && argv[0] == "git" {
				return defaultExecCommand(ctx, dir, argv, env)
			}
			// Simulate `npm install --package-lock-only`: bump lockfile version.
			if len(argv) >= 2 && argv[0] == "npm" {
				for _, want := range []string{"npm_config_ignore_scripts=true", "YARN_ENABLE_SCRIPTS=false"} {
					found := false
					for _, e := range env {
						if e == want {
							found = true
						}
					}
					if !found {
						t.Errorf("regen env missing %q", want)
					}
				}
				lockPath := filepath.Join(dir, "package-lock.json")
				data, readErr := os.ReadFile(lockPath)
				if readErr != nil {
					return nil, readErr
				}
				updated := strings.Replace(string(data), `"version":"4.18.0"`, `"version":"4.21.2"`, 1)
				return nil, os.WriteFile(lockPath, []byte(updated), 0o600)
			}
			return nil, nil
		},
	}, nil)
	work := testLockfileWork([]updatecontract.TargetPatch{
		{Ecosystem: "npm", PackageName: "express", TargetVersion: "4.21.2", SourcePath: "package-lock.json"},
	})
	work.UpdateRunID = uuid.New()
	plan, err := runner.runLockfileRegen(context.Background(), repoDir, t.TempDir(), work)
	if err != nil {
		t.Fatalf("runLockfileRegen: %v", err)
	}
	if len(plan.Candidates) != 1 || plan.Candidates[0].PackageName != "express" || plan.Candidates[0].FromVersion != "4.18.0" {
		t.Fatalf("unexpected candidates: %+v", plan.Candidates)
	}
	if plan.PlanDiff == "" || !strings.Contains(plan.PlanDiff, "4.21.2") || !strings.Contains(plan.PlanDiff, "package.json") {
		t.Fatalf("expected unified diff with patched manifest, got:\n%s", plan.PlanDiff)
	}
	digest, err := plan.ComputePlanDigest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("digest = %q err=%v", digest, err)
	}
	data, _ := os.ReadFile(filepath.Join(repoDir, "package-lock.json"))
	if !strings.Contains(string(data), "4.21.2") {
		t.Fatalf("lockfile not regenerated: %s", data)
	}
}
