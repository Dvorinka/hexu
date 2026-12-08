package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/store"
)

func TestEffectiveDisclosure(t *testing.T) {
	public := store.Project{Private: false}
	private := store.Project{Private: true}
	cases := []struct {
		mode    string
		project store.Project
		want    string
	}{
		{store.DisclosureAuto, public, store.DisclosureConfidential},
		{store.DisclosureAuto, private, store.DisclosurePublic},
		{"", public, store.DisclosureConfidential},
		{store.DisclosurePublic, public, store.DisclosurePublic},
		{store.DisclosureConfidential, private, store.DisclosureConfidential},
	}
	for _, tc := range cases {
		got := effectiveDisclosure(store.GitHubAutomationPolicy{Disclosure: tc.mode}, tc.project)
		if got != tc.want {
			t.Errorf("mode %q private=%v: got %q, want %q", tc.mode, tc.project.Private, got, tc.want)
		}
	}
}

func TestAutomationLabelsConfidential(t *testing.T) {
	base := []string{"hexu", "security", "dependencies", "team-api", "Severity:High", "KEV"}
	got := automationLabels(base, "CRITICAL", true, true)
	want := []string{"hexu", "dependencies", "team-api"}
	if !slices.Equal(got, want) {
		t.Fatalf("confidential labels = %v, want %v", got, want)
	}
	full := automationLabels([]string{"hexu", "security"}, "CRITICAL", true, false)
	if !slices.Contains(full, "severity:critical") || !slices.Contains(full, "kev") {
		t.Fatalf("public labels lost severity or KEV: %v", full)
	}
}

func TestConfidentialPRTextCarriesNoAdvisoryDetail(t *testing.T) {
	project := store.Project{ID: uuid.New(), RepoFullName: "acme/web"}
	single := buildConfidentialPRBody("https://hexu.example", project, "lodash", "4.17.20", "4.17.21", "package.json", "pr:npm:lodash:package.json")
	grouped := buildConfidentialGroupedPRBody("https://hexu.example", project, "npm", "pr:group:npm", []GroupedPRPatchResult{
		{PackageName: "lodash", ManifestPath: "package.json", CurrentVersion: "4.17.20", TargetVersion: "4.17.21"},
	}, 2)
	titles := []string{
		confidentialPRTitle("lodash", "4.17.20", "4.17.21"),
		confidentialGroupedPRTitle(3, "npm"),
		redactedItemTitle(store.GitHubAutomationItem{DedupKey: "pr:group:npm", PackageName: "npm (3 packages)"}),
		redactedItemTitle(store.GitHubAutomationItem{DedupKey: "pr:npm:lodash:package.json", PackageName: "lodash", TargetVersion: "4.17.21"}),
	}
	for _, text := range append(titles, single, grouped, redactedIssueBody) {
		lower := strings.ToLower(text)
		for _, leak := range []string{"ghsa-", "cve-", "critical", "severity", "kev", "epss", "vulnerab", "advisor", "security"} {
			if strings.Contains(lower, leak) {
				t.Errorf("confidential text leaks %q:\n%s", leak, text)
			}
		}
	}
	for _, title := range titles {
		if !strings.HasPrefix(title, confidentialTitlePrefix) {
			t.Errorf("title %q lacks the neutral prefix", title)
		}
	}
	if !strings.Contains(single, "<!-- hexu:pr-key:pr:npm:lodash:package.json -->") {
		t.Errorf("single body lost its dedup marker:\n%s", single)
	}
	if !strings.Contains(grouped, "2 more packages") {
		t.Errorf("grouped body does not mention skipped packages:\n%s", grouped)
	}
}

func TestBumpPhrase(t *testing.T) {
	cases := map[[3]string]string{
		{"pgx", "v5.7.6", "5.9.0"}:       "bump pgx from v5.7.6 to v5.9.0",
		{"lodash", "", "4.17.21"}:        "bump lodash to 4.17.21",
		{"lodash", "4.17.21", "4.17.21"}: "bump lodash to 4.17.21",
	}
	for in, want := range cases {
		if got := bumpPhrase(in[0], in[1], in[2]); got != want {
			t.Errorf("bumpPhrase(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHexuManagedBranch(t *testing.T) {
	for name, want := range map[string]bool{
		"hexu/security/lodash": true,
		"hexu/deps/group-npm":  true,
		"hexu/other":           false,
		"main":                 false,
	} {
		if got := hexuManagedBranch(name); got != want {
			t.Errorf("hexuManagedBranch(%q) = %v, want %v", name, got, want)
		}
	}
}
