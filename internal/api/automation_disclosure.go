package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dvorinka/hexu/internal/github"
	"github.com/dvorinka/hexu/internal/store"
)

// Confidential disclosure keeps vulnerability detail out of GitHub. Pull
// requests still land the fix, but read like ordinary dependency updates:
// no advisory IDs, severities, KEV or EPSS signals, and no security labels.
// HEXU stays the record of why the update was opened. Tracking issues are
// not written to GitHub at all.

const (
	automationBranchSecurity = "hexu/security/"
	automationBranchDeps     = "hexu/deps/"
	confidentialTitlePrefix  = "chore(deps): "
)

// automationFindingsPage is a variable so tests can force several pages.
var automationFindingsPage = 5000

// effectiveDisclosure resolves a policy's disclosure mode for one project.
// Auto keeps public repositories confidential, so a repository that becomes
// public stops receiving vulnerability detail without a policy change.
func effectiveDisclosure(policy store.GitHubAutomationPolicy, project store.Project) string {
	switch policy.Disclosure {
	case store.DisclosurePublic:
		return store.DisclosurePublic
	case store.DisclosureConfidential:
		return store.DisclosureConfidential
	}
	if project.Private {
		return store.DisclosurePublic
	}
	return store.DisclosureConfidential
}

func automationConfidential(policy store.GitHubAutomationPolicy, project store.Project) bool {
	return effectiveDisclosure(policy, project) == store.DisclosureConfidential
}

func validDisclosure(raw string) bool {
	switch raw {
	case store.DisclosureAuto, store.DisclosurePublic, store.DisclosureConfidential:
		return true
	}
	return false
}

// sensitiveAutomationLabel reports labels that reveal a security fix.
func sensitiveAutomationLabel(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	return l == "security" || l == "kev" || l == "vulnerability" || strings.HasPrefix(l, "severity:")
}

// automationLabels returns the labels for a PR or issue. Confidential mode
// drops labels that mark the change as a security fix.
func automationLabels(base []string, maxSev string, hasKEV, confidential bool) []string {
	if !confidential {
		return buildAutomationLabels(base, maxSev, hasKEV)
	}
	kept := make([]string, 0, len(base)+1)
	for _, l := range base {
		if !sensitiveAutomationLabel(l) {
			kept = append(kept, l)
		}
	}
	out := make([]string, 0, len(kept)+2)
	seen := map[string]bool{}
	for _, l := range append(kept, "hexu", "dependencies") {
		key := strings.ToLower(strings.TrimSpace(l))
		if key != "" && !seen[key] {
			seen[key] = true
			out = append(out, strings.TrimSpace(l))
		}
	}
	return out
}

// automationBranch picks the PR branch. An open item keeps its branch so an
// update rewrites the existing PR instead of opening a second one.
func (s *Server) automationBranch(ctx context.Context, orgID, projectID uuid.UUID, dedupKey, suffix string, confidential bool) string {
	if it, err := s.Store.GitHubAutomationItemByDedupKey(ctx, orgID, projectID, "pull_request", dedupKey); err == nil &&
		it.Status == "open" && it.BranchName != "" {
		return it.BranchName
	}
	if confidential {
		return automationBranchDeps + suffix
	}
	return automationBranchSecurity + suffix
}

func hexuManagedBranch(name string) bool {
	return strings.HasPrefix(name, automationBranchSecurity) || strings.HasPrefix(name, automationBranchDeps)
}

func bumpPhrase(pkg, from, to string) string {
	// Go versions carry a "v" that fixed-version data often drops.
	if strings.HasPrefix(from, "v") && to != "" && to[0] >= '0' && to[0] <= '9' {
		to = "v" + to
	}
	if from == "" || from == to {
		return fmt.Sprintf("bump %s to %s", pkg, to)
	}
	return fmt.Sprintf("bump %s from %s to %s", pkg, from, to)
}

func confidentialPRTitle(pkg, from, to string) string {
	return confidentialTitlePrefix + bumpPhrase(pkg, from, to)
}

func confidentialGroupedPRTitle(count int, label string) string {
	return fmt.Sprintf("%supdate %d %s packages", confidentialTitlePrefix, count, label)
}

func hexuProjectLink(publicURL string, project store.Project) string {
	if publicURL == "" {
		return ""
	}
	return fmt.Sprintf("%s/projects/%s", strings.TrimRight(publicURL, "/"), project.ID)
}

func appendConfidentialFooter(b *strings.Builder, publicURL string, project store.Project) {
	if link := hexuProjectLink(publicURL, project); link != "" {
		fmt.Fprintf(b, "\nHEXU records why this update was opened: %s (sign-in required).\n", link)
	}
	b.WriteString(`
<details>
<summary>HEXU commands</summary>

- ` + "`@hexu rebase`" + ` recreates this PR against the base branch
- ` + "`@hexu close`" + ` closes this PR and deletes the branch
- ` + "`@hexu ignore`" + ` dismisses this update in HEXU and closes this PR

</details>

---
*Opened by HEXU dependency automation. Automerge is disabled.*`)
}

func buildConfidentialPRBody(publicURL string, project store.Project, pkg, from, to, patchPath, dedupKey string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- hexu:pr-key:%s -->\n", dedupKey)
	if from != "" && from != to {
		fmt.Fprintf(&b, "Bumps `%s` from `%s` to `%s` in `%s`.\n", pkg, from, to, patchPath)
	} else {
		fmt.Fprintf(&b, "Bumps `%s` to `%s` in `%s`.\n", pkg, to, patchPath)
	}
	appendConfidentialFooter(&b, publicURL, project)
	return b.String()
}

func buildConfidentialGroupedPRBody(publicURL string, project store.Project, label, dedupKey string, patched []GroupedPRPatchResult, skipped int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- hexu:pr-key:%s -->\n", dedupKey)
	fmt.Fprintf(&b, "Updates %d %s packages.\n\n", len(patched), label)
	b.WriteString("| Package | Manifest | Update |\n| --- | --- | --- |\n")
	for _, p := range patched {
		from := p.CurrentVersion
		if from == "" {
			from = "?"
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | `%s` → `%s` |\n", p.PackageName, p.ManifestPath, from, p.TargetVersion)
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "\n%d more packages could not be updated by editing a manifest; HEXU tracks them.\n", skipped)
	}
	appendConfidentialFooter(&b, publicURL, project)
	return b.String()
}

// redactedItemTitle is the neutral title an existing PR is rewritten to.
func redactedItemTitle(it store.GitHubAutomationItem) string {
	if strings.HasPrefix(it.DedupKey, "pr:group:") {
		return confidentialTitlePrefix + "update " + it.PackageName
	}
	return confidentialTitlePrefix + bumpPhrase(it.PackageName, "", it.TargetVersion)
}

const redactedIssueTitle = "HEXU tracking moved to the control plane"

const redactedIssueBody = "HEXU no longer tracks this in a public issue. The repository is public, so " +
	"HEXU keeps these details in its control plane under the confidential disclosure policy.\n\n" +
	"Earlier revisions of this issue may still show that detail in its edit history. A repository " +
	"admin can delete this issue to remove it."

// sensitiveLabelNames are the labels HEXU itself adds that mark a security
// fix; sensitiveAutomationLabel matches the same set.
var sensitiveLabelNames = []string{
	"security", "vulnerability", "kev",
	"severity:critical", "severity:high", "severity:medium", "severity:low", "severity:unknown",
}

// redactIssue rewrites a HEXU tracking issue to a neutral note, closes it,
// and drops its security labels. Issues already rewritten are skipped.
func (s *Server) redactIssue(ctx context.Context, orgID uuid.UUID, project store.Project, client *github.Client, owner, repo string, it store.GitHubAutomationItem) (bool, error) {
	if it.Title == redactedIssueTitle {
		return false, nil
	}
	if _, err := client.UpdateIssue(ctx, owner, repo, it.ExternalNumber, redactedIssueTitle, redactedIssueBody, "closed"); err != nil {
		return false, fmt.Errorf("issue #%d: %w", it.ExternalNumber, err)
	}
	for _, l := range sensitiveLabelNames {
		_ = client.RemoveLabel(ctx, owner, repo, it.ExternalNumber, l)
	}
	it.Title = redactedIssueTitle
	it.Status = "closed"
	if it.ClosedAt == nil {
		now := time.Now().UTC()
		it.ClosedAt = &now
	}
	if _, err := s.Store.UpsertGitHubAutomationItem(ctx, it); err != nil {
		return false, fmt.Errorf("issue #%d: %w", it.ExternalNumber, err)
	}
	s.Store.Audit(ctx, orgID, nil, "automation.redact_issue", fmt.Sprintf("%s#%d", project.RepoFullName, it.ExternalNumber))
	return true, nil
}

// redactPR gives a HEXU PR a neutral title and body and drops its security
// labels, whether it is open, closed, or merged. With supersede set, an open
// PR on a hexu/security/ branch is also closed and its branch deleted, so
// reconcile reopens the update on a hexu/deps/ branch with neutral commits.
func (s *Server) redactPR(ctx context.Context, orgID uuid.UUID, project store.Project, client *github.Client, owner, repo string, it store.GitHubAutomationItem, supersede bool) (bool, error) {
	supersede = supersede && it.Status == "open" && strings.HasPrefix(it.BranchName, automationBranchSecurity)
	rewrite := !strings.HasPrefix(it.Title, confidentialTitlePrefix)
	if !rewrite && !supersede {
		return false, nil
	}
	if rewrite {
		var b strings.Builder
		fmt.Fprintf(&b, "<!-- hexu:pr-key:%s -->\n", it.DedupKey)
		fmt.Fprintf(&b, "Updates `%s` in `%s`.\n", it.PackageName, it.SourcePath)
		appendConfidentialFooter(&b, s.Cfg.PublicBaseURL, project)
		pr, err := client.UpdatePullRequest(ctx, owner, repo, it.ExternalNumber, redactedItemTitle(it), b.String())
		if err != nil {
			return false, fmt.Errorf("PR #%d: %w", it.ExternalNumber, err)
		}
		for _, l := range sensitiveLabelNames {
			_ = client.RemoveLabel(ctx, owner, repo, it.ExternalNumber, l)
		}
		it.Title = pr.Title
		if it.Title == "" {
			it.Title = redactedItemTitle(it)
		}
	}
	action := "automation.redact_pr"
	if supersede {
		if _, err := client.ClosePullRequest(ctx, owner, repo, it.ExternalNumber); err != nil {
			return false, fmt.Errorf("PR #%d: %w", it.ExternalNumber, err)
		}
		bestEffortDeleteSecurityBranch(ctx, client, owner, repo, it.BranchName)
		now := time.Now().UTC()
		it.Status = "closed"
		it.ClosedAt = &now
		action = "automation.supersede_pr"
	}
	if _, err := s.Store.UpsertGitHubAutomationItem(ctx, it); err != nil {
		return false, fmt.Errorf("PR #%d: %w", it.ExternalNumber, err)
	}
	s.Store.Audit(ctx, orgID, nil, action, fmt.Sprintf("%s#%d", project.RepoFullName, it.ExternalNumber))
	return true, nil
}

// redactPublicAutomation removes vulnerability detail HEXU wrote to GitHub
// before the project became confidential, from open, closed, and merged
// items alike. supersede is passed to redactPR. It returns how many items
// changed.
func (s *Server) redactPublicAutomation(ctx context.Context, orgID uuid.UUID, project store.Project, client *github.Client, owner, repo string, supersede bool) (int, []string) {
	var items []store.GitHubAutomationItem
	for _, status := range []string{"open", "closed", "merged"} {
		page, err := s.Store.ListGitHubAutomationItems(ctx, orgID, &project.ID, "", status, 200)
		if err != nil {
			return 0, []string{err.Error()}
		}
		items = append(items, page...)
	}
	changed := 0
	var errs []string
	for _, it := range items {
		if it.ExternalNumber == 0 {
			continue
		}
		var done bool
		var err error
		switch it.Kind {
		case "issue":
			done, err = s.redactIssue(ctx, orgID, project, client, owner, repo, it)
		case "pull_request":
			done, err = s.redactPR(ctx, orgID, project, client, owner, repo, it, supersede)
		}
		if err != nil {
			errs = append(errs, err.Error())
		} else if done {
			changed++
		}
	}
	return changed, errs
}

// allProjectFindings reads every finding of the project's latest scan.
// Lifecycle decisions must see the whole set: a truncated page would make
// findings past the page look resolved.
func (s *Server) allProjectFindings(ctx context.Context, orgID, projectID uuid.UUID) ([]store.PortfolioFinding, error) {
	var out []store.PortfolioFinding
	for offset := 0; ; offset += automationFindingsPage {
		page, _, total, err := s.Store.PortfolioFindings(ctx, orgID, store.PortfolioFindingsFilter{
			ProjectID: &projectID,
			Limit:     automationFindingsPage,
			Offset:    offset,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) == 0 || offset+len(page) >= total {
			return out, nil
		}
	}
}
