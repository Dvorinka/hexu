package supplychain

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// ScorecardClient is the opt-in OpenSSF Scorecard client. It is only invoked
// when a caller explicitly requests include_scorecard=true; results and
// failures are structured values, never errors that fail a refresh.
type ScorecardClient struct {
	HTTPClient *http.Client
	// BaseURL overrides the API base for tests; empty uses the public API.
	BaseURL string
}

var scorecardRepoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// ScorecardResult is the subset of the Scorecard API response HEXU surfaces.
type ScorecardResult struct {
	RepoFullName string  `json:"repo"`
	Score        float64 `json:"score"`
	Date         string  `json:"date"`
	ChecksCount  int     `json:"checks_count"`
}

// FetchScorecard retrieves one repository score. It returns (nil, note) on
// any upstream problem (404, network, malformed) so callers can record a
// structured note instead of failing.
func (c *ScorecardClient) FetchScorecard(ctx context.Context, repoFullName string) (*ScorecardResult, string) {
	repo := strings.TrimSpace(repoFullName)
	if !scorecardRepoRe.MatchString(repo) {
		return nil, "scorecard_unavailable: repository must be owner/repo"
	}
	parts := strings.Split(repo, "/")
	owner, name := parts[0], parts[1]
	if owner == "." || owner == ".." || name == "." || name == ".." || strings.Contains(repo, "..") {
		return nil, "scorecard_unavailable: invalid repository name"
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = "https://api.securityscorecards.dev/projects/github.com"
	}
	reqURL := base + "/" + url.PathEscape(owner) + "/" + url.PathEscape(name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, "scorecard_unavailable: " + err.Error()
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "scorecard_unavailable: " + err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, "scorecard_unavailable: upstream returned 404 (repository not scored)"
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("scorecard_unavailable: upstream returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, "scorecard_unavailable: " + err.Error()
	}
	var doc struct {
		Score  float64 `json:"aggregateScore"`
		Date   string  `json:"date"`
		Checks []struct {
			Name string `json:"name"`
		} `json:"checks"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, "scorecard_unavailable: malformed upstream response"
	}
	return &ScorecardResult{RepoFullName: repo, Score: doc.Score, Date: doc.Date, ChecksCount: len(doc.Checks)}, ""
}

func evaluateScorecard(ctx context.Context, in Input) *Signal {
	client := in.ScorecardClient
	if client == nil {
		client = &ScorecardClient{}
	}
	res, note := client.FetchScorecard(ctx, in.RepoFullName)
	if res == nil {
		return &Signal{
			Kind: KindScorecard, PackageName: in.RepoFullName, Severity: "info",
			Title:  "OpenSSF Scorecard unavailable for " + in.RepoFullName,
			Source: "openssf-scorecard",
			Detail: map[string]any{"note": note, "repo": in.RepoFullName},
		}
	}
	severity := "info"
	switch {
	case res.Score < 5:
		severity = "medium"
	case res.Score < 7:
		severity = "low"
	}
	return &Signal{
		Kind: KindScorecard, PackageName: in.RepoFullName, Severity: severity,
		Title:  fmt.Sprintf("OpenSSF Scorecard %.1f/10 for %s", res.Score, res.RepoFullName),
		Source: "openssf-scorecard",
		Detail: map[string]any{
			"score": res.Score, "date": res.Date, "checks_count": res.ChecksCount, "repo": res.RepoFullName,
		},
	}
}
