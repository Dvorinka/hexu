package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// OAuthBaseURL derives the GitHub web OAuth host from an API base URL.
func OAuthBaseURL(apiBase string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(apiBase), "/")
	if trimmed == "" || strings.EqualFold(trimmed, "https://api.github.com") {
		return "https://github.com"
	}
	trimmed = strings.TrimSuffix(trimmed, "/api/v3")
	return trimmed
}

// ExchangeUserOAuthCode exchanges an OAuth callback code for a user access token.
func ExchangeUserOAuthCode(ctx context.Context, oauthBase, clientID, clientSecret, code, redirectURI string) (string, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" || strings.TrimSpace(code) == "" {
		return "", errors.New("client_id, client_secret, and code are required")
	}
	base := OAuthBaseURL(oauthBase)
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("code", code)
	if strings.TrimSpace(redirectURI) != "" {
		form.Set("redirect_uri", redirectURI)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 20 * time.Second, Transport: sharedTransport}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var out struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return "", fmt.Errorf("github oauth response %d: %w", resp.StatusCode, err)
	}
	if resp.StatusCode >= 300 || out.Error != "" {
		msg := out.ErrorDescription
		if msg == "" {
			msg = out.Error
		}
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return "", fmt.Errorf("github oauth token exchange failed (%d): %s", resp.StatusCode, msg)
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", errors.New("github oauth response missing access_token")
	}
	return out.AccessToken, nil
}

// UserCanAccessInstallation verifies via GET /user/installations that the OAuth
// user has access to the requested GitHub App installation ID.
func UserCanAccessInstallation(ctx context.Context, apiBase, userAccessToken string, installationID int64) (bool, error) {
	if strings.TrimSpace(userAccessToken) == "" || installationID <= 0 {
		return false, errors.New("user access token and positive installation id are required")
	}
	client := New(apiBase, userAccessToken)
	for page := 1; page <= 10; page++ {
		var res struct {
			TotalCount    int `json:"total_count"`
			Installations []struct {
				ID int64 `json:"id"`
			} `json:"installations"`
		}
		path := fmt.Sprintf("/user/installations?per_page=100&page=%d", page)
		if err := client.do(ctx, http.MethodGet, path, nil, &res); err != nil {
			return false, err
		}
		for _, inst := range res.Installations {
			if inst.ID == installationID {
				return true, nil
			}
		}
		if len(res.Installations) < 100 || (res.TotalCount > 0 && page*100 >= res.TotalCount) {
			return false, nil
		}
	}
	return false, nil
}
