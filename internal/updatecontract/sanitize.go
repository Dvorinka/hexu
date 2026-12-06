package updatecontract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

var forbiddenConfigKeys = map[string]string{
	"automerge":                  "automerge",
	"platformautomerge":          "platformAutomerge",
	"automergetype":              "automergeType",
	"automergestrategy":          "automergeStrategy",
	"automergeschedule":          "automergeSchedule",
	"postupgradetasks":           "postUpgradeTasks",
	"allowedpostupgradecommands": "allowedPostUpgradeCommands",
	"custommanagers":             "customManagers",
}

var forbiddenHostRuleSecretKeys = map[string]bool{
	"password":  true,
	"token":     true,
	"npmrc":     true,
	"encrypted": true,
}

// SanitizeRepoConfig strips automerge settings and lifecycle hooks recursively
// from untrusted repository Renovate JSON (including packageRules), rejects
// hostRules carrying embedded credentials, and enforces automerge: false defaults.
func SanitizeRepoConfig(raw []byte) ([]byte, []string, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil, fmt.Errorf("renovate config is empty")
	}
	if len(raw) > 512*1024 {
		return nil, nil, fmt.Errorf("renovate config exceeds 512 KiB bound")
	}
	if bytes.IndexByte(raw, 0) >= 0 {
		return nil, nil, fmt.Errorf("renovate config contains NUL bytes")
	}

	var decoded any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&decoded); err != nil {
		return nil, nil, fmt.Errorf("renovate config is not valid JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, nil, fmt.Errorf("renovate config contains trailing JSON tokens")
	}

	root, ok := decoded.(map[string]any)
	if !ok {
		return nil, nil, fmt.Errorf("renovate config root must be a JSON object")
	}

	warningSet := map[string]bool{}
	if err := sanitizeNode(root, 0, warningSet); err != nil {
		return nil, nil, err
	}
	root["automerge"] = false
	root["platformAutomerge"] = false

	sanitized, err := json.Marshal(root)
	if err != nil {
		return nil, nil, fmt.Errorf("encode sanitized config: %w", err)
	}
	warnings := make([]string, 0, len(warningSet))
	for w := range warningSet {
		warnings = append(warnings, w)
	}
	sort.Strings(warnings)
	return sanitized, warnings, nil
}

func sanitizeNode(node any, depth int, warnings map[string]bool) error {
	if depth > 24 {
		return fmt.Errorf("renovate config nesting exceeds maximum depth")
	}
	switch v := node.(type) {
	case map[string]any:
		for key := range v {
			lower := strings.ToLower(strings.TrimSpace(key))
			if canonical, forbidden := forbiddenConfigKeys[lower]; forbidden {
				delete(v, key)
				warnings["stripped forbidden option: "+canonical] = true
			}
		}
		if rawRules, hasHostRules := v["hostRules"]; hasHostRules {
			rulesSlice, ok := rawRules.([]any)
			if !ok {
				return fmt.Errorf("hostRules must be an array")
			}
			for _, item := range rulesSlice {
				ruleObj, ok := item.(map[string]any)
				if !ok {
					return fmt.Errorf("hostRules entries must be JSON objects")
				}
				for ruleKey := range ruleObj {
					if forbiddenHostRuleSecretKeys[strings.ToLower(strings.TrimSpace(ruleKey))] {
						return fmt.Errorf("hostRules must not embed plaintext or encrypted credentials (%s)", ruleKey)
					}
				}
			}
		}
		for _, child := range v {
			if err := sanitizeNode(child, depth+1, warnings); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range v {
			if err := sanitizeNode(child, depth+1, warnings); err != nil {
				return err
			}
		}
	}
	return nil
}
