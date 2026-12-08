package ciscan

import (
	"bytes"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const maxSecretFileBytes = 1 << 20

type secretRule struct {
	ID         string
	Category   string
	Title      string
	Severity   string
	MinEntropy float64
	Pattern    *regexp.Regexp
}

var secretRules = []secretRule{
	{
		ID:       "secret-github-pat",
		Category: "github",
		Title:    "GitHub personal access token detected",
		Severity: "CRITICAL",
		Pattern:  regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b`),
	},
	{
		ID:       "secret-github-fine-grained",
		Category: "github",
		Title:    "GitHub fine-grained access token detected",
		Severity: "CRITICAL",
		Pattern:  regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,255}\b`),
	},
	{
		ID:       "secret-aws-access-key",
		Category: "aws",
		Title:    "AWS access key ID detected",
		Severity: "HIGH",
		Pattern:  regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
	},
	{
		ID:       "secret-stripe-live",
		Category: "stripe",
		Title:    "Stripe live API key detected",
		Severity: "CRITICAL",
		Pattern:  regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,128}\b`),
	},
	{
		ID:       "secret-slack-token",
		Category: "slack",
		Title:    "Slack API token detected",
		Severity: "HIGH",
		Pattern:  regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,200}\b`),
	},
	{
		ID:       "secret-google-api-key",
		Category: "gcp",
		Title:    "Google Cloud API key detected",
		Severity: "HIGH",
		Pattern:  regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
	},
	{
		ID:         "secret-openai-anthropic-key",
		Category:   "ai-provider",
		Title:      "LLM provider API secret key detected",
		Severity:   "CRITICAL",
		MinEntropy: 3.3,
		Pattern:    regexp.MustCompile(`\bsk-(?:proj-|ant-)[A-Za-z0-9_\-]{20,200}\b`),
	},
	{
		ID:       "secret-private-key",
		Category: "cryptography",
		Title:    "Private key header detected",
		Severity: "CRITICAL",
		Pattern:  regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----`),
	},
	{
		ID:       "secret-db-credentials",
		Category: "database",
		Title:    "Database connection string with embedded credentials detected",
		Severity: "HIGH",
		Pattern:  regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^\s:"'@/]+:[^\s"@/]{6,}@[^\s/"']+`),
	},
}

var skipBinaryExtensions = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true,
	".woff": true, ".woff2": true, ".ttf": true, ".eot": true, ".otf": true,
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".xz": true, ".bz2": true,
	".pdf": true, ".wasm": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true,
	".db": true, ".sqlite": true, ".sqlite3": true, ".lockb": true,
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]int, len(s))
	n := 0
	for _, r := range s {
		freq[r]++
		n++
	}
	var ent float64
	for _, c := range freq {
		p := float64(c) / float64(n)
		ent -= p * math.Log2(p)
	}
	return ent
}

func isBenignDBExample(relPath, match string) bool {
	lowerPath := strings.ToLower(relPath)
	base := filepath.Base(lowerPath)
	for _, marker := range []string{".example", ".sample", ".template"} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	for _, suffix := range []string{
		"_test.go", ".test.ts", ".test.tsx", ".test.js", ".test.jsx",
		".spec.ts", ".spec.tsx", ".spec.js", "_test.py",
	} {
		if strings.HasSuffix(lowerPath, suffix) {
			return true
		}
	}
	if strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py") {
		return true
	}

	lower := strings.ToLower(match)
	for _, substr := range []string{
		"${", "<", "{{", ":$", "://$",
		"://user:", "user:pass@", "user:password@",
		"postgres:postgres@", "root:root@", "admin:admin@", "test:test@", "dev:dev@",
		"changeme",
		"@localhost", "@127.0.0.1", "@0.0.0.0",
		"@postgres:", "@postgres/", "@db:", "@db/", "@mysql:", "@redis:", "@mongo:", "@example.",
	} {
		if strings.Contains(lower, substr) {
			return true
		}
	}
	if strings.Contains(lowerPath, "compose") || strings.Contains(lowerPath, "dev") || strings.Contains(lowerPath, "install") {
		if _, afterScheme, ok := strings.Cut(lower, "://"); ok {
			if creds, _, ok := strings.Cut(afterScheme, "@"); ok {
				if user, pass, ok := strings.Cut(creds, ":"); ok && user != "" && user == pass {
					return true
				}
			}
		}
	}
	return false
}

var (
	inlinePEMBodyRe  = regexp.MustCompile(`^(?:\\+n|\s)+([A-Za-z0-9+/]{24,}={0,2})`)
	rfc1421HeaderRe  = regexp.MustCompile(`^(?i)(?:proc-type|dek-info|version|comment|hash|charset|messageid)\s*:`)
	base64BodyLineRe = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
	quotedPEMLineRe  = regexp.MustCompile(`^(?:\\+n)*([A-Za-z0-9+/]{24,}={0,2})(?:\\+n)*$`)
)

func hasPrivateKeyMaterial(lines []string, idx, matchEnd int) bool {
	if idx < len(lines) && matchEnd <= len(lines[idx]) {
		if m := inlinePEMBodyRe.FindStringSubmatch(lines[idx][matchEnd:]); len(m) == 2 && shannonEntropy(m[1]) >= 2.8 {
			return true
		}
	}
	limit := min(idx+8, len(lines))
	for i := idx + 1; i < limit; i++ {
		trimmed := strings.TrimSpace(strings.TrimSuffix(lines[i], "\r"))
		if trimmed == "" || rfc1421HeaderRe.MatchString(trimmed) {
			continue
		}
		if strings.HasPrefix(trimmed, "-----END ") {
			return false
		}
		if base64BodyLineRe.MatchString(trimmed) {
			if shannonEntropy(trimmed) >= 2.5 {
				if len(trimmed) >= 32 {
					return true
				}
				if i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(strings.TrimSuffix(lines[i+1], "\r")), "-----END ") {
					return true
				}
			}
			continue
		}
		unwrapped := strings.TrimSpace(strings.TrimRight(trimmed, ",+;"))
		unwrapped = strings.TrimSpace(strings.TrimPrefix(unwrapped, "+"))
		if len(unwrapped) >= 2 && ((unwrapped[0] == '"' && unwrapped[len(unwrapped)-1] == '"') ||
			(unwrapped[0] == '\'' && unwrapped[len(unwrapped)-1] == '\'') ||
			(unwrapped[0] == '`' && unwrapped[len(unwrapped)-1] == '`')) {
			inner := unwrapped[1 : len(unwrapped)-1]
			if m := quotedPEMLineRe.FindStringSubmatch(inner); len(m) == 2 && shannonEntropy(m[1]) >= 2.8 {
				return true
			}
		}
	}
	return false
}

// ScanSecrets inspects non-binary workspace files for leaked credentials while
// strictly redacting every matched secret to "[redacted]".
func ScanSecrets(root string, cfg Config) ([]Observation, []string, error) {
	var obs []Observation
	var warnings []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			warnings = append(warnings, walkErr.Error())
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if isIgnoredPath(rel, cfg.IgnorePaths) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || isIgnoredPath(rel, cfg.IgnorePaths) {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		if skipBinaryExtensions[ext] {
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() <= 0 || info.Size() > maxSecretFileBytes {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(raw, 0) >= 0 {
			return nil
		}

		rawLines := strings.Split(string(raw), "\n")
		if len(rawLines) > 0 && rawLines[len(rawLines)-1] == "" {
			rawLines = rawLines[:len(rawLines)-1]
		}
		var lineOffset int64
		for i, rawLine := range rawLines {
			line := strings.TrimSuffix(rawLine, "\r")
			lineNo := i + 1
			currentOffset := lineOffset
			lineOffset += int64(len(rawLine)) + 1

			if strings.Contains(line, "hexu:ignore") {
				continue
			}
			for _, rule := range secretRules {
				if containsRule(cfg.IgnoreRules, rule.ID) {
					continue
				}
				loc := rule.Pattern.FindStringIndex(line)
				if loc == nil {
					continue
				}
				matched := line[loc[0]:loc[1]]
				if rule.MinEntropy > 0 && shannonEntropy(matched) < rule.MinEntropy {
					continue
				}
				if rule.ID == "secret-private-key" && !hasPrivateKeyMaterial(rawLines, i, loc[1]) {
					continue
				}
				if rule.ID == "secret-db-credentials" && isBenignDBExample(rel, matched) {
					continue
				}
				// IMPORTANT: matched secret bytes MUST NEVER leave this function.
				obs = append(obs, Observation{
					ObservationID: rule.ID,
					Kind:          "secret",
					Category:      rule.Category,
					Title:         rule.Title,
					Severity:      rule.Severity,
					SourcePath:    rel,
					StartLine:     lineNo,
					EndLine:       lineNo,
					MatchOffset:   currentOffset + int64(loc[0]),
					RedactedMatch: "[redacted]",
				})
				break
			}
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	sortObservations(obs)
	return obs, warnings, nil
}

func sortObservations(obs []Observation) {
	sort.Slice(obs, func(i, j int) bool {
		if obs[i].SourcePath != obs[j].SourcePath {
			return obs[i].SourcePath < obs[j].SourcePath
		}
		if obs[i].StartLine != obs[j].StartLine {
			return obs[i].StartLine < obs[j].StartLine
		}
		if obs[i].ObservationID != obs[j].ObservationID {
			return obs[i].ObservationID < obs[j].ObservationID
		}
		return obs[i].MatchOffset < obs[j].MatchOffset
	})
}
