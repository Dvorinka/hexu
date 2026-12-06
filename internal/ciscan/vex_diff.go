package ciscan

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

type openVEXDoc struct {
	Statements []openVEXStatement `json:"statements"`
}

type openVEXStatement struct {
	Status        string `json:"status"`
	Justification string `json:"justification"`
	Vulnerability struct {
		ID   string `json:"@id"`
		Name string `json:"name"`
	} `json:"vulnerability"`
	Products []struct {
		ID          string `json:"@id"`
		Identifiers struct {
			PURL string `json:"purl"`
		} `json:"identifiers"`
	} `json:"products"`
}

// VEXRule represents a non-affected / fixed suppression parsed from an OpenVEX file.
type VEXRule struct {
	VulnID        string
	Status        string
	Justification string
	ProductPURLs  []string
}

// LoadOpenVEX parses an OpenVEX JSON document and indexes suppression statements.
func LoadOpenVEX(path string) ([]VEXRule, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read OpenVEX file %s: %w", path, err)
	}
	var doc openVEXDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse OpenVEX file %s: %w", path, err)
	}
	var rules []VEXRule
	for _, st := range doc.Statements {
		status := strings.ToLower(strings.TrimSpace(st.Status))
		if status != "not_affected" && status != "fixed" {
			continue
		}
		vulnID := strings.TrimSpace(st.Vulnerability.Name)
		if vulnID == "" {
			vulnID = strings.TrimSpace(st.Vulnerability.ID)
		}
		if vulnID == "" {
			continue
		}
		var purls []string
		for _, prod := range st.Products {
			if p := strings.TrimSpace(prod.Identifiers.PURL); p != "" {
				purls = append(purls, p)
			} else if p := strings.TrimSpace(prod.ID); strings.HasPrefix(p, "pkg:") {
				purls = append(purls, p)
			}
		}
		rules = append(rules, VEXRule{
			VulnID:        vulnID,
			Status:        status,
			Justification: strings.TrimSpace(st.Justification),
			ProductPURLs:  purls,
		})
	}
	return rules, nil
}

func vexRuleMatchesFinding(rule VEXRule, f Finding) bool {
	matchedVuln := strings.EqualFold(rule.VulnID, f.VulnerabilityID)
	if !matchedVuln {
		for _, al := range f.Aliases {
			if strings.EqualFold(rule.VulnID, al) {
				matchedVuln = true
				break
			}
		}
	}
	if !matchedVuln {
		return false
	}
	if len(rule.ProductPURLs) == 0 {
		return true
	}
	basePkgPURL := stripPURLVersion(f.PackagePURL)
	for _, p := range rule.ProductPURLs {
		if p == f.PackagePURL || p == basePkgPURL {
			return true
		}
	}
	return false
}

func stripPURLVersion(purl string) string {
	// pkg:npm/%40scope/name@1.2.3 -> pkg:npm/%40scope/name
	slash := strings.LastIndex(purl, "/")
	if at := strings.LastIndex(purl, "@"); at > slash && at > 0 {
		return purl[:at]
	}
	return purl
}

// BaselineSet stores finding and observation keys present in a baseline report or SARIF file.
type BaselineSet struct {
	keys map[string]bool
}

// LoadBaseline parses a prior HEXU JSON report or SARIF 2.1.0 JSON file for differential CI gating.
func LoadBaseline(path string) (BaselineSet, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return BaselineSet{}, fmt.Errorf("read baseline %s: %w", path, err)
	}
	keys := map[string]bool{}

	var report Report
	if err := json.Unmarshal(raw, &report); err == nil && (report.Schema != "" || len(report.Findings) > 0 || len(report.Secrets) > 0 || len(report.Misconfigs) > 0) {
		for _, f := range report.Findings {
			keys[baselineFindingKey(f.VulnerabilityID, f.PackagePURL, f.SourcePath)] = true
		}
		for _, s := range report.Secrets {
			keys[baselineObsKey(s.ObservationID, s.SourcePath, s.StartLine)] = true
			keys[baselineObsFileKey(s.ObservationID, s.SourcePath)] = true
		}
		for _, m := range report.Misconfigs {
			keys[baselineObsKey(m.ObservationID, m.SourcePath, m.StartLine)] = true
			keys[baselineObsFileKey(m.ObservationID, m.SourcePath)] = true
		}
		return BaselineSet{keys: keys}, nil
	}

	var sarif struct {
		Runs []struct {
			Results []struct {
				RuleID    string `json:"ruleId"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
				Properties struct {
					PackagePURL string `json:"package_purl"`
				} `json:"properties"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &sarif); err != nil {
		return BaselineSet{}, fmt.Errorf("parse baseline %s (expected HEXU JSON report or SARIF 2.1.0): %w", path, err)
	}
	for _, run := range sarif.Runs {
		for _, res := range run.Results {
			uri := ""
			line := 0
			if len(res.Locations) > 0 {
				uri = res.Locations[0].PhysicalLocation.ArtifactLocation.URI
				line = res.Locations[0].PhysicalLocation.Region.StartLine
			}
			if res.Properties.PackagePURL != "" {
				keys[baselineFindingKey(res.RuleID, res.Properties.PackagePURL, uri)] = true
			}
			keys[baselineObsKey(res.RuleID, uri, line)] = true
			keys[baselineObsFileKey(res.RuleID, uri)] = true
		}
	}
	return BaselineSet{keys: keys}, nil
}

func (b BaselineSet) hasFinding(f Finding) bool {
	if len(b.keys) == 0 {
		return false
	}
	if b.keys[baselineFindingKey(f.VulnerabilityID, f.PackagePURL, f.SourcePath)] {
		return true
	}
	for _, al := range f.Aliases {
		if b.keys[baselineFindingKey(al, f.PackagePURL, f.SourcePath)] {
			return true
		}
	}
	return false
}

func (b BaselineSet) hasObservation(o Observation) bool {
	if len(b.keys) == 0 {
		return false
	}
	return b.keys[baselineObsKey(o.ObservationID, o.SourcePath, o.StartLine)] ||
		b.keys[baselineObsFileKey(o.ObservationID, o.SourcePath)]
}

func baselineFindingKey(vulnID, purl, sourcePath string) string {
	return "f|" + vulnID + "|" + purl + "|" + sourcePath
}

func baselineObsKey(obsID, sourcePath string, line int) string {
	return fmt.Sprintf("o|%s|%s|%d", obsID, sourcePath, line)
}

func baselineObsFileKey(obsID, sourcePath string) string {
	return fmt.Sprintf("of|%s|%s", obsID, sourcePath)
}
