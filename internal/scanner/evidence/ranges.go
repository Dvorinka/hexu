package evidence

import (
	"errors"
	"sort"
	"strings"

	"github.com/google/osv-scalibr/semantic"
	"golang.org/x/mod/semver"
)

// AffectedEntry is one OSV `affected` entry already matched to the scanned
// package: its OSV ecosystem, enumerated versions and ranges, preserved
// verbatim.
type AffectedEntry struct {
	Ecosystem string
	Versions  []string
	Ranges    []AffectedRange
}

// EvaluateAffected preserves the range evidence of entries and independently
// applies the OSV evaluation pseudocode to SEMVER ranges and to ECOSYSTEM
// ranges of ecosystems with a known version ordering. Unsupported evidence
// is explicitly unaudited, never treated as either confirmation or absence.
func EvaluateAffected(entries []AffectedEntry, version string) ([]AffectedRange, string) {
	ranges := []AffectedRange{}
	declared := false
	sawRange := false
	sawEvaluated := false
	sawEcosystem := false
	sawNotAffected := false
	sawUnsupported := false
	sawInvalidVersion := false
	confirmedSemver := false
	confirmedEcosystem := false
	for _, item := range entries {
		for _, affectedVersion := range item.Versions {
			if affectedVersion == version {
				declared = true
				break
			}
		}
		for _, r := range item.Ranges {
			ranges = append(ranges, r)
			if len(r.Events) == 0 {
				continue
			}
			sawRange = true
			var affected, invalid bool
			switch r.Type {
			case "SEMVER":
				affected, invalid = evaluateSemverRange(version, r.Events)
			case "ECOSYSTEM":
				var supported bool
				affected, invalid, supported = evaluateEcosystemRange(item.Ecosystem, version, r.Events)
				if !supported {
					sawUnsupported = true
					continue
				}
			default:
				sawUnsupported = true
				continue
			}
			if invalid {
				sawInvalidVersion = true
				continue
			}
			sawEvaluated = true
			switch {
			case affected && r.Type == "SEMVER":
				confirmedSemver = true
			case affected:
				confirmedEcosystem = true
			default:
				sawNotAffected = true
				sawEcosystem = sawEcosystem || r.Type == "ECOSYSTEM"
			}
		}
	}
	// A declared version confirms even with no ranges[] evidence: OSV
	// entries that list exact affected versions without ranges are proof,
	// not absence of evidence.
	if declared {
		return ranges, RangeConfirmedDeclaredVersion
	}
	if len(ranges) == 0 {
		return ranges, RangeUnauditedNoEvidence
	}
	if confirmedSemver {
		return ranges, RangeConfirmedSemver
	}
	if confirmedEcosystem {
		return ranges, RangeConfirmedEcosystem
	}
	if sawInvalidVersion {
		return ranges, RangeUnauditedVersion
	}
	if sawUnsupported {
		return ranges, RangeUnauditedUnsupported
	}
	if sawEvaluated && sawNotAffected {
		if sawEcosystem {
			return ranges, RangeNotAffectedEcosystem
		}
		return ranges, RangeNotAffectedSemver
	}
	if !sawRange {
		return ranges, RangeUnauditedNoEvidence
	}
	return ranges, RangeUnauditedNoEvidence
}

func evaluateSemverRange(version string, events []RangeEvent) (affected bool, invalid bool) {
	v, ok := normalizedSemver(version)
	if !ok {
		return false, true
	}
	type orderedEvent struct {
		event   RangeEvent
		version string
		index   int
	}
	ordered := make([]orderedEvent, 0, len(events))
	limit := false
	withinLimit := false
	for i, event := range events {
		value, field := rangeEventVersion(event)
		if field == "" {
			return false, true
		}
		parsed, ok := normalizedSemver(value)
		if !ok {
			return false, true
		}
		if field == "limit" {
			limit = true
			if semver.Compare(v, parsed) < 0 {
				withinLimit = true
			}
		}
		ordered = append(ordered, orderedEvent{event: event, version: parsed, index: i})
	}
	if limit && !withinLimit {
		return false, false
	}
	sort.SliceStable(ordered, func(i, j int) bool {
		cmp := semver.Compare(ordered[i].version, ordered[j].version)
		if cmp != 0 {
			return cmp < 0
		}
		return ordered[i].index < ordered[j].index
	})
	vulnerable := false
	for _, item := range ordered {
		event := item.event
		if event.Introduced != "" && semver.Compare(v, item.version) >= 0 {
			vulnerable = true
		} else if event.Fixed != "" && semver.Compare(v, item.version) >= 0 {
			vulnerable = false
		} else if event.LastAffected != "" && semver.Compare(v, item.version) > 0 {
			vulnerable = false
		}
	}
	return vulnerable, false
}

// evaluateEcosystemRange applies the OSV evaluation algorithm to ECOSYSTEM
// events with the ecosystem's own version ordering (PEP 440, Maven,
// RubyGems, ...), using the github.com/google/osv-scalibr/semantic
// comparators that osv-scanner uses. supported is false when the ecosystem
// has no known ordering; invalid reports versions that ordering rejects.
func evaluateEcosystemRange(ecosystem, version string, events []RangeEvent) (affected, invalid, supported bool) {
	if strings.TrimSpace(ecosystem) == "" {
		return false, false, false
	}
	v, err := semantic.Parse(version, ecosystem)
	if errors.Is(err, semantic.ErrUnsupportedEcosystem) {
		return false, false, false
	}
	if err != nil {
		return false, true, true
	}
	type orderedEvent struct {
		event RangeEvent
		// version is nil for introduced "0", which precedes every version.
		version semantic.Version
		value   string
		cmp     int
	}
	ordered := make([]orderedEvent, 0, len(events))
	limit, withinLimit := false, false
	for _, event := range events {
		value, field := rangeEventVersion(event)
		if field == "" {
			return false, true, true
		}
		item := orderedEvent{event: event, value: value, cmp: 1}
		if field != "introduced" || value != "0" {
			parsed, err := semantic.Parse(value, ecosystem)
			if err != nil {
				return false, true, true
			}
			if item.cmp, err = v.CompareStr(value); err != nil {
				return false, true, true
			}
			item.version = parsed
		}
		if field == "limit" {
			limit = true
			withinLimit = withinLimit || item.cmp < 0
		}
		ordered = append(ordered, item)
	}
	if limit && !withinLimit {
		return false, false, true
	}
	var sortErr error
	sort.SliceStable(ordered, func(i, j int) bool {
		a, b := ordered[i].version, ordered[j].version
		if a == nil || b == nil {
			return a == nil && b != nil
		}
		cmp, err := a.CompareStr(ordered[j].value)
		if err != nil {
			sortErr = err
		}
		return cmp < 0
	})
	if sortErr != nil {
		return false, true, true
	}
	for _, item := range ordered {
		switch event := item.event; {
		case event.Introduced != "" && item.cmp >= 0:
			affected = true
		case event.Fixed != "" && item.cmp >= 0:
			affected = false
		case event.LastAffected != "" && item.cmp > 0:
			affected = false
		}
	}
	return affected, false, true
}

func rangeEventVersion(event RangeEvent) (value, field string) {
	switch {
	case event.Introduced != "":
		return event.Introduced, "introduced"
	case event.Fixed != "":
		return event.Fixed, "fixed"
	case event.LastAffected != "":
		return event.LastAffected, "last_affected"
	case event.Limit != "":
		return event.Limit, "limit"
	default:
		return "", ""
	}
}

// normalizedSemver accepts the leading-v and missing minor/patch forms common
// in package ecosystems, then uses x/mod's strict SemVer 2.0 precedence for
// SEMVER ranges. ECOSYSTEM ranges use evaluateEcosystemRange instead.
func normalizedSemver(value string) (string, bool) {
	value = strings.TrimSpace(strings.TrimPrefix(value, "v"))
	if value == "" || strings.ContainsAny(value, " \t\r\n\x00") {
		return "", false
	}
	end := len(value)
	for i, r := range value {
		if r == '-' || r == '+' {
			end = i
			break
		}
	}
	core, suffix := value[:end], value[end:]
	parts := strings.Split(core, ".")
	if len(parts) > 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" {
			return "", false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return "", false
			}
		}
	}
	for len(parts) < 3 {
		parts = append(parts, "0")
	}
	candidate := "v" + strings.Join(parts, ".") + suffix
	return candidate, semver.IsValid(candidate)
}

// MergeRangeEvaluation returns the more informative of two verdicts for the
// same finding: a confirmation beats a refutation, which beats unaudited
// evidence, which beats no evidence at all.
func MergeRangeEvaluation(a, b string) string {
	rank := func(value string) int {
		switch value {
		case RangeConfirmedDeclaredVersion:
			return 5
		case RangeConfirmedSemver, RangeConfirmedEcosystem:
			return 4
		case RangeNotAffectedSemver, RangeNotAffectedEcosystem:
			return 3
		case RangeUnauditedVersion, RangeUnauditedUnsupported:
			return 2
		case RangeUnauditedNoEvidence:
			return 1
		default:
			return 0
		}
	}
	if rank(b) > rank(a) {
		return b
	}
	return a
}
