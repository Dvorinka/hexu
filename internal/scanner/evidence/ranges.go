package evidence

import (
	"sort"
	"strings"

	"golang.org/x/mod/semver"
)

// AffectedEntry is one OSV `affected` entry already matched to the scanned
// package: its enumerated versions and its ranges, preserved verbatim.
type AffectedEntry struct {
	Versions []string
	Ranges   []AffectedRange
}

// EvaluateAffected preserves the range evidence of entries and independently
// applies the OSV evaluation pseudocode where the range type and version
// syntax are SEMVER. Unsupported evidence is explicitly unaudited, never
// treated as either confirmation or absence.
func EvaluateAffected(entries []AffectedEntry, version string) ([]AffectedRange, string) {
	ranges := []AffectedRange{}
	declared := false
	sawRange := false
	sawSemver := false
	sawFalseSemver := false
	sawUnsupported := false
	sawInvalidVersion := false
	confirmedSemver := false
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
			if r.Type != "SEMVER" {
				sawUnsupported = true
				continue
			}
			affected, invalid := evaluateSemverRange(version, r.Events)
			if invalid {
				sawInvalidVersion = true
				continue
			}
			sawSemver = true
			if affected {
				confirmedSemver = true
			} else {
				sawFalseSemver = true
			}
		}
	}
	if len(ranges) == 0 {
		return ranges, RangeUnauditedNoEvidence
	}
	if declared {
		return ranges, RangeConfirmedDeclaredVersion
	}
	if confirmedSemver {
		return ranges, RangeConfirmedSemver
	}
	if sawInvalidVersion {
		return ranges, RangeUnauditedVersion
	}
	if sawUnsupported {
		return ranges, RangeUnauditedUnsupported
	}
	if sawSemver && sawFalseSemver {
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
// in package ecosystems, then uses x/mod's strict SemVer 2.0 precedence. It is
// deliberately not a PEP 440 or Maven comparator; those stay unaudited unless
// the upstream range is SEMVER.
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
		case RangeConfirmedSemver:
			return 4
		case RangeNotAffectedSemver:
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
