// Package buildinfo exposes stamped release version, git commit, and build time
// metadata, falling back to Go module VCS settings when built locally without ldflags.
package buildinfo

import (
	"runtime/debug"
	"strings"
)

var (
	// Version is the semantic HEXU release version without a leading "v".
	Version = "0.2.0"
	// Commit is the full or abbreviated git commit SHA injected at build time.
	Commit = ""
	// BuildTime is the UTC RFC3339 build timestamp injected at build time.
	BuildTime = ""
)

// Info describes resolved binary build metadata.
type Info struct {
	Version     string `json:"version"`
	Commit      string `json:"commit,omitempty"`
	ShortCommit string `json:"short_commit,omitempty"`
	BuildTime   string `json:"built_at,omitempty"`
}

// Display formats a human-friendly version label such as "v0.2.0 (4ea27f6)".
func (i Info) Display() string {
	label := "v" + i.Version
	if i.ShortCommit != "" {
		label += " (" + i.ShortCommit + ")"
	}
	return label
}

// Current returns resolved build metadata for the running binary.
func Current() Info {
	bi, ok := debug.ReadBuildInfo()
	return resolve(Version, Commit, BuildTime, bi, ok)
}

func resolve(version, commit, buildTime string, bi *debug.BuildInfo, hasBI bool) Info {
	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	if ver == "" {
		ver = "0.2.0"
	}
	rev := strings.TrimSpace(commit)
	ts := strings.TrimSpace(buildTime)

	if hasBI && bi != nil {
		for _, setting := range bi.Settings {
			switch setting.Key {
			case "vcs.revision":
				if rev == "" {
					rev = strings.TrimSpace(setting.Value)
				}
			case "vcs.time":
				if ts == "" {
					ts = strings.TrimSpace(setting.Value)
				}
			}
		}
	}

	short := rev
	if len(short) > 7 {
		short = short[:7]
	}

	return Info{
		Version:     ver,
		Commit:      rev,
		ShortCommit: short,
		BuildTime:   ts,
	}
}
