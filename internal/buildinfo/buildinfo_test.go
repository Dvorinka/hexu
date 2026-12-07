package buildinfo

import (
	"runtime/debug"
	"testing"
)

func TestResolveLdflagsAndVCSFallback(t *testing.T) {
	bi := &debug.BuildInfo{
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "4ea27f6c7cdf912af30061c194f3fa3ca923369a"},
			{Key: "vcs.time", Value: "2026-12-07T10:30:00Z"},
		},
	}

	fromVCS := resolve("v0.2.0", "", "", bi, true)
	if fromVCS.Version != "0.2.0" || fromVCS.ShortCommit != "4ea27f6" || fromVCS.BuildTime != "2026-12-07T10:30:00Z" {
		t.Fatalf("VCS fallback mismatch: %+v", fromVCS)
	}
	if fromVCS.Display() != "v0.2.0 (4ea27f6)" {
		t.Fatalf("Display() = %q", fromVCS.Display())
	}

	stamped := resolve("0.3.1", "abcdef123456", "2026-12-08T01:02:03Z", bi, true)
	if stamped.Version != "0.3.1" || stamped.ShortCommit != "abcdef1" || stamped.Commit != "abcdef123456" || stamped.BuildTime != "2026-12-08T01:02:03Z" {
		t.Fatalf("stamped override mismatch: %+v", stamped)
	}

	noVCS := resolve("", "", "", nil, false)
	if noVCS.Version != "0.2.0" || noVCS.ShortCommit != "" || noVCS.Display() != "v0.2.0" {
		t.Fatalf("default without VCS mismatch: %+v", noVCS)
	}
}
