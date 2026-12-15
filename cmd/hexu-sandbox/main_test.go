//go:build linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCopyBoundedOutput(t *testing.T) {
	dir := t.TempDir()
	stage := filepath.Join(dir, "stage")
	if err := os.MkdirAll(stage, 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("copies valid regular file", func(t *testing.T) {
		src := filepath.Join(stage, "osv-raw.json")
		dst := filepath.Join(dir, "osv-raw.json")
		if err := os.WriteFile(src, []byte(`{"ok":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := copyBoundedOutput(src, dst, 64); err != nil {
			t.Fatalf("copyBoundedOutput failed: %v", err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || string(got) != `{"ok":true}` {
			t.Fatalf("copied output = %q, err=%v", got, err)
		}
	})

	t.Run("ignores missing file", func(t *testing.T) {
		dst := filepath.Join(dir, "missing.json")
		if err := copyBoundedOutput(filepath.Join(stage, "missing.json"), dst, 64); err != nil {
			t.Fatalf("expected nil on missing output, got %v", err)
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("destination should not exist, err=%v", err)
		}
	})

	t.Run("rejects symlink", func(t *testing.T) {
		target := filepath.Join(stage, "real.json")
		link := filepath.Join(stage, "link.json")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if err := copyBoundedOutput(link, filepath.Join(dir, "link.json"), 64); err == nil {
			t.Fatal("expected symlink rejection")
		}
	})

	t.Run("rejects directory", func(t *testing.T) {
		subdir := filepath.Join(stage, "dir.json")
		if err := os.MkdirAll(subdir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := copyBoundedOutput(subdir, filepath.Join(dir, "dir.json"), 64); err == nil {
			t.Fatal("expected directory rejection")
		}
	})

	t.Run("returns errOutputTooLarge on oversize", func(t *testing.T) {
		src := filepath.Join(stage, "big.json")
		dst := filepath.Join(dir, "big.json")
		if err := os.WriteFile(src, []byte("123456789"), 0o600); err != nil {
			t.Fatal(err)
		}
		err := copyBoundedOutput(src, dst, 4)
		if !errors.Is(err, errOutputTooLarge) {
			t.Fatalf("expected errOutputTooLarge, got %v", err)
		}
		if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
			t.Fatalf("oversize output should not be committed, err=%v", statErr)
		}
	})
}

// On hosts where /proc/sys/user/max_user_namespaces is writable (the
// normal case) the shim must be a no-op: no file is staged and no mount
// is attempted. The masked-proc branch is exercised by the sandbox
// probes on nested-container hosts.
func TestInstallMaxUserNamespacesShimWritableNoop(t *testing.T) {
	probe, err := os.OpenFile("/proc/sys/user/max_user_namespaces", os.O_RDWR, 0)
	if err != nil {
		t.Skipf("sysctl not writable on this host (%v); shim branch not exercised", err)
	}
	_ = probe.Close()
	dir := t.TempDir()
	shimmed, err := installMaxUserNamespacesShim(dir)
	if err != nil {
		t.Fatalf("installMaxUserNamespacesShim on writable sysctl: %v", err)
	}
	if shimmed {
		t.Fatal("shimmed=true on writable sysctl, want false")
	}
	if _, err := os.Stat(filepath.Join(dir, "max_user_namespaces")); !os.IsNotExist(err) {
		t.Fatalf("shim file should not be staged on writable sysctl, stat err=%v", err)
	}
}

// The disable/assert flags must be present on normal hosts (fail-closed
// assert that podman's userns layer ran) and dropped only when the
// nested-container shim was installed.
func TestUsernsDisableFlags(t *testing.T) {
	plain := usernsDisableFlags(false)
	if len(plain) != 2 || plain[0] != "--disable-userns" || plain[1] != "--assert-userns-disabled" {
		t.Fatalf("usernsDisableFlags(false) = %v", plain)
	}
	if got := usernsDisableFlags(true); len(got) != 0 {
		t.Fatalf("usernsDisableFlags(true) = %v, want empty", got)
	}
}
