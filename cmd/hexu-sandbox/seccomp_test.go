//go:build linux && (amd64 || arm64)

package main

import (
	"encoding/binary"
	"syscall"
	"testing"
)

func evalSeccompBPF(t *testing.T, raw []byte, arch uint32, nr uint32) uint32 {
	t.Helper()
	if len(raw) == 0 || len(raw)%8 != 0 {
		t.Fatalf("invalid bpf byte length %d", len(raw))
	}
	insns := make([]syscall.SockFilter, len(raw)/8)
	for i := range insns {
		off := i * 8
		insns[i] = syscall.SockFilter{
			Code: binary.NativeEndian.Uint16(raw[off : off+2]),
			Jt:   raw[off+2],
			Jf:   raw[off+3],
			K:    binary.NativeEndian.Uint32(raw[off+4 : off+8]),
		}
	}
	var reg uint32
	for pc := 0; pc < len(insns); {
		insn := insns[pc]
		switch insn.Code {
		case syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS:
			switch insn.K {
			case 0:
				reg = nr
			case 4:
				reg = arch
			default:
				t.Fatalf("unexpected seccomp_data offset %d", insn.K)
			}
			pc++
		case syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K:
			if reg == insn.K {
				pc += 1 + int(insn.Jt)
			} else {
				pc += 1 + int(insn.Jf)
			}
		case syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K:
			if reg >= insn.K {
				pc += 1 + int(insn.Jt)
			} else {
				pc += 1 + int(insn.Jf)
			}
		case syscall.BPF_RET | syscall.BPF_K:
			return insn.K
		default:
			t.Fatalf("unexpected bpf instruction code %#x at pc=%d", insn.Code, pc)
		}
	}
	t.Fatal("bpf program fell off end without RET")
	return 0
}

func TestBuildSeccompBPF(t *testing.T) {
	raw, err := buildSeccompBPF()
	if err != nil {
		t.Fatalf("buildSeccompBPF: %v", err)
	}
	insnCount := len(raw) / 8
	if insnCount == 0 || insnCount > 4096 {
		t.Fatalf("unexpected instruction count %d", insnCount)
	}

	if got := evalSeccompBPF(t, raw, 0x12345678, syscall.SYS_READ); got != seccompRetKillProcess {
		t.Fatalf("wrong arch returned %#x, want kill (%#x)", got, seccompRetKillProcess)
	}
	if seccompRejectX32 {
		if got := evalSeccompBPF(t, raw, seccompAuditArch, 0x40000000|syscall.SYS_READ); got != seccompRetKillProcess {
			t.Fatalf("x32 syscall returned %#x, want kill (%#x)", got, seccompRetKillProcess)
		}
	}

	wantErrno := seccompRetErrno | uint32(syscall.EPERM)
	for _, tc := range []struct {
		name string
		nr   uint32
	}{
		{"io_uring_setup", 425},
		{"bpf", 321},
		{"ptrace", syscall.SYS_PTRACE},
		{"keyctl", syscall.SYS_KEYCTL},
		{"mount", syscall.SYS_MOUNT},
		{"unshare", syscall.SYS_UNSHARE},
		{"userfaultfd", 323},
	} {
		// On arm64 bpf is 280 and userfaultfd is 282; test the architecture's own numbers.
		nr := tc.nr
		if !seccompRejectX32 {
			switch tc.name {
			case "bpf":
				nr = 280
			case "userfaultfd":
				nr = 282
			}
		}
		if got := evalSeccompBPF(t, raw, seccompAuditArch, nr); got != wantErrno {
			t.Errorf("blocked %s (nr=%d) returned %#x, want EPERM (%#x)", tc.name, nr, got, wantErrno)
		}
	}

	for _, tc := range []struct {
		name string
		nr   uint32
	}{
		{"read", syscall.SYS_READ},
		{"write", syscall.SYS_WRITE},
		{"openat", syscall.SYS_OPENAT},
		{"socket", syscall.SYS_SOCKET},
		{"execve", syscall.SYS_EXECVE},
		{"clone", syscall.SYS_CLONE},
		{"futex", syscall.SYS_FUTEX},
	} {
		if got := evalSeccompBPF(t, raw, seccompAuditArch, tc.nr); got != seccompRetAllow {
			t.Errorf("benign %s (nr=%d) returned %#x, want ALLOW (%#x)", tc.name, tc.nr, got, seccompRetAllow)
		}
	}
}
