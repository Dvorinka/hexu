//go:build linux

package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"syscall"
)

const (
	seccompRetKillProcess uint32 = 0x80000000
	seccompRetErrno       uint32 = 0x00050000
	seccompRetAllow       uint32 = 0x7FFF0000
)

// buildSeccompBPF compiles a classic cBPF seccomp program compatible with
// bubblewrap's `--seccomp FD`. It enforces architecture identity, kills x32 ABI
// calls on amd64, returns EPERM for dangerous kernel surfaces, and allows other
// syscalls so static Go binaries (osv-scanner, syft) run unmodified.
func buildSeccompBPF() ([]byte, error) {
	if len(blockedSyscalls) == 0 || len(blockedSyscalls) > 255 {
		return nil, fmt.Errorf("seccomp syscall list size %d out of jump range", len(blockedSyscalls))
	}
	seen := make(map[uint32]bool, len(blockedSyscalls))
	for _, nr := range blockedSyscalls {
		if seen[nr] {
			return nil, fmt.Errorf("duplicate syscall %d in seccomp denylist", nr)
		}
		seen[nr] = true
	}

	var filter []syscall.SockFilter
	// seccomp_data layout: offset 0 = nr (int), offset 4 = arch (uint32).
	filter = append(filter,
		syscall.SockFilter{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 4},
		syscall.SockFilter{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, Jt: 1, Jf: 0, K: seccompAuditArch},
		syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetKillProcess},
		syscall.SockFilter{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 0},
	)
	if seccompRejectX32 {
		// x32 syscalls set bit 30 (__X32_SYSCALL_BIT = 0x40000000) in nr.
		filter = append(filter,
			syscall.SockFilter{Code: syscall.BPF_JMP | syscall.BPF_JGE | syscall.BPF_K, Jt: 0, Jf: 1, K: 0x40000000},
			syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetKillProcess},
		)
	}

	n := len(blockedSyscalls)
	for i, nr := range blockedSyscalls {
		filter = append(filter, syscall.SockFilter{
			Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K,
			Jt:   uint8(n - i),
			Jf:   0,
			K:    nr,
		})
	}
	filter = append(filter,
		syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetAllow},
		syscall.SockFilter{Code: syscall.BPF_RET | syscall.BPF_K, K: seccompRetErrno | uint32(syscall.EPERM)},
	)

	var buf bytes.Buffer
	if err := binary.Write(&buf, binary.NativeEndian, filter); err != nil {
		return nil, fmt.Errorf("encode seccomp bpf: %w", err)
	}
	return buf.Bytes(), nil
}
