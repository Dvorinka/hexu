//go:build linux && arm64

package main

import "syscall"

const (
	seccompAuditArch uint32 = 0xC00000B7 // AUDIT_ARCH_AARCH64
	seccompRejectX32        = false
)

// blockedSyscalls enumerates privileged, namespace-escape, and high-risk kernel
// attack-surface syscalls denied with EPERM inside the scan sandbox on arm64.
var blockedSyscalls = []uint32{
	// Cross-process inspection / debugging.
	syscall.SYS_PTRACE,            // 117
	syscall.SYS_PROCESS_VM_READV,  // 270
	syscall.SYS_PROCESS_VM_WRITEV, // 271
	syscall.SYS_KCMP,              // 272

	// Kernel module, kexec, reboot, swap, accounting, tty vhangup.
	syscall.SYS_INIT_MODULE,   // 105
	syscall.SYS_FINIT_MODULE,  // 273
	syscall.SYS_DELETE_MODULE, // 106
	syscall.SYS_KEXEC_LOAD,    // 104
	294,                       // kexec_file_load
	syscall.SYS_REBOOT,        // 142
	syscall.SYS_SWAPON,        // 224
	syscall.SYS_SWAPOFF,       // 225
	syscall.SYS_ACCT,          // 89
	syscall.SYS_VHANGUP,       // 58

	// Mount, filesystem handle, and namespace manipulation.
	syscall.SYS_MOUNT,             // 40
	syscall.SYS_UMOUNT2,           // 39
	syscall.SYS_PIVOT_ROOT,        // 41
	syscall.SYS_CHROOT,            // 51
	syscall.SYS_UNSHARE,           // 97
	syscall.SYS_SETNS,             // 268
	syscall.SYS_NAME_TO_HANDLE_AT, // 264
	syscall.SYS_OPEN_BY_HANDLE_AT, // 265
	428,                           // open_tree
	429,                           // move_mount
	430,                           // fsopen
	431,                           // fsconfig
	432,                           // fsmount
	433,                           // fspick
	442,                           // mount_setattr
	syscall.SYS_QUOTACTL,          // 60

	// High-risk kernel subsystems and host-level controls.
	syscall.SYS_BPF,             // 280
	425,                         // io_uring_setup
	426,                         // io_uring_enter
	427,                         // io_uring_register
	282,                         // userfaultfd
	syscall.SYS_PERF_EVENT_OPEN, // 241
	syscall.SYS_ADD_KEY,         // 217
	syscall.SYS_REQUEST_KEY,     // 218
	syscall.SYS_KEYCTL,          // 219
	syscall.SYS_PERSONALITY,     // 92
	syscall.SYS_SYSLOG,          // 116
	syscall.SYS_ADJTIMEX,        // 171
	syscall.SYS_CLOCK_ADJTIME,   // 266
	syscall.SYS_CLOCK_SETTIME,   // 112
	syscall.SYS_SETTIMEOFDAY,    // 170
	syscall.SYS_SETHOSTNAME,     // 161
	syscall.SYS_SETDOMAINNAME,   // 162
	syscall.SYS_LOOKUP_DCOOKIE,  // 18
	syscall.SYS_NFSSERVCTL,      // 42
}
