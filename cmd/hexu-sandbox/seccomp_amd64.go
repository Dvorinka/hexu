//go:build linux && amd64

package main

import "syscall"

const (
	seccompAuditArch uint32 = 0xC000003E // AUDIT_ARCH_X86_64
	seccompRejectX32        = true
)

// blockedSyscalls enumerates privileged, namespace-escape, and high-risk kernel
// attack-surface syscalls denied with EPERM inside the scan sandbox.
var blockedSyscalls = []uint32{
	// Cross-process inspection / debugging.
	syscall.SYS_PTRACE,
	310, // process_vm_readv
	311, // process_vm_writev
	312, // kcmp

	// Kernel module, kexec, reboot, swap, accounting, tty vhangup.
	syscall.SYS_INIT_MODULE,
	313, // finit_module
	syscall.SYS_DELETE_MODULE,
	syscall.SYS_CREATE_MODULE,
	syscall.SYS_QUERY_MODULE,
	syscall.SYS_GET_KERNEL_SYMS,
	syscall.SYS_KEXEC_LOAD,
	320, // kexec_file_load
	syscall.SYS_REBOOT,
	syscall.SYS_SWAPON,
	syscall.SYS_SWAPOFF,
	syscall.SYS_ACCT,
	syscall.SYS_VHANGUP,

	// Mount, filesystem handle, and namespace manipulation.
	syscall.SYS_MOUNT,
	syscall.SYS_UMOUNT2,
	syscall.SYS_PIVOT_ROOT,
	syscall.SYS_CHROOT,
	syscall.SYS_UNSHARE,
	308, // setns
	303, // name_to_handle_at
	304, // open_by_handle_at
	428, // open_tree
	429, // move_mount
	430, // fsopen
	431, // fsconfig
	432, // fsmount
	433, // fspick
	442, // mount_setattr
	syscall.SYS_QUOTACTL,

	// High-risk kernel subsystems and host-level controls.
	321, // bpf
	425, // io_uring_setup
	426, // io_uring_enter
	427, // io_uring_register
	323, // userfaultfd
	syscall.SYS_PERF_EVENT_OPEN,
	syscall.SYS_ADD_KEY,
	syscall.SYS_REQUEST_KEY,
	syscall.SYS_KEYCTL,
	syscall.SYS_PERSONALITY,
	syscall.SYS_SYSLOG,
	syscall.SYS_ADJTIMEX,
	305, // clock_adjtime
	syscall.SYS_CLOCK_SETTIME,
	syscall.SYS_SETTIMEOFDAY,
	syscall.SYS_SETHOSTNAME,
	syscall.SYS_SETDOMAINNAME,
	syscall.SYS_LOOKUP_DCOOKIE,
	syscall.SYS_NFSSERVCTL,
	syscall.SYS_IOPERM,
	syscall.SYS_IOPL,
	syscall.SYS_MODIFY_LDT,
	syscall.SYS_USELIB,
	syscall.SYS_SYSFS,
	syscall.SYS_USTAT,
}
