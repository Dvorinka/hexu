# Security policy

## Supported versions

HEXU is pre-1.0. Only the latest `main` branch receives security fixes.

## Reporting a vulnerability

Do not open a public GitHub issue for an exploitable vulnerability. Use GitHub
private vulnerability reporting when enabled, or contact the maintainer through
the security contact listed on the repository profile.

Include:

- affected commit or deployment version;
- reproduction steps;
- expected and actual behavior;
- whether the issue requires authentication, worker access, or repository
  provider access;
- any relevant logs with secrets redacted.

## Scope notes

HEXU handles repository credentials, scan artifacts, and vulnerability evidence.
Reports involving credential disclosure, artifact integrity bypass, sandbox
escape, webhook signature bypass, cross-tenant access, or remote code execution
are treated as high priority.

The default Linux `bubblewrap` isolation backend enforces namespaces, seccomp,
zero capabilities, bounded workspace disk, and cgroup memory/PID/CPU limits,
while documenting its single-host/Linux prerequisites. Read
`docs/architecture/scan-worker.md` before treating it as a hard multi-tenant
hypervisor boundary.
