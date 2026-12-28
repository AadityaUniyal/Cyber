# ADR 0004 · Docker with gVisor on a separate host for dynamic analysis

- **Status:** Accepted
- **Date:** 2026-12-28

## Context

Dynamic analysis executes untrusted, possibly malicious code. A plain container shares
the host kernel, so one kernel exploit is a full host compromise. The project also needs
to run on a student budget.

## Decision

Run each dynamic analysis in a fresh, short-lived Docker container using the gVisor
(`runsc`) runtime, on a **dedicated Linux VM** that holds no credentials except a
narrowly scoped queue/storage key. Containers run as non-root with all capabilities
dropped, `no-new-privileges`, a read-only root filesystem with a tmpfs work dir, resource
limits, and a network that only reaches a DNS sinkhole and logging proxy.

## Alternatives considered

- **Plain Docker (runc):** easiest, but too weak an isolation boundary for real malware.
- **Firecracker microVMs:** stronger isolation and fast boot, but more setup work; a good
  upgrade path if time allows.
- **Full VMs per analysis:** strongest isolation, too slow and resource-heavy for this scope.

## Consequences

- gVisor does not run on Windows; local development uses a weak profile that is only for
  benign fixtures. Code must refuse to analyze real samples unless the runtime is `runsc`.
- Some syscalls are unsupported in gVisor; a few packages may fail to install and must be
  reported as `dynamic: error`, not as clean.

## Implementation notes (M7)

- Each run gets its own `--internal` Docker network whose only other member is the
  sinkhole; Docker's embedded DNS forwards to it. Network, sinkhole and sandbox carry the
  label `packsentinel.sandbox=1` and are removed after every run, even on failure.
- The sandbox runs as the `node` user with no capabilities, `no-new-privileges`, a
  read-only root, small tmpfs work dirs, 1 GB memory, 1 CPU, 256 PIDs and a hard timeout.
  The tarball arrives on stdin, so no host path is mounted.
- The runner checks `docker info` for `runsc` and refuses `runc` except for demo fixtures
  with an explicit development-only flag. The runtime used is stored on the analysis.
