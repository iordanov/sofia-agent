# Gentoo v0.6.0 – experimental infrastructure

**No installation or live execution is authorized by this milestone.** Do not run
untrusted builds on the gameserver yet. The safe diagnostic is read-only:

```sh
PYTHONPATH=src python -m sofia.infrastructure.linux
python -m pytest -q
```

Preflight reports available namespace handles, cgroup v2, nonroot identity,
systemd runtime and trusted non-setuid Bubblewrap. These are prerequisites, not
an isolation proof. Gentoo packages/configuration must be reviewed on the host:
`sys-apps/bubblewrap`, systemd, unified cgroups v2, user/mount/PID/network/IPC/UTS/
cgroup namespaces, memory/CPU/PID controllers, and `openat2` (Linux >= 5.6).
No automatic emerge, sysctl, sudo or service enablement is included.

## Target provisioning contract (manual, disposable test VM first)

- Distinct unprivileged `sofia` (agent) and `sofia-worker` accounts, no sudo,
  no agent state/SSH/GPG/API secrets readable by worker. Dedicated groups; no
  shared writable config. Administrator owns code and configuration.
- Root-owned immutable minimal toolchain image below `/var/lib/sofia/worker-images/`
  and reviewed immutable input tree below `/var/lib/sofia/worker-inputs/`.
  No nested mounts, host sockets, secret files, agent state or host filesystem
  bind. Do not use the live host root or a normal project checkout as input.
  Image contains `/usr/bin/python3`, pinned tools, required libraries, empty
  `/input`, `/work`, `/dev`, `/proc` and executable `worker_entry.py` installed
  as `/opt/sofia/worker_entry.py` by administrator. No network package downloads.
- A dedicated systemd worker service with `User=sofia-worker`,
  `Group=sofia-worker`, `NoNewPrivileges=yes`, `Delegate=cpu memory pids`,
  `KillMode=control-group`, `UMask=0077`. The delegated service cgroup needs an
  empty parent with enabled controllers and a separate supervisor leaf (no
  internal-process rule). Its actual path must be determined at deployment.
  No unrestricted systemd-run or privileged helper. This is a provisioning
  contract, NOT an installable service: authenticated IPC and persistent intent
  state are prerequisites to enabling it. `RestrictNamespaces` must not block
  required worker setup; validate all options in a disposable VM.
- Unix socket directory provisioned by admin, owned by agent, not writable by
  clients; socket mode 0660 with explicit client group. Only the trusted accept
  loop may pass connected sockets to `UnixPeerVerifier`; JSON UID is ignored.
  The listener primitive validates the provisioned directory and mode but no
  service starts it. Protocol framing, DTO decoding and authenticated
  agent-to-worker IPC are not implemented in v0.6.0.
- Worker uses exact administrator-approved profiles. Each job enters a new
  cgroup before executing bwrap; CPU/memory/swap/PID limits, bounded output and
  timeout; private mount/user/PID/net/IPC/UTS/cgroup namespaces. Rootfs and input
  are read-only; private `/work` tmpfs is size-limited. No host `/home`, `/run`,
  `/sys`, `/etc` or credentials are bound. The rootfs must itself be audited.
  Copy of input lives only in tmpfs; no automatic artifact export. The configured
  snapshot manifest SHA-256 is checked before spawn; this is not yet a binding
  to a human approval across the separate process boundary.

## Real isolation acceptance gate

In a disposable VM under the worker UID, verify user namespace availability,
actual cgroup membership and values, denied access to a synthetic host canary,
no external network (use a controlled local endpoint, not internet), no inherited
secrets or descriptors, rootfs/input read-only, tmpfs quota, CPU/memory/PID limits,
output limit, timeout including descendants, `cgroup.kill` and empty proof.
Also test worker crash, restart/replay, and cancellation with authenticated job
handles before production. No execution if any check fails. The current
synchronous prototype lacks durable replay, cancellation IPC, artifact export
and production composition; these remain blocking release gates.

### Opt-in VM tests

The default suite intentionally skips three live probes. Only in a disposable
VM, the administrator provisions the exact root-owned synthetic `worker_probe.py`
as the *only* file in the immutable input directory, creates a harmless host-only
`/run/sofia-test-host-canary` marker, and provides a trusted image including pytest.
A reviewed separate worker supervisor and delegated cgroup are mandatory. Under
the unprivileged worker account, with the VM checkout accessible read-only, set
`SOFIA_ISOLATION_VM=1`, `SOFIA_VM_ROOTFS`, `SOFIA_VM_SNAPSHOT`, `SOFIA_VM_CGROUP`
and `SOFIA_VM_AGENT_UID` to the provisioned values. Run:

```sh
python -m pytest -v tests/security/test_live_worker.py
```

This is not a full sandbox certification. The three probes cover visibility,
read-only mounts, no host network interfaces, private tmpfs, output bounding,
and timeout plus descendant cleanup. They fail if the environment is incomplete.
Actual memory/PID/CPU exhaustion, crash/restart, worker IPC, policy/snapshot binding
across process boundaries and deployment remain separate acceptance work.


## Ergänzung v0.10.0

[Offline-Integrationsvertrag und statische systemd-Entwürfe](systemd/README.md). Der neue Health-Worker besitzt ausschließlich eine lokale Status-IPC. Die experimentelle Sandbox von v0.6.0 bleibt vollständig getrennt und nicht produktiv verdrahtet. Die ursprüngliche Provisionierungs- und Live-Isolationsabnahme bleibt offen.

## v0.11.5 – Mount-Abnahme

`PYTHONPATH=src python deployment/gentoo/offline_mount_probe.py` ist die sichere Nicht-Root-Diagnose ohne Mounts. Der getrennte `vm_mount_probe.py` ist ausschließlich für eine später separat genehmigte Wegwerf-VM gedacht, standardmäßig gesperrt und nicht live getestet. Nicht auf dem Gentoo-Host ausführen. Siehe [VM-Abnahmeplan](VM-ABNAHME-v0.11.5.md).

### v0.11.6

Neue Offline-FD-/Watchdog-Tests als normaler Benutzer ausführen. Die privilegierte synthetische Mount-Abnahme bleibt separat und erfordert eine ausdrücklich freigegebene Wegwerf-VM. Siehe `VM-ABNAHME-v0.11.6.md`; kein sudo für Standardtests, keine Host-Mounts.

### v0.11.7

Der neue `offline_provisioner_probe.py` prüft ausschließlich synthetische Image-FDs als Nicht-Root. Der privilegierte `vm_provisioner_probe.py` ist nur eine separat zu genehmigende Wegwerf-VM-Referenz und noch nicht live ausgeführt. Er erfordert zwei ausdrückliche VM-Opt-ins, externen Launcher, verbundenen Unix-Socket, root-eigenes Ticket und eine externe Überwachung. Nicht auf tron/monix starten; keine Host-Mounts. Siehe `VM-ABNAHME-v0.11.7.md`.

## v0.11.8 – VM acceptance preparation only

Read-only/offline: `PYTHONPATH=src python deployment/gentoo/offline_vm_acceptance_probe.py`. Builds and verifies a deterministic source overlay, checks pinned inert boot bytes and the QEMU launch profile. Both live gates are hard-disabled. The guest launcher is not a host tool. No QEMU start or mounts on tron/monix; use the [acceptance plan](VM-ABNAHME-v0.11.8.md) and [runtime requirements](VM-RUNTIME-v0.11.8.md) before separately authorized isolated VM tests.

## v0.11.8-r1 – Boot-Runtime und unabhängige Überwachung

Lesend: `PYTHONPATH=src python deployment/gentoo/offline_vm_runtime_probe.py`; optional `--kernel-config` für die abschließende Gastkernel-Config. Siehe [Runtime-Plan](VM-RUNTIME-v0.11.8-r1.md), [Watchdog-Vertrag](VM-WATCHDOG-v0.11.8-r1.md) und `sofia-vm-kernel.config`. Kein Kernel-Build, keine Installation, kein ausführbares Unit, kein VM-Start und kein Host-Mount freigegeben.

## v0.11.8-r2 – Runtime-Provisionierung und lesender Manager

Siehe [Runtime-Provisionierungsplan](VM-RUNTIME-v0.11.8-r2.md) und [Manager-Vertrag](VM-MANAGER-v0.11.8-r2.md). `offline_vm_r2_probe.py --qemu-sha256 <beobachteter Digest> --check-pid1-bus` liest nur Kandidatenbytes und PID1-Busidentität; kein Dienststart. `offline_prepare_vm_runtime.py` paketiert ausschließlich separat geprüfte Staging- und Kernel-Assets in ein neues privates Verzeichnis; kein Boot, init bleibt inert. Alle Tests ohne sudo. Keine Host-Mounts oder produktive Ausführung.

## v0.11.8-r3 – Gast-Asset-Vorbereitung

[Arbeitsanleitung](VM-GAST-ASSETS-v0.11.8-r3.md): lesendes Hostinventar, getrennte überprüfte Gastkernel-Quellen, feste Buildpläne, explizite Paketdateizuordnung und Kandidateninventarisierung, materialisiertes Staging und r2-Paketierung. `offline_guest_assets.py` ausschließlich ohne sudo. Keine VM oder Host-Mounts.
