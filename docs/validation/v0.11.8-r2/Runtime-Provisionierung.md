# SA-VAL-0118-R2 – Runtime-Provisionierung (Offline-Entwurf)

Stand 14.12.2026, Baseline `89df7c643ac4c721c15f48f36ce1967e9bba7dc6`. r1 inkl. Testfix als Offline-Entwicklungsbaseline genehmigt. Keine produktive Ausführung, kein VM-Start, kein Host-Mount. Die eigentliche Live-Abnahme H01–H08 und C01–C10 bleibt offen.

| Komponente | Nachweis | Grenze |
| --- | --- | --- |
| Kernel-Buildplan und Repeat-Byte-Check | finaler Config-Vertrag, x86-Header, unabhängiger Manifestdigest | kein kompiliertes Gentoo-bzImage im Release |
| Basis-Initramfs | kanonische Offline-Paketierung, gepinnte Stage-FDs, inert init | kein bootfähiges init, keine echte Gast-Runtime im Release |
| ELF | direkte und transitive statische Kanten, reale lokale ELF-Bytes und synthetische Fehlerfälle | keine vollständige Loader-, dlopen-, Python- oder QEMU-Firmware-Closure |
| Systemd | read-only festes Bus-Protokoll, UID/PID/InvocationID-/Property-Vertrag | reale PID1-Anbindung auf tron noch nicht abgenommen, kein gestarteter Dienst |
| Pre-Exec | persistente Claim-/Binding-/Barrier-Evidenz, tatsächliche getrennte Unix-UIDs | nur Offline-Handshake, keine Exec-Freigabe, keine echte PIDFD-/cgroup-Sitzung |
| Watchdog | gebundene read-only Entscheidung, Deadline-/Identity- und Limitfehler | keine unabhängige reale Stop-/Vernichtungsaktion |
| Journal-Flaky-Test | deterministische Reproduktion der Gleitkomma-Abweichung, korrigierte Testassertion und Expiry-Test | ursprüngliche Fehlerursache ohne Traceback nicht bewiesen |

Die Referenzumgebung Linux 6.18.64/Python 3.13.5 besitzt keine Gast-Kernelquellen, QEMU, /dev/loop-control oder laufenden systemd-Systemmanager. Die cgroup-Hierarchie ist read-only. Der Host tron wurde nur anhand der vom Nutzer gelieferten Diagnosen berücksichtigt, nicht remote untersucht. Die tatsächliche Systemd-Runtime-Verifikation beginnt mit `offline_vm_r2_probe.py --check-pid1-bus` auf tron als Nicht-Root. Der Stand ist nicht v0.11.9 und kein v1.0.0-GO. Agent-/Worker-SQLite-Schema unverändert 6/4. Keine zusätzlichen Python-Laufzeitpakete; der optionale lesende Busadapter benötigt root-verwaltetes busctl und Systembus.

Siehe [Runtime-Plan](../../../deployment/gentoo/VM-RUNTIME-v0.11.8-r2.md) und [Manager-Vertrag](../../../deployment/gentoo/VM-MANAGER-v0.11.8-r2.md). Die tatsächlichen Testresultate stehen in `Testbericht.txt`.
