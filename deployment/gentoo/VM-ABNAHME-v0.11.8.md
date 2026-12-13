# VM-Abnahme v0.11.8 – vorbereitet, Live-Abnahme offen

**NO-GO für produktive API/Worker-Ausführung und Host-Mounts.** v0.11.8 ist eine Offline-Entwicklungsstufe. Es wurde keine VM gestartet. Weder `LIVE_VM_ENABLED` noch `LIVE_GUEST_ENABLED` dürfen in dieser Version aktiviert werden. Keine privilegierten Probes auf tron oder monix, auch nicht mit sudo.

## A. Offline-Zielsystem

1. Ausgangscommit `3ed1aa26ec543131792aa131e422b9a4816da0f8` prüfen, Git-Patch nur im sauberen Arbeitsbaum übernehmen. Download- und Release-PDF-SHA256 prüfen; bei verarbeiteter separater PDF das unveränderte Original aus dem verifizierten ZIP verwenden.
2. `PYTHONPATH=src python deployment/gentoo/offline_vm_acceptance_probe.py`: deterministischer Source-Overlay verifiziert, Boot-FD-Bindung verifiziert; `boot_assets_real`, `vm_started`, `mount_performed`, `live_enabled`, `execution_enabled` müssen false sein. `qemu_present` ist eine reine Verfügbarkeitsinformation.
3. `python -m pytest -v tests/security/test_vm_acceptance.py`: Referenz 142 passed, 2 skipped. Danach `python -m coverage run --branch --source=sofia -m pytest`: Referenz 1418 passed, 18 skipped. Kernel-/Referenzprogramm-abhängige Skips möglich; Abweichungen prüfen. Nur Nicht-Root.
4. `PYTHONPATH=src python -m sofia.integration preflight`: execution_enabled=false. Keine neuen Dienste, keine Datenbankmigration, keine Hypervisor-Installation.

## B. Abnahmeumgebung und externe Freigabe

Das feste QEMU-x86_64-TCG-Profil verwendet q35, zwei vCPUs, 1024 MiB RAM, kein Netz, kein Disk-Image, keine Shares oder Passthrough-Geräte, keine Konsole außer begrenzter serieller Ausgabe, kein Monitor und kein Reboot. Seccomp-Optionen müssen unterstützt werden. Die Host-Runtime (QEMU-Binary, Loader, Bibliotheken, Firmware und Konfiguration) sowie die vollständige Gast-Kernel-/Initramfs-Basis müssen unabhängig geprüft und digestgebunden bereitgestellt werden. Siehe VM-RUNTIME-v0.11.8.md. Kein Boot von beliebigen eingereichten Assets. Ein Boot-Hash ist keine Provenienz- oder Sicherheitsattestierung. Der Source-Overlay ersetzt keine vollständige bootfähige Basis.

Vor späterem Live-Go: separate ausdrückliche Nutzerfreigabe für genau die synthetische VM und die vier Testfälle; vollständige Überprüfung und Freigabe der Boot-Asset-Digests sowie des Startprofils durch den unabhängigen Operator. Kein allgemeiner Root-Dienst. Separater Host-Service/Cgroup mit unabhängiger monotoner Deadline und Kill-/Destroy-Überwachung auch bei Controller-Absturz; eindeutiger VM-Prozess und keine fremden Prozesse/Devices. Erst danach Änderung der beiden harten Gates in einer separat geprüften Version. In v0.11.8 ist `launch_live` nicht mit dem simulierten Controller verbunden. Die externe Vernichtungsbestätigung ist ausschließlich eine Testeingabe, kein realer Hypervisor-Nachweis.

## C. Vier reproduzierbar vorbereitete Sitzungen

Jede Sitzung mit eigener zufälliger VM-ID/Challenge, neuem Ticket, eigener frischer Gast-RAM-Umgebung und neuem Host-Journal. Kein Wiederverwenden, kein automatisches Wiederholen. Guest-Launcher bereitet die privaten Root-Verzeichnisse und den lokalen Unix-Sequenced-Packet-Kanal vor. Der Root-Server bindet und akzeptiert den Socket in demselben Prozess; der Launcher startet erst nach Readiness den separaten UID/GID-65534-Sender. Beide erzeugen unabhängig exakt die drei synthetischen Images. Root-Probe und Senderstatus werden getrennt erfasst. Kein Projektmaterial.

| Szenario | Erwartung nach späterer Live-Abnahme |
| --- | --- |
| normal | Tatsächliche ROMFS-Mounts, Namespace-/Loop-/Block-/Dateibaum-Prüfung, umgekehrtes Cleanup; Root/Sender Exit 0, exakt vier Journalzustände bis CLEANED; vollständiges Receipt. |
| disconnect | Echter Socket-Abbruch nach VERIFIED vor release, Root Exit 2, Sender Exit 0, Journal nur PENDING/VERIFIED; kein Mount-Callback. |
| crash-before-mount | Nach persistiertem MOUNTING vor jedem Mount-Aufruf Fault-Marker + SIGKILL des Root-Kindprozesses; Root -9, Sender 2, kein CLEANED. |
| crash-after-first-mount | Erst nach tatsächlich erfolgreichem erstem ROMFS-Mount Fault-Marker + SIGKILL des Root-Kindprozesses; Root -9, Sender 2, kein CLEANED. Kein falscher normaler Cleanup-Erfolg; ganze VM verwerfen. |

Die Crash-Hooks sind implementiert, wurden nur mit simuliertem Kernel getestet. Inert-Kindprozess-SIGKILL des Host-Watchdogs wurde tatsächlich getestet. Die zwei echten Gast-IPC-Tests verwenden temporäre Verzeichnisse und simulierte Mount-Beobachtung bzw. echten Disconnect. Keine Aussage über Live-Loop-Autoclear nach Gastabsturz.

## D. C01–C10: weiterhin erforderliche tatsächliche Kernel-/Host-Nachweise

| Test | Nachweis/Gate |
| --- | --- |
| C01 Kernel | Gastkernel: ROMFS, loop-control, private Mount-Namespaces, fdinfo, Linux-Seals und ABI verfügbar. |
| C02 Identitäten | Reale separate Gast-UIDs, SO_PEERCRED und SCM_CREDENTIALS; falscher/delegierter Peer abgewiesen. |
| C03 Inhalte | Drei exakte synthetische Images, Seals und Manifest; falsche FDs/Challenge/Plan verweigert. |
| C04 Namespace | Gepinnter Ursprungs-Namespace unverändert, neuer Namespace privat, keine Propagation oder Host-Mounts. |
| C05 Loop | Atomare Allokation, READ_ONLY/AUTOCLEAR, Nummer, Backing-Inode, Blockbytes, Sektor; keine fremden Geräte ändern. |
| C06 Mount | ROMFS ro,nosuid,nodev,noexec; vollständiger Baum, kein Alias, kein verschachtelter Mount. |
| C07 Cleanup | Eigene FDs geschlossen, umgekehrtes Unmount, Detach ENXIO und leere Mountziele bestätigt. |
| C08 Negativpfade | EBUSY, ioctl-/Mount-Fehler, blockiertes Unmount und Peer-Abbruch. Disconnect vorbereitet; weitere gezielte Kernel-Fault-Fixtures noch separat einrichten. |
| C09 Crash | Vor/nach tatsächlichem ersten Mount getrennte Crashfälle, keine falsche CLEANED-Evidenz; externe VM-Vernichtung. |
| C10 Host-Controller | Frische Identität und Ticket, unabhängige monotone Frist, unveränderte serial-Evidenz, tatsächlicher Hypervisor-Exit und nachweislich vollständige VM-Vernichtung. |

## E. Evidenz und Entscheidung

Der Host-Watchdog beobachtet einen eigenen direkten Kindprozess mit pidfd und begrenzter Ausgabe (256 KiB), beendet ihn bei Deadline oder Overflow und versucht ihn zu reapen. Kein fremder PID-Kill, keine automatische Wiederholung. Noch kein unabhängiger Host-Service gegen Controller-Absturz oder Nachfahren; der Watchdog allein beweist keine vollständige Vernichtung. Der simulierte Host-Controller legt vor jedem Adapter-Aufruf einen exklusiven fsync-Claim an, schreibt separat die begrenzten Serial-Bytes und dann den Terminal-Nachweis. Recovery prüft die exakte Bindung, Dateimodi, Digest und neu die Guest-Evidenz; unvollständige/abweichende Journale führen zur Quarantäne. Die Daten gehören einem vertrauenswürdigen Host-Controller (kein Schutz gegen dessen eigenen UID/root oder vollständigen Rollback).

Die serielle Gast-Evidenz ist nur eine Gastbehauptung; tatsächlicher QEMU-Exit, Dauer und Vernichtung müssen getrennt vom Gast beobachtet werden. Normale CLEANED-Evidenz darf in den Crashfällen nicht vorkommen. Eine erwartete negative Evidenz bedeutet nur, dass der Testfall erwartungsgemäß fehlgeschlagen ist, nicht erfolgreicher Cleanup. Jede VM verwerfen, bei ausbleibender Vernichtungsbestätigung blockieren. Der getestete Controller liefert ausschließlich SIMULATED_ACCEPTABLE oder QUARANTINE_REQUIRED, keine produktive Autorisierung.

v0.11.8 ist erst nach echter separat genehmigter C01–C10-Abnahme abgeschlossen. Kein Übergang zu v0.11.9 als vermeintlich abgenommener Live-Worker ohne diese Nachweise.
