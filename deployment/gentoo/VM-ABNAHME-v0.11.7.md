# VM-Abnahme v0.11.7 – synthetische privilegierte Grenze

**NO-GO für produktive API/Worker-Ausführung und Host-Mounts.** Dieser Plan beschreibt vorbereitete, nicht durchgeführte Live-Tests. Kein Start des privilegierten Probes auf tron oder monix, auch nicht mit sudo.

## A. Offline-Zielsystem

- Ausgangscommit `aae334e2df1a5bffb8828bdc9ca8a69728b45b5c` prüfen, Git-Patch nur im sauberen Arbeitsbaum übernehmen. Download- und Release-PDF-SHA256 prüfen; bei verarbeiteter separater PDF das unveränderte Original aus dem verifizierten ZIP verwenden.
- `PYTHONPATH=src python deployment/gentoo/offline_provisioner_probe.py`: drei verifizierte synthetische Image-FDs; root_interface_enabled, mount_performed, execution_enabled müssen false sein.
- `python -m pytest -v tests/security/test_vm_provisioning.py`: 95 passed, 2 skipped. Danach `python -m coverage run --branch --source=sofia -m pytest`: 1276 passed, 16 skipped. Kernelabhängiger SO_PASSPIDFD-Skip möglich; Abweichungen prüfen. Nur Nicht-Root.
- `PYTHONPATH=src python -m sofia.integration preflight`: execution_enabled=false. Keine neuen Dienste oder Datenbankmigrationen.

## B. Separat zu genehmigende v0.11.8-Abnahme

Erforderlich: von externem Host-Controller verwaltete disposable VM mit frischer zufälliger VM-ID, Snapshot, abgeschottetem Netzwerk, keinen Host-Dateifreigaben, durchgereichten Blockgeräten, produktiven Schlüsseln oder echten Projektinhalten. Ein dokumentiertes unabhängiges Power-off/Destroy-Verfahren muss auch bei uninterruptible sleep funktionieren. Opt-in und Namespace-ID beweisen keine VM.

Vor Start muss der externe Launcher (noch zu implementieren und zu prüfen) den Gast eindeutig identifizieren, eine frische Challenge und Ticket aus dem deterministischen synthetischen Plan erzeugen, die root-eigene State-Directory `/run/sofia-provisioner` (0700) mit `ticket.json` (0400, root:root, einzelner Link) und die leeren fest definierten Staging-Verzeichnisse unter `/run/sofia-mount-probe` bereitstellen. Keine alten Journale löschen oder wiederverwenden. Der Launcher muss einen tatsächlich verbundenen AF_UNIX/SOCK_SEQPACKET-Socket mit SO_PASSCRED vor der ersten Nachricht liefern; der nicht privilegierte Sender muss als die im Ticket festgelegte UID verbinden, kein root-erzeugtes Socketpair mit nachträglichem UID-Wechsel. Der Root-Gast-Harness benötigt eine separate explizite Freigabe und beide VM-Opt-ins. Keine allgemeinen Projektimages, kein regulärer Worker-Auftrag, keine aus dem Netz gelesenen Pfade oder Befehle. Das Ticket ist eine lokale Administrator-Autorisierung, keine kryptografische menschliche Gesamtfreigabe oder Live-Fence.

Der Root-Probe ist ein einmaliger, separat gestarteter Prozess, kein Root-Dienst. Er benötigt im Gast UID 0; der kleinste Linux-Capability-Satz und isolierte Root-Laufzeit sind noch nicht abgenommen. Andere privilegierte Prozesse/Loop-Nutzer und alte Standalone-Probes müssen ausgeschlossen sein. Der kooperative Verzeichnis-Lock verhindert konkurrierende Instanzen dieses Probes, nicht absichtliche Root-Manipulation. Keine freie Wahl von Mountpfaden oder Loop-Nummern durch den Sender.

## C. Reale Tests nach separater Freigabe

| Test | Muss-Nachweis |
| --- | --- |
| C01 Kernel | ROMFS, loop-control, private Mount-Namespaces, fdinfo, Linux-Seals und ABI verfügbar |
| C02 Identitäten | Echt getrennte Gast-UIDs, SO_PEERCRED und SCM_CREDENTIALS; falscher/delegierter Peer abgewiesen |
| C03 Inhalte | Drei exakte synthetische Images, Seals und Manifest; falsche FDs/Challenge/Plan verweigert |
| C04 Namespace | Gepinnter Ursprungs-Namespace unverändert, neuer Namespace privat, keine Propagation oder Host-Mounts |
| C05 Loop | Atomare Allokation, READ_ONLY/AUTOCLEAR, Nummer, Backing-Inode, Blockbytes, Sektor; keine fremden Geräte verändern |
| C06 Mount | ROMFS ro,nosuid,nodev,noexec; vollständiger Baum, kein Alias, kein verschachtelter Mount |
| C07 Cleanup | Alle eigenen FDs geschlossen, umgekehrtes Unmount, Detach ENXIO und leere Mountziele bestätigt |
| C08 Negativpfade | EBUSY, fehlerhaftes ioctl, Mount-Fehler, fehlende Freigabenachricht, blockiertes Unmount und Peer-Abbruch |
| C09 Crash | Extern erzwungener Abbruch vor/nach MOUNTING, kein falsches CLEANED, Quarantäne, vollständige Gastvernichtung |
| C10 Host-Controller | Frisches Ticket, extern gemessene monotone Frist, Exitcode 0, Journal und externer Destroy-Nachweis; niemals nur dem Gast vertrauen |

## D. Externes Watchdog-Konzept

Host-seitiger Controller startet eine monotone Deadline **vor** Gast-Start/Session, überwacht extern genau die VM-ID und erfasst bei rechtzeitigem Ende Exitstatus, Journal und Ticket. `external_disposition` ist eine reine Entscheidungsfunktion, keine Hypervisor-Steuerung. Ein vollständiges, kanonisches CLEANED-Journal ist nur historische Gast-Evidenz. Fehlende/abweichende Evidenz, Exit ungleich 0, Deadlineüberschreitung oder unbestätigte Vernichtung führen zur Quarantäne. Der Controller muss in jedem Fall den Wegwerf-Gast verwerfen und die Vernichtung unabhängig bestätigen; bei ausbleibender Bestätigung weiter blockieren und Administrator hinzuziehen. Keine Wiederaufnahme, keine fremden Loop-Detaches, keine Host-Ressourcen bereinigen. Externe Hypervisor-Steuerung und Live-Tests sind nicht Bestandteil dieser Version.

Erst nach diesen Nachweisen folgt v0.11.9 (Live-Fencing, cgroups, Bubblewrap, Runtime-Integrität); v1.0.0 bleibt gesperrt.
