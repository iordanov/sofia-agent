# Changelog

## v0.11.8-r7 RC1 · 16.12.2026

- Kontrollierter Make-Auftrag und vier Gasttests mit gebundenem Ergebnis.
- Gastwurzel, generische Werkzeugkette, Kernel ohne SIT und cgroup-Abschlussprüfung.
- Getrennte Overlay-Nachweise und automatische Auswertung der Testberichte.


## v0.11.8-r6 · RC1 · 2026-12-15

- Der Diagnosegast wartet vor dem Python-Start auf den Zufallsgenerator.
- Fünf Prozesse prüfen 62 native Module und fünf Terminalprofile. Das CPU-Limit bleibt bei acht Sekunden pro Prozess.
- Die Offline-Prüfung bindet die lokale Kopie des erfolgreichen Gastlaufs an Prüfsummen, Gastquellen und Hostbericht. Der Produktivstart bleibt gesperrt.

## v0.11.8-r5 · Offline-Entwurf

- Separater Diagnose-Init mit Kindüberwachung, CPU- und Python-Prüfung.
- Zehn reale unprivilegierte Hostfälle, zwölf Python-Tests und rein lesende cgroup-Diagnose.
- Zweifache Archivberechnung im Speicher ohne Start- oder Installationspfad.

## v0.11.8-r4 · Offline-RC1 · 2026-12-15

- D5 auf tron mit 1938 bestandenen Tests und 19 Skips bestätigt.
- D6 prüft das Kernelpaar und rekonstruiert das inaktive Initramfs im Speicher. Neun neue Tests.

## v0.11.8-r4 · Offline-Entwurf 5 · 2026-12-15

- Synthetische Prüfung der Manager-Limits und sechs Watchdog-Verläufe. 20 neue Tests.
- D4 auf tron mit 1918 bestandenen Tests und 19 Skips bestätigt.

## v0.11.8-r4 · Offline-Entwurf 4 · 2026-12-15

- Statische ELF-Erreichbarkeit, OpenSSL-Inventar und Terminfo-Basisabschnitte.
- Die Diagnosequelle prüft cr statt einer festen Spaltenzahl. 19 neue Tests.
- D3 auf tron mit 1899 bestandenen Tests und 19 Skips bestätigt.

## v0.11.8-r4 · Offline-Entwurf 3 · 2026-12-15

- Statischer CPython-Abgleich der 62 Initialisierer, vier libpython-Exporte und elf Konfigurationsfelder.
- Synthetischer Vergleich von fünf CPUID-Registern auf zwei vCPUs. 19 neue Offline-Tests.
- D2 auf tron mit 1880 bestandenen Tests und 19 Skips bestätigt.

## v0.11.8-r4 · Offline-Entwurf 2 · 2026-12-15

- Reines C-Modell für Kindprozesszustände und Zeitgrenzen mit separatem Hosttest.
- D1 auf tron mit 1880 bestandenen und 19 übersprungenen Tests bestätigt.

## v0.11.8-r4 · Offline-Entwurf 1 · 2026-12-15

- Exakte Bestandsprüfung vor und nach dem v4-Abgleich, feste QEMU-Optionen und Diagnoseplan.
- Getrennte PID-1- und Python-Quellen ohne Einbau in den Gast. 16 neue Offline-Tests.

## v0.11.8-r3 · Offline-RC1 · 2026-12-15

- Vier Testdateien setzen Sollrechte für ROMFS, Mount-Simulation und SQLite explizit. Die produktiven Prüfungen bleiben unverändert.
- Gentoo auf tron mit umask 077 und Python 3.14.11. 1.864 bestanden, 19 übersprungen, 0 Fehler.
- Gastprofil v4 unverändert. CPU, ABI, vollständige Laufzeitabhängigkeiten und Boot bleiben offen.

## v0.11.8-r3 – Prüfkandidat v4 vor RC1 – 2026-12-15

- Lesende v4-Prüfung mit festem Plan, Listenhash je Gruppe und separatem Herkunftsstatus.
- Gastkernel und Laufzeitdateien extern rekonstruiert. Keine Gastbinärdateien im Quellpaket.
- Zehn neue Regressionstests bestanden. Gesamtlauf des aktualisierten Stands offen. Keine Live-Freigabe.

## v0.11.8-r3-draft – historischer Stand 2026-12-14

- r2 als Offline-Entwicklungsbaseline freigegeben; 24 GitHub-Blobs und 21 historische interne PDF-Prüfsummen bestätigt.
- Feste deklarative Kernel-Buildpläne, Fragment-Digest, explizite Paketdateizuordnung, Kandidateninventarisierung und digestgebundenes FD-Staging mit statischer ELF- und Basisarchivprüfung.
- Synthetischer Staging-/r2-Packer-Roundtrip und CLI; 64 neue Standardtests, Referenzregression 1854 passed, 19 skipped; 16 separate UID-/Root-Harness-Fälle bestanden; Gesamtcoverage 90 %.
- Tatsächliche Gastquellen/Paketartefakte, unabhängige Builds, vollständige dynamische Closure, Gast-init und Live-Manager-/Watchdog-Abnahme fehlen. Keine VM, Host-Mounts oder produktive Ausführung.

## v0.11.8-r2-draft – 2026-12-14

- r1 einschließlich Testfix als Offline-Entwicklungsbaseline genehmigt; 20 GitHub-Blobs und 20 bisherige interne PDF-Prüfsummen bestätigt.
- Exakte Kernel-Repeat-/Headerprüfung, digestgebundenes Runtime-Manifest, deterministische Offline-Paketierung und statische ELF-DT_NEEDED-Graphprüfung.
- Lesender Systemd-Busadapter mit festem Methoden-/Property-Allowlisting, persistenter Offline-Pre-Exec-Barriere und gebundenem Watchdog-Vertrag. Keine neue Start-/Stop-Route.
- Journaltest: deterministischer Gleitkomma-Grenzfall und Deadline-Test; ursprünglicher Traceback fehlt. Keine Änderung der Controller-Deadline.
- Referenzregression 1790 passed, 19 skipped; 16 separate UID-/Root-Harness-Fälle bestanden, Gesamtcoverage 90 %. Keine VM, kein Host-Mount, keine produktive Ausführung. Reale Gast-Assets, vollständige Closure, Manager-/Watchdog-Live-Anbindung und H01–H08/C01–C10 offen.

## v0.11.8-r1-draft – 2026-12-13

- v0.11.8 als Offline-Entwicklungsbaseline genehmigt; keine Live-Freigabe.
- Striktes Gastkernel-Profil, deterministischer newc-Basisbuilder und unabhängiger Parser, ausschließlich inertem init und expliziter FD-geprüfter Staging-Inventarliste.
- Lesende Host-Runtime-Diagnose, cgroup-v2-Identität und Snapshotprüfung, systemd-Plan für exklusiven Parent-Slice und unabhängige Watchdog-Entscheidung. Exklusiver fsync-Vorabclaim, Binding-Journal mit unabhängigem Digest und rein historischer Recovery.
- 1624 Standardtests bestanden, 18 Skips; 15 separate UID-/Root-Harness-Fälle erneut bestanden. 206 neue Standardtests, 90 % kombinierte Gesamtcoverage. Kein QEMU-Start, kein cgroup-Schreibzugriff, kein Mount, keine neuen produktiven Routen. Vollständige Runtime und tatsächliche H01–H08/C01–C10-Gates bleiben offen.

## v0.11.8-draft – 2026-12-13

- v0.11.7 als Entwicklungsbaseline genehmigt; 20 GitHub-Blobs und 18 bisherige PDF-Prüfsummen bestätigt.
- Kanonischer externer VM-Vertrag, deterministischer newc-Overlay mit separatem Parser, versiegelte Kernel-/Initrd-FDs, festes QEMU-TCG-Profil und hart gesperrter Prozessadapter.
- Gast-Launcher mit echten getrennten Root-/Nicht-Root-IPC-Prüfungen, vier festgelegte synthetische Szenarien und vorbereitete Crash-Hooks; Live-Gaststart hart gesperrt.
- Host-seitiger pidfd-Watchdog mit begrenzter Ausgabe; externe Disposition und exklusives fsync-Journal einschließlich separater serieller Evidenz, ausschließlich simulierte Controller-Integration. Kein automatischer Retry.
- 1418 Standardtests, 18 Skips; 15 UID-/Root-Harness-Fälle separat bestanden (144 neue unterschiedliche Fälle). Kein QEMU-/VM-Start, keine Host-Mounts oder produktive Ausführung.

## v0.11.7-draft – 2026-12-13

- v0.11.6 als Entwicklungsbaseline genehmigt; 19 GitHub-Blobs und 17 bisherige PDF-Prüfsummen identisch bzw. gültig.
- Separates synthetisches Root/Nicht-Root-SCM_RIGHTS-Protokoll mit Ticket, Challenge, festem Plan, drei versiegelten Images und vollständiger FD-Prüfung; keine allgemeine privilegierte Route.
- Standardmäßig gesperrter VM-Provisioner: kooperativer exklusiver Lock, atomare Loop-Konfiguration mit zusätzlicher Nummernprüfung, Namespace-/Mount-/Baumprüfung, Cleanup in umgekehrter Reihenfolge.
- Exklusives fsync-Journal und unabhängiger externer Dispositionsvertrag; keine automatische Wiederaufnahme und kein Hypervisor-Aufruf.
- 1276 Standardtests, 16 Skips; 13 UID-/Root-Harness-Fälle separat bestanden (97 neue unterschiedliche Fälle). Reale Root/Nicht-Root-IPC und Lock/Journale in temporären Verzeichnissen; Mount/Loop nur simuliert.

## v0.11.6-draft – 2026-12-13

- v0.11.5 einschließlich Testfix als Entwicklungsbaseline freigegeben; produktive Ausführung gesperrt.
- Getrennter Offline-FD-Kanal: SOCK_SEQPACKET, SCM_RIGHTS, SO_PEERCRED und SCM_CREDENTIALS, einmalige Challenge, exakt drei read-only versiegelte Images, keine Mount-Berechtigung.
- Worker prüft Gesamtfreigabe vor und nach ACK; unabhängiger Empfänger verifiziert lokal vorgegebenen Plan und tatsächliche Bytes. Vier-UID-Test mit echter Freigabe und Transport.
- Exklusives fsync-Journal, kein Replay nach unklarer Antwort, monotones Zeitlimit und separater pidfd-Kindprozess-Watchdog; unvollständiges Journal bleibt in Quarantäne.
- 1181 Standardtests, 14 Skips; 11 UID-Harness-Fälle separat bestanden (58 neue unterschiedliche Tests insgesamt). Keine Host-Mounts, kein Live-Worker.

## v0.11.5-draft – 2026-12-13

- v0.11.4 als Entwicklungsbaseline freigegeben; produktive Ausführung gesperrt.
- Kanonischer Mount-Plan aus Image-Review, feste VM-Ziele, read-only FD-Pinning, aktuelle Freigabeprüfung vor und nach Inspektion.
- Read-only Kernel-Inspektion von Namespace, mountinfo, fdinfo, Loop-Status, Blockbytes, VFS-Flags und vollständigem sichtbarem Baum.
- Getrennter synthetischer Wegwerf-VM-Harness mit expliziter Sperre, privatem Namespace, atomarem Loop-Setup, read-only/noexec-Mount und umgekehrtem Cleanup; privilegierter Pfad noch nicht ausgeführt.
- 1124 Standardtests, 13 Skips; 10 zusätzliche UID-Regressionsfälle separat bestanden. 122 neue Standardtests; produktive Abnahme bleibt NO-GO.

## v0.11.4-draft – 2026-12-13

- v0.11.3 als Entwicklungsbaseline freigegeben; produktive API-/Worker-Ausführung gesperrt.
- Deterministische echte ROMFS-Format-Abbilder aus versiegelten Dateibäumen; unabhängiger begrenzter Parser prüft vollständige Struktur, Inhalte, Header, Prüfsummen und Padding. Keine externen Builder oder Mounts.
- Kernel-sealed memfd-Images mit read-only Descriptor-Pinning, vollständigem SHA256 und exakter physischer Review-Bindung für Snapshot, Rootfs und Launcher-Inventar.
- Worker-Schema v4: explizite Imagepflicht bei neuer synchronisierter Projektregistrierung, kein Rückfall auf ältere Review-Pfade; alte Receipts bleiben historisch, keine automatische Aufwertung.
- Tatsächlicher Drei-UID-IPC-Test mit Image-Review, Gesamtfreigabe, erneut erzeugten und gepinnten Image-Bytes, Antwortverlust und Widerruf. Keine Ausführung.
- ROMFS ist ein beschränktes Referenzprofil; SquashFS/dm-verity, Kernel-Mount-Abnahme, vollständige Host-Runtime-Attestation und Live-Fencing stehen aus.

## v0.11.3-draft – 2026-12-13

- v0.11.2 als Entwicklungsbaseline freigegeben; produktive API-/Worker-Ausführung gesperrt.
- Agent-Schema v6: Fence-Outbox, persistente ACKs und an den regulären Dispatch-Claim gebundene Offline-Zulassungsnachweise.
- Worker-Schema v3: explizite projektbezogene Synchronisation, unabhängige Operator-UID, atomare Gesamtfreigabe und kombinierte historische Receipts. Legacy-Zulassung/Widerruf für registrierte Projekte gesperrt.
- Separates authentifiziertes Unix-Protokoll; exakte ACK-Wiederholung im selben Guard, neuer Fence nach Guard-Verlust, reine historische Inspektion nach Zulassungsantwortverlust.
- Normalisierte versiegelte PAX-Archive als Eingaben für spätere Image-Erstellung, noch nicht mountbar; kein Prozessstart.
- 930 Standardtests bestanden, 12 Skips; alle 9 UID-Harness-Fälle bestanden (939 unterschiedliche Fälle, 65 neue), darunter der neue echte Drei-UID-End-to-End-Test mit injiziertem Antwortverlust. Produktive Abnahme bleibt NO-GO.

## v0.11.2-draft – 2026-12-13

- v0.11.1 als Entwicklungsbaseline freigegeben; produktive API-/Worker-Ausführung gesperrt.
- Vollständige begrenzte Verzeichnis-/Dateiinventare, FD-basierte Erfassung mit openat2, Kernel-memfd-Seals einschließlich Noexec, read-only Offline-Export mit Rückprüfung.
- Physische Toolchain-/Snapshot- und Launcher-Manifeste, separat digestgebundene PhysicalReview der exakten geplanten Sandbox-Konfiguration.
- Separates Worker-Ledger Schema 2: atomare Registrierung beider Freigaben, Recheck des aktuellen Fence und der Review; Migration v1 ohne Aufwertung alter Claims.
- 866 unprivilegierte Standardtests und 8 ergänzende UID-Fälle bestanden; 82 neue Tests, 3 Live-Sandbox-Tests nicht ausgeführt. Kein echter Build, kein Live-Mount, keine produktive Freigabe.

## v0.11.1-draft – 2026-12-13

- Separater JobBinding-Vertrag: Aktionsprofil, Intent, konsumierte fachliche Freigabe, Snapshot und Revision, Toolchain- und Sandbox-Deskriptoren, Ressourcen, Epoch und Fence.
- Eigenständige Worker-SQLite-Datenbank (Schema 1), vertrauenswürdige lokale Gesamtfreigabe, monotone Fences, dauerhaft einmalige Grants/Claims und historische Zulassungsnachweise.
- Authentifizierte separate Unix-IPC für Offline-Zulassung, Inspektion und reine Fence-Widerrufe; keine Provisionierung über RPC, kein Job-Start.
- 784 Standardtests bestanden, 8 ergänzende UID-Harness-Fälle bestanden, 3 Live-Sandbox-Tests nicht ausgeführt. Keine produktive Ausführung oder Dienstinstallation.

## v0.11.0-draft – 2026-12-13

- v0.10.0 als Entwicklungsbaseline freigegeben; produktive API-/Worker-Ausführung bleibt gesperrt.
- SQLite-Migration v5: dauerhafte RPC-Nonce-Ansprüche pro authentifizierter UID vor zustandsveränderndem Dispatch; Replay und fehlende Speicherung verweigern. Keine Exactly-once-Garantie; kein automatisches Pruning.
- JSON-Nesting-, Knotenzahl-, Unicode- und Integer-Grenzen; ausschließlich kanonische absolute Socket-/Konfigurationspfade; deaktivierte RPC-Routen vor Claim abweisen.
- Architektur-, Protokoll-, CLI-, Health- und Replay-Tests einschließlich realem Neustart mit separaten UIDs.
- 717 unprivilegierte Standardtests plus sechs getrennte UID-Harness-Fälle bestanden; drei Live-VM-Tests weiterhin offen. SRS-/ARCH-Abnahmematrix ergänzt; kein produktiver Release freigegeben.

## v0.10.0-draft – 2026-12-13

- Strikter Offline-Composition-Root, Unix-Peer-Authentifizierung und explizite CLI/RPC-DTOs; keine dynamischen Routen.
- SQLite-Schema v4 mit unveränderlicher Konfigurationsbindung, Dienstsperre, Restart-Recovery und Freigabe-/Pin-Vorprüfung.
- Getrennte Health-IPC über tatsächliche UID-Prüfung; keine Worker-Auftragsausführung, kein Live-API-Backend.
- Statische systemd-Entwürfe mit lokalen Sockets und restriktiven Laufzeitgrenzen, nicht installiert.
- 650 Standardtests unprivilegiert bestanden, 5 zusätzliche Root-Harness-Fälle bestanden (Dienste nicht Root), 3 Live-Sandbox-Tests nicht ausgeführt.

## v0.9.0-draft – 2026-12-13

- Virtueller SQLite-Workspace, Migration v3, SHA256-Snapshots, bindende Datei-Replacements, projektbezogene Pins und monotone Revisionen.
- Autorisierte Änderungen/Restore, atomare Dispatch-Ansprüche, Berichte und beobachtete Ergebnisse; bestehende Replay-/Recovery-Grenzen beibehalten.
- Build-/Test-/Git-Vorschauen mit SKIP, kein Prozessstart, keine echten Git-Commits, kein Host-Schreibzugriff; produktive API/Worker weiterhin gesperrt.
- Regressionen und neue Unit-/Integrationstests; Live-VM-Abnahme weiterhin offen.

## v0.8.0-draft – 2026-12-13

- v0.7.0 als Entwicklungsbaseline freigegeben (GitHub develop 07c4cca), ohne produktive API-/Worker-Freigabe.
- SQLite-Adapter, kanonischer JSON-Codec, Migrationen v1/v2, projektgebundene Repositories, Budget-Ledger und persistente Dispatch-/Beobachtungsnachweise.
- Prozessübergreifende Projektsperren, lokales Fencing, Recovery-Scan, Audit, geschütztes Projektwissen und quarantänisierte Backup-/Restore-Kopien.
- Reale Datenbank-, Prozessabsturz- und Negativtests. Keine produktive Komposition, keine Live-API-/Worker-Ausführung.

## v0.7.0-draft – 2026-12-13

- v0.6.0 als Entwicklungsbaseline freigegeben, ausdrücklich ohne produktive Worker-Freigabe.
- Kontrollierter ModelProvider, OpenAI Responses API / strikte JSON-Ausgabe, administrativer Aktionskatalog, alternativer Backend-Vertrag, TLS-Transport standardmäßig deaktiviert.
- Transaktionale Einmal-Versandfreigabe, Token-/Kostenschätzung, Abrechnung bekannter abgelehnter Antworten und Sperre bei unbekanntem Verbrauch.
- Nur simulierte Provider-Vertragstests; kein echter API-Aufruf, keine produktive Komposition.

## v0.6.0-draft – 2026-12-13

- v0.5.0 als Entwicklungsbaseline freigegeben; Linux-Adapter mit openat2 und SO_PEERCRED ergänzt.
- Experimenteller Worker mit strikt vorbereiteter Bubblewrap-/cgroup-v2-Konfiguration, begrenzter Ausgabe und fail-closed Cleanup.
- Neue Linux-Negativtests, optionale VM-Prüfungen und Gentoo-Provisionierungsvertrag. Keine produktive Ausführung oder Installation.

## v0.5.0-draft – 2026-12-13

- v0.4.0 als Entwicklungsbaseline freigegeben (GitHub develop 0ece1c9).
- Strikte Security Engine mit Rollen, Authentifizierungsvertrag, Pfad-/Profil-/Befehls-Allowlist und konservativem Kontextfilter.
- Zentrale Prüfung vor Annahme eines Plans, beim Dispatch und an den simulierten Adaptergrenzen; Replay- und Ablaufprüfungen, typisierte Security-Audit-Ereignisse.
- 230 lokale Tests bestanden (120 Regression, 110 neu). Keine produktive Ausführung, keine echte Authentifizierung oder Betriebssystem-Isolation.

## v0.4.0-draft – 2026-12-13

- v0.3.0 als Entwicklungsbaseline übernommen (GitHub develop 9c4e203).
- Application-Ports, Task-, Approval-, Planning-, Recovery-, Projekt- und Memory-Service, Dispatcher, Build-/Test-Fassade und Test-Composition-Root implementiert.
- Transaktionale Fake-Adapter, Intent-/Audit-Bindung, Budgetreservierung und Recovery ohne Replay geprüft.
- Ausschließlich simulierte Ausführung; produktive Security Engine, Linux-, Modell- und Persistenzadapter bleiben offen.

## v0.3.0-draft – 2026-12-13

- Pure Domain Model: typisierte IDs, Value Objects, Plan-DAG, Action-Payloads, Task- und Action-Zustände, Policy, Approval, Intent/Recovery, Resultate und Budget.
- 56 lokale Unit-Tests bestanden; 100 % gemessene Anweisungs- und Zweigabdeckung des Domain-Packages.
- Domain-Dokumentation, RTM und Testprotokoll ergänzt.
- Keine produktiven Adapter, OS-Isolation oder Server-/Systemtests.

## v0.2.0-draft – 2026-12-13

- ARCH01–ARCH15 als Architekturentwurf dokumentiert; 35 Anforderungen zugeordnet.
- PDF, Markdown und Diagrammquellen ergänzt.
- Keine produktive Implementierung oder Agententests.

## v0.1.0-draft – 2026-12-13

- Anforderungsspezifikation mit funktionalen und nichtfunktionalen Anforderungen, 15 Use-Cases, RTM und Abnahmeplanung als PDF übernommen.
- Initiale Repository-Struktur und Sicherheitsgrundsätze angelegt.
- Keine produktive Implementierung, keine Agententests, keine Serverinstallation.
