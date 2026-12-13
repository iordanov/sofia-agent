# Sofia Agent v0.11.7 – Privilegierte Provisioner-Integration

## 1 | Auftrag und Ausgangsbasis

v0.11.6 ist ausschließlich als Entwicklungsbaseline genehmigt. Keine produktive API- oder Worker-Ausführung und keine Host-Mounts. Ziel: minimale privilegierte VM-Schnittstelle, authentifizierte FD-Übergabe, exklusive Loop-Verwaltung, Namespace-Bindung, persistente Cleanup-Evidenz und externer Watchdog-Vertrag.

GitHub develop wurde lesend abgefragt: aae334e2df1a5bffb8828bdc9ca8a69728b45b5c. Alle 19 Dateien des Commits stimmen anhand ihrer Git-Blob-IDs mit dem v0.11.6-Archiv überein. Alle 17 bisherigen Release-PDF-SHA256 sind gültig. Die vom Auftraggeber auf tron gemeldete Abnahme ergab 1181 passed, 14 skipped unter Python 3.14.11; dessen lokale GPG-Ausgabe bestätigte die Signatur. Keine unabhängige GitHub-Signaturprüfung und kein Remote-Schreibzugriff.

Die Root-Grenze bleibt auf einen einmaligen synthetischen Test beschränkt. Keine generische Root-API, keine beliebigen Images, Pfade oder Befehle. Die normale Worker-Freigabe/IPC aus v0.11.6 bleibt separat und unverändert. Root im Gast ist eine Vertrauensannahme; ein kleinster effektiver Linux-Capability-Satz ist noch nicht ermittelt. Keine Datenbankschema- oder Laufzeitabhängigkeitsänderung.

| Komponente | Funktion |
| --- | --- |
| vm_provisioning.py | Synthetischer Ticket- und SCM_RIGHTS-Vertrag, unabhängige Fixtures, Cleanup-Receipt, externe Disposition. |
| vm_provisioning_journal.py | Exklusiver kooperativer Gast-Lock, root-eigenes Ticket, fsync-Journal und lesende Recovery. |
| vm_provisioner_probe.py | Separater gesperrter privilegierter Referenzpfad; reale Kernel-Syscalls nicht ausgeführt. |
| vm_mount_probe.py | Zusätzliche Loop-Nummernprüfung; bisheriger atomarer Setup-/Cleanup-Pfad. |
| offline_provisioner_probe.py | Nicht privilegierte In-Memory-Image-Prüfung; kein Mount. |
| VM-ABNAHME / Roadmap | Konkrete offene VM-Gates und versionsgebundene Planung bis v1.0.0. |

## 2 | Authentifizierte synthetische FD-Grenze

VMTicket: kanonisches JSON, Version 1, zufällige 128-Bit-VM-ID und Challenge, exakter Plan-SHA256, Nicht-Root-Sender-UID, 1–120 Sekunden, synthetic_only=true, execution_enabled=false. Der Gastadministrator stellt es unabhängig in root:root 0400 bereit. Der normale Nicht-Root-FD-Kanal wird nicht erweitert oder für Root geöffnet.

Eine vorab verbundene AF_UNIX/SOCK_SEQPACKET-Verbindung muss vom vertrauenswürdigen externen Launcher bereitgestellt werden. SO_PEERCRED bindet den verbundenen Peer; SCM_CREDENTIALS bindet jede Nachricht an denselben PID/UID/GID. Sender und Empfänger müssen jeweils die vorgegebene echte/effective UID haben. SO_PASSCRED vor der ersten Nachricht; MSG_CMSG_CLOEXEC und das bestehende Ancillary-Cleanup verhindern FD-Vererbung bzw. Leaks bei Truncation.

Die Root-Seite regeneriert ausschließlich drei kleine inerte Fixtures und ihren MountPlan; keinerlei echte Projektdateien. Einmalige Challenge, exakt drei read-only versiegelte Image-FDs, Manifest- und vollständige Byteprüfung. Keine Namespace-, Block-, Root- oder frei wählbaren FDs. Die Synthetic-Plan-Digests sind keine echten Worker-Ledger-Gesamtfreigaben. Der Root-Mount-Callback prüft die unabhängig regenerierten Fixtures nochmals. Der gewöhnliche produktive Worker ist weiterhin nicht angeschlossen.

| Nachricht | Bedeutung |
| --- | --- |
| challenge | Empfänger bestätigt exakten Plan und einmalige Challenge. |
| offer | Sender überträgt drei Image-FDs; Identität und Inhalt geprüft. |
| accepted | Empfänger hat die FDs geprüft; noch kein Mount. |
| release | Authentifizierte, exakte Freigabenachricht für synthetische Session. |
| closed | Nur nach erfolgreicher Mount-Inspektion, Cleanup und persistiertem Abschluss. In v0.11.7 ausschließlich simulierte Mount-Seite. |

## 3 | Loop-Eigentum und Namespace-Lebensdauer

Der separate Root-Harness ist standardmäßig gesperrt: zwei ausdrückliche VM-Opt-ins, exakt zwei Argumente, Linux-64-Bit-ABI, UID 0 und einzelner Thread. Er übernimmt nur einen tatsächlich verbundenen Socket-FD. Die feste State-Directory unter /run muss root:root 0700 und der Elternpfad vertrauenswürdig sein. Der gepinnte Verzeichnis-FD hält eine nichtblockierende exklusive flock-Sperre bis zum Abschluss. Die Sperre gilt nur für kooperierende neue Sessions; ein dedizierter Gast muss andere privilegierte Geräte-/Mount-Nutzer ausschließen.

LOOP_CTL_GET_FREE bestimmt genau einen Kandidaten. LOOP_CONFIGURE bindet Image-FD, 512-Byte-Sektor und READ_ONLY/AUTOCLEAR in einem Aufruf. EBUSY oder andere Fehler: kein Retry und kein fremdes Detach. Der wieder geöffnete Read-only-Block-FD wird anhand Backing-Device/Inode, Kernel-Loop-Nummer, Größe, Flags, SHA256 und Block-Sektor geprüft. Keine beliebige Gerätewahl durch den Sender. Bereits erfolgreiche Allokationen werden bis zum Cleanup gehalten.

Vor rekursiver privater Mount-Propagation muss die Namespace-ID vom gepinnten Ursprungs-FD abweichen. Jede Rolle erhält nur das feste Ziel unter /run/sofia-mount-probe; ROMFS mit ro,nosuid,nodev,noexec. Der Inspektor verifiziert Mount-Tabelle, Geräteidentität und vollständige Dateibäume aller drei Rollen und prüft nach dem letzten Scan nochmals Identitäten. Die tatsächlich sichtbaren Bäume, Loop-ioctls und Mounts wurden in dieser Version nicht live abgenommen.

| Sicherheitsgrenze | Status |
| --- | --- |
| Kernel-Namespaces und FD-Identität | Bestehende reale lesende Primitivtests + simulierte neue Mount-Kette. |
| Loop-Exklusivität | Kooperativer Gast-Lock real getestet; atomare Geräteallokation/Fehlerpfade simuliert. |
| Mount- und VFS-Flags | Offline-Inspektion; reale ROMFS-Kompatibilität ausstehend. |
| Root-Laufzeit | Vertrauenswürdiger Gast; minimale Capabilities und vollständige Runtime offen. |

## 4 | Persistenz, Cleanup und externer Watchdog

Ein exklusiv angelegtes O_EXCL/O_NOFOLLOW-Journal enthält PENDING mit Ticket-Digest, VERIFIED, MOUNTING und abschließend CLEANED mit kanonischem Receipt. Einträge werden per fsync synchronisiert, die initiale Verzeichniseintragung ebenfalls. Es gibt keine Wiederverwendung oder automatische Entfernung eines Journals. Falsche Dateiidentität, Symlink, Hardlink, Modus, Lock-Konflikt, ungültige Übergänge und unvollständiges Journal werden verweigert.

Cleanup in umgekehrter Erwerbsreihenfolge: Root-FDs schließen, Mounts normal unmounten (kein lazy/force), Loop-FDs schließen, Detach anhand ENXIO nachweisen, Mount-Tabelle und leere Staging-Ziele prüfen, empfangene Image-FDs schließen. Nur dann CLEANED. Teilfehler führen zum Abbruch; es erfolgt niemals ein pauschales Entfernen fremder Loop-Geräte. Fehlende Evidenz darf nicht als Erfolg gelten.

Der externe Controller muss außerhalb des Gastes vor Start eine monotone Deadline setzen und genau die VM-ID überwachen. Die reine external_disposition-Funktion akzeptiert vollständige, exakt ticketgebundene Gast-Evidenz nur bei rechtzeitigem Exitcode 0 und unabhängig bestätigter VM-Vernichtung. Sonst Quarantäne bzw. DISCARD_VM. Der Wegwerf-Gast wird in jedem Fall verworfen; bei uninterruptible sleep ist ein externer Power-off nötig. Kein Hypervisor-Treiber, kein gestarteter Watchdog und keine VM-Vernichtung in v0.11.7. Der Gast kann als root seine Evidenz manipulieren; keine kryptografische Attestierung oder Anti-Rollback-Garantie.

| Zustand | Folge |
| --- | --- |
| PENDING / VERIFIED / MOUNTING | Keine bestätigte Bereinigung; bei Abbruch Quarantäne. |
| CLEANED | Historische Gast-Evidenz, nicht Live-Autorität oder Ausführungserfolg. |
| VM_EVIDENCE_ACCEPTABLE | Nur mit externer Exit-/Deadline-/Destroy-Bestätigung. |
| QUARANTINE_REQUIRED | Gast verwerfen, keinen neuen Job starten; kein Host-Cleanup. |

## 5 | Reproduzierbare Validierung

Referenzumgebung: Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Unprivilegierter Gesamtlauf unter nobody: 1276 passed, 16 skipped in 21,47 s. Gezielter Lauf: 95 passed, 2 skipped in 0,32 s. 13 separat bestandene UID-/Root-Harness-Fälle (11 alte, 2 neue). Insgesamt 1289 unterschiedliche erfolgreiche Fälle, 97 neu. Drei opt-in Live-Sandbox-Tests weiterhin nicht ausgeführt; die gesamte privilegierte VM-Mount-Abnahme bleibt separat offen.

Reale neue Root/Nicht-Root-IPC mit getrennten UID 0/65534, SCM_RIGHTS, exakten Seals, Journal und simuliertem Mount-Callback. Reale Root-Journal-/Ticket-/Lock-Tests ausschließlich in temporären Verzeichnissen; fremde und falsch konfigurierte Tickets, Links, konkurrierende Locks und Wiederverwendung abgewiesen. Negative Protokoll-/Mount-Tests: falsche Challenge, vertauschte FDs, ungeeigneter FD, fehlende Freigabe, Timeout, falsche Loop-Nummer, EBUSY, falsches Gerät, fehlende Namespace-Trennung, Mount-/Detach- und Journalfehler.

Vorherige UID-/RPC-/Fence-/Vier-UID-Image- und Transportregressionen erneut bestanden. systemd-analyze verify Exit 0. Offline-Probe meldet 3 verifizierte Image-FDs, root_interface_enabled=false, mount_performed=false und execution_enabled=false. Die Coverage bezieht sich nur auf src/sofia und den Nicht-Root-Lauf, nicht auf privilegierte Syscalls. Der Root-Journal-Code wird überwiegend separat geprüft.

| Kombinierte Statement-/Branch-Coverage | Gemessen |
| --- | --- |
| Gesamter Softwarekern | 90 % (6296 Statements, 503 missed; 1932 Branches, 268 partial) |
| vm_provisioning.py | 87 % |
| vm_provisioning_journal.py | 53 % im Standardlauf; zusätzliche Root-Tests separat |
| mount_inspection.py | 90 % |
| fd_transport.py | 82 % |

## 6 | Isolierte VM-Abnahme und Grenzen

Auf tron/monix nur Offline-Probe, Standardtests, preflight und Integritätsprüfung als normaler Benutzer. Nie den Root-Probe auf dem Host starten. Keine Dienste installieren oder vorhandene Datenbanken ändern. Python 3.14.11 für diese Version muss noch durch den Auftraggeber bestätigt werden.

Die Referenzumgebung besitzt weder /dev/loop-control noch Bubblewrap oder eine bereitgestellte Wegwerf-VM. Keine Host-Mounts, kein unshare, keine Loop-Konfiguration, kein produktiver Job/API-Aufruf. Die neue Integration wurde mit realem FD-Transport, echter Authentifizierung und simulierten privilegierten Operationen geprüft. Der externe Launcher/Hypervisor-Controller und die automatische sichere VM-Provisionierung stehen aus.

Vor v0.11.8: separate ausdrückliche Freigabe für eine abgeschottete Wegwerf-VM, Gast-Snapshot und unabhängige Destroy-Überwachung. Keine echten Projektinhalte, Schlüssel, produktiven Netze, Host-Dateifreigaben oder durchgereichten Blockgeräte. Zehn definierte C01–C10-Abnahmefälle in VM-ABNAHME-v0.11.7.md; insbesondere tatsächliche ROMFS-Mount-Kompatibilität, exklusives Loop-Eigentum, vollständiges Cleanup, blockiertes Unmount und Crash/Destroy. Kein produktiver Startpfad aus diesen Nachweisen.

Technische Referenz: Linux loop(4), Unix-Sockets unix(7), recvmsg(2), Kernel-UAPI und die vorhandenen Projektverträge. https://linuxman7.org/linux/man-pages/man4/loop.4.html. Dieses Dokument ist eine Entwicklungsvalidierung, kein unabhängiger Penetrationstest oder Nachweis der Produktionsreife.

| Abnahme | Status |
| --- | --- |
| Offline-Referenz | Bestanden |
| Gentoo-Zielsystem | v0.11.7 noch ausstehend |
| Live-Mount-/Loop-Abnahme | Nicht durchgeführt |
| Externer VM-Controller | Konzept und Entscheidungsvertrag; Implementierung offen |
| Produktive API und Worker | NO-GO |

## 7 | Roadmap und v1.0.0-Freigabe

Die vom Auftraggeber bestätigte Roadmap wird als versionsgebundener Planungsvorschlag fortgeführt. 91,7 % bezeichnet nur 11 von 12 begonnenen ursprünglichen Roadmap-Meilensteinen, nicht Produktionsreife oder Restaufwand. Die 35 ursprünglichen Anforderungen und SEC01–SEC15 bleiben verbindlich; kein fixes Kalenderdatum. Release Candidate erst nach tatsächlichen Sicherheits- und Funktionsnachweisen, anschließend ausdrückliche Nutzerfreigabe.

| Version | Freigabegate |
| --- | --- |
| v0.11.7 | Synthetische privilegierte Schnittstelle, Offline-Validierung; aktueller Entwurf. |
| v0.11.8 | Reale isolierte VM-Mount-Abnahme, externer Launcher/Watchdog, Crash-/Cleanup-Nachweise. |
| v0.11.9 | Vollständige unveränderliche Runtime, Bubblewrap, Ressourcenlimits, Netzwerkisolation, Live-Fencing und sicherer Widerruf. |
| v0.12.0 | Reale kontrollierte Compiler-/Assembler-/Link-/Testaufträge, sichere Artefakte, reproduzierbarer WLA-DX-ROM-Build. |
| v0.13.0 | Separat autorisierte KI-Integration, Kontext-/Secret-Filter, Budgetgrenzen und menschliche Freigaben. |
| v0.14.0 | Reale kontrollierte Datei- und Git-Integration, Recovery, reproduzierbare Builds. |
| v1.0.0-rc1 | Vollständige MUSS-Abnahme, unabhängiges Sicherheitsreview, Gentoo-Installation, Wiederherstellung und Betriebsdokumentation. |
| v1.0.0 | Nur nach erfolgreicher Abnahme aller sicherheitskritischen Anforderungen und ausdrücklicher Freigabe. |
