# Sofia Agent v0.11.6 – Authentifizierte FD-Übergabe und VM-Abnahme

## 1 | Auftrag und Ausgangsbasis

v0.11.5 einschließlich Testfix wurde als Entwicklungsbaseline genehmigt. Keine produktive API- oder Worker-Ausführung, keine Host-Mounts. Ziel: authentifizierter SCM_RIGHTS-Transport, getrennter Provisioner, FD-Lebensdauer, Watchdog, Recovery und Vorbereitung einer isolierten VM-Abnahme.

GitHub develop wurde lesend abgefragt: 8ee7d26193a9576ee2969f69d643e9a4105c4259. Der rekonstruierte ZIP-Stand plus Python-3.14-Testfix stimmt mit allen 19 zuvor am selben unveränderlichen Commit abgerufenen GitHub-Blob-IDs überein. Alle 16 bisherigen PDF-Prüfsummen sind gültig. Kein vollständiger GitHub-Klon; keine Änderung am Remote. Der Auftraggeber meldete auf tron 1124 passed, 13 skipped unter Python 3.14.11.

Entscheidung: Ein getrennter, strikt nicht privilegierter Empfangsprozess ist die neue Sicherheitsgrenze. Der vorhandene privilegierte synthetische VM-Harness bleibt separat und nicht mit dem FD-Protokoll verbunden. Es gibt keine neue produktive Start- oder Mount-Autorität. Agent-Schema v6 und Worker-Schema v4 bleiben unverändert; keine neuen Python-Laufzeitabhängigkeiten.

| Komponente | Funktion |
| --- | --- |
| fd_transport.py | Begrenztes Unix-SOCK_SEQPACKET-Protokoll, Kernel-Credentials, SCM_RIGHTS, CLOEXEC, Ancillary-Cleanup. |
| fd_handoff.py | Worker-Gesamtfreigabe, lokaler MountPlan, Challenge, drei Image-FDs, erneute Prüfung, Abschluss-ACK. |
| handoff_journal.py | Exklusive lokale Sitzungsakte, fsync, Recovery ohne Replay. |
| handoff_watchdog.py | Bereits gestartetes eigenes Nicht-Root-Kind, pidfd, Timeout und Quarantäne. |
| VM-ABNAHME-v0.11.6.md | Getrennte Offline-, synthetische VM- und noch offene Integrations-Gates. |

## 2 | Authentifizierter Transport

Beide Endpunkte aktivieren SO_PASSCRED vor der ersten Nachricht. Der verbundene AF_UNIX/SOCK_SEQPACKET-Socket muss eine konfigurierte andere Nicht-Root-UID über SO_PEERCRED ausweisen. Jede einzelne Nachricht muss dieselben PID-, UID- und GID-Werte über SCM_CREDENTIALS aufweisen. Der Worker verweigert zusätzlich Agent-UID und registrierte Operator-UIDs als Empfänger. Eine an einen anderen Prozess weitergereichte Verbindung kann die ursprüngliche Identität nicht ohne Weiteres übernehmen. Root und vertrauenswürdiger Code derselben UID bleiben im TCB.

Ein Paket enthält höchstens 4096 kanonische JSON-Bytes. Alle Nachrichten enthalten Version 1, festen Nachrichtentyp, SHA256 des MountPlan, einmalige 128-Bit-Challenge und execution_enabled=false. Nur offer enthält genau drei SCM_RIGHTS-FDs; sämtliche anderen Nachrichten enthalten keine FDs. Keine Pfade, Kommandos, Mount-Operationen oder frei wählbare Geräte in der Nachricht.

recvmsg mit MSG_CMSG_CLOEXEC setzt atomar close-on-exec. Empfänger sammelt alle tatsächlich gelieferten Deskriptoren vor Prüfung von MSG_TRUNC/MSG_CTRUNC, Anzahl und Credentials. Unzulässige oder abgeschnittene Ancillary-Daten werden abgewiesen; alle installierten FDs einschließlich unerwarteter SCM_PIDFD werden geschlossen. Der Kernel verwirft nicht in den Ancillary-Puffer passende SCM_RIGHTS-FDs. Keine automatische Wiederholung.

| Nachricht | Bedeutung |
| --- | --- |
| challenge (Empfänger) | Frischer Token, exakter lokal bereitgestellter Plan. |
| offer (Worker) | Drei geprüfte read-only Images: Snapshot, Rootfs, Launcher. |
| accepted (Empfänger) | Erneut verifizierte Bytes und dauerhaftes VERIFIED-Journal; keine Mount-Erlaubnis. |
| release (Worker) | Nach erneuter Prüfung der aktuellen Gesamtfreigabe. Keine Ausführung. |
| closed (Empfänger) | Eigene FDs geschlossen, terminales Journal fsync; nur historischer Offline-Nachweis. |

## 3 | Freigabe und FD-Lebensdauer

offer_approved verlangt den exakten WorkerFenceService und dessen lokale Worker-UID. Er erzeugt den kanonischen MountPlan aus der physischen Review. Nach Challenge prüft und pinnt der Worker die aktuelle unabhängige Gesamtfreigabe im bestehenden Ledger. Nach accepted wird die Freigabe mit einem zweiten Pin erneut geprüft. Bei Widerruf, Fehler oder Antwortverlust wird der Socket geschlossen. Keine erneute offer-Nachricht und kein Mount.

receive_offline erhält den Plan und alle drei versiegelten Referenzbäume separat vom vertrauenswürdigen Aufrufer, nicht aus der angebotenen Nachricht. Für jede Rolle werden Manifest-Digest, SHA256, exakte Image-Größe, lesbarer read-only FD, FD_CLOEXEC, Kernel-Seals und der vollständige unabhängige ROMFS-Parser geprüft. Die drei Device/Inode-Paare müssen verschieden sein. Kein Blockgerät, Namespace- oder Root-FD wird übernommen.

Die empfangenen FDs gehören ausschließlich der einen Sitzung; sie werden nicht an Anwendungscode zurückgegeben. Auf Release, EOF, Timeout oder Ausnahme werden alle eigenen FD-Kopien genau einmal geschlossen. Der Sender behält nur seine eigenen Referenzen, die durch den bestehenden PinnedImages-Kontext geschlossen werden. Der absolute monotone Deadline-Bereich beträgt 1 bis 120 Sekunden; er begrenzt Socket-Wartezeit und wird vor/nach der Prüfung kontrolliert, kann blockierende Kernel-IO aber nicht selbst präemptieren.

Der Vier-UID-Test erweitert den früheren Image-End-to-End-Harness: Agent, Worker, unabhängiger Operator und Empfänger (alle Nicht-Root). Eine vertrauenswürdige Testinstanz schreibt nach der Operator-Freigabe den aus der geprüften Review abgeleiteten Plan als root-owned read-only Datei. Der Empfänger rekonstruiert die Referenzbäume selbst, ohne Ledger-Zugriff. Der Worker überträgt die tatsächlich gepinnten Images; der Empfänger prüft und schließt sie. Kein Mount oder Programmstart.

| Grenze | Nachweis |
| --- | --- |
| Peer-Identität | Echte getrennte UIDs und per-message Credentials; lokale Konten, keine kryptografische Personenidentität. |
| Freigabe | Aktueller Ledger vor/nach ACK, separater vertrauenswürdiger Plan; kein kontinuierliches Live-Fencing. |
| Keine Privilegien | Empfänger explizit Nicht-Root; keine Verbindung zum privilegierten VM-Harness. |

## 4 | Journal, Watchdog und Recovery

HandoffJournal verlangt ein privates 0700-Verzeichnis mit vertrauenswürdigen Vorfahren und eine exklusiv neu erzeugte 0600-Datei handoff.jsonl (O_EXCL, O_NOFOLLOW, CLOEXEC). Der PENDING-Header bindet Plan, Challenge, Worker-UID, Empfänger-UID und Empfänger-PID. Jeder Zustandsübergang wird kanonisch geschrieben und mit fsync bestätigt; die Verzeichniseintragung wird ebenfalls synchronisiert. Keine Änderung der vorhandenen SQLite-Schemata.

Recovery ist rein lesend. Fehlende Evidenz, falscher Besitzer/Modus, beschädigte Daten, unvollständiges PENDING/VERIFIED-Journal oder nicht passende Sitzungsbindung gelten nicht als bestätigtes Cleanup. Ein bestehendes Journal darf nicht wiederverwendet werden. Es gibt keine automatische Löschung, keine Wiederaufnahme eines alten Fences und keine automatische Bereinigung fremder Ressourcen. Schreibfehler und sonstige Ablehnungen bleiben konservativ unbestätigt.

Der eigenständige Watchdog akzeptiert ausschließlich ein bereits gestartetes, eigenes Popen-Kindobjekt eines vertrauenswürdigen Nicht-Root-Aufrufers. Er öffnet pidfd, wartet begrenzt und signalisiert bei Timeout nur diesem gepinnten Prozess SIGKILL. Danach begrenztes Reaping. Plan-Digest, vorab generierte Challenge und tatsächliche Kind-PID müssen zum Journal passen. Ein altes Terminal-Journal kann nicht für ein anderes Kind als Cleanup-Bestätigung dienen. Kein fremder PID-Aufruf, keine Prozessgruppen-/cgroup-Beendigung oder automatische Prozessanlage.

Der tatsächliche Test tötet einen inerten Kindprozess nach persistiertem VERIFIED-Zustand und bestätigt QUARANTINE_REQUIRED. Das Journal bleibt erhalten. Der Normalfall eines beendeten Kindes mit passendem Journal ist ebenfalls geprüft. Das ist keine Garantie gegen uninterruptible sleep, keine Aussage über Kindeskinder und kein Mount-/Loop-Cleanup-Nachweis.

| Journalzustand | Interpretation |
| --- | --- |
| PENDING | Vor Empfang; noch keine verifizierte FD-Übergabe. |
| VERIFIED | Image-Prüfung abgeschlossen, FDs möglicherweise noch gehalten. |
| RELEASED / DISCONNECTED / TIMEOUT | Lokale FD-Schließung bestätigt, soweit terminaler Eintrag gültig und zur Sitzung passend. |
| QUARANTINE_REQUIRED | Keine automatische Fortsetzung; Evidenz sichern und gegebenenfalls Gast verwerfen. |

## 5 | Validierungsnachweise

Referenzumgebung: Linux 6.18.64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2. Nicht-Root-Gesamtlauf unter nobody: 1181 passed, 14 skipped in 20,72 s. Davon 57 neue Standardfälle. Gezielter Lauf: 57 passed, 1 skipped in 5,95 s. Elf ergänzende UID-Harness-Fälle separat bestanden, darunter ein neuer echter Zwei-UID-FD-Test und der erweiterte frühere Image-Harness mit vier UIDs. Insgesamt 1192 unterschiedliche erfolgreiche Fälle; 58 neue. Nur drei bisherige opt-in Live-Sandbox-Tests nicht ausgeführt; die neue Mount-Abnahme ist separat offen.

Echte Kerneltests: SCM_RIGHTS, SO_PEERCRED, per-message SCM_CREDENTIALS, CLOEXEC, abgeschnittene Daten/Ancillary, bis 253 übertragene FDs, unerwartete pidfds, delegierte Verbindung, tatsächliche Image-Seals, getrennte UID-Sockets, EOF/Deadline und pidfd-SIGKILL eines inerten Kindprozesses. Reale Worker-Ledger-Gesamtfreigabe vor/nach ACK. Negative Fälle: Rollen-/Digest-/Challenge-Tampering, doppelte Image-Objekte, schreibbare FDs, Replay/Altjournal und widerrufene Freigabe. Keine Live-Mount- oder produktive Ausführung.

Anfänglich fehlten zwei importierte Testfixtures bzw. die Erwartung eines Symlink-Fehlertyps war zu eng; korrigiert. Ein fork-Test wurde wegen Mehrthread-Warnung durch Subprozess ersetzt. Ein falsch benannter parametrischer Aufruf wurde korrigiert. Ein paralleler UID-Lauf erreichte das Tool-Zeitlimit; der Neustartfall wurde separat erfolgreich wiederholt. Abschließende Standardregression ohne Fehler/Warnungen, systemd-analyze verify Exit 0. Die tatsächlichen Logs stehen in Testbericht.txt.

| Coverage (Statements + Branches) | Gemessen |
| --- | --- |
| Gesamter Softwarekern | 90 % (6074 Statements, 448 missed; 1878 Branches, 262 partial) |
| fd_transport.py | 82 % |
| fd_handoff.py | 90 % |
| handoff_journal.py | 89 % |
| handoff_watchdog.py | 76 % |

## 6 | VM-Abnahme und verbleibende Gates

A: Auf tron oder monix ohne sudo den Patch und die Release-Prüfsummen prüfen; gezielte Tests, komplette Regression und preflight mit execution_enabled=false. Der SO_PASSPIDFD-Test kann auf älteren Kerneln zusätzlich skippen. Python 3.14.11 ist für v0.11.6 noch nicht auf Gentoo bestätigt.

B: Eine separate ausdrücklich genehmigte Wegwerf-VM mit Gast-Snapshot und externem Abbruchmechanismus ist zwingend. Keine Host-Dateifreigaben, echten Schlüssel, produktiven Netze oder durchgereichten Blockgeräte. Nur synthetische Images. Die v0.11.5 Mount-/Loop-Harness-Syscalls wurden auch in v0.11.6 nicht ausgeführt. Die VM-Eigenschaft ist nicht allein durch Flag oder Namespace nachgewiesen.

C: Der privilegierte Provisioner muss noch mit einem begrenzten, authentifizierten FD-Transport verbunden werden. Der jetzige Nicht-Root-Empfänger schließt die Images und bietet keine Mount- oder Ausführungsberechtigung. Reale ROMFS-Mount-Kompatibilität, exklusives Loop-Eigentum, Prozessabsturz- und Mount-Cleanup, externer Gast-Watchdog, vollständige Host-Runtime-Integrität, cgroup-Kontrolle sowie Live-Fence-/Lease-Abbruch sind offene Gates. Kein Anti-Rollback-Nachweis für das lokale Journal oder die Datenbanken.

Quellen: Linux unix(7), recvmsg(2), pidfd_open(2), pidfd_send_signal(2), vorhandene Projektverträge und Testprotokolle. https://www.man7.org/linux/man-pages/man7/unix.7.html. Dieses Dokument ist die versionierte Entwicklungsvalidierung, kein unabhängiger Penetrationstest oder Nachweis der Produktionsreife.

| Abnahme | Status |
| --- | --- |
| Offline-Referenz | Bestanden |
| Gentoo-Zielsystem | v0.11.6 noch ausstehend |
| Reale VM-Mount-Abnahme | Vorbereitet, nicht ausgeführt |
| Privilegierte Provisioner-Integration | Offen |
| Produktive API und Worker | NO-GO |
