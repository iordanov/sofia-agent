# Sofia Agent – Sichere Materialisierung
**SA-VAL-0112 | v0.11.2-draft | 13.12.2026**

## 1 | Auftrag und Implementierung

v0.11.1 ist als Entwicklungsbaseline freigegeben, ausdrücklich nicht für produktive API- oder Worker-Ausführung. develop wurde lesend geprüft. Alle 17 Dateien des GitHub-Commits stimmen mit der rekonstruierten Archivbasis überein; alle zwölf früheren Dokumente haben gültige SHA256-Prüfsummen. Basislauf: 784 Tests bestanden und 11 übersprungen.

Diese Version schließt einen Teil der Materialisierungslücke aus SA-VAL-0111. Sie stellt eine eigenständige Offline-Capture-/Export-Schicht und eine physische Review bereit. Die Hauptdatenbank bleibt Schema 5. Der getrennte Worker-Ledger erhält Schema 2. Keine Anbindung an einen Live-Launcher, kein Dienststart und keine API-Aufrufe.

| Komponente | Funktion und Nachweis |
| --- | --- |
| sealed_tree.py | Registrierte Root-FDs, openat2, vollständiges begrenztes Verzeichnis- und Dateiinventar, Hashing, versiegelter Payload, read-only Export mit Rückprüfung. |
| materialization.py | Kanonische virtuelle Snapshot-Bytes in versiegelten Baum überführen; physische Toolchain- und Launcher-Manifeste; exakte Sandbox-Review aus JobBinding und WorkerConfig. |
| job_ledger.py | Schema 2 mit physical_reviews; atomare lokale Registrierung von Job-Freigabe und physischer Review, Prüfung des aktuellen Fence und der exakten gespeicherten Review. |
| Test-VM-Plan | deployment/gentoo/VM-ABNAHME-v0.11.2.md; ergänzende Offline-Prüfungen und klare Stop-Gates vor Live-Ausführung. |
| Testnachweise | 866 Standardtests plus 8 getrennte UID-Fälle; 874 unterschiedliche bestandene Fälle; 82 neu; 3 Live-Sandbox-Probes offen. |

## 2 | Vollständiges Inventar und Datenformat

SealedTree speichert die Byte-Inhalte sämtlicher zulässiger Dateien eines registrierten Baums in einem anonymen Linux-memfd. Das kanonische JSON-Inventar bindet Schema-Version, normalisierten Root-Modus sowie jeden relativen Pfad, Typ, Read-/Execute-Modus, Dateigröße, SHA256 und Byteoffset. Leere Verzeichnisse werden erfasst; Reihenfolge ist deterministisch. SHA256 des kanonischen Manifests bindet das vollständige Inventar der erfassten Quelle.

Das Inventar gilt ausschließlich für diesen begrenzten, bewusst eingeschränkten Baum. Es bildet keine vollständige Gentoo-Installation mit Symlinks, ACLs, Capabilities oder Spezialdateien ab. Owner wird gegen die registrierte UID geprüft; Schreibbits werden bewusst nicht in den Zielmodus übernommen. UID/GID, Zeitstempel und Original-Schreibbits sind keine Felder des normalisierten Zielmanifests. Die Vertrauensentscheidung über die Quelle ist Aufgabe des lokalen Provisionierers; Hashes sind keine Malware- oder Secret-Erkennung.

| Parameter | Grenze / Regel |
| --- | --- |
| Einträge pro Baum | 4.096 einschließlich Verzeichnissen; begrenzte Enumeration. |
| Einzeldatei / Gesamt | 64 MiB / 256 MiB; virtuelle Snapshot-Basis behält ihre bisherigen engeren 1-/4-MiB-Grenzen. |
| Pfade | ASCII, erlaubte Segmente; 1.024 Zeichen, 32 Ebenen, keine versteckten Namen oder Traversal. |
| Zulässige Typen | Nur Verzeichnisse und reguläre Dateien; nlink=1 bei Dateien; kein setuid/setgid/sticky, kein Gruppen-/Welt-Schreibrecht, keine xattrs. |
| Manifeste | Snapshot-Byte-Digest aus JobBinding plus normalisierter physischer Baum-Digest; Rootfs-Digest bindet alle erfassten Dateien und Verzeichnisse. |
| Ausführbarkeit | Noexec-Flag am memfd und F_SEAL_EXEC; Export übernimmt normalisierte Read-/Execute-Modi, startet jedoch niemals einen Prozess. |

## 3 | TOCTOU-Schutz und sichere Materialisierung

Jede Erfassung beginnt an einem bereits vertrauenswürdig registrierten lesbaren Verzeichnis-FD. openat2 verwendet NO_XDEV, NO_MAGICLINKS, NO_SYMLINKS und BENEATH. O_PATH ermöglicht Typprüfung vor dem I/O-Open. Der gepinnte FD wird über /proc/self/fd wiedergeöffnet; Inode, Device, Modus, Owner, Linkanzahl, Größe und Zeitmetadaten werden vor und nach dem Zugriff verglichen. Verzeichnislisten werden erneut geprüft. Bei Abweichung oder fehlender Kernel-Unterstützung: Abbruch, keine unsichere Ersatzmethode.

Die tatsächlich gelesenen Bytes werden beim Erfassen gehasht, in memfd gespeichert und durch F_SEAL_WRITE, GROW, SHRINK, SEAL und EXEC versiegelt. MFD_NOEXEC_SEAL (Linux >= 6.3) verhindert ausführbare Modusbits am Payload. Ein nachträglicher Austausch des Quellpfads ändert die versiegelten Bytes nicht. Ein vorab genehmigter Manifest-Digest muss beim erneuten Capture exakt übereinstimmen. Inventarisierung ohne erwarteten Digest erzeugt keine Autorisierung.

Export: neues Ziel unter einem privaten, eigenen 0700-Verzeichnis-FD, kein Überschreiben, O_EXCL/O_NOFOLLOW, fd-relative Unterpfade, fsync, normalisierte read-only Modi, anschließende vollständige Rückerfassung mit Manifestvergleich. Bei Fehler bleibt der Teilbaum im privaten Staging; es wird kein Erfolg gemeldet. Die verschlossene Kopie ist der Nachweis, nicht die Stabilität des exportierten Pfades.

| Bedrohung | Kontrolle / verbleibende Grenze |
| --- | --- |
| Pfad-/Inode-Austausch | Gepinnte FDs; Tests mit umbenanntem Wurzelverzeichnis und nachträglich ersetzter Quelldatei. |
| Konkurrierende Mutation | Metadaten-/Listenvergleich und erwarteter Digest; Tests mit gezielt injizierter Datei-/Verzeichnisänderung. |
| Payload-Manipulation | Reale Kernel-Tests: pwrite, truncate, zusätzliche Seals, chmod auf ausführbar und schreibbares mmap verweigert. |
| Live-Mount-TOCTOU | Nicht gelöst. Ein Eigentümer kann exportierte Modi wieder ändern. Verifizierte unveränderliche Mount-Quellen, Schutz bis Exec und Ende des Jobs fehlen. |

## 4 | Physische Sandbox- und Toolchain-Bindung

physical_toolchain erzeugt den existierenden JobBinding-v1-Toolchain-Deskriptor aus dem vollständigen Rootfs-Inventar und SHA256 der tatsächlichen, lesbaren und ausführbar markierten Tool-Datei. Der virtuelle Snapshot wird gegen die ursprünglichen kanonischen Bytes und deren Digest geprüft. Zusätzlich müssen usr/bin/python3 und opt/sofia/worker_entry.py vorhanden sein. Die Mountpoint-Verzeichnisse input, work, proc und dev sind leer, um verdeckte Rootfs-Inhalte zu verhindern.

Ein separater Launcher-Baum enthält genau die Dateien bwrap und python3. Ihre tatsächlichen Bytes werden erfasst; damit sind keine hostseitigen Loader- oder Bibliotheksabhängigkeiten attestiert. PhysicalReview bindet den Job-Digest, alle drei Baum-Manifeste, deklarative Toolchain-/Sandbox-Digests, Agent-/Worker-UID und GID, vorgeschlagene Mount-Ziele, cgroup-Elternpfad, exaktes Bubblewrap-argv aus command(), Bootstrap-Code-Digest und -Umgebung, sämtliche Limits sowie cgroup-Controls.

Die Konfigurationsreview ist bewusst nicht ausführbar. Pfade sind vorgelegte Zielorte, keine geprüften Live-Mount-Quellen. Der alte SandboxWorker erwartet ein anderes Snapshot-Digest-Format und ist nicht mit der neuen Review verbunden. Eine unabhängige lokale Bestätigung des exakten Review-Digests ist zusätzlich zur ursprünglichen Job-Freigabe erforderlich. verify_approved_review rekonstruiert die Review und verweigert jede Abweichung.

| Feldgruppe | Bindung |
| --- | --- |
| Job / Snapshot | JobBinding-Digest bindet fachlichen Auftrag, Policy, Freigabe, Fence und virtuelle Revision; physischer Snapshot-Digest zusätzlich. |
| Rootfs / Toolchain | Vollständiges erfasstes Rootfs-Inventar, ausgewählte Tool-Bytes, Bootstrap-Dateien und Launcher-Baum. |
| Konfiguration | UIDs/GID, vorgeschlagene Admin-Pfade, feste Launcher- und Bootstrap-Pfade, exakter Namespace-/Mount-/Env-Argumentplan. |
| Ressourcen | Timeout, Memory, CPU, Output, pids, Disk; konkrete cgroup-Control-Werte des vorhandenen Planers. |
| Ausführung | execution_enabled=false; mount_sources_verified_live=false; fence_verified_live=false. Kein Prozess, kein PASS. |

## 5 | Worker-Ledger und Freigabeprotokoll

Das Worker-Ledger erhält eine neue Tabelle physical_reviews(action PRIMARY KEY REFERENCES grants, digest UNIQUE, record BLOB). Die bisherige Epoch-/UID-Bindung und die einmaligen Grants, Claims und Fences bleiben erhalten. Initialisierung erstellt Schema 2; ein explizites Öffnen einer bestehenden, gebundenen und integritätsgeprüften Schema-1-DB migriert transaktional. Keine neue Hauptdatenbankmigration. Alte Claims werden nicht nachträglich physisch attestiert.

provision_physical verlangt beide unabhängigen Digests, passende Agent-/Worker-UID und effektive Worker-GID, aktuelle Jobdaten und versiegelte Inventare. Die Review, der neue Fence und der Grant werden in derselben SQLite-Transaktion gespeichert. Fehler beim Review-Insert rollen Fence und Grant zurück. Die bestehende reine Offline-Zulassung bleibt für alte Jobs möglich; sie wird nicht als physischer Nachweis gewertet.

verify_physical_current rekonstruiert die exakte Review, prüft Ablauf, Epoch, aktuellen Fence und gespeicherte Review-Bytes samt Digest. Nach Widerruf verweigert sie. Die Prüfung ist kein Live-Lease, keine menschliche Signatur und keine Zusicherung über den Zustand nach Transaktionsende. Kein neuer RPC-Befehl, keine Provisionierung durch den Agenten.

| Nachweis | Ergebnis |
| --- | --- |
| Migration 1 -> 2 | Bestehender Grant und historischer Claim bleiben erhalten; Replay weiterhin verweigert; physical_reviews initial leer. |
| Atomare Registrierung | Fehlende/falsche Freigabe oder falsche Worker-Identität: kein Grant, kein Review-Eintrag. |
| SQL-Fehler | Injizierter Triggerfehler: vollständiger Rollback von Fence, Grant und Review. |
| Neustart / Widerruf | Unveränderte physische Review nach Neustart erneut prüfbar; stale Fence abgewiesen. |
| Manipulation | Veränderte Review-Bytes oder neue, aber nicht registrierte Konfiguration verweigert. Kein Schutz gegen absichtlichen Rollback der gesamten DB durch ihren Eigentümer. |

## 6 | Test- und Sicherheitsnachweise

Referenz: Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Baseline: 784 bestanden, 11 skipped. Finaler Standard-Coverage-Lauf als nobody: 866 bestanden, 11 skipped in 11,54 s; 82 neue Standardtests. Acht bereits bestehende UID-Harness-Fälle separat bestanden. Insgesamt 874 unterschiedliche erfolgreiche Fälle; drei Live-Sandbox-Probes in keinem Lauf ausgeführt. Der kombinierte Tool-Aufruf der ersten vier UID-Fälle erreichte das Zeitlimit nach dem erfolgreichen pytest-Ergebnis des vierten Falls. Restliche Fälle getrennt erfolgreich geprüft.

Kombinierte Statement-/Branch-Coverage: Gesamtkern 91 %, sealed_tree.py 95 %, materialization.py 100 %, job_ledger.py 90 %. systemd-analyze verify: Exit 0; keine Dienstinstallation. Die Tests verwenden künstliche Rootfs-/Launcher-Fixtures und zusätzlich tatsächliche Bytes des installierten Python-Binärprogramms. Kein Tool oder Job wurde aus diesen erfassten Bytes gestartet.

| Prüfbereich | Nachweis |
| --- | --- |
| Dateitypen / Pfade | Symlinks, Hardlinks, FIFOs, Socket-Dateien, unzulässige Namen, Mount-Übergang, fremder Owner, Sondermodi und xattrs verweigert. |
| Kapazität | Dateigröße, Summe, Eintragszahl, Tiefe, falsche Typen und Pfadkollisionen geprüft. |
| Integrität | Quelldatei-/Verzeichnisänderung erkannt; alter versiegelter Inhalt bleibt unverändert. Tatsächlicher Binärdatei-Hash und read-only Modus nach Export stimmen. |
| Export | Exklusives Ziel, sichere Elternrechte, Fehlerquarantäne, Rückerfassung und Wiederholungsverweigerung. |
| Physische Review | Änderungen an Bibliothek, Launcher, Workspace oder Sandbox-Konfiguration verweigert. Fehlende Tools, Mountpoint-Inhalte, unzulässige Pfade und Identitäten abgewiesen. |
| Ledger | Migration, atomare Freigaben, Rollback, Replay, Neustart, manipulierter Record und Fence-Widerruf geprüft. |

## 7 | Gentoo-Abnahme und verbleibende Gates

Nur auf sauberem develop und Ausgangscommit 93f817a1d93d940d2697a023811d3adc4d2f0cd9: git apply --check ~/Downloads/sofia-agent-v0.11.2-draft.patch; danach git apply --index mit demselben Pfad. Alle 13 Dateien docs/releases/*/SHA256SUMS mit sha256sum -c prüfen. git diff --cached --check. Als unprivilegierter Benutzer python -m pytest -q (erwartet 866 passed, 11 skipped); optional Coverage. PYTHONPATH=src python -m sofia.integration preflight muss execution_enabled=false melden. Keine sudo-Tests auf dem Game-Server.

Der ergänzte VM-Plan verlangt Linux >= 6.3 und die Kernel-Funktionen openat2, memfd_noexec, Seals, procfs und xattrs. Die echte Gentoo-3.14.11-Kompatibilität, ein geeignetes vollständiges Rootfs innerhalb der gesetzten Grenzen und die Live-Sandbox sind noch nicht nachgewiesen. Keine VM wurde eingerichtet. GitHub wurde ausschließlich gelesen; keine Remote-Änderung.

Abnahmeentscheidung: Offline-Materialisierung und Review bestanden. Die SRS-Abnahme bleibt NO-GO. FR04, FR05 und NFR04 sind weiterhin offen; die ursprüngliche v0.11.0-Matrix gilt. Die nächste Teilversion soll die verbindliche Agent-Worker-Fence-Synchronisation, authentifizierte menschliche Gesamtfreigabe und den geschützten Übergang von versiegelten Inventaren zu tatsächlich unveränderlichen Mount-Quellen vorbereiten. Kein produktiver Start.

| Gate | Noch notwendiger Nachweis |
| --- | --- |
| G1 – Physische Runtime | Rootfs-/Toolchain-Laufzeitabhängigkeiten und hostseitiger Loader vollständig; verifizierte unveränderliche Mount-Quellen und durchgängiger TOCTOU-Schutz bis Exec. |
| G2 – Freigabe | Authentifizierte menschliche Gesamtfreigabe; Agent-Intent-/Dispatch-/Fence-Bindung und vertrauenswürdige Provisionierung. |
| G3 – Live-Fencing | Synchronisation mit ACK, Recheck unmittelbar vor Start, Stop alter Jobs; Anti-Rollback des gesamten Ledgers. |
| G4 – Live-Isolation | Dateisystem, Netz, Geheimnisse, Prozesse, Limits, Timeout, Cleanup und belastbare Resultate. |
| G5 – Funktions-/Zielsystem | Realer Referenzbuild und Tests, Git, separate Live-API-Freigabe, Gentoo/systemd-Laufzeitabnahme und unabhängiger Sicherheitsreview. |
