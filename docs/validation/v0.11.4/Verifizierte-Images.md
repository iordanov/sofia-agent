# Sofia Agent – Verifizierte unveränderliche Images
**SA-VAL-0114 | v0.11.4-draft | 13.12.2026**

## 1 | Auftrag und Ausgangsbasis

v0.11.3 ist ausschließlich als Entwicklungsbaseline freigegeben. Der neue Auftrag fordert kontrollierte Erstellung und unabhängige Verifikation unveränderlicher Dateisystem-Images, Bindung an die physische Gesamtfreigabe, Schutz gegen Image-Austausch sowie Vorbereitung einer isolierten Mount-Abnahme. Produktive API- und Worker-Ausführung und Host-Mounts bleiben untersagt.

GitHub develop wurde lesend geprüft. Commit 418f9d48e893beac1e846a63e608d27689096c3b (feat: add v0.11.3 fence synchronization and approval). Alle 25 Dateien dieses Commits weisen identische Blob-IDs in der aus dem vollständigen v0.11.3-Archiv rekonstruierten Basis auf. Kein vollständiger GitHub-Klon; keine Änderung am Remote. Alle 14 bisherigen PDF-Prüfsummen wurden validiert. Der ursprüngliche Referenzlauf als nobody ergab 930 passed, 12 skipped.

Entscheidung: ein begrenztes, unkomprimiertes ROMFS-Profil als erster tatsächlich erzeugbarer Dateisystem-Kandidat. Die Linux-Formatspezifikation ist einfach genug für einen kleinen Builder und einen eigenständigen Parser; SquashFS- und dm-verity-Werkzeuge stehen lokal nicht bereit. Kein neuer externer Builder, keine zusätzliche Python-Laufzeitabhängigkeit. Die ROMFS-Kernel-Mount-Kompatibilität ist noch nicht praktisch abgenommen.

| Komponente | Aufgabe / Status |
| --- | --- |
| romfs_image.py | Deterministische ROMFS-Erstellung, Kernel-Seals, SHA256, erneute Verifikation und read-only FD-Pinning. |
| romfs_verify.py | Separater begrenzter Userspace-Parser; vollständiger Struktur- und Inhaltsabgleich gegen SealedTree. |
| image_contract.py | Drei physische Image-Nachweise und erneute Pin-Prüfung; keine Mount-Berechtigung. |
| job_ledger.py / fence_sync.py / fence_ipc.py | Worker-Schema v4, optionale Imagepflicht bei neuer Registrierung, exakte Gesamtfreigabe, aktueller Fence, unveränderte Offline-Receipts. |
| VM-Plan / Offline-Probe | Inerte ROMFS-Format-Bytes, Siegel und FDs testen; Mount-Abnahme getrennt und nicht freigegeben. |

## 2 | Architektur und Formatentscheidung

SealedTree (virtueller Snapshot oder physisches Inventar) → ROMFS-Builder → versiegelter memfd → unabhängiger Parser mit Manifest-Vergleich → ImageBundle für Snapshot, Rootfs und Launcher-Inventar → PhysicalReview mit image_attestation → bestehender unabhängiger Operator-ACK → lokales Pinning unter aktuellem Fence. Alle Nachweise sind offline. Ein Image oder Receipt ist kein laufender Mount und kein ExecutionResult.PASS.

ROMFS ist ein read-only Linux-Dateisystemformat. Das Profil verwendet Big-Endian-Header, 16-Byte-Ausrichtung und 1024-Byte-Gesamtpadding; die Dateiinhalte sind unkomprimiert. Die Volume-ID ist sofia-offline. Der Builder legt eine eindeutige Reihenfolge und vollständige Linkstruktur fest. Die einzigen Hardlink-Einträge sind die notwendigen kanonischen Verzeichnislinks Punkt und zwei Punkte (./..). Keine frei wählbaren Links oder Spezialdateien. Header-Prüfsummen sind keine kryptografische Integritätsgarantie; SHA256 und ein vollständiger unabhängiger Baumabgleich sind erforderlich.

Linux-ROMFS präsentiert reguläre Dateien mit 0644 bzw. 0755 und Verzeichnisse mit 0755, typischerweise root:root; effektiver Schreibschutz muss durch den tatsächlich read-only gemounteten Dateisystemtyp erzwungen werden. Das normalisierte SealedTree-Profil akzeptiert daher ausschließlich 0444/0555 für Dateien und 0555 für Verzeichnisse. Engere oder abweichende Modi werden nicht still erweitert. Die Kernel-API begrenzt Namen; das Profil verlangt maximal 127 ASCII-Bytes pro Komponente.

| Alternative | Beurteilung |
| --- | --- |
| ROMFS | Implementiert und offline verifiziert. Kleine prüfbare Referenz, unkomprimiert, eingeschränkte Modi/Metadaten; kein Nachweis eines vollständigen Gentoo-Rootfs. |
| SquashFS | Geeigneter zukünftiger Kandidat für größere komprimierte Toolchain-Images. mksquashfs/unsquashfs fehlen lokal. Keine Implementierung oder praktische Abnahme in dieser Version. |
| dm-verity | Mögliche spätere blockweise Prüfung mit unabhängig freigegebenem Root-Hash. Kein Ersatz für Baumvalidierung oder Fencing. veritysetup fehlt lokal; nicht implementiert. |

## 3 | Kontrollierte Erstellung und unabhängige Prüfung

build_romfs akzeptiert ausschließlich ein SealedTree. Es öffnet keine ursprünglichen Quellpfade erneut und startet keinen externen Prozess. Für jeden Eintrag werden Typ, Modus, Reihenfolge, Daten und Header deterministisch geschrieben. Das Image liegt ausschließlich in einem anonymen memfd mit MFD_NOEXEC_SEAL und CLOEXEC. F_SEAL_WRITE, F_SEAL_GROW, F_SEAL_SHRINK, F_SEAL_SEAL und F_SEAL_EXEC werden gesetzt. Der Builder berechnet SHA256 über alle Bytes inklusive Padding und gibt erst nach erfolgreichem separatem Readback ein SealedImage zurück.

verify_romfs ist eine getrennte Parser-Implementierung, die nicht auf dem Layout des Builders basiert. Sie prüft FD-Typ, Siegel, Größe, Superblock, Header-Prüfsummen, Name/Typ/Größe/Modus, lückenlose Verzeichnis- und Linkstruktur, erlaubte .- und ..-Verweise, vollständige Abdeckung aller Bytes, Null-Padding und jeden Datei-SHA256 gegen das erwartete SealedTree-Inventar. Der vollständige Image-Hash wird unabhängig erneut berechnet. Auch ein neu berechneter Hash über eine manipulierte Datei genügt nicht zum Bestehen. Die Prüfung ist eigenständig implementiert, aber kein unabhängiger Drittaudit und kein Kernel-Mount.

Image-Descriptor: format=sofia-romfs-v1, sha256, bytes, tree_manifest, entries, payload_bytes, sealed=true, mount_verified_live=false und execution_enabled=false. Der Descriptor ist nur ein Nachweis, kein Berechtigungsobjekt.

| Ressourcengrenze | Profil v1 |
| --- | --- |
| Inventar | 4096 Einträge je Baum, Tiefe maximal 32, Pfadgrenze des SealedTree 1024 Zeichen, ROMFS-Komponente maximal 127 ASCII-Bytes. |
| Nutzdaten | 64 MiB pro Datei, 256 MiB pro Baum. Imagegrenze 270.536.704 Bytes (256 MiB + 4096 × 512 + 4096). Keine Kompression. |
| Metadaten | Nur reguläre Dateien und Verzeichnisse, erlaubte Modi, keine xattrs, keine frei wählbaren Hardlinks, Symlinks oder Spezialdateien. |
| Ausführung | Keine Image-Exporte im Probe, keine Mounts, keine Loop-Geräte, keine automatischen Builder/Verifier-Subprozesse. Speicherkosten von drei Images und ihren SealedTrees sind kumulativ. |

## 4 | Physische Freigabebindung und Persistenz

ImageBundle enthält genau drei SealedImage-Handles. prepare_image_review rekonstruiert zunächst die bestehende Job-/Snapshot-/Toolchain-/Sandbox-Review und verifiziert dann alle drei Image-Inhalte gegen die entsprechenden SealedTrees. Die kanonische Review enthält image_attestation mit den drei vollständigen Deskriptoren und den expliziten Flags mount_verified_live=false, host_runtime_attested=false, execution_enabled=false. Der bestehende Proposal-Digest bindet den SHA256 der erweiterten Review zusammen mit Job und Fence-ACK. Die vorhandene unabhängige Operator-UID muss genau diesen Proposal-Digest bestätigen. Die Operator-IPC prüft zusätzlich die Image-Review-Struktur.

Worker-Schema v4 ergänzt image_projects(project PRIMARY KEY, FOREIGN KEY sync_projects). Ein neues synchronisiertes Projekt kann ausschließlich worker-lokal per register_project(..., require_images=True) als imagepflichtig registriert werden. Registrierung und Modus werden atomar gespeichert. Legacy-Projekte behalten ihren bisherigen Offline-Modus; die Migration v3 → v4 ist keine automatische Aufwertung alter Freigaben. Der v0.11.3-Agent bleibt auf Schema v6. Für imagepflichtige Projekte verweigern Stage- und Read-Proposal-Prüfungen die fehlende Image-Review; Legacy-Admission bleibt gesperrt.

pin_approved_images rekonstruiert die vollständige physische Review aus tatsächlichen Image-Handles und Eingaben, prüft Worker-/Agent-/GID-/Epoch-Bindung, aktuelle Frist, Imagepflicht, aktuellen Fence, unabhängige Approval und exakten persistenten Review-Record. Innerhalb der Worker-Transaktion werden drei read-only FDs geprüft und gepinnt. Teilfehler schließen bereits geöffnete FDs. Persistente Receipts sind nach Neustart weiterhin historisch lesbar, unabhängig vom aktuellen Fence.

| Sicherheitseigenschaft | Nachweis / Einschränkung |
| --- | --- |
| Freigabe | Image-SHA256, Dateibaum-Digest, Länge und Metadaten sind Teil des bestätigten Proposal-Digests; UID-Authentifizierung bleibt die Vertrauensgrundlage. |
| Austauschschutz | Erneuter vollständiger Readback vor Pinning; /proc/self/fd-Duplikat mit gleicher Geräte-/Inode-Identität, Siegeln, O_RDONLY und CLOEXEC. |
| Widerruf | Veralteter Fence verweigert neue Pins. Ein bereits ausgegebener Pin ist keine revokierbare Live-Lease. Keine Übergabe an einen Launcher. |
| Persistenz | Imagepflicht und Review über Neustart; alte Receipts bleiben historisch. Keine Wiederherstellung älterer Ledger, kein Schutz gegen kompromittierten DB-Eigentümer. |

## 5 | Validierung und negative Sicherheitstests

Referenzumgebung: Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2, Coverage.py 7.13.3. Finaler unprivilegierter Coverage-Lauf: 1002 passed, 13 skipped in 14,20 s. 72 neue Standardtests bestanden. Die 10 UID-Harness-Fälle wurden in getrennten abgeschlossenen Läufen bestanden (9 Regressionen, 1 neuer Drei-UID-Image-Fall in 15,65 s). 1012 unterschiedliche bestandene Testfälle, 73 neue. Drei Live-Sandbox-Fälle bleiben in allen Läufen offen. systemd-analyze verify: Exit 0; keine Dienstinstallation.

Kombinierte Statement-/Branch-Abdeckung: Gesamt 90 %, romfs_image.py 92 %, romfs_verify.py 85 %, image_contract.py 92 %, fence_sync.py 86 %, job_ledger.py 92 %. Coverage ist kein Sicherheitsbeweis. Die Prozessharness wird nicht vollständig von der Coverage erfasst. Vollständige Protokolle in Testbericht.txt.

Der neue Drei-UID-Test verwendet echte SO_PEERCRED-Identitäten für Agent, Worker und unabhängigen Operator, persistente Ledger, simulierten Antwortverlust nach realer IPC, bestätigte Image-Review und anschließend erneut erzeugte, gepinnte Image-Bytes. Der Worker liefert ausschließlich Offline-Receipts; kein Programmstart. Der Offline-Probe erzeugte ein 1024-Byte-Image, Siegel und read-only FD waren bestätigt. Das unabhängige Werkzeug file erkennt das inerte Referenzabbild als ROMFS-Dateisystem (nur Formaterkennung).

| Negativtestgruppe | Nachweis |
| --- | --- |
| Struktur und Inhalt | Super-/Metadatenheader, Linkziel, Offset, Schleife/Rückverweis, Name, Typ, Modus, Dateigröße, Padding, Daten, fehlende/zusätzliche Einträge, versteckte Bytes und abgeschnittene Images verweigert; neue SHA256 legitimiert keine Manipulation. |
| Kernel und FD | Echte Schreib-, Truncate-, chmod- und mmap-Versuche verweigert. Fehlende Siegel, falscher Digest, FD-/Datei-Austausch, geschlossene Handles und Quoten führen zur Ablehnung. |
| Review, Fencing, Migration | Falscher Digest/UID, falscher Image-Modus, fehlende Review, fremde Bytes, geänderte Konfiguration, abgelaufener Fence, Legacy-Bypass und atomarer DB-Rollback geprüft. |
| Regression | 930 bisherige Standardfälle und 9 bisherige UID-Fälle erneut bestanden. Neue Drei-UID-Image-Variante ergänzt, keine vorherigen Nachweise als Mount-Erfolg gewertet. |

## 6 | Gentoo-Integration und Abnahmeplan

Nur bei sauberem develop und Ausgangscommit 418f9d48e893beac1e846a63e608d27689096c3b: git apply --check ~/Downloads/sofia-agent-v0.11.4-draft.patch; danach git apply --index mit demselben Pfad. Alle 15 PDF-Prüfsummen (docs/releases/*/SHA256SUMS) mit sha256sum -c prüfen. git diff --cached --check. Normale Nicht-Root-Tests: python -m pytest -q tests/security/test_verified_images.py (72 passed), Gesamtsuite (1002 passed, 13 skipped), optional Coverage. PYTHONPATH=src python deployment/gentoo/offline_image_probe.py muss Siegel und read-only FD bestätigen, mount_performed=false und execution_enabled=false melden. Kein sudo auf dem Gaming-Server.

VM-ABNAHME-v0.11.4.md trennt Offline-Prüfung auf Gentoo, Drei-UID-Tests in einer Wegwerf-VM und eine zukünftige separat genehmigte Live-Mount-Abnahme. Die VM wurde nicht eingerichtet. Der Probe mountet nicht und exportiert keine Image-Datei. Der lokale Kernel meldet keine aktive ROMFS-Unterstützung in /proc/filesystems; dies ist kein Nachweis über Gentoo-Konfiguration oder Modulfähigkeit. Für Gentoo sind Linux-Kernel-Konfiguration und Python 3.14.11 zu prüfen.

| Gate | Noch erforderliche Abnahme |
| --- | --- |
| VM-Kernel / Format | CONFIG_ROMFS_FS und Blocktreiber, ggf. Loop-Support; Kernel-Lesen der verifizierten Image-Quelle und unabhängiger Abgleich des tatsächlich sichtbaren vollständigen Baums. |
| Mount-Quelle | Read-only FD bis Block-/Mount-Bindung, private Mount-Namespace und nachgewiesene read-only/nosuid/nodev/noexec-Flags; kein Host-Mount. Neue sichere Provisioner-Komponente fehlt. |
| Host-Laufzeit | Launcher-Inventar umfasst nur bwrap/python3; vollständige dynamische Loader-/Bibliotheks-/Runtime-Kette noch nicht attestiert. Separates Format-/Runtime-Profil notwendig. |
| Widerruf / Isolation | Live-Leases, global synchronisierte Fences, laufende Prozesse stoppen, sicherer Cleanup, Anti-Rollback, Ressourcen-/Netz-/Secret-Isolation und unabhängige Sicherheitsabnahme fehlen. |
| Abnahmeentscheidung | FR04, FR05, NFR04 bleiben offen. Reale Builds/Git/API, vollständige Gentoo- und v1.0.0-Abnahme nicht nachgewiesen. Produktive Ausführung NO-GO. |

## 7 | Quellen, Entscheidungen und Freigabegrenzen

Implementierungsgrundlage: freigegebene v0.11.3-Projektbaseline und bestehende Dokumente SA-SRS-001, SA-SAD-002, SA-VAL-011 bis SA-VAL-0113. Der vorherige Traceability-Stand bleibt maßgeblich; die neuen Tests sind ergänzende Offline-Nachweise, keine vollständige SRS-Erfüllung.

Die ROMFS-Formatwahl wurde ohne explizite Vorgabe eines konkreten Dateisystems getroffen. SquashFS und dm-verity sind Alternativen, wurden aber in dieser Version nicht implementiert. Auch die ROMFS-Images sind nur Kandidaten für spätere Mounts: Die Bytes sind durch Kernel-Seals unveränderlich, die tatsächliche Abbildung auf eine vertrauenswürdige blockbasierte read-only Mount-Quelle ist noch nicht nachgewiesen. Kein externes beliebiges ROMFS-Image darf zur Abnahme gemountet werden.

Die separate PDF, vollständiges Quellcodearchiv, binärer Full-index-Git-Patch und SHA256-Datei dienen der manuellen Freigabe. Der Nutzer signiert und pusht lokal. Testbefehle müssen als gewöhnlicher Benutzer ausgeführt werden. Kein API-Schlüssel erforderlich; keine Kosten und keine Host-Mounts. Die getrennten UID-Harness-Tests dürfen nur in der isolierten Testumgebung durchgeführt werden.

Öffentliche technische Quellen (abgerufen 13.12.2026): Linux Kernel Documentation, ROMFS - ROM File System, https://docs.kernel.org/filesystems/romfs.html; Linux UAPI romfs_fs.h, https://codebrowser.dev/linux/linux/include/uapi/linux/romfs_fs.h.html; Linux-Kernel-Reader super.c, https://codebrowser.dev/linux/linux/fs/romfs/super.c.html. Die Quellen stützen das Formatprofil und die Kernel-Dateinamen-/Modusgrenzen, nicht die tatsächliche Abnahme unseres Images.

| Empfohlener Folgeschritt | Offline-Vorbereitung |
| --- | --- |
| v0.11.5 | Sicherer Mount-Provisioner-Vertrag und Live-Mount-Testharness für separat freigegebene Wegwerf-VM; keine produktive Ausführung. FD-/Block-/Mount-Identität und vollständigen Baum-Nachweis planen und getrennt prüfen. |
| Produktiver Release | Bleibt gesperrt bis zur realen Kernel-/Sandbox-/Runtime-/Fencing-Abnahme und allen verpflichtenden Anforderungen. |
