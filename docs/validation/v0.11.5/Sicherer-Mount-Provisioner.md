# Sofia Agent – Sicherer Mount-Provisioner
**SA-VAL-0115 | v0.11.5-draft | 13.12.2026**

## 1 | Auftrag und Ausgangsbasis

v0.11.4 ist als Entwicklungsbaseline genehmigt, ausdrücklich ohne produktive API- oder Worker-Ausführung. Der neue Auftrag fordert einen strikten Mount-Provisioner-Vertrag, FD-/Blockgerätebindung, private Mount-Namespaces, sichere Read-only-Mount-Richtlinien, vollständige Dateibaum-Verifikation, Cleanup und Vorbereitung einer isolierten VM-Abnahme. In dieser Bearbeitung wurden weder Host-Mounts noch Namespace-Erstellung, Loop-Konfiguration oder produktive Ausführung durchgeführt.

GitHub develop wurde lesend abgefragt: a926c72bf2ee48e8a31c4242130282b4720bfb45 (feat: add v0.11.4 verified immutable images). Die 23 zuvor für exakt diesen unveränderten Commit abgerufenen Blob-IDs stimmen mit der aus dem v0.11.4-ZIP rekonstruierten Basis überein. Kein vollständiger GitHub-Klon; keine Änderung am Remote. Alle 15 bisherigen PDF-Prüfsummen stimmen. Baseline unter nobody: 1002 passed, 13 skipped in 12,67 s. Der Auftraggeber hat die entsprechenden Gentoo-Tests bereits erfolgreich gemeldet.

Entscheidung: Die normale Software erhält ausschließlich lesende Kernel-Inspektion. Ein getrennter, strikt begrenzter synthetischer VM-Harness implementiert privilegierte Operationen, ohne sie im Dienst oder in Tests zu aktivieren. Damit bleiben reale Mount-Kompatibilität und Isolation eigenständige Abnahmepunkte. Keine neuen Python-Laufzeitabhängigkeiten und keine Datenbankschema-Änderung.

| Komponente | Aufgabe |
| --- | --- |
| mount_inspection.py | Read-only Kernel-Metadaten, Loop-/FD- und vollständige Baumprüfung; Cleanup-Beobachtung. |
| mount_provisioner.py | Kanonischer Plan, exakte Image-Gesamtfreigabe vor und nach Inspektion, historisches Receipt. |
| vm_mount_probe.py | Separater synthetischer VM-Harness: unshare, private Propagation, atomare Loop-Konfiguration, ROMFS-Mount, Cleanup. Privilegierter Pfad ungetestet. |
| offline_mount_probe.py | Nicht-Root-Diagnose auf monix/tron ohne Mounts; Namespace-/FD-Abfrage und versiegelte Image-Bytes. |
| Test- und VM-Dokumente | 122 neue Standardtests, tatsächliche Offline-Nachweise und simulierte privilegierte Pfade; separater VM-Gate-Plan. |

## 2 | Mount-Vertrag und Freigabegrenze

MountPlan ist kanonisches JSON mit Version 1, Job-Digest, PhysicalReview-Digest, festem ROMFS-Format und genau drei Rollen. Die Zielpfade /run/sofia-mount-probe/snapshot, /rootfs und /launcher werden ausschließlich aus dem festgelegten VM-Präfix und der Rolle abgeleitet. Benutzerdefinierte Ziele, andere Dateisysteme, abweichende Flags und Rollen oder nicht kanonische Daten werden verweigert.

inspect_approved_mounts akzeptiert ausschließlich den konkreten WorkerFenceService als vertrauenswürdige lokale Schnittstelle. Die physische Review wird neu aus den tatsächlichen SealedTree-/SealedImage-Handles rekonstruiert. pin_approved_images prüft die bestehende persistente Imagepflicht, aktuelle Freigabe, Frist, UID-/Epoch-Bindung und Fence. Der anschließende Read-only-Scan übernimmt bereits geöffnete Block- und Root-FDs. Nach dem Scan werden Review und aktuelle Freigabe erneut geprüft. Bei zwischenzeitlichem Widerruf entsteht kein erfolgreicher Inspektionsbericht.

InspectionReport bindet Plan-Digest, Namespace-Identität und drei unterschiedliche Mount-IDs/Blockgeräte an deren exakte Ziel-, Image- und Manifest-Digests. Der Nachweis ist punktuell, nicht persistent signiert und kein Lease, kein Mount-Grant und kein ExecutionResult.PASS. Die eigentliche FD-Übergabe vom zukünftigen getrennten privilegierten Dienst an den nicht privilegierten Worker fehlt weiterhin. Agent-Schema v6 und Worker-Schema v4 bleiben unverändert.

| Vertragselement | Feste Werte / Sicherheitsgrenze |
| --- | --- |
| Image-Rollen | snapshot, rootfs, launcher; jede Rolle mit SHA256, Länge, Tree-Manifest-Digest. |
| Mount-Flags | ro, nosuid, nodev, noexec; auch das Rootfs ist in dieser Inspektionsstufe nicht ausführbar. |
| Loop-Flags | READ_ONLY \| AUTOCLEAR (5); keine Partitionserkennung, kein DIRECT_IO, logische Sektoren 512 Byte. |
| Aufrufgrenze | Keine neue CLI-/RPC-Operation und keine systemd-Installation. Nur vertrauenswürdiger lokaler Code. |
| Cleanup-Reihenfolge | launcher, rootfs, snapshot; zuerst Root-FDs, dann normales Unmount, danach Loop-FDs und Abwesenheitsprüfung. |

## 3 | Namespace-, FD- und Blockgerätebindung

Der Inspektor pinnt einen vom vertrauenswürdigen VM-Administrator vor der Namespace-Erstellung gehaltenen Origin-FD und liest den aktuellen Thread-Namespace über /proc/thread-self/ns/mnt. NS_GET_NSTYPE und fstat prüfen den Namespace-Typ und die Identität; gleiche IDs werden verweigert. Der gesamte begrenzte mountinfo-Parser verlangt vollständig private Propagation (keine optionalen Propagation-Felder), eindeutige IDs und zyklusfreie Elternbeziehungen. Dieser Vergleich ist kein Beweis, dass der Origin tatsächlich der Host-Namespace war; dessen Herkunft muss der VM-Harness garantieren.

Für jede Rolle werden read-only Image-, Block- und Root-FDs dupliziert (ExitStack, CLOEXEC). Der ROMFS-Parser verifiziert das gesamte versiegelte Image erneut. Block-FD muss ein Loop-Blockgerät (major 7) sein. LOOP_GET_STATUS64 liefert Backing-Device/Inode, Offset, Längenlimit und Flags. Zusätzlich werden BLKROGET, BLKGETSIZE64 und BLKSSZGET sowie der SHA256 aller Blockbytes geprüft. Die Bindung wird vor und nach dem Lesen geprüft. Keine Verwendung des in mountinfo oder loop_info gemeldeten Quellpfads als Öffnungsautorität.

Root-FD muss ein Verzeichnis auf genau diesem Blockgerät sein. fdinfo mnt_id, tatsächlicher FD-Pfad, mountinfo-Ziel, Root /, fstype romfs, Mount- und Superblock-Flags sowie fstatvfs werden abgeglichen. Zusätzliche/gestapelte Mounts, Submounts und Aliase desselben Geräts werden verweigert. Nach der letzten Rolle werden die IDs, Loop-Mappings und VFS-Flags erneut geprüft; Namespace und vollständige Mounttabelle dürfen sich währenddessen nicht ändern.

| Grenze | Referenzprofil |
| --- | --- |
| Mountinfo | Max. 4 MiB und 8192 Einträge, striktes Escape-/Zahlformat, keine Zyklen. |
| Kernel-ABI | Linux x86_64/aarch64, 64-Bit; fehlende Unterstützung führt zur Verweigerung. |
| Loop-Zuordnung | Offset 0, Limit 0 oder exakte Größe, Backing-Inode/Device des versiegelten regulären memfd, gesamter Blockbyte-Digest. |
| Vertrauensannahme | Exklusiver privilegierter VM-Administrator. Read-only Beobachtungen allein verhindern keinen bösartigen Root-/Loop-Rebind zwischen Prüfungen. |

## 4 | Vollständiger Dateibaum und Cleanup

Der sichtbare Root-FD wird erneut mit capture_tree erfasst. openat2 begrenzt Descent auf den gepinnten Baum und verweigert Symlinks, Magiclinks, Mount-Übergänge sowie unzulässige reguläre und Spezialdateien. Inhalt, Größe, vollständige Verzeichnisse (auch leere), SHA256 und normalisierte Read-only-Modi werden mit dem ursprünglich versiegelten kanonischen Manifest verglichen. ROMFS-Owner UID 0 ist die Erwartung im VM-Pfad; die realen Offline-Dateibaumtests verwenden den jeweiligen Nicht-Root-Eigentümer.

Der Inspektor öffnet ausschließlich eigene FD-Kopien und schließt sie auf allen normalen Fehlerpfaden via ExitStack; geliehene FDs bleiben Eigentum des Aufrufers. Cleanup-Beobachtung verlangt denselben gepinnten Namespace und die Abwesenheit der Mount-IDs, Geräte-Aliase, Ziele und Unterziele. Für jedes ursprüngliche Loop-Gerät wird nach externem Cleanup ein neuer read-only FD erwartet; ausschließlich ENXIO aus LOOP_GET_STATUS64 gilt als beobachtete Nichtzuordnung. Fehlende Gerätedatei oder andere Fehler sind kein Erfolgsnachweis.

Der separat gespeicherte VM-Harness verwaltet erfolgreich erworbene Root-FDs, Mount-Ziele und Loop-FDs. Cleanup erfolgt in umgekehrter Reihenfolge, ohne force/lazy unmount und ohne explizites Detach eines möglicherweise fremden Loops. Er versucht die verbleibenden Aufräumschritte auch nach einem einzelnen Fehler; jeder nicht bestätigte Schritt führt zum NO-GO und zur Anweisung, die Wegwerf-VM zu verwerfen. Nach SIGKILL, blockierender Kernel-IO oder einem Absturz ist die vollständige Freigabe aller Ressourcen noch nicht nachgewiesen; ein externer VM-Watchdog ist erforderlich.

| Nachweis | Stand |
| --- | --- |
| Vollständiges Inventar | Echte Offline-Dateibaumtests inkl. fehlender/zusätzlicher Dateien, leerer Verzeichnisse, Links, Modi und falscher Inhalte. |
| FD-Cleanup | Echte FD-Lebensdauer-/Leak-Tests bei simulierten Teilfehlern; keine Schließung geliehener FDs. |
| Unmount-/Detach-Pfade | Referenzcode + kontrollierte simulierte Kernel-Resultate; reale Cleanup-Abnahme noch offen. |
| Historische Aussage | Nur Beobachtung im betreffenden Namespace, keine globale Garantie; Gerät kann später neu zugeordnet werden. |

## 5 | Isolierter synthetischer VM-Harness

deployment/gentoo/vm_mount_probe.py ist nicht in CLI, RPC, Worker oder systemd integriert. Der privilegierte Pfad ist nur mit Root, Einzelthread-Prozess, Linux-64-Bit-ABI, explizitem SOFIA_MOUNT_VM=1 und --disposable-vm-synthetic-only erreichbar. Er besitzt keine Eingabe für Projekt, Image, Gerät, Zielpfad oder ausführbaren Befehl. Die VM-Eigenschaft kann damit nicht technisch bewiesen werden; Bedienerfreigabe und echte Wegwerf-VM bleiben zwingend. Der Pfad wurde in dieser Bearbeitung NICHT ausgeführt.

Der spätere Harness verwendet ausschließlich drei fest eingebaute inerte synthetische Dateibäume. Er verlangt leere, vorab provisionierte root:root-0700-Verzeichnisse, keine bestehenden Mounts, einen vertrauenswürdigen /run-Elternpfad und exklusive Kontrolle. Erst nach erfolgreichem unshare(CLONE_NEWNS) und nachgewiesener abweichender Namespace-ID wird die rekursiv private Propagation gesetzt. Der Code nutzt atomar LOOP_CONFIGURE auf einem vom Loop-Control-Gerät als frei gemeldeten Loop; nach der Konfiguration wird ein read-only Block-FD geprüft. ROMFS wird von diesem gepinnten Block-FD an das feste Rollenziel gemountet, ohne exec/suid/dev.

Der synthetische Harness hat keinen Zugriff auf den Freigabe-Ledger und wird nicht für echte Projekt-Images verwendet. Die Verbindung von menschlicher Gesamtfreigabe mit einem getrennten privilegierten FD-Transport und einem echten VM-Lauf ist ein späteres Gate. Loop-Geräte sind nicht mount-namespace-lokal: auf einer echten Wegwerf-VM bleiben sie VM-global, deshalb darf niemals ein Host-Gerät an diese VM durchgereicht werden. Keine automatische Geräte-/Modul-Provisionierung oder Dienstinstallation.

| Abnahmestufe | Bedingung |
| --- | --- |
| A – Gentoo Laptop | Nur normaler Benutzer: Standardtests und offline_mount_probe.py. Kein sudo, kein Mount. |
| B – Wegwerf-VM | Separat ausdrücklich genehmigter synthetischer Kernel-Test. Kein Host-Mount, keine produktiven DBs/Schlüssel. |
| C – Genehmigte Images | Authentifizierte FD-Übergabe und reale Mount-Inspektion für freigegebene Images; noch offen. |
| Fehler | Bei Timeout, Fehler oder nicht bestätigtem Cleanup keine Weiterverwendung der VM. Keine automatische Wiederholung. |

## 6 | Validierung und Testnachweise

Referenzumgebung: Linux 6.18.64 x86_64, Python 3.13.5, SQLite 3.46.1, pytest 9.0.2 und Coverage.py 7.13.3. Unprivilegierter Coverage-Lauf: 1124 passed, 13 skipped in 15,26 s. Neue Standardtests: 122 passed (0,53 s). Die zehn ergänzenden UID-Harness-Regressionen wurden in getrennten abgeschlossenen Läufen bestanden. Insgesamt 1134 unterschiedliche bestandene Testfälle, 122 neue. Drei bisherige Live-Sandbox-Tests blieben offen. Ein zunächst falsch geschriebener Parametertest-Name wurde durch pytest --collect-only ermittelt und korrigiert; nur der abgeschlossene verified-images-Lauf wurde gezählt.

Kombinierte Statement-/Branch-Abdeckung (source=sofia): Gesamt 90 %, mount_inspection.py 90 %, mount_provisioner.py 95 %. Der separate deployment-Harness ist nicht Teil dieser Coverage-Angabe; seine privilegierten Syscalls wurden nicht ausgeführt. systemd-analyze verify Exit 0. Der neue unprivilegierte Offline-Probe bestätigte reale Namespace-ID, FD-Mount-ID, Ablehnung der Origin-Namespace und versiegelte Image-Bytes. /dev/loop-control war nicht vorhanden; daher kein tatsächliches Block-/Mount-Ergebnis.

Die neuen tests/security/test_mount_inspection.py und test_vm_mount_probe.py unterscheiden reale Kernel-/FD-/Dateibaumoperationen von simulierten Kernel-Fakten. Ein echter persistierter Image-Freigabeablauf wird vor/nach einer simulierten Mount-Beobachtung geprüft; Widerruf und geschlossene FD-Kopien werden nachgewiesen. Die bestehenden UID-Harness-Fälle bleiben Offline-/IPC-Nachweise, nicht Live-Mount-Nachweise. Details in Testbericht.txt.

| Negativtestgruppe | Nachweis |
| --- | --- |
| Protokoll / Namespace | Manipulierte mountinfo, Grenzwerte, falsche IDs, Propagation, Zyklen, Origin-Namespace, Mount-Flags und verschachtelte/aliased Mounts. |
| FD / Loop / VFS | Falscher Digest, nicht-block FD, abweichende Backing-Inodes/Offsets/Flags, Blockbyte- und Sektorfehler, Rebind und VFS-Flag-Fehler. Positive Loop-Statuspfade simuliert. |
| Gesamtfreigabe | Fehlende oder widerrufene Freigabe, falsche Plan-Rolle, nicht kanonische/abweichende Flags, doppelte Receipts. |
| Cleanup | Eigene FDs schließen, geliehene erhalten, reverse Cleanup, ENXIO-Vertrag, Fehler weitergeben, Namespace-Trennung vor jeder Mount-Operation. |

## 7 | Gentoo-Integration und offene Abnahmegates

Ausgangscommit auf monix: a926c72bf2ee48e8a31c4242130282b4720bfb45. Nur bei sauberem develop und exaktem Ausgangscommit den v0.11.5-Binärpatch per git apply --check und git apply --index übernehmen. Danach alle 16 PDF-Prüfsummen (docs/releases/*/SHA256SUMS) sowie git diff --cached --check prüfen. Normale Nicht-Root-Tests: python -m pytest -q tests/security/test_mount_inspection.py tests/security/test_vm_mount_probe.py (122 passed), python -m pytest (1124 passed, 13 skipped), optional Coverage. PYTHONPATH=src python deployment/gentoo/offline_mount_probe.py ausführen. Kein sudo und kein Start des VM-Harness auf monix oder tron.

Der separate VM-Abnahmeplan VM-ABNAHME-v0.11.5.md enthält die nötige spätere Infrastruktur und die Stop-Kriterien. Erst nach gesonderter Freigabe in einer Wegwerf-VM sind tatsächliche Namespace-/Loop-/Mount- und Cleanup-Operationen zulässig. Keine produktive Ausführung. Ein unabhängiger Review der privilegierten Syscalls und ihrer Lebensdauer ist erforderlich. Die vorhandene Linux-Kernel-Version auf dem Gentoo-Laptop und Python-3.14-Kompatibilität müssen lokal geprüft werden.

Die ursprüngliche SRS-Traceability bleibt maßgeblich; insbesondere FR04, FR05 und NFR04 bleiben offen. Mount-Inspektion ist kein Ausführungs- oder Isolationsnachweis. Ein produktiver v1.0.0-Release bleibt NO-GO. Quellen: Linux Kernel Documentation, /proc Filesystem (https://docs.kernel.org/filesystems/proc.html); mount_namespaces(7) (https://man7.org/linux/man-pages/man7/mount_namespaces.7.html); loop(4) (https://man7.org/linux/man-pages/man4/loop.4.html); Linux loop.c (https://codebrowser.dev/linux/linux/drivers/block/loop.c.html). Die Quellen und lokale UAPI-Header stützen die Schnittstellen, nicht die reale Abnahme des Harness.

| Offenes Gate | Erforderlicher Nachweis |
| --- | --- |
| Reale synthetische VM-Abnahme | ROMFS-Kernel-Mount, atomarer Loop-Setup, private Propagation, vollständiger sichtbarer Baum, Cleanup auch bei Teilfehlern, Host-Namespace unverändert. |
| Authentifizierter FD-Transport | Getrennte privilegierte Provisionierung, exakt freigegebene FDs, kontrollierte Lebensdauer, Watchdog und Wiederanlauf. |
| Live-Ausführung | Exec-Rootfs (aktuell absichtlich noexec), vollständige Loader-/Bibliothekskette, Live-Fencing/Stop, Anti-Rollback, Ressourcen-/Netz-/Secret-Isolation. |
| Produktiver Release | Reale Builds, Git, API, Gentoo-Abnahme und alle verpflichtenden Anforderungen. Gesperrt. |
