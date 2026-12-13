# VM-Abnahmeplan v0.11.4 – Verifizierte unveränderliche Images

**Status: ausschließlich Vorbereitung / NO-GO für produktive API- oder Worker-Ausführung.**

Diese Version erzeugt echte, begrenzte ROMFS-Format-Abbilder, prüft sie unabhängig in Userspace und versiegelt ihre Bytes. Sie führt keine Mount-Operation aus. Die Standard-Komposition, Health-IPC und Sandbox-Prototypen bleiben deaktiviert. Ein Read-only-Pin ist keine Ausführungsberechtigung. Die VM muss separat und ausdrücklich freigegeben werden; keine Test-Mounts und kein sudo auf dem Gaming-Server.

## Stufe A – Offline auf Gentoo (ohne Root, ohne Kosten)

1. Verifiziere Git-Commit, Patch und alle SHA256-Dateien. Verwende Python 3.14.11 und die vorhandene pytest/coverage-Umgebung.
2. `PYTHONPATH=src python deployment/gentoo/offline_image_probe.py`. Erwartet: `kernel_seals_verified`, `descriptor_read_only` und `image.sealed` sind true; `mount_performed`, `image.mount_verified_live` und `execution_enabled` sind false. Der Probe exportiert keine Datei und ruft keine externen Programme auf.
3. `python -m pytest -q tests/security/test_verified_images.py` (72 Standardfälle). Danach Gesamtsuite (1002 passed, 13 skipped, sofern die Linux-Kernelprimitiven verfügbar sind).
4. `PYTHONPATH=src python -m sofia.integration preflight`. `execution_enabled=false` muss erhalten bleiben.

## Stufe B – Wegwerf-VM, ausschließlich Offline-IPC

- Separates lokales VM-Dateisystem, keine Host-Ordner, keine SSH-/GPG-/API-Secrets, kein Netzwerk für die Test-VM, keine produktive Agent-DB. Drei getrennte numerische Nicht-Root-UIDs für Agent, Worker und Operator; Testzustände 0700 und SQLite-Dateien 0600. Keine Konten auf dem Gaming-Server verändern.
- Standardtests wie Stufe A. In dieser VM darf der ausdrücklich autorisierte Testharness als Root nur zum Start nichtprivilegierter Testkinder mit unterschiedlichen UIDs verwendet werden. `python -m pytest -q 'tests/integration/test_fence_coordinator.py::test_real_three_uid_sync_end_to_end[verified-images]'`. Erwartet: genau ein bestandener Fall. Legacy-Variante ebenfalls prüfen. Keine echten Tool- oder Worker-Prozesse starten.
- Ein neues synchronisiertes Projekt worker-lokal mit `register_project(project, human_uid, require_images=True)` registrieren. Ältere Projekte behalten ihre historische Offline-Kompatibilität. Kein implizites Upgrade alter Grants.
- Aktuelle JobBinding-/Review-Daten und `ImageBundle` aus tatsächlichen SealedTree-Inventaren erzeugen. `stage_physical(..., images=...)` bindet alle drei Image-Digests an den Proposal-Digest; der unabhängige Operator muss genau diesen bestätigen. `pin_approved_images(...)` prüft die tatsächlichen Image-Bytes und den aktuellen Fence erneut und gibt drei lokale, read-only, CLOEXEC-FDs zurück. Nur im Testharness; kein Transfer an einen Launcher. Historische Receipts bleiben reine Nachweise.
- Nachweis der Negativfälle: falsche UID, veralteter Fence, manipulierte Review, fehlendes Image, anderes Image, geschlossene Handles, verlorener ACK bzw. verlorene Zulassungsantwort. Kein produktiver Job.

## Stufe C – zukünftige isolierte Live-Mount-Abnahme (noch nicht freigegeben)

Diese Liste definiert Nachweise, nicht ausführbare Installations- oder Mount-Anweisungen. Eine spätere, separat genehmigte VM-Provisionierung muss eine neue sichere Mount-Komponente implementieren und prüfen. Niemals einen Host-Mount als Ersatz verwenden.

| Gate | Erforderlicher Nachweis |
|---|---|
| Kernel | ROMFS-Blocktreiber (`CONFIG_ROMFS_FS`, `CONFIG_ROMFS_ON_BLOCK` bzw. passendes Kernel-Äquivalent), Loop-Unterstützung falls erforderlich, MFD_NOEXEC_SEAL/F_SEAL_EXEC, Namespaces, cgroups v2. Keine automatische Modulinstallation. |
| Format-Kompatibilität | Ein isolierter VM-Kernel akzeptiert ausschließlich die selbst erzeugte, vorab vollständig geprüfte ROMFS-Quelle. Vergleich mit unabhängigem Referenzwerkzeug/Kernel-Reader; keine Fremdimages. |
| FD bis Mount | Ein speziell geprüfter Mount-Provisioner übernimmt exakt die versiegelten Read-only-FDs, prüft Siegel, Inode und vollständigen SHA256, bindet sie ohne erneutes Öffnen eines veränderbaren Quellpfads. Keine beliebigen Pfade oder Mount-Optionen aus RPC. |
| Mount-Identität | Dedizierte private Mount-Namespace; read-only Block-/Loop-Zuordnung (falls nötig), read-only/nosuid/nodev/noexec-Mount für die Abnahme, kein Shared-Propagation, keine Host-Binds. Nachweis durch Kernel-Mount- und Blockgeräteinformationen. |
| Vollständiger Baum | Rekursive unabhängige Prüfung sämtlicher normalisierter Pfade, regulärer Dateien und Verzeichnisse, Inhalte, Typen und Modi. ROMFS meldet 0644 bzw. 0755 für root:root; effektiver Schreibschutz muss durch das Read-only-Dateisystem nachgewiesen werden. Nur die beiden kanonischen Verzeichnislinks `.`/`..` sind erlaubt. Keine versteckten oder übermounteten Inhalte. |
| Negative Prüfung | Schreib-/Umbenennungs-/Mount-Quellen-Austausch, falsche FDs, unerlaubte Mount-Flags, fremde/zusätzliche Dateien und falsche Geräteidentität müssen verweigert werden. Fehler führen zu Cleanup, keinem Start. |
| Integritätsalternative | SquashFS ist ein möglicher späterer produktiveres Formatkandidat. dm-verity würde zusätzlich blockweise Integrität gegen eine unabhängig vertrauenswürdig gebundene Root-Hash prüfen; beide benötigen eigene Builder-/Verifier-/Kernel-Abnahme und ein vollständig gebundenes Format-/Versionsprofil. In v0.11.4 nicht implementiert. |
| Laufzeit | Das Launcher-Inventar enthält nur bwrap/python3, nicht den dynamischen Host-Loader, sämtliche Bibliotheken oder sonstige Laufzeitabhängigkeiten. Vor Exec vollständiges Runtime-Inventar und neue Freigabe. |
| Widerruf | Live-Fence/Lease und sichere Beendigung/Cleanup bei Widerruf oder Kommunikationsverlust, auch nach Mount. Pinning ist keine Lease. Alte Ledger-Backups dürfen nie aktiviert werden. |
| Ergebnis | Jede Stufe getrennt dokumentieren; alle temporären Mounts, Loop-Zuordnungen und Namespaces nachweislich entfernen. Keine API- oder Worker-Ausführung ohne neue ausdrückliche Freigabe. |

## Formatgrenzen

ROMFS-Referenzprofil: 4096 Inventareinträge, Dateibaumtiefe 32, maximal 127 ASCII-Bytes pro Name, 64 MiB pro Datei, 256 MiB Nutzdaten pro Baum. Image bis `MAX_TOTAL + MAX_ENTRIES*512 + 4096` Bytes; 1024-Byte-Padding. Nur normalisierte Datei-Modi 0444/0555 und Verzeichnismodus 0555, kein beliebiges Gentoo-Rootfs. Keine Symlinks, frei wählbare Hardlinks, Spezialdateien, xattrs oder dynamischen Metadaten. Das Format ist unkomprimiert; die Prüfsumme im ROMFS-Header ist kein kryptografischer Integritätsnachweis. SHA256 des vollständigen Images und das unabhängige Manifest-Readback sind zwingend. Alle drei Quellen sind versiegelte memfds, nicht auf Datenträger exportierte unveränderliche Dateien.

Referenz: Linux Kernel Documentation, ROMFS, https://docs.kernel.org/filesystems/romfs.html; Linux UAPI ROMFS, https://codebrowser.dev/linux/linux/include/uapi/linux/romfs_fs.h.html; Kernel-Leser, https://codebrowser.dev/linux/linux/fs/romfs/super.c.html.
