# SA-VAL-0115 – Abnahmeplan für isolierte Mounts

Status: vorbereitet, **NICHT live ausgeführt**. v0.11.4 ist die genehmigte Entwicklungsbaseline; produktive API- und Worker-Ausführung sind gesperrt.

## Stufe A – Normaler Gentoo-Benutzer (monix)

Nur Offline-Prüfungen. Kein `sudo`, kein `mount`, kein `losetup`, keine Modulaktivierung oder Diensteinstallation.

```sh
python -m pytest -q tests/security/test_mount_inspection.py tests/security/test_vm_mount_probe.py
python -m pytest
PYTHONPATH=src python deployment/gentoo/offline_mount_probe.py
```

Erwartet: 122 neue Standardtests, 1124 Standardtests insgesamt, 13 Skips. Der Probe meldet `namespace_identity_readable`, `fd_mount_id_readable`, `origin_namespace_rejected` und `sealed_image_verified` als true; `mount_performed` und `execution_enabled` als false. `loop_control_present` ist nur eine Bestandsinformation, keine Abnahme.

## Stufe B – Separat zu genehmigende Wegwerf-VM

**Nicht auf monix, tron oder einem produktiven Host ausführen.** Noch keine Freigabe zur Durchführung. Der neue privilegierte Referenzharness ist nicht in CLI, RPC, systemd oder Worker-Komposition eingebunden; er hat keine Möglichkeit zur Annahme externer Images, Projekte, Pfade oder Befehle. Er erzeugt nur drei fest vorgegebene inerte Fixtures und kann keine Programme starten. Die technische VM-Eigenschaft ist nicht automatisch beweisbar; die expliziten Schalter sind nur eine zusätzliche Sperre.

Voraussetzungen für eine spätere separate Freigabe:

- Neu provisionierte, wegwerfbare VM mit Snapshot vor dem Test, keine Host-Verzeichnisse oder Geräte durchgereicht, kein Netzwerk, keine Schlüssel, keine produktiven DBs. Vertrauenswürdige Kernel-/Python-/Quellcode-Installation und manuelle Signaturprüfung.
- Kernel für ROMFS auf Blockgeräten, Loop-Geräte (`LOOP_CONFIGURE`, `LOOP_GET_STATUS64`, `BLKROGET`, `BLKGETSIZE64`, `BLKSSZGET`), Mount-Namespaces, procfs und memfd-Seals. x86_64/aarch64, 64-Bit-ABI. Fehlende Funktionen sind ein NO-GO, kein Fallback.
- In der VM ausschließlich für den Harness leere, vorab provisionierte, root:root 0700-Verzeichnisse `/run/sofia-mount-probe/{snapshot,rootfs,launcher}` und die Elternstruktur `/run/sofia-mount-probe` root:root 0700. Keine vorhandenen Mounts darunter; exklusiver privilegierter Zugriff während des gesamten Tests. Die VM-Administration sorgt für Geräteverfügbarkeit; der Harness erstellt keine Geräteknoten.
- Einzelthreadiger, separater Prozess. Erst Original-Namespace-FD pinnen, dann `unshare(CLONE_NEWNS)`, unterschiedliche Namespace-Inodes beweisen, anschließend rekursive private Propagation herstellen. Vor dem Loop-Setup erneut vollständige Staging- und Propagationsprüfung. Der Host-Namespace der VM wird nicht betreten oder verändert; Loop-Geräte sind allerdings VM-global und dürfen niemals mit dem realen Host geteilt werden.
- Atomare Konfiguration freier Loops mit `LO_FLAGS_READ_ONLY|LO_FLAGS_AUTOCLEAR`, logischem Sektor 512, Offset 0, gesamter Image-Größe. Keine Wiederverwendung einer bestehenden Zuordnung, kein `LOOP_CHANGE_FD`. Vor Mount vollständige Blockbyte-Prüfung gegen versiegelte Image-FDs. Mount-Quelle ist der gepinnte Block-FD; Ziel ausschließlich die festen VM-Rollen. Flags `ro,nosuid,nodev,noexec`. Kein Exec-Mount.
- Vollständige Inspektion der drei sichtbaren Bäume; Mount-ID, Namespace-ID, major/minor, Backing-Inode/Device, Blockgröße, SHA256, Root-/Zielpfad und Mount-/Superblock-/VFS-Flags überprüfen. Keine verschachtelten, gestapelten oder aliased Mounts. Erneute Identitätsprüfung am Ende.
- Cleanup: Root-FDs schließen, Mounts in umgekehrter Reihenfolge normal unmounten (kein lazy oder force), Block-FDs schließen, AUTOCLEAR beobachten. `LOOP_GET_STATUS64` muss beim erneuten Öffnen des ursprünglichen Geräts ENXIO liefern. Danach im selben gepinnten Namespace die Abwesenheit aller Mount-IDs, Geräte-Aliase und Ziele prüfen. Das bloße Vorhandensein eines ungebundenen Loop-Geräteknotens ist kein Fehler.
- Die spätere separat autorisierte Durchführung des Harness erfordert explizit `SOFIA_MOUNT_VM=1` und `--disposable-vm-synthetic-only` sowie Root in der Wegwerf-VM. Keine Aktivierung in diesem Meilenstein. Bei jeder fehlenden Beobachtung, Fehlern, Timeout, Abbruch oder unvollständigem Cleanup VM quarantänisieren und verwerfen. Ein externer Watchdog ist Pflicht; Absturz-/SIGKILL-Cleanup und blockierende Kernel-IO sind noch nicht nachgewiesen.

## Stufe C – Integrierte VM-Inspektion genehmigter Images (offen)

Die lokale vertrauenswürdige Schnittstelle `inspect_approved_mounts` prüft unabhängige Gesamtfreigabe und Fence vor und nach der Inspektion. Sie übernimmt nur bereits geöffnete FDs und erzeugt keine Mounts. Der künftige getrennte privilegierte Dienst braucht ein authentifiziertes FD-Übergabeprotokoll, einen nachweislich exklusiven VM-Namespace und einen Stop-/Cleanup-Watchdog. Der synthetische Harness ist nicht dieser Dienst und besitzt keinen Ledger-Zugriff. Historische Inspektionsnachweise sind keine Live-Leases und kein `ExecutionResult.PASS`.

Weitere offene Gates: reale Loop-/Mount-Kompatibilität, sichere FD-Übergabe, vollständige Host-Loader-/Library-Attestation, exec-fähiger Rootfs-Entwurf (die aktuelle Sicht ist absichtlich noexec), Live-Fencing/Stop, Anti-Rollback, reale Sandbox/Ressourcen-/Netz-/Secret-Isolation, Build-/Test-/Git-/API-Abnahme. Kein produktiver v1.0.0-Release.
