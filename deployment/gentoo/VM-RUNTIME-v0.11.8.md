# Reproduzierbare synthetische Boot-Umgebung – Vertrag v0.11.8

## Scope

Dieser Entwicklungsstand enthält einen deterministischen newc-Quellcode-Overlay und einen festgelegten QEMU-Startvertrag, aber **keinen bootfähigen Kernel oder vollständigen Basis-Initramfs**. Keine Abhängigkeit wird installiert oder aus dem Netz bezogen. Keine VM oder privilegierte Operation freigegeben. Die Runtime ist ein eigener, separat zu genehmigender und zu prüfender Build.

## Reproduzierbare Eingaben

- Separat gepinnter x86_64-Linux-Kernel (bzImage), Kernelquellen/Commit, Konfiguration, Compiler-Version und reproduzierbarer Build-Nachweis. Built-in mindestens BLK_DEV_INITRD, ROMFS_FS, BLK_DEV_LOOP, DEVTMPFS, PROC_FS, SYSFS, UNIX, NAMESPACES, MEMFD_CREATE; Kernel- und Architekturunterstützung für pidfd, openat2, Mount-Namespaces und loop ioctls; keine unnötigen Treiber oder Netz-Dienste. Konkrete Kconfig-Abhängigkeiten für die gewählte Kernel-Version prüfen. Initramfs-Compression passend zur Kernel-Konfiguration.
- Separat geprüfter minimaler Initramfs mit /init, /usr/bin/python3 (>=3.11), vollständiger Standardbibliothek und Loader-/Bibliotheksabhängigkeiten, /bin/sh und geprüften minimalen Boot-/Shutdown-Werkzeugen. Keine Netzwerkdienste, Login-Shell, SSH, Secrets, Datenplatten oder Host-Rootfs. Normale Gast-UID/GID 65534; keine zusätzlichen Gruppen. Base-Archiv komplett inventarisieren, Dateimodi/Links/Geräte/Hashes prüfen, keine fremden Inhalte unter /opt/sofia, keine vorab angelegten Sofia-State-/Socket-/Mount-Verzeichnisse. Base-Initramfs-Länge auf vier Bytes ausrichten; gepinnte, kanonische Eingabe. Gast-Root und dessen /init sind explizite Vertrauensannahmen.
- Vertrauenswürdiges /init bereitet ausschließlich im später freigegebenen Gast proc, sysfs, devtmpfs und /run vor und stellt /dev/loop-control sowie Loop-Geräte bereit. Es startet nach separater Freigabe genau den fest eingebauten Gast-Launcher mit erwarteter lokaler Umgebung, sammelt das Ergebnis und fährt den Gast herunter. Das ist eine Anforderung an den unabhängigen Basis-Build, kein hier ausgeführtes Init-Skript. Weder Bootmarker noch UID/PID beweisen, dass ein Host eine VM ist. Beide Live-Gates sind hart deaktiviert.
- Extern separat geprüfter Host-QEMU-Build inklusive Binärdatei, Loader, Bibliotheken, Firmware/BIOS und Konfigurationsdateien; SHA256 der konkreten Binärdatei im VMContract. TCG ohne KVM, keine Host-Geräteübergabe. Seccomp-Build/Optionen und tatsächliche Laufzeit prüfen. Dedizierte Nicht-Root-UID ohne Secrets/Netz/Host-Freigaben, isolierte private State-/Arbeitsverzeichnisse, externe Cgroup-Ressourcenbegrenzung und Watchdog gegen Controller-Absturz. Keine Host-Mounts.

## Reproduzierbarer Source-Overlay

`PYTHONPATH=src python deployment/gentoo/offline_vm_acceptance_probe.py` erzeugt aus dem vertrauenswürdigen Entwicklungscheckout eine sortierte newc-CPIO-Erweiterung. Nur Python-Quellen unter `src/sofia/` und die drei festen Gast-Skripte werden aufgenommen. Verzeichnisse 0755, reguläre Dateien 0444, UID/GID 0, mtime 0, deterministische Inode-Nummern, keine Links, Geräte oder Spezialdateien, 512-Byte-Endausrichtung. Separater Parser prüft die vollständige Struktur und kanonische Rekonstruktion. Kein Archiv-Extrahieren, kein Boot, kein Mount. Die Probe verwendet absichtlich inerte Platzhalter für Kernel/Basis. Identische Eingabe-Bytes ergeben identische Overlay-Bytes.

Bei später separat genehmigtem Runtime-Build: exakten Overlay-Digest, Kernel-Digest, Base-Digest, kombinierten Initrd-Digest und QEMU-Digest unabhängig freigeben. `vm_acceptance.contract` bindet diese Werte sowie Szenario, frisches Ticket, feste UID, Host- und Gastfristen und Startprofil; `prepare` prüft die Bytes erneut und pinnt die kombinierten Boot-Assets in read-only versiegelten memfd-FDs. Bootbarkeit, vollständige Base-Inventarprüfung, Provenienz und Host-Runtime sind zusätzliche Gates; Hashes alleine ersetzen sie nicht.

## Referenzen

- QEMU invocation: https://www.qemu.org/docs/master/system/invocation.html
- Linux initramfs buffer format: https://www.kernel.org/doc/html/latest/driver-api/early-userspace/buffer-format.html
- Bestehende synthetische Probe, FD-, Mount- und Fencing-Verträge v0.11.5–v0.11.7.
