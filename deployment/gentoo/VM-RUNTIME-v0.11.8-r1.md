# Gentoo VM-Runtime – v0.11.8-r1 (Offline-Vorbereitung)

**Keine VM, kein Host-Mount, keine produktive API- oder Worker-Ausführung.** Baseline: `9f41afb0f550d9d25beeabd321bdfa51f7e86c45` (v0.11.8 auf develop). Das ist eine Ergänzung der bestehenden Abnahme, kein Übergang zu v0.11.9 und keine Live-Freigabe. Kernel, vollständige Python-/ELF-Runtime, QEMU-Runtime und ihre Provenienz bleiben separat zu provisionieren und zu prüfen. Der neue `/init` ist absichtlich inert, meldet `SOFIA_RUNTIME_PREPARATION_ONLY` und beendet sich mit 125; niemals booten, um diesen Zustand zu testen.

## 1. Host-Diagnose auf tron (normaler Benutzer, keine Installation)

```sh
cd ~/git/sofia-agent
PYTHONPATH=src python -m sofia.integration preflight
PYTHONPATH=src python deployment/gentoo/offline_vm_runtime_probe.py
```

Optional: die **fertige Gastkernel-Konfiguration** eines separaten Build-Verzeichnisses prüfen (`--kernel-config /absoluter/pfad/gast-build/.config`). Nicht die produktive Host-Konfiguration verändern. Die Diagnose öffnet ausschließlich lesend die vorhandene cgroup-v2-Hierarchie und die aktuelle eigene cgroup via `/proc/self/cgroup`, den festen QEMU-Kandidaten `/usr/bin/qemu-system-x86_64` (wenn vorhanden) und die explizit angegebene Config. Sie führt keine Programme aus, spricht nicht mit systemd, schreibt keine cgroup-Datei und verändert keine Kernel-Option. Ein fehlender QEMU-Kandidat, fehlende Controller oder eine nicht lesbare eigene cgroup sind zu dokumentieren; keine automatische Installation und kein sudo. `base_fixture_verified=true` bedeutet Formatprüfung inerter ELF-Header-Fixtures, **nicht** funktionierende ELF-Dateien oder Bootbarkeit. `qemu.candidate_verified=true` wäre nur ein Hash eines root-eigenen regulären ausführbaren Kandidaten; keine unabhängige Freigabe und keine Closure-Attestation. `snapshot_readable=true` gilt nur für die bestehende eigene cgroup, nicht für die künftige VM-Sitzung.

## 2. Kernel: separater x86_64-Build

Zunächst exakte Kernelquelle (Gentoo-Patchstand, Archiv-/Git-Digest, Signatur/Provenienz) und Toolchain (Compiler, Binutils, make, relevante Build-Abhängigkeiten, Paketversionen und SHA256) festlegen und unabhängig freigeben. `sofia-vm-kernel.config` ist ein **Fragment**, keine vollständige `.config` und kein Beweis, dass eine Kernel-Version die Optionen erfüllt. Das Profil fordert built-in ROMFS über Block-Backing, loop, initrd, devtmpfs, proc/sysfs/tmpfs, UNIX, Namespaces, memfd, ELF/Skript-Ausführung, serielle Konsole und weitere Basisfunktionen. Module und Kexec bleiben deaktiviert; kein eingebettetes Initramfs und kein erzwungener Kernel-Cmdline. Unkomprimiertes newc benötigt keine zusätzliche Dekompressionsoption. `/init` muss später ausschließlich im freigegebenen Gast proc, sysfs, devtmpfs und `/run` vorbereiten; DEVTMPFS_MOUNT ersetzt dies im Initramfs nicht. openat2, pidfd, SCM_RIGHTS, SCM_CREDENTIALS, Loop-ioctls und Mount-Namespace müssen im tatsächlich gewählten Kernel geprüft werden.

**Geplanter unprivilegierter Offline-Build, erst nach Review der Quellen und Toolchain.** Die folgenden Befehle wurden nicht ausgeführt. Benutze einen separat gepinnten, vertrauenswürdigen Gast-Quellbaum, nicht den aktiven Host-Build. Kein `make install`, `modules_install`, genkernel, GRUB-Update oder `/boot`-Schreibzugriff.

```sh
# SRC: geprüfter absoluter Gast-Kernel-Quellpfad, manuell festlegen
# OUT: neu angelegtes privates Build-Verzeichnis ausserhalb des Quellbaums
# REPO: Sofia-Agent-Checkout; EPOCH: unabhängig festgelegte Quellzeit
export LC_ALL=C TZ=UTC
export KBUILD_BUILD_USER=sofia KBUILD_BUILD_HOST=offline KBUILD_BUILD_VERSION=1
export SOURCE_DATE_EPOCH="$EPOCH"
export KBUILD_BUILD_TIMESTAMP="$(date -u -d "@$EPOCH" '+%Y-%m-%d %H:%M:%S UTC')"
make -C "$SRC" O="$OUT" ARCH=x86_64 x86_64_defconfig
"$SRC/scripts/kconfig/merge_config.sh" -m -O "$OUT" \
    "$OUT/.config" "$REPO/deployment/gentoo/sofia-vm-kernel.config"
make -C "$SRC" O="$OUT" ARCH=x86_64 olddefconfig
cd "$REPO"
PYTHONPATH=src python deployment/gentoo/offline_vm_runtime_probe.py \
    --kernel-config "$OUT/.config"
# Nur nach profile_satisfied=true und manueller Review des vollständigen Config-Diffs:
make -C "$SRC" O="$OUT" ARCH=x86_64 -j2 bzImage
sha256sum "$OUT/.config" "$OUT/arch/x86/boot/bzImage"
```

`kernel_config()` prüft die abschließende Konfiguration strikt, meldet fehlende/nicht eingebaute Symbole, verbotene aktivierte Symbole und fehlende/nichtleere Initramfs-Einstellung. Nicht sichtbare deaktivierte Symbole werden separat gemeldet; sie müssen gegen die gepinnte Kconfig geprüft werden. Kernel-Familie und genaue Version bewusst erst nach dieser Review festlegen; keine Garantie, dass jede Gentoo-Version identisch konfigurierbar ist. In zwei sauberen getrennten Builds gleiche Eingaben, Toolchain, Umgebungsvariablen, Quell- und Buildpfade (oder dokumentiertes Path-Mapping), Build-Salt und lokale Version sicherstellen. Ergebnis-Hashes vergleichen; Abweichung blockiert die Freigabe. CPU-Kompatibilität mit QEMU `qemu64` und nicht mit `-march=native` voraussetzen. Keine Aussage über die Sicherheit oder Bootbarkeit des tatsächlichen Kernels ohne spätere Tests.

## 3. Basis-Initramfs: unabhängige Runtime-Staging-Phase

- Separates geprüftes Gentoo-x86_64-Runtime-Staging, niemals `/`, `/usr`, `/lib` des Hosts als Staging-Root registrieren. Minimaler geprüfter Shell-Interpreter und Python >=3.11 einschließlich Standardbibliothek, nativer Module, ELF-Interpreter und transitiver DT_NEEDED-Abhängigkeiten; erforderliche Laufzeitdaten ebenfalls erfassen. Binärdateien und Libraries für den festen QEMU-CPU-Featurelevel bauen. Keine Netzwerkdienste, Login-Shell als Dienst, SSH, Secrets, Projektdateien, fremde `/opt/sofia`-Inhalte, Geräte, ACLs, Capabilities oder sonstige Spezialdateien.
- Paketquellen, Manifest und Toolchain unabhängig pinnen. ELF-Interpreter, RPATH/RUNPATH und rekursive Abhängigkeiten lesend mit vertrauenswürdigem ELF-Parser inventarisieren; kein `ldd` auf ungeprüften Executables. Keine automatische Kopie der Host-Runtime. Benötigte Symlink-/Hardlink-Aliase als explizite unabhängige Kopien im Staging auflösen, nicht während des Packens. Prüfe Versionen, Lizenz-/Sicherheitsupdates und vollständige Ladepfade. Kein ungeprüfter Netzwerkdownload.
- `vm_runtime.base_from_stage(root_fd, entries)` liest nur die unabhängig freigegebene Liste von `{path, mode, bytes, sha256}` aus einem dedizierten, vom Aufrufer besessenen, nicht gruppen-/weltbeschreibbaren Staging-Root-FD. `openat2` NO_XDEV/NO_SYMLINKS/NO_MAGICLINKS/BENEATH, O_PATH vor Lesezugriff, Type/Mode/Owner/Nlink/Size/Xattr/Digest und Identität vor/nach Lesen. Unregistrierte Dateien werden nicht übernommen; keine Vollständigkeitsbehauptung für die Staging-Hierarchie. Manifest muss separat auf Closure und Geheimnisse überprüft werden. Kein gleichzeitig schreibender Prozess unter derselben UID.
- Normalisierte Modi 0444/0555, 0755 für Verzeichnisse, UID/GID 0, mtime 0, sortierte Einträge, maximal 8192 Verzeichnis-/Dateieinträge (plus inertem init und Trailer), maximal 128 MiB Archiv. Zulässige Nutzpfade nur `bin`, `usr/bin`, `lib`, `lib64`, `usr/lib`, `usr/lib64`. Mindestmarker `/bin/sh`, `/usr/bin/python3` (ausführbar, ELF-Magic) und Python `os.py`, `encodings/__init__.py`. Marker beweisen weder ELF-Korrektheit noch vollständige Runtime. Fehlende erforderliche Pfade werden nicht automatisch durch Host-Dateien ergänzt. Falls das gewählte Gentoo-Runtime-Profil weitere Pfade benötigt, ist eine überprüfte Format-Erweiterung erforderlich.
- Fester inaktiver `/init`, kein Mount, kein Gaststart. `verify_base()` liest die vollständige newc-Struktur und vergleicht kanonische Rekonstruktion; `inventory()` erstellt ein SHA256-Dateiinventar mit ausdrücklichem `dependencies_verified=false`, `boot_verified=false`. Base und Source-Overlay sind separat kanonisch zu erzeugen und nach unabhängiger Review exakt bytegebunden in den bestehenden VMContract zu übernehmen. Zwei unabhängig gepackte Basen vergleichen. Kein Extrahieren untrusted Archives. Beide bestehenden Live-Gates bleiben unverändert false.

Beispiel für einen späteren **reinen Dateibuild**, nach unabhängiger Manifestprüfung, in einem privaten Offline-Build-Verzeichnis: die geprüfte Manifestliste an `base_from_stage()` übergeben, `verify_base()` und `inventory()` aufrufen; ausschließlich in eine neue Datei `base.cpio` (exclusive `xb`) in diesem Verzeichnis schreiben. Das Modul stellt absichtlich keine automatische Host-Dateisuche, Paketinstallation, Schreib- oder Boot-CLI bereit. Das Resultat mit dem gesperrten `/init` ist **kein abnahmefähiges Boot-Image**. Nach gesonderter Freigabe wird ein unabhängig geprüftes Gast-init erforderlich, das nur die synthetischen Testrollen startet und die VM kontrolliert herunterfährt. Die spätere Änderung des Init-Vertrags und des Live-Gates erfordert Review; nicht manuell umgehen.

## 4. Host-QEMU-Runtime und unabhängige Überwachung

Siehe `VM-WATCHDOG-v0.11.8-r1.md`. Dedizierter unprivilegierter QEMU-Dienstbenutzer `sofia-vm`, anderer unabhängiger Supervisor, Systemmanager als getrennte Vertrauensgrenze. Weder Agent noch QEMU dürfen die Supervisor-Journale ändern oder Dienst-/Slice-Rechte besitzen. Der Supervisor bleibt ausserhalb des Sitzungs-Slice. QEMU-Binärdatei, Loader, sämtliche Libraries, Firmware/BIOS, QEMU-Daten-/Konfigurationspfade, seccomp-Unterstützung, installierte Paketversionen und Herkunft sind vor Freigabe unabhängig zu pinnen. Reales systemd/cgroup-v2-Readback und vollständige Ressourcen-/Absturzabnahme fehlen; der Host-Probe kann nur Kandidaten erkennen. Keine pauschalen Root- oder D-Bus-Polkit-Rechte an Agent/Worker vergeben.

## Quellen (technische Referenz)

- Linux cgroup v2: https://docs.kernel.org/admin-guide/cgroup-v2.html
- Linux initramfs buffer format: https://www.kernel.org/doc/html/latest/driver-api/early-userspace/buffer-format.html
- systemd.service: https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html
- QEMU invocation: https://www.qemu.org/docs/master/system/invocation.html
