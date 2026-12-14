# v0.11.8-r2 – tatsächliche Runtime-Provisionierung: Offline-Werkzeuge

**Keine VM, kein Host-Mount, keine produktive API- oder Worker-Ausführung.** Baseline: `89df7c643ac4c721c15f48f36ce1967e9bba7dc6`, develop, r1 inklusive KDE-cgroup-Testfix. r2 liefert die Werkzeuge zum Prüfen und Paketieren tatsächlicher, separat bereitgestellter Runtime-Assets; diese Assets sind noch nicht Bestandteil des Releases. Das alte `/init` bleibt inert und beide VM-Live-Gates bleiben false. Nicht manuell umgehen.

## Host tron (gemeldete Evidenz vom 13.12.2026)

- x86_64, Kernel `7.3.8-gentoo-x86_64-sofia`, QEMU 11.1.4, systemd 262.2, Python 3.14.11; 24 CPU-Threads. cgroup2: cpuset cpu io memory pids dmem, eigener Snapshot lesbar. Keine dedizierte VM-cgroup oder reale Limiterzwingung nachgewiesen.
- QEMU-Kandidat SHA256 `2fc86693f11ce17dc0a63f9373c318ae81e80bcc0c9d10b88a26d76db5b4cb8c`. Das ist ein beobachteter Kandidatenhash, keine unabhängige Provenienzfreigabe. Auf tron neu prüfen. Aktualisierte Binärdatei erfordert neuen Review, nicht einfach neuen Hash als Freigabe behandeln.
- r1: 1625 passed, 18 skipped, 89 % kombinierte Coverage auf tron. Ein Controller-Journaltest zunächst fehlgeschlagen, isoliert und in 20 Wiederholungen bestanden, vollständige Regression danach grün; ursprünglicher Traceback fehlt.

Lesende Diagnose (normaler Benutzer, keine Dienstaktivierung):

```sh
cd ~/git/sofia-agent
PYTHONPATH=src python deployment/gentoo/offline_vm_r2_probe.py \
  --qemu-sha256 2fc86693f11ce17dc0a63f9373c318ae81e80bcc0c9d10b88a26d76db5b4cb8c \
  --check-pid1-bus
```

`candidate_matches_expected_digest=true` bindet nur die Bytes. `elf_review_complete=true` bedeutet statische direkte ELF-Analyse. Ein für den konservativen Parser ungeeignetes ELF führt zu `elf_review_complete=false`, auch wenn der Hash übereinstimmt. `pid1_owner_observed=true` bedeutet, dass der lesende Busadapter den Systemmanager als UID 0 / PID 1 beobachtet hat; kein gestarteter Testdienst. `unit_verified`, `runtime_dependency_closure_verified`, `boot_verified`, `vm_started`, `mount_performed`, `live_enabled`, `execution_enabled` bleiben false. Kein sudo, kein systemd-run, kein cgroup-Schreibzugriff.

## A. Separater Gastkernel – Provisionierungsrezept (noch nicht ausgeführt)

Kandidat ist der zur bekannten Hostfamilie passende Gentoo-Quellstand 7.3.8, **nicht** das Host-bzImage. Festlegung erst nach Prüfung tatsächlicher Quellpakete, Signaturen, Patchstand und Toolchain. Keine Version aus uname als Provenienzbeweis. Zunächst lesend erfassen: `portageq match / sys-kernel/gentoo-sources`, `readlink -f /usr/src/linux`, `gcc --version`, `ld --version`, `make --version`, `python --version`. Kein Paketupdate oder Hostkernel-Rebuild erforderlich.

Im separaten privaten Buildbereich: zwei saubere, independently reviewed Gast-Builds aus denselben gepinnten Quellen und Toolchain. Quelle, Paketmanifest, Patches, Compiler, Binutils, make, Build-Abhängigkeiten und Umgebungsparameter als SHA256-Inventar erfassen. Gleicher kanonischer Quell- und Buildpfad für beide Läufe (oder überprüftes Path-Mapping); beide Outputs vor erneuter Nutzung des Buildpfads separat sichern. Festes SOURCE_DATE_EPOCH aus dem Quellstand, feste KBUILD_BUILD_USER/HOST/VERSION/TIMESTAMP, lokale Version, Salt und Toolchain. Kein `-march=native`: Gast muss zum festgelegten qemu64-Profil passen. Kein Root-Build, kein `make install`, `modules_install`, genkernel oder GRUB-Update, kein Schreibzugriff auf `/boot`.

Für jeden Build gelten die Befehle aus [r1](VM-RUNTIME-v0.11.8-r1.md), Abschnitt 2: x86_64_defconfig, merge_config.sh mit `sofia-vm-kernel.config`, olddefconfig, Profilprüfung der finalen .config, `make -j2 bzImage`. Vollständige Konfiguration unabhängig reviewen. Quell- und Buildinventar extern aufbewahren. Anschließend die beiden `.config` und `arch/x86/boot/bzImage` vergleichen. `vm_provision_runtime.kernel_pair` prüft Bytegleichheit, finales Profil und grundlegenden x86-Bootheader (Magic, Bootflag, Protokoll >=2.12, LOAD_HIGH, 64-Bit-Flag, Setup-Größe). Header und gleiche Bytes belegen weder echtes Linux noch unabhängige Builds oder Bootbarkeit. Beide finalen Hashes werden zusätzlich im unabhängig geprüften Runtime-Manifest gebunden.

## B. Separates Python-/ELF-Staging

Nur geprüfte Gentoo-x86_64-Paketartefakte in einem neuen privaten Staging-Verzeichnis bereitstellen. Keine automatische Kopie von `/`, `/usr`, `/lib` des Hosts, keine geheimen Daten, keine Geräte, ACLs, Capabilities, Netzwerkdienste oder Post-Install-Skripte. Kein Host-Mount und keine Chroot-Ausführung. Benötigt werden explizit `/bin/sh` (ELF), `/usr/bin/python3` (ELF), Standardbibliothek und native Module, ELF-Interpreter sowie alle benötigten Bibliotheken und Laufzeitdaten. Build für qemu64-CPU-Profil. Der Runtime-Staging-Vertrag aus r1 erlaubt nur reguläre Dateien in bin, usr/bin, lib, lib64, usr/lib und usr/lib64. Notwendige Link-Aliase als explizite unabhängige Kopien vorbereiten; keine Links im Archiv. Zusätzliche Pfade oder nicht unterstützte Loader-Semantik sind ein neuer Review-/Entwicklungspunkt, kein Grund, den Parser zu umgehen.

Der neue ELF-Parser liest ELF64/x86_64/LE Program Header, PT_LOAD-Abbildungen, PT_INTERP, PT_DYNAMIC, DT_STRTAB/DT_STRSZ, DT_NEEDED und DT_SONAME aus Bytes. Er führt keine ELF-Datei und kein ldd aus. Absolute/relative Suchpfad-Injektion, RPATH/RUNPATH, Audit-/Filter-/Auxiliary-/Config-Tags, spezielle Loaderflags und uneindeutige Bibliotheksnamen werden verweigert. Explizite Bibliotheken ausschließlich unter lib, lib64, usr/lib, usr/lib64. Alle ELF-Objekte, auch native Python-Module, werden inventarisiert und ihre direkten Kanten geprüft; fehlende transitive Kanten blockieren das Paket. Der Interpreter muss exakt unter seinem angegebenen Pfad existieren. Nicht-ELF-.so-Dateien werden verweigert. Das ist eine statische Graphprüfung, **keine vollständige ld.so-Simulation**. Dlopen, NSS, Python-Imports, Symbolversionen, Relocations/IFUNC, CPU-Features, Loader-Suchpfade, Firmware und Laufzeitdaten separat abnehmen. Insbesondere hostseitige QEMU-Plugins, Firmware, glibc-hwcaps und vollständige Host-Abhängigkeitsclosure sind noch nicht unabhängig verifiziert.

## C. Exakte Manifest- und Paketier-Schnittstelle

Kanonisches ASCII-JSON, keine Leerzeichen am Dateiende, sortierte Objektkeys, keine doppelten Keys, Floats oder NaN, max. 4 MiB und 8192 Dateieinträge. Schema:

```text
version: 1
kernel_source_sha256: 64 lowercase hex characters
kernel_config_sha256: 64 lowercase hex characters
kernel_sha256: 64 lowercase hex characters
toolchain_sha256: 64 lowercase hex characters
files: list of {path, mode, bytes, sha256}
```

`path` gastrelativ, `mode` als dezimale Ganzzahl 292 (0444) oder 365 (0555), `bytes` als Integer, `sha256` als 64-stelliger Hexdigest. Erstelle das Kandidatenmanifest aus einer expliziten Paket-/Dateiliste (keine automatische Hostsuche). `canonical()` aus `sofia.adapters.outbound.development.manifest` erzeugt die exakte Kodierung. Vergleiche die Kandidatenliste mit signierten Paketquellen und dem separaten Quell-/Toolchain-Inventar. Der erwartete Manifestdigest muss getrennt vom Kandidaten aufbewahrt und ausdrücklich überprüft werden; er ist keine digitale Signatur oder menschliche Freigabe an sich. Das Werkzeug verifiziert die Dateibytes und finalen Kernel-Digests, nicht die Herkunftsbeweise.

Nach separater Bereitstellung, Review und lokaler Freigabe der Dateien (kein Live-Start) als normaler Benutzer:

```sh
# STAGE, MANIFEST, CONFIG_A/B, KERNEL_A/B, OUT und APPROVED_SHA256:
# explizit geprüfte private Pfade und unabhängig erwarteter Digest.
# OUT ist ein neues, leeres 0700-Verzeichnis mit vertrauenswürdigen Vorfahren.
PYTHONPATH=src python deployment/gentoo/offline_prepare_vm_runtime.py \
  --stage "$STAGE" --manifest "$MANIFEST" --manifest-sha256 "$APPROVED_SHA256" \
  --config-a "$CONFIG_A" --config-b "$CONFIG_B" \
  --kernel-a "$KERNEL_A" --kernel-b "$KERNEL_B" --output "$OUT"
```

Die Eingabedateien müssen dem normalen Benutzer gehören, regulär, single-link und nicht gruppen-/weltbeschreibbar sein. O_PATH vor Lesezugriff, Staging-Inventar mit gepinnten openat2-FDs (kein Symlink/Mount-Ausbruch). Kein gleichzeitiger Schreiber derselben UID. Das Werkzeug erzeugt ausschließlich `base.cpio` und `runtime-review.json` in einem neuen leeren 0700-Verzeichnis, O_EXCL/fsync, kein Überschreiben. Fehler können unvollständiges Output hinterlassen: nicht wiederverwenden, als nicht abgenommen kennzeichnen. `/init` bleibt fest inaktiv. Die Ausgaben dürfen nicht gebootet werden. Noch kein neues live-fähiges init, keine verifizierte reale Python-Runtime. Bei erfolgreichen statischen Checks bleibt `runtime_dependency_closure_verified=false` und `boot_verified=false`.

Referenz: Linux x86 Boot Protocol: https://docs.kernel.org/6.12/arch/x86/boot.html ; ELF gABI: https://gabi.xinuos.com/elf/09-dynamic.html .
