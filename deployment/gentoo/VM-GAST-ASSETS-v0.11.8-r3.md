# v0.11.8-r3 – Reale Gast-Assets: Arbeitsanleitung

**Offline-Entwicklung:** keine VM starten, keine Host-Mounts, keine Hostkernel-Installation, keine produktive API-/Worker-Ausführung. Der r1-Inert-init und die beiden Live-Gates bleiben unverändert. Dieses Release liefert Werkzeuge und einen konkreten Arbeitsablauf, keine tatsächlich gebauten Gast-Assets. Kernel und Runtime-Kandidat v4 liegen extern auf tron. r2 bleibt die genehmigte Offline-Baseline.

## Vorhandenen Kandidaten v4 prüfen

Im entpackten Projekt als normaler Benutzer ausführen. Die folgenden Befehle lesen die explizit zugeordneten Dateien. Vorhandene Prüfdaten bleiben erhalten.

```bash
PYTHONPATH=src python3.14 -B deployment/gentoo/review_v4.py \
    "$HOME/sofia-guest-r3/generic-profile-v4-r3.uvxo_nc8/inbox"
python3.14 -B -m pytest -q -p no:cacheprovider
```

Der fest hinterlegte Plan v4 bindet die 16 Gruppen durch SHA256 über die jeweiligen kanonischen Zeilenlisten in Planreihenfolge. Der Status package_provenance_verified bleibt false. Die Datei docs/validation/v0.11.8-r3/v4-inputs.json ordnet jeder Gruppe die dokumentierten Quellkandidaten zu. Diese Zuordnung beweist keine lückenlose Buildkette. Für archivgebundene Pläne gilt weiterhin der separate Ablauf unten. Den v4-Plan ausschließlich mit review_v4.py prüfen. Die nachfolgenden historischen Aufbau- und Staging-Anweisungen sind keine Ausführungsfreigabe.

## 1. Hostinventar auf tron (lesend, normaler Benutzer)

Bekannt: Gentoo 7.3.8-gentoo-x86_64-sofia, 24 CPU-Threads, Python 3.14.11, QEMU 11.1.4, systemd 262.2, sechs verfügbare cgroup-Controller und lesbarer Snapshot. Dedizierte VM-cgroup, tatsächliche Limitdurchsetzung und QEMU-Runtime-Closure sind weiterhin nicht abgenommen.

```sh
portageq match / sys-kernel/gentoo-sources
portageq match / dev-lang/python
portageq match / sys-libs/glibc
portageq match / app-shells/bash
readlink -f /usr/src/linux
gcc --version
ld --version
make --version
df -h "$HOME"
```

Die Versionsausgaben sind Kandidateninventar, keine Herkunftsprüfung. Gastquelle aus einer separat verifizierten Gentoo-Quellveröffentlichung mit exakten Patches vorbereiten; weder den aktiven `/usr/src/linux`-Baum verändern noch den Hostkernel als Gastkernel verwenden. Paketquellen, Manifest/Signaturen, Compiler, Binutils und Buildabhängigkeiten unabhängig prüfen und ihre Inventare hashen. Keine automatische Paketinstallation. CPU-Profil des Gasts: generisches x86_64 für das festgelegte QEMU-CPU-Profil, keine hostnativen CFLAGS.

## 2. Zwei reproduzierbare Gastkernel-Builds

Separates privates Workspace-Verzeichnis unter dem eigenen Home, z. B. `~/sofia-guest-r3`. Die folgenden Schritte sind erst nach Festlegung und Review der Quellen/Toolchain auszuführen. Kernel-Builds führen Code der geprüften Quellen und Toolchain aus; der Buildplan ist kein Sandbox-Ersatz. Verwende einen vertrauenswürdigen lokalen Buildbereich ohne Geheimnisse und ohne parallele Schreiber. Kein sudo, kein Netzwerkbezug während der Builds, kein `make install`, `modules_install`, genkernel oder GRUB.

- Workspace: `source/` (geprüfter separater Quellbaum), `build/` (leer), `home/`, `tmp/`; alle unter privatem Workspace. Bewahre die Quell- und Toolchain-Inventare außerhalb davon auf. Unabhängig erwartete Digests sind nicht einfach selbst erzeugte Freigaben.
- SOURCE_DATE_EPOCH aus dem überprüften Quellstand festlegen; identische kanonische Pfade, feste Kbuild-Benutzer-/Host-/Versionswerte, feste lokale Version, Salt und Toolchain. `CONFIG_LOCALVERSION_AUTO` und `IKHEADERS` deaktivieren; finale .config auf Eignung und deterministische Metadaten prüfen. Die neue Planfunktion erzeugt feste argv und eine minimale Umgebung ohne geerbte Compilerflags. Sie startet keine Programme.

```sh
# Erst nach unabhängiger Review: WORK, SOURCE_SHA, TOOLCHAIN_SHA, EPOCH und FRAGMENT_SHA festlegen.
cd ~/git/sofia-agent
FRAGMENT="$PWD/deployment/gentoo/sofia-vm-kernel.config"
PYTHONPATH=src python deployment/gentoo/offline_guest_assets.py kernel-plan \
  --workspace "$WORK" --fragment "$FRAGMENT" --fragment-sha256 "$FRAGMENT_SHA" \
  --source-sha256 "$SOURCE_SHA" --toolchain-sha256 "$TOOLCHAIN_SHA" \
  --epoch "$EPOCH" --jobs 2 > "$WORK/kernel-plan.json"
python -m json.tool "$WORK/kernel-plan.json"
sha256sum "$WORK/kernel-plan.json"
```

Der Plan bindet die tatsächlich gelesenen Fragmentbytes sowie die extern bereitgestellten Quell- und Toolchain-Digests. Letztere sind deklarierte Bindungen, keine automatisch verifizierte Provenienz. Der Plan ist rein deklarativ. Prüfe jede argv-Zeile und die vollständige Umgebung. Der tatsächliche Build folgt der Sequenz im Plan: `x86_64_defconfig`, `merge_config.sh -m`, `scripts/config` (LOCALVERSION, LOCALVERSION_AUTO, BUILD_SALT, IKHEADERS), `olddefconfig`, finale Config-Review, dann ausschließlich `make -j2 bzImage`. Führe die feste argv-Sequenz manuell mit der angegebenen sauberen Umgebung aus (z. B. `env -i` mit den geprüften Schlüssel/Wert-Paaren); kein automatisches Ausführen fremder JSON-Planinhalte.

Nach Konfiguration und vor Kompilierung prüfen:

```sh
PYTHONPATH=src python deployment/gentoo/offline_vm_runtime_probe.py \
  --kernel-config "$WORK/build/.config"
```

`profile_satisfied=true` ist notwendig, aber keine vollständige Config-Review. Lokale Version, Salt, keine Module/Kexec, keine eingebettete Initramfs, keine CPU-spezifischen Flags prüfen. Erst dann Build-argv ausführen. Nach Build A `build/` in `build-A/` umbenennen, an der ursprünglichen Stelle ein neues leeres `build/` erstellen, Quell- und Toolchain-Inventare erneut prüfen, identische Sequenz wiederholen und Ergebnis als `build-B/` sichern. Auch `home/` und `tmp/` müssen zu Beginn beider Läufe gleich und leer sein; keine unkontrollierten Caches. A/B dürfen nicht bloß Kopien eines Outputs sein. Keinen vorhandenen Build blind löschen oder überschreiben.

```sh
cmp "$WORK/build-A/.config" "$WORK/build-B/.config"
cmp "$WORK/build-A/arch/x86/boot/bzImage" "$WORK/build-B/arch/x86/boot/bzImage"
sha256sum "$WORK/build-"{A,B}/.config "$WORK/build-"{A,B}/arch/x86/boot/bzImage
```

Ein Unterschied blockiert die Paketierung. Die r2-Paarprüfung kontrolliert zusätzlich den x86-Bootheader und das finale Profil. Weder Bytegleichheit noch Header beweisen unabhängige Builds oder Bootbarkeit. Referenz: https://docs.kernel.org/kbuild/reproducible-builds.html und https://docs.kernel.org/kbuild/kbuild.html.

## 3. Python-/ELF-Runtime: explizite Paketdateizuordnung

Beschaffe separat überprüfte Gentoo-x86_64-Binärpaketartefakte bzw. reproduzierbar gebaute Gastpakete für das generische CPU-Profil. Paketprovenienz, Paketversion, Abhängigkeiten und Artifact-SHA256 unabhängig verifizieren; extrahiere ausschließlich nach Review in ein privates Verzeichnis je Paket, ohne Installationsskripte/Chroot/Host-Mounts. Die neuen Werkzeuge extrahieren keine Paketarchive und beziehen keine Daten aus dem Host-Rootfs. Prüfe die Gentoo-Library-Pfade und tatsächlichen Paketdateinamen vor Festlegung. Benötigt werden mindestens:

- ELF-Shell (`bin/sh`), ELF-Python (`usr/bin/python3`), vollständige passende Standardbibliothek inkl. encodings, importlib, ctypes, socket, select, fcntl, hashlib, json, pathlib, struct, subprocess und benötigten nativen Erweiterungen, auch Laufzeitdaten.
- ELF-Loader am exakten PT_INTERP-Pfad, transitiv benötigte Bibliotheken (glibc, libpython soweit dynamisch, libffi und weitere je nach tatsächlich gebauter Python-Konfiguration). Keine Annahme eines festen vollständigen Paketsatzes; alle Abhängigkeiten aus dem tatsächlichen Gastbuild ableiten. Kein `ldd` auf untrusted Dateien, keine automatische Hostsuche.
- Benötigte Symlink-/Hardlink-Aliase als explizite unabhängige Dateikopien abbilden. Die Paketdatei selbst muss regulär, single-link und ohne Xattrs/ACL/Capabilities vorliegen. Keine Gerätedateien oder Geheimnisse, keine Dienste, keine Projektdateien. Ein notwendiger Pfad außerhalb der erlaubten Präfixe ist ein Review-Blocker, kein Grund, den Vertrag zu umgehen.

Das Inbox-Verzeichnis muss dem normalen Benutzer gehören, Modus 0700. Struktur: `inbox/<paketlabel>/<quellpfad>`. Die Abbildung auf Gastpfade erfolgt ausschließlich über eine explizite Zuordnung in kanonischem ASCII-JSON (keine abschließende neue Zeile). Schema `version=1`, `kernel_source_sha256`, `toolchain_sha256`, `kernel_sha256`, `kernel_config_sha256`, `packages` (Objekt: Paketlabel -> geprüfter Paketartefakt-SHA256), `files` (Liste: `package`, `source`, `path`, `mode`). Modus 292 oder 365 (0444/0555). Ein Paketlabel muss tatsächlich benutzt werden. Alle SHA256-Felder 64 kleine Hexziffern. `source` ist relativ zum Paketlabel; `path` gastrelativ innerhalb bin, usr/bin, lib, lib64, usr/lib, usr/lib64. Für Alias-Kopien kann dieselbe reguläre Quelle explizit mehrfach mit verschiedenen Zielpfaden registriert werden. Keine automatische Auflösung von Symlinks.

Zur Erstellung der expliziten Zuordnung beispielsweise eine eigene normal lesbare JSON-Datei nach obigem Schema schreiben und nach Review mit `canonical()` aus `sofia.adapters.outbound.development.manifest` in eine getrennte kanonische Datei umwandeln. Keine automatisch freigegebene Liste. Der Inventarisierungsbefehl erzeugt ausschließlich Kandidatenbytes (Größe und SHA256):

```sh
PYTHONPATH=src python deployment/gentoo/offline_guest_assets.py inventory \
  --inbox "$WORK/inbox" --mapping "$WORK/mapping.json" > "$WORK/stage-plan.json"
python -m json.tool "$WORK/stage-plan.json"
sha256sum "$WORK/stage-plan.json"
```

Vergleiche jede Zuordnung mit den verifizierten Paketartefakten. Verifiziere auch externe Quellen-/Toolchain-Inventare, CPU-Kompatibilität, Python-Version und Vollständigkeit des Dateisatzes. Bewahre den unabhängig bestätigten Stage-Plan-Digest getrennt auf. Der Kandidat allein ist keine Freigabe. Staging nach Review in zwei neue leere 0700-Verzeichnisse:

```sh
mkdir -m 700 "$WORK/stage-A" "$WORK/stage-B"
for d in stage-A stage-B; do
  PYTHONPATH=src python deployment/gentoo/offline_guest_assets.py stage \
    --inbox "$WORK/inbox" --plan "$WORK/stage-plan.json" \
    --plan-sha256 "$APPROVED_STAGE_SHA" --output "$WORK/$d" || break
done
cmp "$WORK/stage-A/runtime-manifest.json" "$WORK/stage-B/runtime-manifest.json"
cmp "$WORK/stage-A/stage-review.json" "$WORK/stage-B/stage-review.json"
```

Die Stage-Schnittstelle prüft den vollständigen Plan, gepinnte openat2-Dateien, Größe/Digest/Mode/Xattrs, statischen ELF-Graph und kanonisches Basisarchiv vor dem Schreiben. Nur deklarierte Dateien werden kopiert, Zielmodi normalisiert, Ausgabedateien exklusiv erstellt. Die vollständige neue Staging-Dateimenge wird erneut über den r1-Packer gelesen und der Basis-Digest verglichen. Resultat: `stage/`, `runtime-manifest.json`, `stage-review.json` (zuletzt geschriebener Bericht). Teilweise Ausgaben nach einem Fehler sind nicht freigegeben und dürfen nicht wiederverwendet werden. Das Inert-init bleibt unverändert. Kandidateninventar und Plan sind auf 8 MiB begrenzt; maximal 8192 Dateieinträge inkl. archivbedingter Verzeichnisse, 128 MiB Basisarchiv. Keine vollständige dynamische Closure behauptet. Keine automatische Ausführung, kein Host-Mount, kein Boot.

## 4. Tatsächliche Offline-Paketierung mit r2

Nach unabhängiger Review des erzeugten Runtime-Manifests und beider Kernel-Builds den jeweiligen erwarteten Runtime-Manifestdigest getrennt festlegen. Pro Stage ein neues leeres privates Ausgabe-Verzeichnis verwenden und den r2-Packer (siehe VM-RUNTIME-v0.11.8-r2.md) ausführen:

```sh
mkdir -m 700 "$WORK/package-A" "$WORK/package-B"
for x in A B; do
  PYTHONPATH=src python deployment/gentoo/offline_prepare_vm_runtime.py \
    --stage "$WORK/stage-$x/stage" \
    --manifest "$WORK/stage-$x/runtime-manifest.json" --manifest-sha256 "$APPROVED_RUNTIME_SHA" \
    --config-a "$WORK/build-A/.config" --config-b "$WORK/build-B/.config" \
    --kernel-a "$WORK/build-A/arch/x86/boot/bzImage" --kernel-b "$WORK/build-B/arch/x86/boot/bzImage" \
    --output "$WORK/package-$x" || break
done
cmp "$WORK/package-A/base.cpio" "$WORK/package-B/base.cpio"
sha256sum "$WORK/package-"{A,B}/base.cpio
```

Vergleiche mit dem Candidate-Base-Digest aus den Stage-Berichten. `static_graph_verified=true` ist keine vollständige Loader-Attestation: Symbolversionen, Relocations/IFUNC, CPU-Features, dynamische Imports, dlopen, glibc-hwcaps, NSS, QEMU-Firmware und Runtime-Daten bleiben offen. `/init` bleibt inert, `boot_verified=false`, `runtime_dependency_closure_verified=false`, `live_enabled=false`, `execution_enabled=false`. Nicht booten. Für echte H01–H08/C01–C10-Abnahme fehlen die unabhängig verifizierten realen Assets, geprüfter Gast-init, tatsächlicher Manager-/Watchdog-Pfad und separate Live-Freigabe.
