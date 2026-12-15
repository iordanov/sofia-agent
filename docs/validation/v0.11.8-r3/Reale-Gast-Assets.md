# v0.11.8-r3 – Reale Gast-Assets: Offline-Validierung

Aktueller [Stand v4](Offline-v4.md) vom 15.12.2026. Die folgenden Abschnitte dokumentieren den vorherigen Entwurf.

Datum 14.12.2026; Ausgangsbasis `7108946aa93dcc511560bfe6852c2bc8b8cf443b`, develop. 24/24 GitHub-Blobs des r2-Commits einzeln gegen das r2-ZIP geprüft; 21/21 historische PDF-Prüfsummen gültig. Nutzer bestätigt 1790 bestandene Gentoo-Standardtests und 19 Skips. Die unabhängige kryptografische Commit-Signaturprüfung ist nicht verfügbar.

## Ergebnisse

- `vm_guest_assets.kernel_build_plan`: feste x86_64-Kbuild-argv, saubere deklarative Umgebung, SOURCE_DATE_EPOCH, feste Build-Identität, lokale Version, Salt, keine automatischen Installations- oder Boot-Befehle. Fragment-Digest wird in der CLI gegen gelesene Bytes geprüft. Source-/Toolchain-Digests sind externe Bindungen, keine Provenienz-Attestation.
- `decode_mapping`, `candidate_stage_plan`: kanonische explizite Zuordnung von Paket-Quelldateien auf Gastpfade; Bytezahl und SHA256 durch FD-basierte Inventarisierung, Kandidat nicht als Freigabe behandeln. Keine automatische Hostsuche.
- `review_stage`, `materialize_stage`: unabhängig erwarteter Digest, exakte Metadaten und Dateibytes, openat2, keine Symlinks/Hardlinks/FIFOs, keine Xattrs/ACL/Capabilities, Größen-/Pfad-/Modusgrenzen. Vor Schreiben vollständige statische Graphprüfung und kanonisches Basisarchiv. Output nur in neues privates Verzeichnis, fsync, O_EXCL, keine Überschreibung; erneute Prüfung mit r1-Packer, Bericht zuletzt. Keine Mounts.
- CLI- und synthetischer End-to-End-Roundtrip mit r2-Packer; identische Manifest- und Basis-Digests für zwei Staging-Ausgaben, explizite Alias-Kopien mit getrennten Inodes. Negative Tests für Pfadflucht, unzulässige Dateiart, Manipulation, falschen Digest, falsche Architektur-/ELF-Strukturen, fehlende Bibliotheken (bestehende r2-Regression).

## Messwerte

1854 passed, 19 skipped (52,76 s), 16 separate UID-/Root-Harness-Fälle bestanden (167,37 s). 64 zusätzliche Standardfälle gegenüber r2, 1870 unterschiedliche bestandene Fälle, keine neuen Harness-Skips. Gesamtcoverage 90 % (7725 Statements, 2594 Branches); vm_guest_assets 94 % (182 Statements, 68 Branches). Python 3.13.5, Linux 6.18.64, Referenzcontainer; tatsächliche Gentoo-Abnahme steht aus. Details im Testbericht. Der frühere sporadische Controller-Journaltest bleibt hinsichtlich der ursprünglichen Ursache nicht abschließend geklärt; r2-Gleitkomma-Grenzfall und vollständige Regression grün.

## Offene Nachweise und Grenzen

Die Referenzumgebung hat nur Linux-Header, keine vollständigen geprüften Gentoo-Gastkernel-Quellen, keine unabhängig geprüften Gast-Paketartefakte, kein QEMU und kein laufendes systemd. Der Kernel-Buildplan wurde nicht ausgeführt. Die Testdateien sind synthetische ELF-/Kernelheader-Fixtures, keine vollständige Python-Runtime. Die tatsächliche Staging-Dateimenge und die beiden unabhängigen Builds müssen auf tron nach Quellen-/Toolchain-Review bereitgestellt werden. Der Arbeitsablauf befindet sich in `deployment/gentoo/VM-GAST-ASSETS-v0.11.8-r3.md`.

Statische ELF-DT_NEEDED-Kanten sind keine vollständige dynamische Closure. CPU-Kompatibilität, Symbolversionen, Relocations/IFUNC, Loader-Semantik, dynamische Imports und dlopen, NSS, Firmware und tatsächliche Boot-Kompatibilität sind nicht validiert. Gast-init bleibt inert; Live-Manager-/Watchdog-Integration und H01–H08/C01–C10 offen. Keine VM gestartet, keine Host-Mounts oder produktive API-/Worker-Aufrufe, keine Änderungen auf GitHub. Kein Übergang zu v0.11.9 vor der realen Abnahme.
