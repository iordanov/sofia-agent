# Sofia Agent v0.11.8-r3 – Status des Offline-Kandidaten v4

15. Dezember 2026 · Keine Freigabe zur Ausführung

## Reproduzierte Ergebnisse

Die Rekonstruktion aus den bereitgestellten Originalen, Delta v3 und der bereinigten libpython bestätigt die Prüfsummen von tron. Das Kernelpaar enthält je 15.045.632 Bytes. Die Prüfung umfasst das x86-Bootformat, die Konfiguration, den Bezug zum Stufenplan und die Bytegleichheit. Der gemeinsame Host und die verwendeten Buildwerkzeuge begrenzen die Aussage zur unabhängigen Reproduzierbarkeit.

| Gegenstand | SHA256 |
|---|---|
| Kernel | 2757d70403ba6e959b071ccc478a620dfd834da093baf9837dd13f0dda307d76 |
| Stufenplan | d409f7684437523a809c02c3a0f9dee4facebe5106f943aa9018c35f620a24cb |
| Laufzeitmanifest | 58753e73754bb5f08ef9d163b7ea2b5a3c8c483bc5d2ae8b973ecb5602ca88b5 |
| newc mit inaktivem init | 761b38f2c612c6761d7f960f6d5d9aee3fca55708fe52ed04830e03d7ba6ac12 |
| QEMU-Modellpaket | e41d3a1f5f0407a70801393eac84e4996fdaa71eb554473a069708e41d2d52c7 |

641 Nutzdateien, 16 Gruppen, 86 ELF-Dateien, 128 Kanten. Keine offenen starken Importe oder Mehrfachanbieter im Modell. 256 schwache Importe bleiben ohne Anbieter. Die 62 Codepositionen stimmen überein. Das Archiv mit 42.016.768 Bytes wurde im Speicher zurückgelesen.

## QEMU und Gentoo

Das lokale Protokoll bestätigt für den signierten Commit a58dd89d884592bd877da24df042d86c1124d9c1 sechs im Ebuild ausgewählte Patches mit sieben Zielpfaden. Keiner betrifft direkt target/i386 oder hw/i386. Der breite Filter erfasste include/disas/capstone.h aufgrund des Verzeichnispräfixes. Die geänderten Zeilen des Capstone-Patches werden im lokalen Abschlusscheck ausgegeben. Eingriffe in die Buildkonfiguration können indirekte Wirkungen haben. Die tatsächliche Anwendung aller Patches und zusätzliche lokale Anpassungen sind durch die Pfadliste allein nicht nachgewiesen.

Der Aufruf in hw/i386/x86-common.c, Zeile 76, übergibt default_cpu_version an x86_cpu_set_default_version. Q35 11.1 setzt den Wert 1. Die zwei statischen Topologiefälle liefern für Blatt 1 ECX jeweils 0x80002001 und für Blatt 7.0 EBX jeweils 0. Das stimmt mit der Wahl der generischen Helfer überein. Eine CPUID-Messung am installierten Emulator fehlt.

## Zehn gezielte Negativtests

Auf der rekonstruierten Kopie wurden alle zehn Eingriffe abgewiesen. Die Tests verändern nur Arbeitsspeicher.

1. Abweichendes Kernelabbild B
2. Abweichende Konfiguration B
3. Gekürztes newc
4. Manipuliertes Archivende
5. Geänderter Exitstatus des inaktiven init
6. Unzulässiger Elternpfad
7. Unzulässiger Shellmodus
8. Fehlender ELF-Loader
9. Fehlende libpython
10. Fehlende libc

## Abgrenzung für die Projektabnahme

Die v4-Werte unter packages sind SHA256 der kanonischen Dateilisten je Gruppe. Die Anleitung im Entwurf beschreibt an dieser Stelle Hashes geprüfter Paketarchive. Diese Nachweise sind verschieden. Vor einer formalen Übernahme müssen die Dateilisten den konkreten Eingaben, Buildrezepten und Herkunftsnachweisen zugeordnet und die Semantik dokumentiert werden. package_provenance_verified bleibt false.

Die zehn Prüfungen ersetzen weder die gesamte Regression des r3-Entwurfs noch die Prüfung der effektiven CPU-Auswahl, der ABI, der OpenSSL-Provider, des Terminfo-Pfads oder des dynamischen Abhängigkeitsumfangs. Kein Staging der realen Assets, kein Gaststart, keine Host-Mounts und keine produktive Freigabe. Die genehmigte Offline-Baseline bleibt r2.

## Lokaler Abschlusscheck auf tron

Alle zehn Negativtests und alle 62 Referenzstellen wurden bestätigt. Der Capstone-Patch ändert in include/disas/capstone.h und der Meson-Kompilierprobe den Include-Pfad von capstone.h auf capstone/capstone.h. Die sieben gemeldeten Zielpfade liefern keinen Hinweis auf eine direkte Änderung der CPU-Definition. Die tatsächliche CPUID bleibt ungemessen.

Die Datei v4-inputs.json verbindet die sechzehn aktuellen Listenhashes mit den im früheren Quellbericht erfassten Eingängen. Die Einträge sind Kandidaten. Bei der späteren generischen Korrektur von glibc, mpdecimal und libpython kam zusätzlich das private libgcc-Archiv zum Einsatz. Auch Transformationen wie Debug-Bereinigung, sysconfig-Anpassung und Terminfo-Erzeugung gehören in einen vollständigen Herkunftsnachweis.

Der neue Projektbefehl ist auf den fest hinterlegten v4-Plan begrenzt. Er prüft die dort gelisteten Dateien, nicht die Abwesenheit beliebiger zusätzlicher Dateien. Die vollständige Bestandsprüfung erfolgte separat auf tron. Zehn neue unittest-Fälle bestanden. Auch der erfolgreiche Rückvergleich des Projektbefehls und ein negativer Test mit veränderter bin/sh wurden separat ausgeführt. Die unprivilegierte Regression auf tron ist mit der Rechtekorrektur bestanden (1.864 bestanden, 19 übersprungen). Details im [Testbericht](Testbericht.txt).
