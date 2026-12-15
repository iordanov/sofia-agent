# Sofia Agent v0.11.8-r6 RC1

Basis ist der signierte r5-Commit `480af09be25518f87b383e6cc3e2dbef42491128`.
Die Python-Paketversion lautet `0.11.8rc1+rev6`. Der bestehende r4-Quellumfang unter
`src/sofia` bleibt unverändert. Die Dateien in `deployment/gentoo/r6` enthalten die
getesteten Gastquellen und einen getrennten Offline-Prüfer. Der vorherige Vorlauf
in `r6_preflight.py` dient synthetischen Tests. Seine Auswertung ist nicht für das
erweiterte Timing-Protokoll vorgesehen.

## Ergebnis auf tron

Am 15.12.2026 meldete der Diagnosegast für beide CPUs die erwarteten fünf Register.
Der RNG war zunächst nicht bereit. Ein überwachtes Kind wartete auf getrandom,
ohne Zufallsbytes zu protokollieren. Die Frist beträgt 45 Sekunden. Danach
erhält jede Gruppe maximal 8 CPU-Sekunden und 10 Sekunden Laufzeit. PID 1 erlaubt
nach BAD_EXIT eine weitere Gruppe nur nach der Prüfung auf verbliebene Kinder.
Jeder Fehler bleibt für das Gesamtergebnis wirksam.

| Gruppe | TERM | Importe | Funktion | CPU µs | Max. RSS KiB |
|---|---|---:|---|---:|---:|
| 0 | dumb | 13 | SQLite im Speicher | 1426134 | 18680 |
| 1 | vt100 | 13 | ctypes, Zeigergröße, OpenSSL-Standardprovider | 2281747 | 22972 |
| 2 | linux | 12 | SOABI | 1085777 | 16916 |
| 3 | xterm | 12 | OpenSSL-Hauptversion und SHA256 | 947220 | 20612 |
| 4 | xterm-256color | 12 | Decimal und bit_count | 6877724 | 27376 |

Die Summe von 12,618602 CPU-Sekunden enthält die fünf Diagnoseprozesse.
Gruppe 4 hatte 1,122276 CPU-Sekunden Reserve. Ein einzelner Messlauf belegt
keine dauerhafte Laufzeitreserve. Die Terminalprüfung umfasst setupterm und cr.
Der Lauf belegt die ausgewählten ABI-Felder und den lokalen Provider. TLS-Vertrauen,
vollständige ABI-Kompatibilität und die transitive Laufzeitumgebung bleiben offen.

## Lokale Sicherung und Wiederholung

Das beigefügte `pruefen.sh` läuft als normaler Benutzer in einem frischen
Verzeichnis und prüft Git-Basis, Paket, Diagnoseprotokolle, Kernel, Init A/B,
newc und Regression. Es braucht die privaten Eingaben auf tron. Der erfolgreiche
Lauf erzeugte das Archiv im Speicher. Die Sicherung enthält eine neu erzeugte
Kopie mit derselben SHA256 und die originalen Messprotokolle. Die Quelldateien
des lokalen Starters werden als private Prüfkopie ohne Ausführungsrecht gesichert.
Es gibt keinen Startpfad im Offline-Prüfer. Die Einmalmarkierung bleibt erhalten.

Für die reine Quellregression aus dem Projektverzeichnis gilt
`python3.14 -B -m pytest -q -p no:cacheprovider` unter umask 077.
Die erwarteten 2010 bestandenen und 19 übersprungenen Tests auf tron sind ein
Abnahmekriterium. Der tatsächliche Lauf ist separat zu dokumentieren.
In der lokalen Vergleichsumgebung mit Python 3.13.5 waren unter r5 1946 Tests
erfolgreich und unter RC1 1997. In beiden Läufen wurden 23 Tests übersprungen
und dieselben neun Socket-Tests durch EPERM blockiert. Alle 51 r6-Tests bestanden.

## Grenzen

Die Hashwerte in `pins.json` stammen aus dem bereitgestellten Protokoll und sind
keine unabhängige Signatur. Die tatsächliche Zuordnung von QEMU und Firmware,
vollständige Host-Isolation, Last- und Ausfalltests mit einer realen VM, externe
Vernichtungsnachweise sowie die unabhängige Prüfung bleiben offen. Das Ergebnis
enthält QEMU-Exit 0, ein leeres Eltern-cgroup und die Entfernung des Slice.
Es gibt keine Freigabe für Live-Worker, Produktivaufträge oder eine Veröffentlichung.
