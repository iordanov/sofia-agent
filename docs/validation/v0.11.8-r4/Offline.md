# Sofia Agent v0.11.8-r4 · Offline-RC1

Ausgangspunkt ist c90930d561a987a82c870d1da7a3a12aee07d5cd auf develop mit Tree 8ff8d195c8dd59c3fedd57412e26481a312eeb4b. Die formale Baseline-Freigabe bleibt separat. Der Entwurf ändert weder die v4-Dateiliste noch die inaktive /init im Basisarchiv.

## Lesender Test im entpackten Quellbaum

Als unprivilegierter Benutzer auf tron ausführen. Die Inbox muss während der gesamten Prüfung ruhen.

```bash
(
    set -euo pipefail
    umask 077
    export PYTHONDONTWRITEBYTECODE=1
    LOG=$(mktemp -d "$HOME/sofia-guest-r3/report-r4.XXXXXXXX")
    PYTHONPATH=src python3.14 -B deployment/gentoo/review_r4.py \
        "$HOME/sofia-guest-r3/generic-profile-v4-r3.uvxo_nc8/inbox" > "$LOG/review.json"
    cmp docs/validation/v0.11.8-r4/reference.json "$LOG/review.json"
    python3.14 -B -m pytest -q -p no:cacheprovider
)
```

Der Referenzbericht stammt aus der lokalen Rekonstruktion aus Originalarchiv, Delta v3 und libpython-Korrektur. Der neue Prüfer liest die Quelle jeder Paketzeile. Er vergleicht auch die übergeordneten Verzeichnisse, lehnt zusätzliche Namen, Symlinks und andere Dateitypen ab und vergleicht Metadaten vor und nach der Inhaltsprüfung. Das ist keine atomare Momentaufnahme. Die Aussage gilt für die untersuchte Inbox. Die Paketlisten belegen keine vollständige Herkunftskette.

## Prüfplan für eine spätere isolierte Testumgebung

1. Vor dem ersten Start das konkrete QEMU-Binary, seine Bibliotheken, Firmware, den Manager, die Zeitgrenze, die erzwungenen Ressourcenlimits und den Abbruchpfad separat prüfen. Der Bericht bindet ausschließlich die statische Optionsliste aus vm_acceptance. Kein Startkommando wird erzeugt.
2. Der Entwurf in deployment/gentoo/r4/init.c enthält einen gesperrten PID-1-Einstieg. Er endet mit 125 und wäre als echte PID 1 ungeeignet. Nicht installieren oder booten. Die separate Funktion sample_cpu ist unverdrahtet. Später pro vCPU die drei CPUID-Blätter erfassen, die Topologie berücksichtigen und gegen die Erwartungen in der r3-QEMU-Dokumentation prüfen. Direkte Ausführungspfade, SIGILL und Zeitüberschreitung separat prüfen.
3. Vor einem weiteren Schritt einen separat geprüften Supervisor mit Abbruch, Kindprozessverwaltung und UID-Wechsel entwerfen. Kein automatischer Übergang zur Ausführung. Der Quelltext probe.py ist kein Launcher. Die spätere Umgebung benötigt einen isolierten Python-Prozess ohne site oder Bytecode, UID 65534, eine Konsole und TERMINFO=/usr/lib/terminfo. Je Terminaltyp einen frischen Prozess vorsehen.
4. Die 62 nativen Modulnamen sind ein Inventar. Importierbarkeit, tatsächliche Loader-Auflösung, Decimal, SQLite im Speicher, OpenSSL-Provider und Terminfo müssen dynamisch geprüft werden. Der Provider-Test prüft Verfügbarkeit, keine Zertifikatskette. Die Headerprüfung für Terminfo prüft nur Größe und Magie.
5. Boot, ABI, vollständige Abhängigkeiten, Live-Manager und unabhängige Freigabe bleiben offen. Kein Ergebnis dieses Entwurfs autorisiert Aktionen.

## Lokale Ergebnisse am 15.12.2026

Python 3.13, 16 neue und 10 bestehende unittest-Fälle unter beiden Masken 077 und 022 bestanden. C-Übersetzung als Objekt mit GCC und x86-64-Basisziel erfolgreich. Rekonstruktion der Inbox angenommen, manipulierte Shell abgewiesen. Keine Ausführung der Diagnosequellen. Die 1.864 bestandenen und 19 übersprungenen Tests gehören zu r3. Auf tron bestand D1 mit 1.880 Tests und 19 Skips in 14,87 s einschließlich Nachvergleich.

## D2 · Modell des Kindprozesslebenszyklus

Das Paket prüft den unveränderten v4-Bestand. Es exportiert PYTHONDONTWRITEBYTECODE=1 auch für Python-Unterprozesse. Der vollständige Verzeichnisvergleich bleibt aktiv. Bei erneutem Fehler die Testkopie für die Diagnose aufbewahren.

Der Hosttest tests/offline/r4_model.c bindet ausschließlich lifecycle.h ein. Er läuft zusätzlich zu pytest. init.c wird nur übersetzt. Das Modell verarbeitet synthetische Ereignisse ohne Systemaufrufe und ersetzt keine Prozessüberwachung. Es unterstützt genau ein beobachtetes Kind je Schritt, in der Reihenfolge dumb, vt100, linux, xterm und xterm-256color. Ein neues Kind darf erst nach erfolgreicher Statusabholung folgen.

| Phase | Bedingung für den nächsten Schritt |
|---|---|
| IDLE | CHILD mit passendem Terminalindex und gültiger Modell-PID |
| CREDENTIALS | DROP_CONFIRMED mit UID und GID 65534 ohne Zusatzgruppen |
| PROBING | REPORT_OK für dieselbe PID und denselben Index |
| WAIT_EXIT | REAP_OK vor Ablauf der Frist |
| TERM_PENDING | Abbruch angefordert, bei Fristablauf weiter zu KILL_PENDING |
| KILL_PENDING | Abholung führt zu FAILED, Fristablauf zu UNRESOLVED |

COMPLETE bedeutet nur fünf vollständige synthetische Abläufe. FAILED und UNRESOLVED bleiben endgültig. Bei unklarer Bereinigung oder rückläufiger Uhr mit aktivem Kind ist kein Neustart vorgesehen. Entwurfswerte ab Start der Sequenz sind 60 s insgesamt, 10 s je Kind und 1 s je Eskalationsstufe. Grenzen sind exklusiv. Zeit wird nur bei Ereignissen bewertet. Ein unabhängiger Timer fehlt.

Die Ereignisse sind Annahmen des Tests. Weder echte Benutzerkennungen noch Prozessidentität, Nachkommen, Signalzustellung oder Exitstatus werden ermittelt. Es gibt keine Anbindung an PID 1, keine Laufzeitfreigabe und keinen Austausch von /init. Die spätere Implementierung muss Identität, Rechtewechsel, Statusgewinnung und Abbruch separat belegen.

## D3 · CPU- und ABI-Vergleich

D2 bestand auf tron in 14,58 Sekunden mit 1.880 Tests und 19 Skips. Der C-Modelltest und der vollständige Quellvergleich waren erfolgreich. D3 ergänzt 19 unittest-Fälle. Der erwartete Stand auf tron ist 1.899 bestanden und 19 übersprungen.

Die Prüfung liest erst die gebundenen v4-Dateien. Sie wertet die Zuweisung build_time_vars als Literale aus und vergleicht elf Felder einschließlich SOABI, EXT_SUFFIX, LP64-Größen und GIL-Konfiguration. Der auf dieses Profil beschränkte ELF64-Leser arbeitet auf den bereits per SHA256 gebundenen Bytes. Er prüft für jedes Modul den erwarteten globalen PyInit-Namen mit Funktionssymbol, Standardsichtbarkeit und ausführbarer Sektion. Der Digest im Bericht bindet die sortierte Zuordnung. Zusätzlich prüft er Py_Initialize, Py_FinalizeEx, Py_GetVersion und PyLong_FromLong. Das belegt keine dynamische Symbolauflösung, Versionskompatibilität oder funktionierende Imports.

compare_samples erwartet zwei geordnete Zeilen für vcpu 0 und 1 mit jeweils fünf vorzeichenlosen 32-Bit-Werten. Die zulässigen Registerkombinationen stehen im Feld cpuid_expectations und in ../v0.11.8-r3/QEMU-Modell.md. Die beiden Fälle bezeichnen die Anzahl logischer Prozessoren je Paket. Gemischte Topologien, unbekannte Felder und doppelte Indizes werden abgelehnt. Die Tests verändern unter anderem jedes der 160 Bits der zweiten Zeile einzeln. Der Vergleich verarbeitet synthetische Eingaben. Die Indizes belegen weder eine physische Bindung noch eine Messung.

Die statischen Ergebnisse verändern keine Freigabefelder. Kein Zugriff auf die Host-CPUID, keine Aktivierung der Gastdiagnose, keine Emulation. Für weitere Laufzeitnachweise fehlen insbesondere die Messung je vCPU, dynamische Imports, der tatsächliche Loader und eine unabhängige Prüfung.

## D4 · Laufzeitabhängigkeiten und Provider

D3 bestand auf tron mit 1.899 Tests und 19 Skips in 14,88 Sekunden. D4 ergänzt 19 Tests. Bei gleicher Auswahl werden 1.918 bestandene Tests und 19 Skips erwartet.

Die Erreichbarkeitsanalyse verwendet bin/sh, usr/bin/python3 und die 62 nativen Module als separate Wurzeln. Sie folgt PT_INTERP und DT_NEEDED über 128 Kanten. Alle 86 ELF-Dateien einschließlich der Wurzeln werden erfasst. Der SHA256-Wert scopes_sha256 bindet die sortierten Mengen pro Wurzel. Die Berechnung simuliert keine Reihenfolge des Loaders und erfasst keine erst per dlopen gewählten Objekte. Für _ssl, _hashlib, _ctypes, _sqlite3, _decimal und _curses werden zusätzlich ausgewählte direkte Abhängigkeiten geprüft.

In libcrypto.so.4 sind OSSL_PROVIDER_available, OSSL_PROVIDER_get0_name, OSSL_PROVIDER_do_all, EVP_MD_fetch und EVP_MD_free als Funktionen vorhanden. Das v4-Profil enthält keine externen Dateien unter usr/lib64/ossl-modules/, kein etc/ssl/openssl.cnf und kein etc/ssl/cert.pem. Das sagt nichts Abschließendes über eingebaute Provider oder andere Vertrauensquellen aus. Es werden keine Hostdaten nachgeladen.

Die fünf gebundenen Terminfo-Dateien werden auf Namen, Zahlenformat, Profilbreite, Stringgrenzen und die Fähigkeit cr geprüft. Der Linux-Eintrag hat keine feste Spaltenzahl. Alle fünf liefern Wagenrücklauf. Die separate Diagnosequelle prüft daher cr. Erweiterungsbytes sind über den Plan gebunden und werden gezählt, aber nicht semantisch ausgewertet. Das Gastarchiv und sein inaktives init bleiben unverändert.

Der C-Test bleibt ein separater Hosttest. Keine dynamischen Imports im Gast, kein Provideraufruf, keine TLS-Prüfung, kein Boot. Die vollständige Laufzeitabnahme bleibt offen.

## D5 · Ressourcen und Watchdog

D4 bestand auf tron in 14,63 Sekunden mit 1.918 Tests und 19 Skips. D5 ergänzt 20 Tests. Bei gleicher Auswahl werden 1.938 bestandene Tests und 19 Skips erwartet.

vm_limits_r4 verwendet einen synthetischen Vertrag mit inerten Testbytes und dem vorhandenen Managerplan. Er ist nicht an eine gebootete VM gebunden. Der Test setzt das Gastbudget explizit auf 60 s entsprechend D2. Die bestehende Voreinstellung von 30 s für andere Verträge bleibt erhalten. Der Host hat 180 s ab der modellierten Bindung. Der Start wird ab 10 s im Zustand activating beanstandet. Die erste Stoppanforderung startet eine separate 5-s-Eskalationsfrist. Eine Quarantäne kann somit nach der Hostfrist liegen. Die Werte werden nur bei einer Beobachtung ausgewertet. Das Modell stellt keinen Echtzeit-Timer bereit.

Für Dienst und Slice gelten 2 GiB MemoryMax, 0 Swap, 128 Tasks und 200000 µs CPU-Zeit je 100000 µs. Die 1024 MiB Gast-RAM sind ein eigener QEMU-Parameter. Der Abgleich vergleicht Plan und synthetische Beobachtungen. Er liest oder ändert keine Host-cgroup.

| Synthetischer Fall | Erwartete Folge |
|---|---|
| Normaler Abschluss | Überwachen, leere Gruppen beobachtet |
| Controller-Ausfall | Stopp anfordern, Stopp beibehalten, leere Gruppen beobachtet |
| Hostfrist | Stopp anfordern, nach fünf Sekunden Quarantäne |
| Dienstidentität geändert | Quarantäne |
| Swap-Limit abweichend | Stopp anfordern |
| Nachkommen im Parent | Stopp anfordern |

Die Stoppanforderung ist nur ein Rückgabewert. Ein Wechsel der Identität, rückläufige Zeit oder unplausible Belegung verhindern eine positive Auswertung. Eine leere Gruppe ist kein Beweis der VM-Zerstörung. Die Prüfung umfasst weder Live-Manager noch persistente Barrier-Integration, Zustandsauthentisierung, tatsächliche Durchsetzung oder Aufräumgarantie. Keine VM und keine Freigabe.

## D6 und Offline-RC1

D5 auf tron bestand mit 1.938 Tests und 19 Skips in 14,88 Sekunden. Die PDF bleibt der D5-Bericht. Für den konsolidierten Abgleich die oben genannte CLI um --kernel-root "$HOME/sofia-guest-r3/kernel-r3" ergänzen und mit rc1.json statt reference.json vergleichen. Ohne diese Option bleibt der D5-Bericht erhalten.

Der Offline-Vertrag bindet Kernel A und B, Konfigurationen, das unveränderte v4-Basisarchiv und die Quellauflage aus src/sofia und den drei registrierten Gastskripten. Nur Prüfsummen und Größen werden zurückgegeben. Keine Ausgabe eines startfähigen Images. Die QEMU-Prüfsumme ist eine Vorgabe, keine aktuelle Messung. PID 1 bleibt inaktiv. Die Ausführung, unabhängige Freigabe und H01–H08/C01–C10 bleiben offen. r4 ist ein Offline-Kandidat auf Basis des signierten r3-Commits.
