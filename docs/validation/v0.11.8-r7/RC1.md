# Sofia Agent v0.11.8-r7 RC1

Stand 16.12.2026. Entwicklungskandidat für die isolierte Testausführung auf tron.
Paketversion 0.11.8rc1+rev7. Die signierte Basis auf develop ist
785f5095bfb1722f08fc282e59661e7f2457332a. Der Kandidat enthält keine
Freigabe für Produktion, reale Projekte oder Modellaufrufe.

## Änderungen

- D1 bis D4 integrieren den einmaligen Make-Test, den Gastkernel, die generischen
  Werkzeuge, die getrennten Benutzer und die cgroup-v2-Vorbereitung.
- D5.1 und D5.3 wurden abgewiesen. PID 1 prüft die root-eigene Gastwurzel und
  korrigiert nur 01777 auf 0755. D5.5 bestätigte den gesperrten Diagnosepfad.
- D6.1 bestätigte SOFIA-R7-OK einschließlich LF. Der Host prüfte Länge, SHA256,
  Job und Fence. Es gab keine Freigabe beliebiger Makefiles.
- D6.2 bis r2 stoppten vor der CPU-Last. Der Gastkernel ohne SIT beseitigte
  sit0. Die Anforderung eines eigenen Netzwerk-Namespace mit nur lo blieb erhalten.
- D6.3 erkannte trotz korrektem Marker keine sofort leere cgroup. Die Ursache
  einer verzögerten Buchführung ist plausibel. Das erste Protokoll beweist sie
  nicht. Der konsolidierte Sandbox-Code wartet bis zu 250 ms auf populated 0,
  sofern weder Tasks noch Untergruppen sichtbar sind. Die abschließende
  Bereinigung und die Bestätigung des Leerzustands bleiben erforderlich.
- Der historische r4-Test nutzt eine separate Kopie mit sandbox.r6. Der neue
  Test prüft den aktuellen Quellstand unabhängig gegen den D6.3-Hash.

## Lokale Prüfung

Das externe RC1-Prüfskript prüft den signierten r6-Commit, den privaten
Kandidaten, die Manifestdateien, die neun auf tron gespeicherten Testläufe
und die vollständige pytest-Suite. Es rekonstruiert das flüchtige
D6.3-r2-Initramfs im Speicher aus D5.4, den Testquellen und dem validierten
Laufplan. Referenzdaten bleiben unter ~/sofia-guest-r3 und werden nicht
ins Repository kopiert. Die Dateinamen mit r7-d63r1 im letzten Lauf sind
historisch korrekt. Das ausgeführte Skript war D6.3-r2.

Für eine isolierte Wiederholung im Quellbaum als normaler Benutzer

    python3.14 -ISB deployment/gentoo/r7/d4/rc1.py
    python3.14 -B -m pytest -q -p no:cacheprovider

Sollwert für das bisherige tron-Profil sind 2.112 bestandene Tests, 19
übersprungene Tests und sechs Subtests. Der gemessene Vorgängerstand hatte
2.106 bestandene Tests. Das lokale Prüfprotokoll entscheidet über RC1.
Die ausgelassenen Root-, Mehrbenutzer- und Live-Fälle bleiben einzeln offen.

## Schutzgrenzen

Die historischen Starter unter deployment/gentoo/r7/history dienen der
Nachvollziehbarkeit. Sie enthalten lokal gebundene Testprofile. Nicht erneut
starten und keine Einmalmarkierung löschen. Die RC1-Prüfung liest die
D6.3-r2-Konstanten als Daten und führt keinen Starter aus. Der Launcher
bleibt außerhalb der produktiven Anwendung. Der Prüfer ist an die vorliegenden
Evidenz-Hashes gebunden. Diese sind keine unabhängige Attestierung.

Vor v0.11.9 bleiben die vollständigen Host- und Gastnachweise H01–H08 und
C01–C10, ein unabhängiges Sicherheitsreview und eine explizite Entscheidung
zur Live-Abnahme offen. Kein automatischer Commit, Push, Tag oder Release.
