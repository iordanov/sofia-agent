# r5 · Kontrollierte Gastdiagnose

Technische Basis ist der signierte r4-Commit 7191d0b71f6a388d1b88c44bf37930d61817e1be. Das Prüfskript erzeugt eine isolierte Kopie, prüft den Patch und den resultierenden Tree, kompiliert den Init zweimal, startet nur den unprivilegierten C-Hosttest und prüft die r4-Referenz einschließlich Kernelpaar erneut. Die Ausgabe enthält keine Bootdatei und keine Live-Autorisierung. Der Gast bleibt ausgeschaltet.

## Ablauf der späteren Diagnose

Der Linux-x86-64-Init erwartet PID 1, UID 0, eine Konsole und ausschließlich das zusätzliche Argument sofia-r5-diagnostic. Ein eigenes, nur im Speicher berechnetes newc-Profil enthält /init, /dev/console (5,1), /r5/probe.py, die geprüfte Modulliste und die v4-Dateien. Die alte r4-Prüfung akzeptiert weiterhin ausschließlich das inaktive Profil. Keine Systemdienste, Mounts, Shell oder Befehle aus dem Projekt. Kein Ersatz für den späteren vollständigen Worker-Init.

PID 1 bindet sich nacheinander an beide CPUs und vergleicht fünf Register je CPU mit den r3-Sollwerten. Je Terminaltyp startet ein frischer Python-Prozess mit UID/GID 65534 ohne Zusatzgruppen. Die Umgebung ist fest vorgegeben. Geprüft werden Isolation, Limits, Herkunft der 62 nativen Module, SOABI, 64-Bit-Zeiger, bit_count, Decimal, SQLite im Speicher, SHA256, OpenSSL-Standardprovider und Terminfo. Ein Erfolg benötigt genau ein passendes Byte auf FD 3, EOF, Exit 0 und keine weiteren Kinder. Die Meldungen R5 CPU, R5 PROBE und R5 DIAGNOSTIC END sind Diagnosen ohne Freigabewirkung. Nach dem Ergebnis wartet PID 1 auf das externe Ende der VM und sammelt beendete Kinder ein. Es gibt keinen automatischen Neustart oder Poweroff.

## Grenzen

Der Supervisor überwacht das eigene direkte Kind mit CLOCK_BOOTTIME, waitpid und zwei Eskalationsstufen. Zehn Sekunden je Kind, je eine Sekunde für TERM und KILL, 60 Sekunden für den regulären Ablauf. Ein nicht einsammelbares Kind gilt als ungeklärt. Das ist keine Prozessbaum- oder VM-Abbruchgarantie. Die Startumgebung braucht einen unabhängigen, vorher geprüften Host-Watchdog mit festem Gesamtlimit.

Pro Diagnosekind gelten höchstens 512 MiB Adressraum, acht CPU-Sekunden, 64 offene Deskriptoren, keine regulären Dateivergrößerungen und keine Core-Dumps. Das Gastkind erhält zusätzlich NPROC 1 nach dem UID-Wechsel. Der Hosttest benutzt nur synthetische eigene Kinder, prüft reale Speicher- und FD-Ablehnungen sowie die übrigen gesetzten Prozessgrenzen. Er prüft keinen privilegierten UID-Wechsel. Eine Momentaufnahme der aufrufenden cgroup dient nur der Diagnose. Fehlen Daten, bleibt observed=false. Weder der vorgesehene Dienst noch dessen Slice werden eingerichtet oder auf Durchsetzung getestet.

Vor einer gesonderten Bootfreigabe fehlen insbesondere eine unabhängige Prüfung und Bindung der neuen Binärdatei, des tatsächlichen Emulators und der Firmware, der isolierte Host-Manager mit gesicherter Beendigung, der serielle Abnahmevertrag und der Nachweis der realen Grenzen von Dienst und Slice. Keine CPU-, ABI-, Boot- oder Produktionsfreigabe.
