# r6 · Vorprüfung auf tron

Das Skript prüft den signierten r5-Stand und rekonstruiert das r5-Diagnosearchiv nur im Speicher. Es fragt den Systembus lesend ab und prüft das lokale QEMU-Binary gegen die r3-Prüfsumme. lddtree inventarisiert statisch ermittelte Bibliotheken. Die Firmwareliste umfasst Kandidaten in drei Verzeichnissen. Das ist keine unabhängige Bestätigung der verwendeten Dateien oder der vollständigen Laufzeit.

Mit --service-test startet ein kurzlebiger unprivilegierter systemd-Benutzerdienst einen Python-Warteprozess. Er meldet seine PID und InvocationID sowie das Eintreffen von TERM. Nach vier Sekunden soll der Manager den Timeout auslösen und nach zwei weiteren Sekunden den verbleibenden Prozess beenden. Die Prüfung kontrolliert die tatsächlichen CPU-, Speicher-, Swap- und Task-Limits der Testgruppe, die Identitäten, das Timeout-Ergebnis, den Prozessausgang über pidfd und die Entfernung der Gruppe. Ohne Benutzerbus oder mit fehlenden Controllern bleibt der Test offen. Kein sudo, kein Stoppen fremder Dienste, keine persistente Unit.

Die synthetischen seriellen Tests prüfen genau zwei CPU- und fünf vollständige Probezeilen sowie das Abschlussereignis. Eine aggregierte Probezeile ist kein unabhängiger Einzelbeleg für jeden Import. Kein Anschluss an einen Live-Startpfad. Die r5-Init wartet nach Abschluss auf die externe Beendigung. Das Archiv darf nicht unbeaufsichtigt gestartet werden.

Dieser Vorlauf bestätigt weder die VM-Isolation noch die H01–H08- oder C01–C10-Abnahme. Eigene VM- und Supervisor-Identitäten, exklusive verwaltete Slice mit persistenter Startbindung und unabhängigem Watchdog, Laufzeitprüfung, Gastmessung und Nachweis der leeren VM-Gruppe bleiben separat. Die Benutzerdienstprüfung ist kein Ersatz dafür.
