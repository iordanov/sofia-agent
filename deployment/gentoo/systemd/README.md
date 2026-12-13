# Gentoo / systemd – v0.10.0 Offline-Integrationsentwurf

**Nicht installieren oder aktivieren, bevor der Projektinhaber den Offline-Testbetrieb auf einer separaten Test-VM ausdrücklich genehmigt. Keine produktive API- oder Worker-Ausführung.** Die Dienste sind statisch (kein `[Install]`) und durch separate Markerdateien gesperrt. Kein Skript erstellt Accounts, installiert Pakete, setzt Marker oder startet Dienste. `systemd-analyze verify` prüft nur die Unit-Syntax, nicht die tatsächliche Isolation.

## Voraussetzungen und Identitäten

- Root-eigene, unveränderbare Installation des Python-Pakets für die vorgesehene Python-Version. `-I` ignoriert `PYTHONPATH` und User-Site. Der Pfad `/usr/bin/python` ist ein Gentoo-Entwurfswert; bei Installation verifizieren.
- Separate Nicht-Root-Konten `sofia` (Agent), `sofia-worker` (Health-Worker) und Operatoren; keine sudo-Berechtigung, keine fremden Prozesse unter den Dienst-UIDs. Gemeinsame Gruppe `sofia-ipc` ausschließlich für lokale IPC, nicht für die private Datenbank. Der Worker darf nicht als Operator konfiguriert werden.
- Root- oder Dienst-eigene Konfiguration, keine fremd-writable Vorfahrenverzeichnisse. Beispiele unter `config/examples/` enthalten fiktive IDs; die tatsächlichen UID/GID-Werte müssen administrativ bestimmt werden. Keinen API-Key oder SSH-/GPG-Schlüssel in Konfiguration, Unit oder Datenbank speichern.
- Zustandsverzeichnis `/var/lib/sofia-agent` (0700, Agent-UID), Agent-Socket-Verzeichnis `/run/sofia-agent` (0750, Agent-UID, IPC-Gruppe), Worker-Socket-Verzeichnis `/run/sofia-worker` (0750, Worker-UID, IPC-Gruppe). Socket 0660; weder Clients noch Worker dürfen Agent-Zustand schreiben oder lesen. Keine Netzwerkdateisysteme. Das Zustands- und das Socket-Verzeichnis müssen schon bei der expliziten Offline-Initialisierung vorhanden sein.
- Die Konfiguration wird beim Initialisieren persistent gebunden. Keine automatische Registrierung bei Serverstart. Eine alte v0.9-Datenbank darf nicht als neue Dienstbasis übernommen werden; sie wird allenfalls im Storage-Layer migriert, der strikte Root verweigert ohne Bindung. Neue Offline-VM mit neuem privatem State verwenden. Initialisierung ist nicht über alle Projekte atomar: nach Fehler keinen Teilzustand aktivieren oder löschen, sondern offline untersuchen.

## Unverbindlicher CLI-Vertrag (keine Systemänderung für Preflight)

```sh
PYTHONPATH=src python -m sofia.integration preflight
PYTHONPATH=src python -m sofia.integration --help
```

In einer genehmigten, provisionierten Test-VM kann der Agent unter seiner tatsächlichen Dienst-UID `sofia-agent initialize --config /etc/sofia-agent/agent.json` aufrufen. Erst danach `sofia-agent serve --config /etc/sofia-agent/agent.json`. Beide Kommandos verweigern Root und falsche UID. Ohne installiertes Paket ist die gleichwertige Entwicklungsschnittstelle `PYTHONPATH=src python -m sofia.integration`. Keine Verbindung zum produktiven Gameserver, kein Root-Start. Nicht auf dem realen Projektbaum verwenden; initial wird ein leerer virtueller Workspace angelegt.

Der CLI-Client erhält eine JSON-Anfrage mit `operation` und `args` auf stdin und erzeugt Version und Nonce selbst. Er verifiziert die Server-UID vor dem Senden. Beispielwerte aus der Beispielkonfiguration (vor Verwendung ersetzen):

```sh
printf '%s\n' '{"operation":"workspace_head","args":{"project":"00000000-0000-0000-0000-000000000002"}}' | \
  sofia-agent call --socket /run/sofia-agent/control.sock --server-uid 21001
```

Die Operationen des Agenten sind in der Integrationsdokumentation aufgeführt. Eine Antwort mit `ok: true` bedeutet nur, dass der angeforderte Offline-Use-Case zurückgegeben wurde; ein Build-Ergebnis ist weiterhin `skip`. Bei Abbruch oder Timeout keinen automatischen Retry: zuerst `task_get`, `workspace_head` und ggf. `recover`, unklare Aktionen nicht erneut ausführen. Nach einem unkontrollierten Dienstabsturz kann ein Socketpfad verbleiben. Der Listener überschreibt keine bestehenden Pfade. Nur ein Administrator darf nach bestätigtem Dienststillstand und Prüfung der Pfadidentität einen verwaisten Socket im vorgesehenen geschützten Verzeichnis entfernen.

## Health-Worker

Der separate Health-Dienst akzeptiert ausschließlich `health` mit `{}` von der fest konfigurierten Agent-UID. `sofia-agent worker-probe --socket /run/sofia-worker/health.sock --worker-uid <tatsächliche UID>` wird unter Agent-UID ausgeführt, verifiziert die Worker-UID und liefert `execution_enabled: false`. Kein Sandbox-Auftrag, keine Datei- oder Credential-Übertragung, kein Zugriff auf den Agent-State. Der Status beweist keine Namespace-, cgroup- oder Toolchain-Isolation.

Die statischen Units enthalten `PrivateNetwork`, `RestrictAddressFamilies=AF_UNIX`, `NoNewPrivileges`, leere Capability-Sets und `RestrictNamespaces=yes`. Das ist für den Offline-Dienst und Health-Worker absichtlich restriktiver als der spätere Sandbox-Worker. Die reale Sandbox braucht einen separaten, erneut abgenommenen Dienst und ein authentifiziertes Job-Protokoll mit Fencing, vollständiger Freigabebindung, geprüften Toolchain-/Snapshot-Digests, beobachteten Resultaten und Prozessbeendigung. Kein Live-API-Verkehr, keine Compilerprozesse und keine Git-Push-Freigabe in dieser Version.

## v0.11.0: Offline-RPC-Upgrade

Vor einem autorisierten Upgrade Offline-Dienst geordnet stoppen; konsistente Inspektionssicherung erstellen. SQLite migriert v4 nach v5 transaktional, ohne frühere Claims rekonstruieren zu können. Keine Datenbank oder Claims löschen, kein Downgrade einer aktiven v5-DB. Eine unklare Antwort wird nicht automatisch wiederholt; den Task-/Workspace-Zustand prüfen. Ab 4096 Änderungsclaims je UID verweigert der Dienst weitere Mutationen. Keine Umgehung durch manuelles Löschen; eine sichere Rotation ist noch zu entwerfen. Die Dienstdateien bleiben Entwürfe. Kein Start oder Provisionieren auf dem Gameserver ohne separate Freigabe.
