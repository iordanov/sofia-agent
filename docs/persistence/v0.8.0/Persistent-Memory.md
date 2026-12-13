# Sofia Agent – Persistent Memory
**SA-PER-008 | v0.8.0-draft | 2026-12-13**

## 01 | Auftrag und Freigabegrenzen

SA-PER-008 · v0.8.0-draft · 13. Dezember 2026

Sofia Agent - Gentoo Remote Development and Administration System. Diese Version ersetzt die bisher flüchtige Zustandsverwaltung durch eine lokale SQLite-Persistenz. Sie ist eine Entwicklungsbaseline zur Freigabe, keine produktive Installation.

| Merkmal | Entscheidung / Status |
| --- | --- |
| Repository / Branch | iordanov/sofia-agent / develop |
| GitHub-Ausgangscommit | 07c4cca432fc8afe9226d2335e59db5647a06a1c |
| Baseline | v0.7.0 freigegeben; produktive API- und Worker-Ausführung ausdrücklich nicht freigegeben. |
| Abgleich | 22 Dateien des letzten GitHub-Commits und linux.py: 23/23 Blob-IDs identisch mit lokalem Ausgangsarchiv. |
| Technik | Python >= 3.11, SQLite via Standardbibliothek, Linux flock; keine neue Laufzeitabhängigkeit. |
| Abnahme | 495 Standardtests bestanden; 3 Live-VM-Tests übersprungen; Gentoo-Bestätigung und GPG-Push offen. |
| Umfang | Repos, Schema, UoW, Replay, Budget-Ledger, Wissen, Audit, lokale Fences, Recovery, Backup/Restore-Inspektion. |

### Architekturentscheidungen

Die Domain bleibt unverändert. Der Adapter gehört zu adapters.outbound.storage; der Anwendungskern nutzt abstrakte Ports. Plans, Actions, Results und Artifacts werden im aktuellen Task-Aggregat als typisierte Snapshots gespeichert. Es wird keine vollständige relationale Historie aller Planrevisionen behauptet.

Keine tatsächlichen API-Anfragen oder Worker-Starts. Linux-Dateilesen wurde im isolierten Entwicklungsverzeichnis unter unprivilegiertem Benutzer getestet. Die Entwicklung erfolgt ohne Remote-Schreibzugriff.

## 02 | Komponenten und Persistenzvertrag

Die Application bleibt von sqlite3 und Linux-Dateisperren unabhängig.

| Komponente | Verantwortung |
| --- | --- |
| SQLiteUnitOfWork | Transaktion je Aufruf, BEGIN IMMEDIATE, FK ON, synchronous FULL, DELETE-Journal, kurze SQL-Transaktionen. |
| codec.py | Version 1; kanonisches JSON mit festem Typregister, Domain-Konstruktoren, 4 MiB Höchstgröße, kein pickle. |
| schema.py | Zwei Migrationen mit SHA256 und application_id; user_version, FK-/Quick-Check, atomare Migration. |
| Project / Policy | Vertrauenswürdige Registrierung, projekt- und akteurgebundene Policy; keine freie Änderung via Gateway. |
| Task / Approval | Revisionsprüfung, Bindung und monotone Verbrauchs-/Widerrufsregeln. |
| Intent / Observation | Dauerhafte Intent- und Dispatch-Claims, exakt gebundene beobachtete Ergebnisse. |
| Budget / ModelRequest | Integer-Mikro-USD, eindeutige Anfrage-ID, pro Task höchstens eine offene Reservierung. |
| Memory / Audit | Projektwissen mit Herkunft, optional gebundener Text; fachliches und Security-Audit. |
| Guard / Recovery / Backup | Lokale Prozesssperre, monotone Fence-Nummer, Neustartscan und Inspektionskopien. |

### Abhängigkeiten

```text
Application Ports
       |
       v
SQLiteUnitOfWork -> typed repositories -> SQLite
       |                         |
       +-> flock + fence         +-> canonical JSON
```

Die bisherigen Fake-Adapter bleiben für Regressionstests erhalten. Es existiert weiterhin kein produktiver Composition Root. Die Provider- und Linux-Adapter nutzen die persistente Einmal-Bindung, wenn der neue SQLite-Adapter verdrahtet wird.

## 03 | Schema und Migrationen

Relationale Identitäten, Fremdschlüssel und Domänensnapshots ergänzen sich.

| Relationen | Schlüssel / Bedeutung |
| --- | --- |
| schema_migrations | PK version, checksum; PRAGMA application_id = 0x534F4649. |
| projects / policies | PK Projekt; Policy PK (project,actor), FK project. |
| tasks / budgets | PK task; project FK, revision und unresolved als geprüfte Indizes; Budget FK task. |
| approvals / intents | PK approval, FK project; Intent PK (task,action), action global UNIQUE. |
| model_requests | PK request, FK task, amount > 0, dispatched, phase; partieller UNIQUE-Index für offene Anfragen. |
| memory / memory_content | PK (project,revision); Inhalt FK auf Metadatensatz; maximal 64 KiB. |
| audit / security_audit | Sequenz-ID, fachliches Audit mit FK task; Security-Audit darf auch abgelehnte unbekannte Peers protokollieren. |
| budget_ledger | Sequenz-ID, Task-/Request-Bezug, vorher/nachher, initial/reserve/settle/unknown. |
| dispatch_claims / execution_observations | PK action; einmaliger Anspruch und genau gebundene Beobachtung. |
| project_fences / recovery_log / restore_quarantine | Monotone lokale Token, Scan-Nachweise, Marker für Inspektionskopien. |

### Migration v1 → v2

v1: Grundschema. v2: Ledger, Claims, Beobachtungen, Wissensinhalte, Fences, Recovery-Log und Quarantäne. Vorhandene Budgets werden als Initialsnapshot übernommen; es wird keine rückwirkende Kostenhistorie erfunden. Unbekannte Versionsnummern und falsche Migrationsprüfsummen werden verweigert. Kollidierende Migration rollt vollständig zurück.

Die zwei Versionen sind interne Schema-Versionen dieses Releases. Sie sind nicht die Git-Releases v0.1.0 und v0.2.0. Kein Import alter In-Memory-Zustände vorgesehen.

## 04 | Unit of Work und Autorisierung

Atomare fachliche Änderungen; externe Effekte außerhalb der Transaktion.

### Ausführung mit Freigabe

```text
project_guard(project) -> lokale Sperre + Fence
  transaction 1:
    Policy und Approval pruefen / verbrauchen
    Intent und Task-Revision speichern
    Audit speichern
  COMMIT
  Adapter: Policy und Intent erneut pruefen
    transaction: einmaligen Dispatch beanspruchen
  Nur zugelassener Adaptereffekt (derzeit read-only)
  transaction: beobachtetes Resultat speichern
  transaction: Task-Resultat + Audit abschliessen
```

Die persistente Dispatch-Claim bindet die Action-ID an Task, Action-Digest und Autorisierungsevidenz. Beim Lesen von Beobachtungen wird die exakte Intent-Bindung geprüft. Root-Ausführung und produktiver Worker bleiben gesperrt. Kein Resultat wird allein aus einer Claim abgeleitet.

| Fehlerfall | Verhalten |
| --- | --- |
| Audit-INSERT scheitert | Rollback von Approval-Verbrauch, Intent und Task-Revision. |
| Revision veraltet | RevisionConflict statt Überschreiben. |
| Approval verbraucht / widerrufen | Keine Rücksetzung des Zustands durch replace(). |
| Doppelter Dispatch | Eindeutiger SQL-Schlüssel, Konflikt auch nach Neustart. |
| Externer Effekt unklar | Intent/UNKNOWN erhalten; keine automatische Wiederholung. |

Keine Exactly-once-Garantie für externe Effekte. Eine SQLite-Transaktion kann nicht atomar mit einem externen API- oder Prozessaufruf abgeschlossen werden. Ein verbrauchter Claim kann deshalb auch ohne tatsächliche Ausführung bestehen bleiben.

## 05 | Budget-Ledger und Replay-Schutz

Persistente, requestgebundene Reservierungen in ganzzahligen Mikro-US-Dollar.

| Phase | Invariante |
| --- | --- |
| initial | Budgetlimit, spent=0, reserved=0, uncertain=false. |
| reserve | Anfrage-ID global eindeutig, Task-Bindung, positiver Betrag; Budgetgrenze prüfen, offene Anfrage eindeutig. |
| dispatch | Einmaliger Wechsel dispatched=0 zu 1; passender Guard, Task und Reservierungsbetrag. |
| settle | Bekannter Verbrauch, auch bei ungültiger Modellantwort; Betrag und Budgetzustand in einer Transaktion verbuchen. |
| unknown | Bei unklarem Verbrauch: Reservierung bleibt, uncertain=true; weitere Anfragen an denselben Task werden gesperrt. |

### Beispiel

| Ereignis | Limit / spent / reserved / uncertain |
| --- | --- |
| Initial | 100 / 0 / 0 / false |
| Reserve 20 | 100 / 0 / 20 / false |
| Bekannter Verbrauch 25 | 100 / 25 / 0 / false |
| Alternative: unbekannt | 100 / 0 / 20 / true |

Budget- und Anfragezustand werden zusammen mit dem Ledger geschrieben. Die bestehende PlanningService-Schnittstelle reicht Task-ID und Reservierung an den ModelRequest-Port weiter. Der kontrollierte Provider prüft die gespeicherte Bindung vor der Einmal-Claim. Die alte Fake-Schnittstelle bleibt kompatibel.

Unbekannter Verbrauch wird nicht geschätzt oder automatisch freigegeben. Eine spätere administrative Abrechnung erfordert einen gesonderten Nachweis- und Freigabeprozess. Kontoweite API-Kostengrenzen und externe Anbieterabrechnung sind nicht Teil dieses Releases.

## 06 | Projektgedächtnis und Audit

Wissen ist projektgebunden, revisionsbasiert und mit Herkunft versehen.

| Speicherobjekt | Vertrag |
| --- | --- |
| MemoryEntry | ProjectId, source_ref (SHA256), FACT/HYPOTHESIS, fortlaufende Revision, content_digest. |
| put_content / get_content | Nur vertrauenswürdige Offline-Adapter-Nutzung; exakte Metadaten-/Digest-Bindung; UTF-8-Text bis 64 KiB; heuristischer Secret-Filter. |
| AuditEvent | Task-/Projekt-Bindung, Revision, UTC, typisiertes Ereignis, optionale Aktions-ID und Evidenz. |
| SecurityEvent | UTC, Akteur/Projekt/Operation oder None; keine Roh-Peer-Daten, keine Freitext-Fehlermeldungen. |
| Recovery-Log | Task-ID, Revision und kind: budget_unknown / intent_pending. |

### Schreib- und Lesegrenzen

MemoryService bleibt über den authentifizierten Gateway projektgebunden. Die rohe Wissensinhaltschnittstelle ist nicht öffentlich verdrahtet. Die Metadaten selbst klassifizieren Herkunft und Wissensart, aber beweisen nicht die Richtigkeit eines Fakts. Es gibt keine automatische Wissensübertragung an Modelle.

### Datenschutz und Vertrauensannahmen

DB 0600, Verzeichnis 0700 und Eigentümer Dienst-UID; reguläre Dateien ohne Symlink oder Hardlink. Lokales Dateisystem und geschützte Elternverzeichnisse vorausgesetzt. Auch Task-Ziele werden vor Speicherung durch den bestehenden Kontextfilter geprüft. Kein bewusstes Speichern von Zugangsdaten.

Die Datenbank und Backups sind nicht verschlüsselt. Audit ist append-only über die Adapter-API, nicht kryptographisch manipulationssicher gegen den Datenbank-Eigentümer oder Root. Filter sind heuristisch. Aufbewahrung, Export, Löschung und verschlüsselte Sicherungsstrategie bleiben zu entscheiden.

## 07 | Projektsperren, Recovery und Backups

Lokale Linux-Sperren und konservative Wiederanlaufregeln.

| Mechanismus | Garantie / Grenze |
| --- | --- |
| flock LOCK_EX\|LOCK_NB | Exklusiv pro Projekt über Prozesse; Konflikt statt Warten. Sperrdateien nicht löschen oder ersetzen. Kein NFS. |
| Fence | Monoton in SQLite; lokaler Guard bindet Projekt, Token und PID; erneute Prüfung bei Claims/Beobachtungen. Worker-Fencing noch nicht umgesetzt. |
| Prozessabsturz | Kernel gibt lokale Sperre frei; persistente Claims und Intents bleiben. |
| recover_project | Expliziter Scan unter Guard; offene Budgets unknown, offene Intents auflisten und protokollieren. Kein Dispatch. |
| RecoveryService | Beobachtung eines exakt passenden Intents kann den Task wieder auflösen. Ohne Evidenz bleibt er pausiert/ungeklärt. |
| backup | SQLite Backup API, Integritätsprüfung, fsync, frisches privates Zielverzeichnis, kein Überschreiben. |
| restore_for_inspection | Wiederherstellung in frisches Verzeichnis; Datenbank- und Dateimarker erzwingen Quarantäne. Keine aktiven alten Freigaben. |

### Wiederanlauf nach unklarem Effekt

Der Agent darf nicht blind davon ausgehen, dass nach einem Prozessabsturz keine externe Ausführung mehr läuft. Worker-IPC, Live-Handle-Validierung und dauerhafte Prozess-Reconciliation sind offen. Keine automatische Entsperrung ungeklärter Effekte.

Das Backup-Verfahren verhindert versehentliches Aktivieren eines älteren SQLite-Stands über diese Adapter. Es ist kein Schutz vor einem administrativen Rollback oder direkter Manipulation der Datei. Produktive Wiederherstellung mit externer Replay-Historie und Neuautorisierung ist ausdrücklich nicht freigegeben.

## 08 | Verifikation und Testergebnisse

Ausgeführt in der lokalen Entwicklungsumgebung und als nobody; keine Live-API.

| Prüfung | Ergebnis |
| --- | --- |
| Umgebung | Linux x86_64, Python 3.13.5, pytest 9.0.2, SQLite 3.46.1, Coverage.py 7.13.3. |
| Regression v0.3–v0.7 | 431 bestanden; Domain unverändert. |
| Neue Persistenztests | 64 bestanden (parametrisierte Tests eingeschlossen). |
| Standardtests gesamt | 495 bestanden, 0 fehlgeschlagen; 3 Live-Worker-Tests übersprungen. |
| Unprivilegierter Lauf | 495 bestanden, 3 skipped; 5,55 s im dokumentierten Coverage-Lauf. |
| Coverage | codec 91 %, schema 95 %, sqlite 93 %, gesamter Kern 90 % (kombiniert). |
| Syntaxprüfung | compileall OK. |

### Wichtige Negativtests

Ungültige JSON-Typen und übergroße Records; falsche Versionsnummer/Prüfsumme; fremde DB; Migration mit DDL-Kollision; Symlink, Hardlink, FIFO und offene Dateirechte; fremde Projekt-IDs; veraltete Revision; Freigabe-Replay; doppelte Modell-Request-ID; falscher Fence; manipulierte Wissensinhalte; Audit-Ausfall.

### Echte Integrationstests

SQL-Rollback bei os._exit im Kindprozess; prozessübergreifende flock-Sperre; Lock-Freigabe nach Prozessabsturz; persistente Intent-/Resultat-Reconciliation; synthetischer Modellprovider mit realer SQLite-Transaktion; Linux-Leseadapter als nobody; Backup-/Restore-Quarantäne.

Codeabdeckung misst beobachtete Ausführung, nicht sämtliche Fehler- oder Angriffsszenarien. Python 3.14.11/Gentoo und echte Sandbox sind getrennte Abnahmepunkte. Der vollständige Testbericht liegt als Textdatei im Archiv.

## 09 | Traceability, Integration und Freigabe

Zuordnung der relevanten SRS-Anforderungen; keine vollständige Systemabnahme.

| Anforderung / Architektur | Nachweis v0.8.0 / Rest |
| --- | --- |
| FR08, UC01/13/14; ARCH09 | Persistente Task-, Projekt-, Budget-, Memory-Repos und Wiederlesen; lokale Tests bestanden. |
| FR10 / UC08, NFR02 | Persistenter Freigabeverbrauch / Replay, negative Tests bestanden; echter Dienst-Gateway offen. |
| FR11 / NFR09 | Fachliches / Security-Audit und Rollback; externe manipulationsresistente Ablage offen. |
| FR12/13; UC14/15; NFR08 | Recovery ohne Replay; Worker-Reconciliation und laufender Abbruch offen. |
| FR14 / UC13 | Projektwissen mit Herkunft und optional gebundenem Inhalt; keine automatische Modellfreigabe. |
| NFR11 / NFR13 | Migration, SQLite-Backup/Inspektion, Budget-Ledger; produktive Wiederherstellung und externe Kostenkontrolle offen. |
| SEC08/09/12/13/14/15 | Fachliche und persistente Teilnachweise; SEC-Live-Abnahme nicht ersetzt. |

### Gentoo-Validierung (als normaler Benutzer)

```text
cd ~/git/sofia-agent
git switch develop
git rev-parse HEAD
git apply --check ~/Downloads/sofia-agent-v0.8.0-draft.patch
git apply --index ~/Downloads/sofia-agent-v0.8.0-draft.patch
python -m pytest -q
# erwartet: 495 passed, 3 skipped
```

Alle acht release-SHA256SUMS vom Repository-Root aus prüfen; git diff --cached --check. Erst nach Erfolg GPG-signierten Commit erstellen und origin/develop pushen. Kein API-Key, keine Root-Rechte, keine Dienstinstallation nötig.

Nächster Roadmap-Meilenstein: v0.9.0 Development Engine (Workspace-Änderungen, Build/Test/Git-Adapter, Snapshots, Artefakte). Produktions-Gate bleibt geschlossen; normalisierte Planhistorie, Outbox, produktive IPC/Fencing, sichere Host-Schreibpfade und Live-Tests stehen aus.
