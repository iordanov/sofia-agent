# Sofia Agent v0.9.0 – Development Engine

SA-DEV-009 | Entwicklungsentwurf | 13. Dezember 2026

## 1. Freigabestatus und Ergebnis

Ausgangsbasis: iordanov/sofia-agent, Branch develop, Commit 9898ecc690e2049b8f60bc302b3781b1bf9466de (v0.8.0). Die 21 Dateien des Ausgangscommits wurden anhand der Git-Blob-IDs mit dem lokalen v0.8.0-Archiv verglichen; sämtliche acht bisherigen PDF-Prüfsummen sind gültig. Die lokale Basis ist eine Rekonstruktion aus dem Quellcodearchiv, kein GitHub-Klon. GitHub wurde nur lesend verwendet.

Die Entwicklungsfreigabe umfasst keine produktive API- oder Worker-Ausführung. v0.9.0 implementiert echte, persistente Änderungen innerhalb eines virtuellen SQLite-Workspaces, nicht am Host-Projektbaum. Build, Test und Git-Commit werden als autorisierte Vorschau erfasst (SKIP); es wird kein Compiler, Testprozess oder Git-Programm gestartet. Die Softwareabnahme bleibt gesperrt.

| Komponente | Ergebnis |
|---|---|
| Workspace / Snapshot | Persistente, projektgetrennte Byte-Manifeste mit SHA256 und monotoner Revision |
| Patch / Delete / Restore | Tatsächliche virtuelle Änderungen, transaktional und digestgebunden |
| Build / Test | Pinned argv aus der Policy, Vorschau ohne Ausführung |
| Git | Commit-Vorschau mit SHA256-Änderungsmanifest, kein Git-Objekt oder Commit |
| Artefakte | Persistente JSON-Berichte mit Digest und Größenangabe, keine Build-Binärdateien |
| Orchestrierung / Recovery | Bestehende Use-Cases; persistente Dispatch- und Beobachtungsbindung, keine automatische Wiederholung |

**Teststatus:** 570 bestanden, 3 erwartungsgemäß übersprungen; davon 495 Regressionen und 75 neue Fälle (28 Unit-, 47 Integrationstests). Unprivilegierter Lauf als nobody, Python 3.13.5, SQLite 3.46.1. Gentoo/Python 3.14.11 noch nicht mit v0.9.0 getestet.

<!-- page -->
## 2. Architektur und neue Komponenten

Die Domain-Entitäten bleiben unverändert. Die Development Engine implementiert den vorhandenen ExecutionPort. Der Application Core zeichnet vor dem Dispatch einen Intent auf und konsumiert ggf. eine Freigabe. Der Adapter verwendet dieselbe BoundaryAuthorizer-Logik wie v0.6.0; die zugelassenen virtuellen Mutationstypen sind ausdrücklich getrennt von der Linux-Ausführung. Der bestehende LinuxExecutionAdapter behält seine Standard-Allowlist.

| Modul | Vertrag und Verantwortung |
|---|---|
| development/manifest.py | Kanonisches JSON, Base64-Dateiinhalt, SHA256, Pfadvalidierung, Diff-Metadaten |
| development/workspace.py | VirtualWorkspace: Seed, Head, Snapshot, Patch-Staging, Pin, Revision, Bericht |
| development/engine.py | DevelopmentEngine: ExecutionPort, erneute Autorisierung, virtuelle Aktion, persistente Beobachtung; OfflineValidator |
| outbound/linux.py | Gemeinsame Autorisierungsprüfung innerhalb einer bestehenden Transaktion; Linux-Standardmodus unverändert |
| storage/schema.py | Append-only Migration 3 für fünf Development-Tabellen; Migrationen 1 und 2 unverändert |

Ablauf (keine neue öffentliche Schnittstelle): Vertrauenswürdige lokale Administration initialisiert den Workspace aus expliziten Bytes. Der bestehende Orchestrator übernimmt Plan, Policy, Freigabe und Intent. Die Administration pinnt die konkrete Aktion auf eine aktuelle Workspace-Revision. Der DevelopmentEngine-Adapter prüft und führt virtuelle Effekte in SQLite aus. Die Ergebnisse werden über die bestehenden Task- und Recovery-Verträge verarbeitet.

Die Implementierung nutzt ausschließlich die Python-Standardbibliothek und den bestehenden SQLite-Adapter. Es gibt keinen neuen Server, kein Remote-RPC, keine produktive Composition Root, keinen automatischen Import oder Export auf den Host und keinen Modellzugriff auf rohe Repository-Methoden.

<!-- page -->
## 3. Datenmodell und Datenverträge

SQLite-Schema v3 ergänzt die bestehenden Projekt-, Task-, Intent-, Freigabe-, Dispatch-, Budget- und Audit-Tabellen. Migration 3 läuft innerhalb der bestehenden Migrations-Transaktion mit Prüfsummen, Fremdschlüsseln und Integritätsprüfung. Ein echter v2-Datenbestand wurde im Test migriert und sein Projekt erhalten.

| Tabelle | Schlüssel und Bedeutung |
|---|---|
| dev_snapshots | (project, digest); unveränderliches kanonisches Manifest mit Dateiinhalten |
| dev_heads | project; monotone revision und Referenz auf Snapshot |
| dev_patches | (project, digest); exakte Replacement-Bytes, Basissnapshot, Pfad |
| dev_pins | action; Task, Projekt, Aktionsdigest, Akteur, Policy-Version, Snapshot, Revision |
| dev_reports | action (FK auf dispatch_claims); Projekt, SHA256 und JSON-Protokoll |

Snapshot: Version 1, Objekt files mit kanonischen relativen Pfaden und Base64-kodierten Bytes. Der Digest ist SHA256 des kanonischen ASCII-JSON. Doppelte JSON-Schlüssel, nichtkanonische Darstellungen und ungültige Base64-Daten werden abgewiesen. Pfade dürfen höchstens 512 Zeichen umfassen und müssen die bestehende sichere Pfadsyntax erfüllen. Groß-/Kleinschreibungs-Kollisionen und Datei-/Verzeichnis-Konflikte werden verweigert.

Patch: Version 1, base, path und replacement. Der Patch-Digest bindet den gesamten Inhalt einschließlich Basissnapshot und Pfad. Für Neuanlagen existiert der definierte ABSENT-Digest (nicht gleich SHA256 einer leeren Datei). Änderungen sind vollständige Byte-Replacements einer Datei, keine allgemeine Unified-Diff- oder Binärpatch-Engine.

| Logische Grenze | Wert |
|---|---|
| Einzeldatei / Workspace | 1 MiB / 4 MiB Nutzdaten; max. 256 Dateien |
| Historie pro Projekt | 64 unterschiedliche Snapshots, 64 unterschiedliche Patch-Objekte, 256 Berichte |
| Ausgabe | Zusätzlich action.limits.output_bytes; maximal 1.000.000 Bytes je Bericht |

<!-- page -->
## 4. Kontrollierte Aktionen und Recovery

Der Orchestrator hält die projektbezogene Sperre. In seiner ersten Transaktion prüft er die Policy, konsumiert ggf. die Freigabe und speichert Intent und Audit-Ereignis. Erst danach wird der Adapter aufgerufen. Der Adapter beansprucht den Dispatch, prüft den unveränderlichen Pin und liest das gebundene Manifest. In derselben SQL-Transaktion werden virtuelle Änderungen, ein Ergebnisbericht und die ExecutionResult-Beobachtung gespeichert. Bei einem Fehler rollt diese Transaktion vollständig zurück; der Orchestrator verarbeitet das Ergebnis konservativ als UNKNOWN. Der zuvor konsumierte Approval wird nicht reaktiviert.

| Aktion | Fachlicher Effekt |
|---|---|
| READ_FILE | Vorhandene Datei, optionaler erwarteter Digest, Ausgabelimit; Bericht mit Inhaltsdigest und Größe |
| APPLY_PATCH | Erwarteter Dateidigest oder ABSENT, exakter Patch-Digest, gebundener Basissnapshot; neuer Head |
| DELETE | Vorhandene Datei und erwarteter Digest; neuer Head |
| RESTORE | Registriertes Snapshot-Profil und aktuelle Revision; zusätzlich Pfad-Policy für alle Änderungen; neuer Head |
| BUILD / TEST | Exaktes registriertes Toolchain-Profil; SKIP mit ausgegebenem argv und executed=false |
| GIT_COMMIT | Registrierter Basis-Snapshot, SHA256-Diff-Metadaten; SKIP und executed=false |

Ein Restore erhöht die Revision auch dann, wenn der Zieldigest einem älteren Head entspricht. Alte Pins werden dadurch nicht erneut gültig. PASS bedeutet ausschließlich einen nachgewiesenen virtuellen Lese- oder Änderungseffekt; kein Build- oder Testerfolg. SKIP und UNKNOWN erfüllen keine Abhängigkeiten. OfflineValidator liefert absichtlich keine finale Validierungsevidenz. Korrektur nutzt die bestehende Planrevision und neue Action-IDs; der bestehende Retry-Cap bleibt in Kraft.

Nach einer verlorenen Antwort kann Recovery die gespeicherte Beobachtung mit Report-Digest, Aktionsdigest und Autorisierungsnachweis abgleichen. Eine erneute Dispatch-Ausführung ist nicht erforderlich. Fehlende oder beschädigte Evidenz wird nicht als Erfolg behandelt. Backups bleiben gemäß v0.8.0 zur Inspektion quarantänisiert.

<!-- page -->
## 5. Sicherheitsnachweis und offene Grenzen

| Anforderung / Risiko | Umsetzung / Nachweis |
|---|---|
| FR02/03 – Lesen und Schreiben | Virtuelle Manifeste; keine Host-Dateien; Patch-Präbedingungen und Projektgrenzen getestet |
| FR04/05/06 – Ausführung, Build, Test | Profile und Policy geprüft; SKIP, tatsächliche Worker-Ausführung ausstehend |
| FR09 – Git | Nur Digest-Diff-Vorschau; echter Git-Adapter, Signatur und Push ausstehend |
| FR10/11 – Freigabe und Audit | Bestehender Intent/Approval-Audit; Adapter-Recheck, atomarer Report und Beobachtung |
| FR12/14 – Korrektur und Projektwissen | Bestehende Plan-/Memory-Verträge, frische IDs, Wiederanlauf; keine automatische KI-Schleife |
| NFR01/04 – Rechte und Isolation | Keine Prozessausführung in der Development Engine; unprivilegierte Tests; Live-Isolationsabnahme offen |
| NFR08/11/13/14 – Recovery, Integrität, Grenzen | SHA256, lokale Fences, SQL-Rollback, logische Quoten, Recovery-Tests; keine garantierte OS-Quota |

Weitere negative Tests: falscher Akteur/Policy-Version im Pin; falsches Projekt; fehlender Pin/Freigabe; veralteter Head oder wiederhergestellter gleicher Digest; falscher Dateidigest/Patchpfad; manipulierte Berichte/Snapshots; Wiederholung innerhalb desselben Dispatch; Rollback bei fehlgeschlagenem Ergebnis-INSERT; Quarantäne-Backup; unaufgeklärte Aktion sperrt andere Aufträge.

Verbleibende Vertrauensannahmen: Der dedizierte lokale Datenbank-Eigentümer und die Host-Verzeichnisse sind vertrauenswürdig. SHA256 beweist keine Authentizität gegen einen Eigentümer, der Daten und Digests gemeinsam manipuliert. Snapshots und Berichte sind nicht verschlüsselt. Pins binden Akteur und Policy-Version, sind aber für Profilaktionen noch nicht Bestandteil des fachlichen Approval-Digests. Vor einem realen Build muss die Freigabe auch den vollständigen Input-Snapshot, Toolchain- und Sandbox-Digest binden; Worker-IPC und externes Fencing fehlen. Keine produktive Ausführung, keine Signaturerzeugung, keine automatische Freigabe von Artefakten.

<!-- page -->
## 6. Testbericht und Freigabeanleitung

| Testgruppe | Ergebnis |
|---|---|
| Regressionen v0.8.0 | 495 bestanden |
| Unit: test_development_manifest.py | 28 bestanden |
| Integration: test_development_engine.py | 47 bestanden |
| Gesamt, unprivilegiert (nobody) | 570 bestanden, 3 Live-VM-Tests übersprungen (9,12 s) |
| Coverage (Statements + Branches) | engine.py 92 %, workspace.py 91 %, manifest.py 89 %, Gesamtkern 90 % |

Testumgebung: Python 3.13.5, pytest 9.0.2, Coverage.py 7.13.3, SQLite 3.46.1. Echte temporäre SQLite-Datenbanken. Keine API-Kosten, keine Worker-/Compiler-/Git-Aufrufe durch die neue Engine. Der detaillierte Testbericht liegt als Testbericht.txt vor. Python 3.14.11 und der tatsächliche Gentoo-Host müssen durch den Auftraggeber geprüft werden.

Integration (nur bei sauberem Arbeitsbaum und exakt passendem Ausgangscommit):

```
cd ~/git/sofia-agent
git switch develop
git status --short
git rev-parse HEAD
git apply --check ~/Downloads/sofia-agent-v0.9.0-draft.patch
git apply --index ~/Downloads/sofia-agent-v0.9.0-draft.patch
for f in docs/releases/*/SHA256SUMS; do
    sha256sum -c "$f" || exit 1
done
git diff --cached --check
python -m coverage run --branch --source=sofia -m pytest
python -m coverage report -m
```

Nach erfolgreicher Prüfung und eigener Freigabe: GPG-signierten Commit erstellen, lokal verifizieren und develop pushen. Die Entwicklungsbaseline darf nicht als produktive API-/Worker-Freigabe interpretiert werden. Nächste Phase v0.10.0: streng komponierter lokaler Dienst, authentifiziertes Worker-IPC, echte Toolchain-Verträge und Snapshot-Bindung, explizite Live-Abnahme in einer Test-VM, signierte manuelle Git-Freigabe. Bis dahin bleibt der reale Ausführungspfad gesperrt.
