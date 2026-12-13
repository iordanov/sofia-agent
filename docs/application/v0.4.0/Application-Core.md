# Sofia Agent – Application Core
**SA-APP-004 | v0.4.0-draft | 13. Dezember 2026**

## 01 | Auftrag, Baseline und Freigabe

Der Application Core verbindet das unveränderte Domain Model mit abstrakten technischen Ports. Ziel ist eine kontrollierte, lokal testbare Orchestrierung für KI-gestützte Entwicklungsaufträge unter Gentoo Linux. Alle Ausführungs- und Modelltests laufen mit explizit simulierten Adaptern. Diese Version ist kein installierbarer oder produktiv nutzbarer Agent.

| Merkmal | Status |
| --- | --- |
| Repository / Branch | iordanov/sofia-agent / develop |
| Freigegebener Remote-Commit | 9c4e20344fc133926f6918b93d108d34c475fd1a |
| Vorversion | SA-DOM-003 v0.3.0-draft; als Entwicklungsbaseline genehmigt |
| Architektur | SA-SAD-002; Clean Architecture, Ports & Adapters |
| Version / Python | 0.4.0.dev0; mindestens 3.11 vorgeschlagen |
| Lokale Testumgebung | Python 3.13.5, pytest 9.0.2, coverage.py 7.13.3 |
| Ergebnis | 120 Tests bestanden; 56 Regressionen, 64 neue Fälle |
| Freigabe | Entwurf zur Prüfung; kein Push, keine GPG-Signatur |

Die GitHub-Spitze wurde lesend abgefragt und der Task-Blob mit der lokalen Rekonstruktion aus v0.1.0-Bundle sowie v0.2.0- und v0.3.0-Patches abgeglichen. Die lokale Commit-Historie ist rekonstruiert, daher nicht identisch mit der signierten Remote-Historie. Der Patch wird auf Dateiinhaltsbasis erstellt. Vor Anwendung ist die Remote-Commit-ID am Ziel zu prüfen.

Lieferumfang: Quellcode, Tests, editierbare Dokumentation, Testbericht, identische PDF im Release-Verzeichnis, SHA256SUMS, vollständiges ZIP der versionierten Dateien und binärer Git-Patch. Keine privaten Schlüssel, Tokens, lokalen Konfigurationen, Datenbanken oder Git-Metadaten im Archiv.

## 02 | Schichten und Module

Die Quellcodeabhängigkeiten verlaufen vom Test-Composition-Root und von den Outbound-Adaptern zum Application Core und weiter zur Domain. Der Application Core kennt keine konkrete Fake-, SQLite-, Git-, OpenAI- oder Linux-Klasse. Die Domain bleibt byteweise unverändert.

| Modul | Verantwortung |
| --- | --- |
| application.dto | Scope, AuditEvent, AuthorizedAction, StopReport, ModelReply |
| application.ports | Inbound- und Outbound-Protokolle, UoW-Vertrag |
| services.tasks | Auftrag erstellen, Plan annehmen, starten, pausieren, korrigieren, scheitern |
| services.security / common | Policy-Auflösung, Scope-Prüfung, atomare Task-/Audit-Updates |
| services.approval | Grant, Revoke, interne Consume-Operation |
| services.orchestration | Zentraler Dispatcher und Abnahmevalidierung |
| services.planning | Freigegebener Modellkontext, Budget, Vorschlag |
| services.recovery | Beobachtung, Resume, Replan, Cancel |
| services.projects / development | Projektzugriff, Memory-Metadaten, Build-/Test-Fassade |
| application.use_cases | Inbound-Fassade UseCases |
| adapters.outbound.fakes | In-Memory-Repositories, UoW, Clock, IDs, Runner, Validator, Model |
| bootstrap | compose_for_tests; kein produktiver Composition Root |

Dependency Injection: UoW, Clock, IdGenerator, ExecutionPort, ValidationPort, ModelProvider und ResourceLimits werden von außen bereitgestellt. Die SecurityService-Instanz ist eine reine Application-Komponente mit injiziertem UoW. Domain Policy implementiert den fachlichen Policy-Vertrag. AST-Tests prüfen die direkte Import-Richtung; dynamische Imports und Laufzeit-Wiring bleiben Review-Aufgabe.

## 03 | Ports, DTOs und Vertrauensgrenzen

| Vertrag | Operationen / Semantik |
| --- | --- |
| TaskRepository | get, add, save(expected_revision), unresolved(project, excluding) |
| Project / PolicyRepository | Registrierte Projekte und aktuelle akteurbezogene Policy lesen |
| ApprovalRepository | get, add, replace(before, after); Consume im Application-Service |
| IntentRepository | add(task, intent), get(task, action); eindeutiger Intent pro Task/Aktion |
| Budget / ModelRequestRepository | add/get/save; eindeutiger Request-Claim, keine automatische Wiederholung |
| MemoryRepository | Projektbezogene, monoton versionierte Metadaten |
| UnitOfWork / AuditPort | Transaktion, Projekt-Guard, append; Rollback inkl. Audit |
| ExecutionPort | start(AuthorizedAction), inspect(ExecutionIntent), stop(Task) |
| ModelProvider / ValidationPort | propose(spec, context, reservation); validate(Task) -> Digest oder None |
| Clock / IdGenerator | Aware UTC; injizierte UUIDs |
| Erweiterungsverträge | Workspace, Snapshot, Build, Test, VersionControl, System, Package, Memory |

Die Erweiterungsverträge sind deklariert, aber noch nicht an produktive Adapter angeschlossen. Build und Test delegieren an denselben zentralen Dispatcher, nicht direkt an BuildPort oder TestPort. System-, Dateisystem-, Paket- und Git-Aktionen sind typisierte ActionKinds im generischen Dispatch.

Scope ist kein Authentifizierungsnachweis. Ein zukünftiger Inbound-Adapter muss den authentifizierten Actor aus einer vertrauenswürdigen Quelle binden; niemals aus einer Modellantwort übernehmen. AuthorizedAction ist kein kryptografisches Credential. Der Worker muss den persistenten Intent, die aktuelle Policy, Freigabe und Ressourcen unabhängig prüfen. Der FakeRunner prüft diese Bindungen in-memory und verweigert nicht skriptierte Aktionen.

## 04 | Use-Cases und Zustandsführung

| Use-Case | Implementierung in v0.4.0 |
| --- | --- |
| UC01 Auftrag | tasks.create; registrierte Scope-/Policy-Prüfung, Budget und Audit atomar |
| UC02 Analyse | projects.get; READ_FILE/SYSTEM_STATUS über Dispatcher; echte I/O offen |
| UC03 Plan | begin_plan, planning.propose, accept_plan; Vorschlag nicht automatisch akzeptiert |
| UC04 Änderung | APPLY_PATCH als typisierte Aktion; tatsächlicher Patchadapter offen |
| UC05 Build | builds.build delegiert an development.step mit BUILD-Guard |
| UC06 Test | tests.run delegiert mit TEST-Guard; validate verlangt zusätzliche Evidenz |
| UC07 Korrektur | tasks.correct; neue Planrevision, frische IDs, Domain-Retry-Limit |
| UC08 Freigabe | approvals.grant/grant_model/revoke; interner transaktionaler Konsum |
| UC09/10 Git/Restore | typisierte GIT_COMMIT/RESTORE-Aktionen; reale Adapter offen |
| UC11/12 System/Portage | SYSTEM_STATUS/PACKAGE_INSPECT; keine Live-Systemabfrage |
| UC13 Wissen | memory.append/query: Digest, Herkunft, Klasse und Revision, kein Rohtext |
| UC14/15 Recovery/Cancel | recover/resume/replan/cancel; keine automatische Wiederholung |

Zustandswechsel erfolgen ausschließlich über die Domain-Transitionen und optimistisch versionierte UoW-Saves. Normaler Ablauf: CREATED -> PLANNING -> READY -> RUNNING -> VALIDATING -> COMPLETED. REVIEW führt zu WAITING_APPROVAL; Ablehnung oder unbekannte Ergebnisse zu PAUSED. Ein bestätigter Stop führt über CANCELLING zu CANCELLED. Der explizite Korrekturpfad geht von VALIDATING über CORRECT zu READY, ohne alte Action-IDs zu wiederverwenden. Manuelle Replanung ist ein eigener, menschlich auszulösender Pfad.

## 05 | Dispatch und Freigaben

Pro Aufruf von step wird höchstens eine bereitstehende Aktion verarbeitet. Abhängigkeiten müssen PASS sein. Das Modell liefert nie ausführbare Shellstrings an den Dispatcher. Bei einem DENY wird der Auftrag pausiert und die Entscheidung protokolliert. REVIEW ohne Approval führt zu WAITING_APPROVAL. Fehlende, abgelaufene, widerrufene, konsumierte oder nicht passende Freigaben verhindern Dispatch.

| Phase | Verbindliche Reihenfolge |
| --- | --- |
| A – Projekt-Guard | Exklusiven Guard erwerben; paralleler Aufruf scheitert mit LeaseConflict |
| B – Transaktion 1 | Task und aktuelle Policy laden; Scope und Ready-Aktion prüfen |
| C – Autorisierung | Freigabe ggf. konsumieren; Actor, Projekt, Payload, Policy, Limits binden |
| D – Intent | Intent, neue Taskrevision und Audit atomar speichern; erst committen |
| E – Adapter | ExecutionPort.start außerhalb der Transaktion; Fake prüft gespeicherten Intent |
| F – Transaktion 2 | Beobachtetes Resultat speichern; UNKNOWN bei unklarem Resultat, PAUSED |
| G – Freigabe | Guard freigeben; weitere Aufrufe separat autorisieren |

Freigaben: Standard-TTL 300 s, maximal 900 s, konfigurierbar bei Konstruktion. Domain bindet Approval an Actor, Projekt, Action-ID, Action-Digest, Policy-Version und Zeitfenster. Der Freigabekonsum und die Intent-Erstellung werden gemeinsam zurückgerollt, falls z.B. das Audit-Schreiben fehlschlägt. Die aktuelle Policy wird vor jeder Aktion neu gelesen.

Der FakeRunner validiert Intent-Bindung und Auth-Digest erneut und verweigert wiederholten Dispatch desselben Action-Digests. Auch nach Ende des Prozess-Guards blockiert ein offener Intent oder UNKNOWN eines anderen Auftrags weitere Dispatches im selben Projekt. Produktions-DB, Lease-Fencing und unabhängig erzwungene Worker-Autorisierung stehen aus.

## 06 | Modellplanung und Budget

Der Modellpfad ist getrennt vom allgemeinen Dispatcher. Ein MODEL_CONTEXT-ActionKind im gewöhnlichen Plan wird dort nicht ausgeführt. Eine explizite menschliche Freigabe für eine separate Modellanfrage ist erforderlich. Das ProfilePayload-Definition-Digest bindet den exakten Byte-Kontext; der Kontext wird nicht automatisch aus dem Task-Goal oder aus Dateien aufgebaut. Die Provider-Ausgabe ist ein Domain-Plan, kein Ausführungsrecht.

| Schritt | Verhalten |
| --- | --- |
| 1 | PLANNING-State und projektspezifische REVIEW-Policy prüfen |
| 2 | Byte-Kontext (maximal 65.536 Bytes) gegen freigegebenen Digest prüfen |
| 3 | Budget pessimistisch reservieren (ganzzahlige Mikro-USD), Approval konsumieren |
| 4 | Eindeutigen Request claimen; Budget, Approval, Audit atomar speichern |
| 5 | FakeModel.propose außerhalb der Transaktion; keine API-Nutzung |
| 6 | Tatsächlichen Verbrauch verbuchen, auch bei ungültigem Vorschlag |
| 7 | Plan-Scope, Revision und Größe prüfen; explizite Planannahme separat |

Bei Provider-Ausnahme oder unklarer Antwort wird der Verbrauch als unbekannt markiert; weitere Modellaufrufe werden blockiert. Scheitert die Abrechnungstransaktion nach einem Provider-Aufruf, bleibt die Reservierung offen und sperrt weitere Anfragen. Eine Abweichung über die Reservierung wird tatsächlich verbucht und als BudgetExceeded gemeldet. Eine produktive Kostenabstimmung (inkl. Aufhebung unklarer Reservierungen) folgt später. Keine Behauptung, dass ein API-Anbieter ein hartes Kostenlimit technisch einhält.

Grenzen: 256 Aktionen je Plan im Application Core (nach Domain-Konstruktion), ein Dispatch je Aufruf, maximal drei automatische Domain-Korrekturen bei Standardtask, keine unbeschränkte Agent-Schleife. Provider-JSON-Schemata, Größenprüfung vor Plan-Konstruktion, Secret-Redaction, TLS und Ziel-Allowlist sind v0.7.0-/Security-Aufgaben. Im Fake wird kein Rohkontext geloggt.

## 07 | Recovery, Abbruch und Transaktionen

Ein Runner-Fehler, falsche Resultat-ID oder Ergebnis ohne notwendige Beobachtungsevidenz führt zu UNKNOWN statt Erfolg. Der Auftrag pausiert. Das Intent-History-Repository bewahrt die Bindung an die konkrete Aktion auch nach UNKNOWN. Resume und Replan sind bei offenem Intent bzw. unbekanntem Ergebnis untersagt.

| Situation | Verhalten |
| --- | --- |
| Fehler vor Intent-Commit | Rollback von Task, Approval, Intent und Audit; kein Runner-Aufruf |
| Fehler nach Intent-Commit, vor Resultat-Commit | Intent bleibt bestehen; erneuter Dispatch gesperrt |
| UNKNOWN | Recovery inspectiert den exakten gespeicherten Intent; kein erneuter Start |
| Beobachtung bestätigt | Resultat inkl. Evidenz atomar ersetzen; explizites Resume möglich |
| Abbruch | CANCELLING speichern, StopReport außerhalb der Transaktion prüfen |
| Stop unklar / Ergebnis fehlt | CANCELLING bleibt; kein falsches CANCELLED |
| Validierung fehlt | VALIDATING bleibt, auch wenn alle Aktionen PASS melden |

Ein StopReport muss eine positive Stop-Bestätigung und Digest-Evidenz enthalten. Bei offener Ausführung muss zusätzlich das passende, bekannte Resultat vorliegen. Die Fake-Adapter liefern nur skriptierte Testevidenz. Resume-Evidenz bezeichnet einen aufgelösten persistierten Checkpoint, keine physische Prozessbeobachtung.

Wichtige Abweichung zum Ziel-Deployment: ExecutionPort.start liefert in dieser Phase synchron ein Resultat. Es gibt keinen asynchronen Handle und kein Abbrechen während eines blockierenden Aufrufs. Ein konkurrierender Cancel-Aufruf erhält LeaseConflict und muss erneut erfolgen, sobald der Guard frei ist. Ein echter Worker muss Interrupt-/Stop-Kanal, Prozessgruppenidentität und Fencing erhalten. Kein Exactly-once-Versprechen nach realem Prozessabsturz; die Fake-DB überlebt keinen Prozessneustart.

## 08 | Business Rules BR01–BR20

A = Application-Beitrag mit simulierten Tests; T = produktive technische Durchsetzung offen. Das Domain Model bleibt als Baseline unverändert.

| Regeln | Beitrag / Restaufgabe |
| --- | --- |
| BR01/02 | A: registrierte Projekte, Task-Scope, Revisionsprüfung; T: globale DB-Schlüssel |
| BR03/04/05 | A: zentrale Policy, Dispatch nur nach Intent; T: authentifizierter Inbound/Worker |
| BR06 | A: typisierte Profile, Digest-Bindung; T: reale Tool-/Dateiumfangprüfung |
| BR07 | A: REVIEW mit zeitgebundener menschlicher Freigabe; T: echte Identität |
| BR08 | A: keine Live-I/O im Core, kein Rohkontext im Audit; T: Secret-Schutz |
| BR09 | A: transaktionale Intent-/Audit-Ereignisse; T: dauerhafte, geschützte Audit-Logs |
| BR10/11 | A: getrennte Build-/Test-Fassade, PASS + Validierungsevidenz; T: reale Nachweise |
| BR12 | A: begrenzte Korrektur, Planlimit, Budgetreservierung; T: providerübergreifende Kosten |
| BR13 | A: terminale Zustände durch Domain geschützt |
| BR14 | A: Actor-/Projekt-Policy und Scope; T: ACL und OS-Projektisolation |
| BR15/16 | A: geschlossenes Action-Vokabular und separate Modellplanung; T: Trust Boundary |
| BR17 | A: erneute Policy-/Freigabeprüfung vor Dispatch |
| BR18 | A: UNKNOWN, SKIP, FAIL, ERROR, TIMEOUT, CANCELLED nicht PASS |
| BR19 | A: Konsum/Intent in Fake-UoW atomar; T: DB-Transaktion und Replay-Schutz |
| BR20 | A: zentraler Dispatch; T: isolierte und validierte Adapter |

Die BR-Zuordnung ergänzt die v0.3.0-Dokumentation. Keine der hier genannten Simulationen ersetzt eine Systemabnahme. Audit umfasst den Kern der erfolgreichen Übergänge, Intent, Resultat und bestimmte Ablehnungen; vollständige Ablehnungs-/Security-Ereignisse, Correlation IDs, Redaction und unveränderbare Sequenzierung sind noch zu implementieren.

## 09 | Funktionale Traceability FR01–FR20

A = fachliche Application-Integration simuliert; V = vorbereitender Port / ActionKind; O = offen. Kein FT- oder AT-UC-Systemabnahmetest ist als bestanden ausgewiesen.

| FR | UC | Application-Beitrag | Status |
| --- | --- | --- | --- |
| FR01 | UC11 | SystemPort, SYSTEM_STATUS | V |
| FR02 | UC02 | WorkspacePort, READ_FILE | V |
| FR03 | UC04 | WorkspacePort, APPLY_PATCH | V |
| FR04 | UC05/06 | zentraler Dispatch, Intent, FakeRunner | A |
| FR05 | UC05 | BuildService, typisierter Dispatch | A |
| FR06 | UC06 | TestService, separate Validierung | A |
| FR07 | UC02/03/07 | PlanningService, ModelProvider | A |
| FR08 | UC01/13/14 | UoW, Repositories, Revisionen | A |
| FR09 | UC09/10 | VersionControlPort, SnapshotPort | V |
| FR10 | UC08 | ApprovalService, Policy, Konsum | A |
| FR11 | UC01–15 | AuditPort, transaktionale Ereignisse | A |
| FR12 | UC07 | Recovery, begrenzte Korrektur | A |
| FR13 | UC01/14/15 | TaskService, Resume, Cancel | A |
| FR14 | UC13 | MemoryService, Metadaten | A |
| FR15 | UC12 | PackagePort, PACKAGE_INSPECT | V |
| FR16 | mehrere | GUI | O |
| FR17 | mehrere | Web | O |
| FR18 | mehrere | weitere Hosts | O |
| FR19 | UC02/03/07 | austauschbarer ModelProvider | A |
| FR20 | mehrere | MCP | O |

Die originalen FT01–20 und AT-UC01–15 bleiben Abnahmekriterien. Insbesondere sind Dateisystem, Shell, Git, Portage, echter Modellanbieter und echte Persistenz nicht fertig.

## 10 | Nichtfunktionale Traceability NFR01–NFR15

| NFR | Beitrag / Restaufgabe |
| --- | --- |
| NFR01 | Keine produktive Ausführung; unprivilegierte Dienst-/Worker-Identität offen |
| NFR02 | Scope, aktuelle Policy, Freigabe; echte Authentifizierung offen |
| NFR03 | Kein Transport; TLS offen |
| NFR04 | Nur Verträge und FakeRunner; Kernel-/Namespace-Isolation offen |
| NFR05 | Services, Ports, modularer Core |
| NFR06 | Offline-Unit- und Fake-Integrationstests |
| NFR07 | AST-Importprüfung, keine konkreten Adapter im Core |
| NFR08 | Intent, Recovery, Fault-Injection; DB/Crash-Neustart offen |
| NFR09 | Audit-UoW; dauerhafte, manipulationsgeschützte Speicherung offen |
| NFR10 | Injizierte Ports / Test-Composition-Root |
| NFR11 | Revisionen, Digest, Snapshot-Vertrag; reale Integritätstests offen |
| NFR12 | Scope, digestbasierter Kontext; echte Secret-Filter und Broker offen |
| NFR13 | Budget, Reserve, Settlement, Unknown; echte Anbieterabrechnung offen |
| NFR14 | ResourceLimits im Vertrag; reale Prozessgrenzen offen |
| NFR15 | Offline simuliert, keine API- oder Shell-Abhängigkeit |

SEC01–15 bleiben verpflichtende Systemtests. Simulierte Nachweise in dieser Version: SEC04/08/09 (Scope, Freigabe, Policy), SEC13/14 (Intent, Recovery, Rollback), SEC15 (Budget). Nur Domain-/Application-Ebene; keine unabhängige Sicherheitszertifizierung und keine durchgeführten Gentoo-Isolationstests. Der nächste Meilenstein v0.5.0 behandelt die Security Engine.

## 11 | Verifikation, Testbericht und Reproduktion

Die Tests wurden im rekonstruierten Arbeitsrepository ausgeführt. Testbericht.txt enthält die vollständige Ausgabe mit Werkzeugversionen, Coverage-Missing-Zeilen und Testanzahlen. Die finalen 120 Tests bestehen aus 56 unveränderten Domain-Tests, 22 neuen Unit-Vertrags-/Architekturtests und 42 neuen Integrationstests mit simulierten Adaptern.

| Messung (Coverage.py --branch) | Ergebnis |
| --- | --- |
| Gesamttests | 120/120 bestanden, 0 fehlgeschlagen |
| Domain-Regression | 56/56; 100 % kombinierte Coverage |
| Application Layer | 92 % kombinierte Coverage (522/549 Statements; 87/112 Zweige) |
| Domain + Application + Fakes + Bootstrap | 95 % kombiniert (1203/1245 Statements; 214/254 Zweige) |
| Compileall / AST-Importprüfung | Erfolgreich |
| Gentoo / Python 3.11 und 3.12 | In dieser Phase noch nicht getestet |

Beispiele der neuen Testfälle: Build -> Test -> Validierung; Policy-DENY; Ablauf, Widerruf, Replay, falscher Approval-Scope; Intent-Rollback; Resultat-Commit-Fehler und Recovery; falsch gebundene Resultate; UNKNOWN-Sperre auch für andere Aufträge; echte Thread-Konkurrenz; Stop ohne Evidenz; korrigierter Plan; Modell-Kontextänderung, Budgetlimit, Abrechnungsrollback, Anbieterfehler; Projekt-Memory-Revisionskonflikt.

Reproduktion im Projektstamm (pytest und optional coverage müssen installiert sein): `python -m pytest -q`; `python -m coverage run --branch --source=sofia.domain,sofia.application,sofia.adapters,sofia.bootstrap -m pytest -q`; `python -m coverage report -m`; `python -m compileall -q src`. Keine Netzwerkverbindung oder API-Schlüssel erforderlich.

Coverage-Prozentwerte sind gerundet. Nicht abgedeckte Fehler-/Konfliktpfade sind im Testbericht ausgewiesen. Branch-Coverage ist weder vollständige Pfad- noch Kombinationsabdeckung und kein Sicherheitsnachweis.

## 12 | Review, Grenzen und Freigabegate

| Entscheidung / Abweichung | Konsequenz |
| --- | --- |
| Synchroner Runner statt Handle-API | MVP-Simulation; echter laufender Abbruch und Timeouts später |
| In-Memory-UoW, Locks im Prozess | Nur Fake-Transaktionen; DB, Crash-Recovery und Fencing ausstehend |
| Scope durch vertrauenswürdigen Caller | Kein Login/Token-Check; Security Engine/Inbound folgen |
| Policy auf ActionKind-Ebene | Detaillierte Profil-, Pfad-, Ressourcen- und Egress-Policy später |
| Planlimit 256, Kontextlimit 64 KiB | Anwendungsgrenzen nach Deserialisierung; vorgelagerte Limits offen |
| Modellbudget pro Task | Projekt-/Kontobudget und Verbrauchsabstimmung offen |
| Nur Memory-Metadaten | Kein dauerhafter Wissensspeicher oder Rohtextzugriff |
| Standard-ResourceLimits | 30 s, 128 MiB, 100 % CPU; nur Datenvertrag, nicht OS-erzwungen |
| Kein produktiver Adapter | Keine CLI, Shell, OpenAI-API, Git-Änderung oder Paketinstallation |

Vor Release: Review des Git-Patches, Prüfung aller vier PDF-Checksummen, Tests unter Gentoo, persönliche GPG-Signatur und Push nach develop. GitHub-Operationen in dieser Phase ausschließlich lesend; keine Freigabe von main oder neuer Tag. Der Entwurf wird nicht als produktiv oder formell abgenommen bezeichnet.

Nächster Meilenstein v0.5.0: Security Engine mit feingranularen Policy-Regeln, Identitäts-/Berechtigungsgrenzen, sicherer Freigabeverarbeitung und negativen Sicherheitstests. Linux-Worker, Sandbox, persistente DB, echte Provider und geschützte Audit-Log-Speicherung werden in späteren Phasen integriert. Erst nach echter End-to-End-Abnahme ist produktiver Einsatz zulässig.
