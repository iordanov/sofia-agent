# Sofia Agent – Software Architecture and Design
**SA-SAD-002 | v0.2.0-draft | 2026-12-13**

## 01 | Architekturauftrag und Baseline

SA-SAD-002 · v0.2.0-draft · 13. Dezember 2026. Architekturentwurf für kontrollierte KI-gestützte Softwareentwicklung unter Gentoo Linux. Grundlage: SA-SRS-001 v0.1.0, Git-Commit ead07ace32ea997999c928be6b60f473b4c2414a.

| Merkmal | Entscheidung / Status |
| --- | --- |
| Umfang | ARCH01–ARCH15; 35 Anforderungen und 15 Use-Cases |
| Freigabe | Entwurf; formale Freigabe v0.1.0 nicht ausdrücklich erklärt |
| Zielsystem | Gentoo; Dienstidentität sofia; keine Root-Rechte |
| Architekturstil | Modularer Monolith; Clean Architecture; Ports & Adapters |
| Lieferung | PDF, editierbare Markdown-Quelle, DOT-Diagramme, Git-Patch |
| Nicht enthalten | Produktive Implementierung, reale API-Aufrufe, Serverinstallation oder Agententests |

Architekturtreiber: Sicherheit vor Autonomie; Wiederanlauf ohne unkontrollierte Seiteneffekte; reproduzierbare Builds; fachlich unabhängige Ports; begrenzter Verbrauch; überprüfbare menschliche Freigaben. Der Mensch behält die Kontrolle über Berechtigungen und Projektfreigaben.

Leseschlüssel: ARCH01–ARCH06 beschreiben Struktur und Verhalten; ARCH07–ARCH13 konkretisieren Verträge, Daten und technische Grenzen; ARCH14–ARCH15 dokumentieren Abdeckung und Review. Alle Entscheidungen sind Entwurfsvorschläge.

## 02 | ARCH01 – Schichten und Dependency Rule

![layers](uml/layers.png)

| Schicht | Verantwortung / verbotene Abhängigkeiten |
| --- | --- |
| Domain | Invarianten, Zustände, Value Objects. Keine I/O-, SDK-, OS- oder DB-Imports. |
| Application | Use-Cases, Port-Verträge, Transaktions- und Orchestrierungslogik. Kein konkreter Adapter. |
| Inbound | CLI-Parsing, DTO-Mapping, Authentifizierung am Eingang; keine fachlichen Entscheidungen. |
| Outbound / Infrastructure | Technische Implementierung von Ports; SQL, SDK, subprocess, Isolation. |
| Bootstrap | Einziger Composition Root; wählt Adapter und Konfiguration, prüft Startvoraussetzungen. |

Quellcodeabhängigkeiten verlaufen nach innen; Laufzeitaufrufe können über injizierte Ports nach außen führen. Der Agent startet nicht, wenn ein verpflichtender Sicherheitsadapter fehlt.

## 03 | ARCH02 – Komponentenmodell

![components](uml/components.png)

| ID / Komponente | Verantwortung |
| --- | --- |
| C01 Gateway | Auftrag, Freigabe, Status und Abbruch vom Menschen |
| C02 Task/Orchestrator | Zustandsautomat, Planvalidierung, Retry, Checkpoint |
| C03 Policy/Approval | Autorisierung, Datenfreigabe, Budgetregeln |
| C04 Workspace/Development | Dateien, Snapshot, Git, Build, Test, Artefakte |
| C05 Knowledge/Recovery | Wissensherkunft, Wiederanlauf, Konflikte |
| C06 Model Gateway | Strukturierte Modellvorschläge, Kontextfilter, Verbrauch |
| C07 State/Audit | Transaktionen, Repository-Ports, Audit-Ereignisse |
| C08 Sandbox/System | Isolierte Prozesse, Systemmonitor, Portage-Analyse |

## 04 | ARCH03 – Package- und Modulstruktur

```text
src/sofia/
  domain/             entities, values, policies, errors
  application/        use_cases, services, ports, dto
    use_cases/        tasks, projects, development, system
    services/         orchestration, approval, recovery, budget
    ports/            persistence, model, execution, workspace
  adapters/
    inbound/         cli (rest, mcp später)
    outbound/        model, storage, git, filesystem, system
  infrastructure/    sandbox, secrets, linux, transport
  bootstrap/         wiring, settings, preflight
tests/                unit, integration, security, e2e
deployment/           systemd, gentoo
docs/                 architecture, adr, releases
```

![packages](uml/packages.png)

Package-Regel: keine direkten Querimporte zwischen Inbound und Outbound. Infrastructure enthält technische Primitive und importiert weder Inbound noch Bootstrap. Outbound ist die Übersetzung von fachlichen Port-Datentypen in technische Primitive. Testcode darf alle Schichten importieren. Öffentliche Modul-APIs statt Zugriff auf interne Implementierungsdetails.

## 05 | ARCH04 – Fachliches Klassenmodell

![classes](uml/classes.png)

Aggregat Task schützt erlaubte Zustandsübergänge und genau eine aktive Planrevision. Project referenziert einen administrativ registrierten Workspace; Pfade aus Modellantworten können keine neuen Projektwurzeln definieren. Action-Payload ist unveränderlich; jede Änderung erzeugt eine neue Action-ID bzw. neue Planrevision.

Value Objects: ProjectId, TaskId, ActionId, RelativePath, Digest, ResourceLimits, Budget, ActorId und PolicyVersion. Zeit und ID-Generator sind injizierbar. Result und Artifact enthalten beobachtete Evidenz; ein fehlendes Ergebnis ist niemals Erfolg. Freigabe und Konsum werden transaktional an Aktion, Projekt, Policy-Version und Ablaufzeit gebunden.

## 06 | ARCH05 – Sequenzen: Planung und Build

UC01–UC06: CLI authentifiziert den Auftraggeber lokal. Orchestrator lädt Projekt und Budget; Model Gateway prüft Datenfreigabe, sendet reduzierten Kontext und validiert die Antwort. Der Plan wird als Vorschlag gespeichert, nicht ausgeführt. Policy prüft jede Aktion unmittelbar vor Start.

![sequence_build](uml/sequence_build.png)

Fehlerpfad: Schemafehler oder Ablehnung → keine Ausführung. Build-Fehler → UC07 mit begrenzter Retry-Zahl; Änderungen sind neu zu autorisieren. Ein Build-Ergebnis ist kein Testnachweis. Ein Hardwaretest kann nur als durchgeführt gelten, wenn eine tatsächliche externe Bestätigung vorliegt.

## 07 | ARCH05 – Sequenzen: Freigabe und Recovery

```text
UC08 – Aktion freigeben
CLI -> ApprovalService: authorize(actor, action_digest)
ApprovalService -> Policy: verify actor, policy, scope
ApprovalService -> UnitOfWork: save approval + audit
Executor -> Policy: re-evaluate current action
Executor -> UnitOfWork: consume approval + record intent
Executor -> Sandbox: start only after durable intent

UC14 / UC15 – Wiederanlauf und Abbruch
CLI -> TaskService: resume(task_id) / cancel(task_id)
TaskService -> State: load checkpoint, revision, intents
TaskService -> Runner: inspect/stop execution identity
TaskService -> Workspace: reconcile observed changes
TaskService -> State: record result / UNKNOWN / cancellation
```

Der Start eines externen Prozesses und eine SQLite-Transaktion sind nicht atomar kombinierbar. Nach Absturz zwischen Intent und Ergebnis gilt UNKNOWN: Prozessidentität und Artefakte prüfen, keine automatische Wiederholung nicht idempotenter Aktionen. Lease mit Fencing-Token und Projekt-Lock verhindert konkurrierende Schreibaufträge.

Abbruch: erst Dispatch sperren und Zustand CANCELLING speichern, dann gesamte Sandbox/cgroup stoppen, Dateizustand erfassen und abschließend CANCELLED oder FAILED mit Begründung setzen. Audit enthält Intent, Entscheidung, Start, Ergebnis und ggf. Recovery-Ereignis. Keine Behauptung einer generellen Exactly-once-Garantie.

## 08 | ARCH06 – Deployment und Vertrauensgrenzen

![deployment](uml/deployment.png)

MVP: kein öffentlich erreichbarer Agent-Port. CLI als authentifizierter lokaler Client, Unix-Socket mit Peer-Credentials und restriktiven Dateirechten; SSH bleibt menschlicher Zugang. Agent und Worker erhalten getrennte Sicherheitsdomänen. Root-Administrator provisioniert Dienste und Rechte; der Agent besitzt kein sudo und kein generisches privilegiertes Hilfsprogramm.

Bevorzugte Umsetzung: systemd-Dienst + vorab provisionierter unprivilegierter Worker, Linux-Namespaces und cgroups v2; konkrete IPC- und UID-Strategie nach Kernel-Preflight. Falls Isolation nicht erzwungen werden kann, keine Builds/Tests freigeben. API-Schlüssel, SSH/GPG-Schlüssel, Socket und State sind nicht in den Worker eingebunden.

## 09 | ARCH07 – Port-Verträge (1/2)

| Port / Operation | Vertrag und Fehler |
| --- | --- |
| TaskRepository.get/save(task, expected_revision) | Optimistische Versionsprüfung; Konflikt statt Überschreiben. |
| UnitOfWork.transaction() | Atomare fachliche DB-Änderung + Audit/Outbox; keine externe I/O innerhalb langer Transaktion. |
| ProjectRepository.get(project_id) | Nur registrierte Projektwurzel und Policy-ID; NotFound. |
| ModelProvider.propose(context, schema, budget) | Validierter Vorschlag + Verbrauch; kein Ausführungsrecht; ModelError/BudgetExceeded. |
| PolicyPort.evaluate(actor, action, context) | ALLOW / REVIEW / DENY, Grund und Policy-Version; fail closed. |
| ApprovalRepository.consume(binding, now) | Einmalig, atomar, passend zu Digest/Actor/Projekt/Policy; ApprovalInvalid. |
| WorkspacePort.read/apply_patch(ref, expected_digest) | Nur autorisierte relative Pfade; konflikt- und race-resistente Auflösung. |
| SnapshotPort.create/restore(project, snapshot) | Integrität und Umfang prüfen; Wiederherstellung nur mit Freigabe. |

Ein Port ist ein fachlicher Vertrag, keine freie Shell. ActionSpec enthält einen validierten ActionKind und typisierte Payload. Nur ein zentraler Dispatch darf autorisierte Aktionen an Ausführungsadapter weiterreichen. Inbound und Modell erhalten keinen direkten Executor.

## 10 | ARCH07 – Port-Verträge (2/2)

| Port / Operation | Vertrag und Fehler |
| --- | --- |
| ExecutionPort.start(authorized_spec, limits) | Ausführung nur mit gültigem Intent und Policy-Nachweis; Handle oder Fehler. |
| ExecutionPort.inspect/stop(handle) | Eindeutige Sandbox-Identität, niemals beliebige PID; gesamte Prozessgruppe stoppen. |
| BuildPort.build(profile, workspace) | Freigegebener Toolchain- und Argumentvertrag; Report + Artefaktliste. |
| TestPort.run(suite, artifact) | PASS/FAIL/SKIP/ERROR/TIMEOUT/CANCELLED getrennt; Roh-Evidenz. |
| VersionControlPort.diff/commit/restore | Nur explizit bestimmte Dateien; Hooks/Netzwerk in Sandbox eingeschränkt. |
| SystemPort.status / PackagePort.inspect | Read-only; keine Paketinstallation; Staleness/Unavailable. |
| MemoryPort.append/query | Projektgrenzen, Herkunft, Fakt/Hypothese, Zugriffskontrolle. |
| AuditPort.append / Clock / IdGenerator | Nachvollziehbare Ereignisse; UTC, injizierbar; keine Secrets in Logs. |

```text
Entwurfsvertrag (Pseudocode, nicht implementiert):
ExecutionPort.start(spec: AuthorizedAction,
                    limits: ResourceLimits) -> ExecutionHandle
ExecutionPort.inspect(handle: ExecutionHandle) -> ExecutionResult
ExecutionPort.stop(handle: ExecutionHandle) -> StopResult
```

AuthorizedAction ist kein alleiniger Sicherheitsmechanismus: nur der vertrauenswürdige Dispatcher erstellt ihn, und der Runner prüft Policy/Intent-Bindung an seiner Grenze. Timeouts, Ausgabegrößen und Ressourcenlimits werden außerhalb des Modellprozesses erzwungen.

## 11 | ARCH08 / ARCH10 / ARCH11 – Entkopplung

| Import von → nach | Domain | Application | Inbound | Outbound | Infra | Bootstrap |
| --- | --- | --- | --- | --- | --- | --- |
| Domain | ja | – | – | – | – | – |
| Application | ja | ja | – | – | – | – |
| Inbound | ja | ja | ja | – | – | – |
| Outbound | ja | ja | – | ja | ja | – |
| Infrastructure | – | – | – | – | ja | – |
| Bootstrap | ja | ja | ja | ja | ja | ja |

ARCH08: Dependency Inversion mittels Python-Protocols/ABCs in application.ports. Fachliche DTOs gehören dem Kern, keine SDK-Response-Objekte oder SQLite-Zeilen in den Use-Cases. Substituierbarkeit wird durch Adapter-Contract-Tests abgesichert.

ARCH11: Constructor Injection im Composition Root; keine globalen Service Locator oder versteckte Singleton-Abhängigkeiten. Konfiguration wird beim Start validiert, danach unveränderlich an die Komponenten übergeben. Test-Wiring ersetzt Ports durch Fakes mit definierten Fehlerfällen.

```text
bootstrap (Entwurf)
settings = load_and_validate_config()
preflight.require_security_capabilities(settings)
uow = SQLiteUnitOfWork(settings.state_path)
policy = LocalPolicyEngine(settings.policy)
runner = IsolatedRunner(settings.worker_endpoint)
model = ModelGateway(settings.model, budget_port)
service = TaskService(uow, policy, runner, model, clock)
cli = CliGateway(service, approval_service)
# Kein konkreter Adapterimport in TaskService.
```

ARCH10: Die Matrix beschreibt erlaubte direkte Imports zwischen Packages. CI soll diese Regeln mittels AST-Importprüfung testen; dynamische Imports und Runtime-Wiring separat reviewen.

## 12 | ARCH09 – Datenmodell und Transaktionen

![er](uml/er.png)

SQLite als lokale relationale Persistenz. Foreign Keys pro Verbindung aktivieren; versionierte Migrationen, explizite Transaktionen, Backup/Restore-Tests. WAL nur bei geeignetem lokalem Dateisystem. Zeitstempel UTC, SHA-256-Digests, monotone Revisionsnummern. Geheimnisse gehören nicht in diese Datenbank.

Ergänzende Tabellen: snapshots, action_dependencies, execution_intents, budget_ledger, project_leases, outbox, schema_migrations. Einzigartige (task_id, plan_version), (plan_id, action_order), ein Resultat pro Aktion; Freigabekonsum und Intent in einer Transaktion. Details auf Folgeseite.

## 13 | ARCH09 – Logisches Schema und Invarianten

| Relation | Schlüssel / wesentliche Invarianten |
| --- | --- |
| projects, tasks | PK id; tasks.project_id FK; task revision >= 0; state CHECK |
| plans, actions | FK task/plan; UNIQUE(task_id,version); immutable payload digest |
| action_dependencies | PK(action_id,depends_on_id); beide im selben Plan; DAG in Domain prüfen |
| approvals | FK action; actor, project, digest, policy_version, expiry, consumed_at; einmalige Nutzung |
| execution_intents, results | UNIQUE(action_id); Intent vor Dispatch; UNKNOWN bei unklarem Resultat |
| artifacts, snapshots | FK action/project; Pfad, Hash, Größe; Snapshot-Manifest geschützt |
| memory | FK project; source_ref, classification, revision; keine Secrets |
| budget_ledger | FK task; reserviert/verbrauch/abgerechnet; idempotente Request-ID |
| project_leases | PK project_id; owner, lease expiry, fencing_token |
| audit_events, outbox | Event-ID UNIQUE; Akteur, Task/Action, Zeitpunkt, Grund, Ergebnis; Redaction |
| schema_migrations | PK version; applied_at; checksum |

Vor Modellaufruf pessimistische Budgetreservierung; tatsächlichen Verbrauch nach Rückmeldung verbuchen. Anbieterabrechnung kann abweichen; bei unbekanntem Verbrauch weitere Aufrufe sperren. DB-Transaktionen kurz halten; kein API-Aufruf innerhalb einer Transaktion. Outbox erlaubt erneute Zustellung; Konsumenten deduplizieren Event-ID.

## 14 | ARCH12 – Sicherheits- und Isolationsarchitektur

| Grenze / Risiko | Technische Kontrolle |
| --- | --- |
| Identität / Autorisierung | Unix peer credentials; projektspezifische ACL; Policy unabhängig vom Modell; deny by default. |
| Freigabe / Replay | Digest bindet kanonische Payload, Projekt, Actor, Policy, Ablauf; einmalig und widerrufbar. |
| Dateisystem | Registrierte Root-FDs, relative Pfade, symlink-/race-resistente Auflösung (z.B. openat2 nach Preflight); kein bloßer String-Präfix. |
| Prozess | Separate Worker-Identität, no_new_privs, keine Capabilities; Mount/PID/Netzwerk-Isolation; keine Host-Sockets. |
| Ressourcen | cgroup CPU/RAM/PID-Limits, Timeout, Output-/Disk-Limits; gesamte cgroup beenden. |
| Netzwerk / Geheimnisse | Worker standardmäßig offline; TLS im Broker, Ziel-Allowlist, Datenfreigabe; keine Schlüssel im Worker. |
| Git / Build | Hooks, Filter, Submodule, Makefiles als untrusted code; isolieren; kein automatischer Push. |
| Audit / Recovery | Worker kann Audit nicht schreiben; geschütztes Backup, Redaction, sequenzierte Ereignisse. |
| Prompt Injection | Datei-/Log-/Modellinhalt ist Datenquelle; nie Autorität; Schema + Policy für jede Aktion. |

Restrisiken: Kernel-/Sandbox-Schwachstellen, kompromittierter Agentdienst, Datenexfiltration über erlaubten Kontext, manipulierte Toolchain. Administrator kontrolliert Updates, Backup und Policy. Keine Sicherheitsgarantie vor Negativtests SEC01–SEC15. X11-Weiterleitung und privilegierte Systemänderungen bleiben außerhalb des MVP.

## 15 | ARCH13 – Fehler- und Exception-Hierarchie

```text
SofiaError
  DomainError
    InvalidTransition | InvalidPlan | InvariantViolation
  AuthorizationError
    AccessDenied | ApprovalRequired | ApprovalInvalid
  ConflictError
    RevisionConflict | WorkspaceConflict | LeaseConflict
  AdapterError
    PersistenceError | ModelError | ToolUnavailable
    ExecutionError | SandboxUnavailable | TransportError
  LimitError
    BudgetExceeded | ResourceExceeded | DeadlineExceeded
```

| Fehlerklasse | Reaktion |
| --- | --- |
| InvalidPlan / InvariantViolation | Keine Ausführung; Plan als ungültig protokollieren. |
| ApprovalRequired | WAITING_APPROVAL; Ablehnung/Expiry → PAUSED. |
| AccessDenied / SandboxUnavailable | Fail closed; keine unsichere Ersatz-Ausführung. |
| ConflictError | PAUSED; erneut analysieren; keine Nutzeränderung überschreiben. |
| Transient Model/TransportError | Nur begrenzte Retry, falls Budget und Idempotenz gegeben. |
| PersistenceError | Dispatch stoppen; unklarer Zustand → Recovery. |
| LimitError | Auftrag pausieren oder fehlgeschlagen markieren; Worker stoppen. |

Normale Build-/Testfehler sind strukturierte Resultate, nicht pauschal Exceptions. Exceptions tragen stable error_code, correlation_id und eine redigierte Meldung. Stacktraces nur lokal und ohne Geheimnisse. CLI erhält klare Exit-Codes, keine Rohdaten des Modell-SDK.

## 16 | ARCH14 – Funktionale Traceability

| Anf. | UC | Komp. | Port / Entwurf | Test |
| --- | --- | --- | --- | --- |
| FR01 | UC11 | C08 | SystemPort | FT01 |
| FR02 | UC02 | C04 | WorkspacePort | FT02 |
| FR03 | UC04 | C04 | WorkspacePort | FT03 |
| FR04 | UC05/06 | C08 | ExecutionPort | FT04 |
| FR05 | UC05 | C04 | BuildPort | FT05 |
| FR06 | UC06 | C04 | TestPort | FT06 |
| FR07 | UC02/03/07 | C06 | ModelProvider | FT07 |
| FR08 | UC01/13/14 | C07 | UnitOfWork | FT08 |
| FR09 | UC09/10 | C04 | VersionControlPort | FT09 |
| FR10 | UC08 | C03 | ApprovalRepository | FT10 |
| FR11 | UC01–15 | C07 | AuditPort | FT11 |
| FR12 | UC07 | C05 | RecoveryService | FT12 |
| FR13 | UC01/14/15 | C02 | TaskService | FT13 |
| FR14 | UC13 | C05 | MemoryPort | FT14 |
| FR15 | UC12 | C08 | PackagePort | FT15 |
| FR16 | UC05/11 | C08 | GUI extension (deferred) | FT16 |
| FR17 | UC01/08/15 | C01 | Web extension (deferred) | FT17 |
| FR18 | UC01/05/11 | C08 | Remote extension (deferred) | FT18 |
| FR19 | UC02/03/07 | C06 | ModelProvider | FT19 |
| FR20 | UC01/08/11 | C01 | MCP extension (deferred) | FT20 |

Alle FR01–FR20 sind zugeordnet. FR16–FR18/FR20 bleiben Erweiterungen; FR19 verlangt zunächst Austauschbarkeit, nicht einen zweiten produktiven Anbieter. Grundlegende Auftragsverwaltung, Fortsetzen und Abbrechen bleiben Pflicht trotz SHOULD-Priorität der erweiterten FR13.

## 17 | ARCH14 – Nichtfunktionale Traceability

| Anf. | Komp. | Kontrolle / Architektur | Test |
| --- | --- | --- | --- |
| NFR01 | C03/C08 | Worker identity, no root | NT01 |
| NFR02 | C01/C03 | ACL / policy | NT02 |
| NFR03 | C06 | TLS broker | NT03 |
| NFR04 | C08 | Sandbox | NT04 |
| NFR05 | all | Port contracts | NT05 |
| NFR06 | all | Fake adapters | NT06 |
| NFR07 | C02 | Import rules | NT07 |
| NFR08 | C02/C05/C07 | Intent / recovery | NT08 |
| NFR09 | C07 | Audit / protected storage | NT09 |
| NFR10 | all | Port contracts / bootstrap | NT10 |
| NFR11 | C04/C07 | Snapshot / Git / DB | NT11 |
| NFR12 | C03/C06/C08 | Context and secrets separation | NT12 |
| NFR13 | C03/C06/C07 | Budget ledger | NT13 |
| NFR14 | C08 | cgroup / timeout | NT14 |
| NFR15 | C01/C02/C04/C07 | Offline local use-cases | NT15 |

AT-UC01–15 bleiben E2E-Abnahmetestpositionen der SRS. SEC01–15 konkretisieren Sicherheitsrisiken; geplante Zuordnung: SEC01/02 → NT04/NT12; SEC03 → NT01; SEC04/05 → NT02/NT12; SEC06/07 → NT14; SEC08/09 → NT02; SEC10/11 → NT04/NT12; SEC12 → NT09; SEC13/14 → NT08/NT11; SEC15 → NT13. Abdeckung bedeutet Zuordnung, nicht bestandene Tests.

## 18 | ADR – Entscheidungen und offene Punkte

| ADR | Entwurf / Alternative | Begründung / Status |
| --- | --- | --- |
| 001 | Python / Java, Rust | Vorschlag: schnelle Umsetzung, typisierte Ports; Version später fixieren |
| 002/005 | Clean + Ports / klassische Schichten | Vorschlag: Unabhängigkeit und Testbarkeit |
| 003 | Modularer Monolith / Microservices | Vorschlag: weniger Betriebsaufwand; Worker als getrennte Domäne |
| 004 | SQLite / PostgreSQL | Vorschlag: lokaler Betrieb, Transaktionen |
| 006 | OpenAI API / lokale Modelle | Vorschlag: Provider-Port; API-Kosten separat |
| 007 | systemd / OpenRC | Vorschlag: Gentoo-Provisionierung prüfen |
| 008/009 | TOML / pytest | Vorschlag: Konfiguration und Tests |
| 010 | Namespaces + cgroups / VM | Offen: Kernel, IPC und Identity-Provisionierung prüfen |
| 011/012 | CLI / lokales Gedächtnis | Vorschlag: keine öffentliche API im MVP |
| 013 | Worker getrennt von Agent | Vorschlag: technisch erzwungene Isolation |

Offene Entscheidungen: konkrete Python-Version; Kernel- und systemd-Fähigkeiten; Workspace-/Worker-UID- und Socket-Provisionierung; Backup-Aufbewahrung, Budget und Ressourcengrenzen; Lizenz; spätere ChatGPT-Anbindung. Keine Änderung der Rechte auf dem Zielserver erfolgt.

## 19 | ARCH15 – Architekturreview und Gate

| Prüfung | Ergebnis / notwendiger Nachweis |
| --- | --- |
| ARCH01–15 | Entwurf vorhanden; Strukturreview, keine Laufzeitvalidierung |
| 35 Anforderungen | 35/35 zugeordnet (FT01–20 und NT01–15) |
| 15 Use-Cases | UC01–15 über RTM und Komponenten abgebildet |
| Import-Richtung | Matrix geprüft; später AST-/Contract-Tests |
| Recovery | Intent/UNKNOWN berücksichtigt; Crash-Injection erforderlich |
| Isolation | Entwurf; SEC01–15 auf Gentoo ausführen, Worker-Provisionierung offen |
| Signierung / Deployment | Lokale Git-Signierung bereits vom Auftraggeber eingerichtet; neuer Commit erst lokal signieren |
| Abnahme | Offen: SRS-/SAD-Freigabe; keine Agententests durchgeführt |

Vor produktiver Ausführung: Kernel-Preflight, separate Worker-Identität, no-network-Test, Host-Datei-/Secret-Zugriffstest, kontrollierter Abbruch aller Kindprozesse, Crash-Recovery und Freigabe-Replay-Tests. Bei fehlender Kontrolle keine Ausführung. Keine Freigabe der Sicherheitsarchitektur allein anhand des Diagramms.

Nächster Schritt v0.3.0: Domain Model mit Entities, Value Objects, Zustandsautomaten, Business Rules BR01–20 (soweit fachlich), Unit-Tests, Port-Vertragsentwürfen und aktualisierter Traceability. Keine Live-API oder produktiven Shell-Befehle in dieser Phase.
